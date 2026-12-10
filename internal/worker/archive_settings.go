package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"golang.org/x/sys/unix"
)

// Archive build settings query bounds: its time, its JSON output, and how
// many output lines starting with '[' are tried as the settings array.
const (
	archiveSettingsTimeout   = 5 * time.Minute
	maxBuildSettingsBytes    = 32 << 20
	maxBuildSettingsAttempts = 16
)

// signerMacros are the entitlements build settings the signer resolves from
// the provisioning profile's team (signer.resolveMacros): an unsigned build
// has no team, so the worker keeps them, as $(name).
var signerMacros = []string{"AppIdentifierPrefix", "TeamIdentifierPrefix"}

// buildSettingName is a plain build setting reference's name; operators
// ($(NAME:op)), nesting and every other form are refused.
var buildSettingName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// archiveBuildSettings is what an ios_archive job's archive build settings
// say about its products. Xcode's unsigned archive processes no entitlements
// (CODE_SIGNING_ALLOWED=NO writes no .xcent), so each target's
// CODE_SIGN_ENTITLEMENTS file, read from the checkout, is what its build
// requested.
type archiveBuildSettings struct {
	// workspace is the job workspace's canonical absolute path, which
	// xcodebuild's absolute paths (SRCROOT) start with.
	workspace string
	// products maps FULL_PRODUCT_NAME to the build settings of each target
	// that produces it.
	products map[string][]map[string]string
}

// queryArchiveSettings runs an ios_archive job's build settings query as the
// job, right after its archive (archiveSettingsRecipe), and keeps the parsed
// settings for the root-side archive evidence. Its JSON goes to a bounded
// buffer, not the job log; its stderr goes to the log.
func (x *execution) queryArchiveSettings(ctx context.Context) error {
	recipe, err := archiveSettingsRecipe(x.job.Profile.Run)
	if err != nil {
		return err
	}
	command, err := x.recipeCommand(recipe, 0)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, archiveSettingsTimeout)
	defer cancel()
	output := &boundedBuffer{max: maxBuildSettingsBytes}
	if _, err := x.invoke(ctx, command, output, x.stderr); err != nil || output.err != nil {
		return fmt.Errorf("archive build settings: %w", errors.Join(err, output.err))
	}
	products, err := parseBuildSettings(output.Bytes())
	if err != nil {
		return fmt.Errorf("archive build settings: %w", err)
	}
	x.archiveSettings = &archiveBuildSettings{workspace: x.workspace, products: products}
	return nil
}

// archiveSettingsRecipe is an ios_archive run's build settings query: the
// same xcodebuild invocation (container, scheme, configuration, SDK,
// destination, derived data and setting overrides) without its final
// archive action and its -archivePath, listing the build settings as JSON.
func archiveSettingsRecipe(run model.Command) (model.Command, error) {
	n := len(run.Args)
	if n == 0 || run.Args[n-1] != "archive" {
		return model.Command{}, errors.New("ios_archive run is not an xcodebuild archive")
	}
	args := make([]string, 0, n+1)
	for i := 0; i < n-1; i++ {
		if run.Args[i] == "-archivePath" {
			i++
			continue
		}
		args = append(args, run.Args[i])
	}
	return model.Command{Executable: run.Executable, Args: append(args, "-showBuildSettings", "-json")}, nil
}

// parseBuildSettings decodes `xcodebuild -showBuildSettings -json` output: a
// JSON array of {"target", "buildSettings"} objects with string settings,
// starting a line, after whatever xcodebuild prints first (package
// resolution); the first of at most maxBuildSettingsAttempts lines starting
// with '[' that decodes as one is used and what follows it is ignored. It
// returns each target's settings by FULL_PRODUCT_NAME. Output without such
// an array, an empty array, and an entry without a target or settings are
// refused.
func parseBuildSettings(output []byte) (map[string][]map[string]string, error) {
	attempts := 0
	for rest := output; len(rest) > 0 && attempts < maxBuildSettingsAttempts; {
		if rest[0] == '[' {
			attempts++
			if products, ok := decodeBuildSettings(rest); ok {
				return products, nil
			}
		}
		next := bytes.IndexByte(rest, '\n')
		if next < 0 {
			break
		}
		rest = rest[next+1:]
	}
	return nil, errors.New("xcodebuild printed no build settings array")
}

func decodeBuildSettings(data []byte) (map[string][]map[string]string, bool) {
	var entries []struct {
		Target   string            `json:"target"`
		Settings map[string]string `json:"buildSettings"`
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&entries); err != nil || len(entries) == 0 {
		return nil, false
	}
	products := map[string][]map[string]string{}
	for _, entry := range entries {
		if entry.Target == "" || len(entry.Settings) == 0 {
			return nil, false
		}
		if name := entry.Settings["FULL_PRODUCT_NAME"]; name != "" {
			products[name] = append(products[name], entry.Settings)
		}
	}
	return products, true
}

// entitlements returns the canonical entitlements the build settings say a
// bundle requested, and whether any target produces it (by bundle directory
// name): each producing target's targetEntitlements, which must agree.
func (s *archiveBuildSettings) entitlements(ctx context.Context, workspace *os.File, device uint64, bundle SignableBundle, decode PlistDecoder) (json.RawMessage, bool, error) {
	if s == nil {
		return nil, false, nil
	}
	name := path.Base(bundle.Path)
	targets := s.products[name]
	var requested json.RawMessage
	for _, settings := range targets {
		canonical, err := s.targetEntitlements(ctx, workspace, device, settings, bundle, decode)
		if err != nil {
			return nil, true, err
		}
		if requested != nil && !bytes.Equal(requested, canonical) {
			return nil, true, archiveRefusal("conflicting entitlements for %s", strconv.Quote(name))
		}
		requested = canonical
	}
	return requested, len(targets) > 0, nil
}

// targetEntitlements reads one target's CODE_SIGN_ENTITLEMENTS file, as
// Xcode resolves it (a relative path from the target's SRCROOT), below the
// checkout (openCheckoutFile), decodes it with decode and expands its build
// setting references (expandEntitlements). A target without
// CODE_SIGN_ENTITLEMENTS requested none.
func (s *archiveBuildSettings) targetEntitlements(ctx context.Context, workspace *os.File, device uint64, settings map[string]string, bundle SignableBundle, decode PlistDecoder) (json.RawMessage, error) {
	name := settings["CODE_SIGN_ENTITLEMENTS"]
	if name == "" {
		canonical, _, err := canonicalEntitlements([]byte("{}"))
		return canonical, err
	}
	if strings.ContainsRune(name, '$') {
		return nil, archiveRefusal("CODE_SIGN_ENTITLEMENTS %s is not expanded", strconv.Quote(name))
	}
	if !path.IsAbs(name) {
		root := settings["SRCROOT"]
		if !path.IsAbs(root) {
			return nil, archiveRefusal("the target producing %s has no absolute SRCROOT", strconv.Quote(path.Base(bundle.Path)))
		}
		name = root + "/" + name
	}
	file, rel, err := openCheckoutFile(workspace, device, s.workspace, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	decoded, err := readEntitlementsFile(ctx, file, rel, device, 0, decode)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(decoded))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil || decoder.More() {
		return nil, fmt.Errorf("entitlements %s: entitlements are not a JSON object", strconv.Quote(rel))
	}
	lookup := func(setting string) (string, bool) {
		if setting == "CFBundleIdentifier" {
			return bundle.BundleID, true
		}
		v, ok := settings[setting]
		return v, ok
	}
	expanded, err := expandEntitlements(value, lookup)
	if err != nil {
		return nil, archiveRefusal("entitlements %s: %v", strconv.Quote(rel), err)
	}
	raw, err := json.Marshal(expanded)
	if err != nil {
		return nil, err
	}
	canonical, _, err := canonicalEntitlements(raw)
	if err != nil {
		return nil, fmt.Errorf("entitlements %s: %w", strconv.Quote(rel), err)
	}
	return canonical, nil
}

// openCheckoutFile opens the file at the absolute slash path name, which
// must lie below the workspace's checkout directory, one component at a time
// from the workspace descriptor: never through a symlink or mount point
// (openDirAt), with ".." returning only to a directory already opened and
// never above the checkout, so the path means what it would to the kernel.
// It returns the file, opened without following a symlink, and its
// workspace-relative path.
func openCheckoutFile(workspace *os.File, device uint64, workspacePath, name string) (*os.File, string, error) {
	outside := archiveRefusal("entitlements %s are not a file below the checkout", strconv.Quote(name))
	rel, ok := strings.CutPrefix(name, workspacePath+"/")
	if !ok {
		return nil, "", outside
	}
	parts := strings.Split(rel, "/")
	leaf := parts[len(parts)-1]
	var dirs []*os.File
	var names []string
	defer func() {
		for _, dir := range dirs {
			dir.Close()
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		switch {
		case part == "" || part == ".":
			continue
		case part == "..":
			if len(names) < 2 {
				return nil, "", outside
			}
			dirs[len(dirs)-1].Close()
			dirs, names = dirs[:len(dirs)-1], names[:len(names)-1]
			continue
		case len(names) == 0 && part != "checkout":
			return nil, "", outside
		}
		parent := workspace
		if len(dirs) > 0 {
			parent = dirs[len(dirs)-1]
		}
		dir, err := openDirAt(parent, part, device)
		if err != nil {
			return nil, "", archiveRefusal("entitlements %s: open %s: %v", strconv.Quote(name), strconv.Quote(strings.Join(append(names, part), "/")), err)
		}
		dirs, names = append(dirs, dir), append(names, part)
	}
	if len(names) == 0 || leaf == "" || leaf == "." || leaf == ".." {
		return nil, "", outside
	}
	rel = strings.Join(append(names, leaf), "/")
	fd, err := unix.Openat(int(dirs[len(dirs)-1].Fd()), leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", archiveRefusal("entitlements %s: open %s: %v", strconv.Quote(name), strconv.Quote(rel), err)
	}
	return os.NewFile(uintptr(fd), rel), rel, nil
}

// expandEntitlements expands the build setting references in every string
// value of a decoded entitlements plist (expandBuildSettings), as Xcode does
// when it processes entitlements. A key holding '$' is refused.
func expandEntitlements(value any, lookup func(string) (string, bool)) (any, error) {
	switch v := value.(type) {
	case string:
		return expandBuildSettings(v, lookup)
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			expanded, err := expandEntitlements(item, lookup)
			if err != nil {
				return nil, err
			}
			out[i] = expanded
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(v))
		for key, item := range v {
			if strings.ContainsRune(key, '$') {
				return nil, fmt.Errorf("key %q holds a build setting reference", key)
			}
			expanded, err := expandEntitlements(item, lookup)
			if err != nil {
				return nil, err
			}
			out[key] = expanded
		}
		return out, nil
	}
	return value, nil
}

// expandBuildSettings replaces each $(NAME) or ${NAME} in s with the value
// lookup gives NAME, except the signerMacros, which stay as $(NAME) for the
// signer. Unlike Xcode, which expands an undefined setting to nothing, it
// refuses one, and it refuses operators ($(NAME:op)), nested references, a
// value that itself holds '$', and any other '$': the result holds no '$'
// but in a signer macro.
func expandBuildSettings(s string, lookup func(string) (string, bool)) (string, error) {
	var out strings.Builder
	for rest := s; ; {
		i := strings.IndexByte(rest, '$')
		if i < 0 {
			out.WriteString(rest)
			return out.String(), nil
		}
		out.WriteString(rest[:i])
		rest = rest[i+1:]
		var closing byte
		switch {
		case strings.HasPrefix(rest, "("):
			closing = ')'
		case strings.HasPrefix(rest, "{"):
			closing = '}'
		default:
			return "", fmt.Errorf("unsupported '$' in %q", s)
		}
		end := strings.IndexByte(rest, closing)
		if end < 0 {
			return "", fmt.Errorf("unterminated build setting reference in %q", s)
		}
		name := rest[1:end]
		rest = rest[end+1:]
		if !buildSettingName.MatchString(name) {
			return "", fmt.Errorf("unsupported build setting reference in %q", s)
		}
		if slices.Contains(signerMacros, name) {
			out.WriteString("$(" + name + ")")
			continue
		}
		value, ok := lookup(name)
		if !ok {
			return "", fmt.Errorf("build setting %s in %q is not defined", name, s)
		}
		if strings.ContainsRune(value, '$') {
			return "", fmt.Errorf("build setting %s in %q is not expanded", name, s)
		}
		out.WriteString(value)
	}
}
