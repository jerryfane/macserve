package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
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
	"unicode/utf8"

	"github.com/jerryfane/macserve/internal/model"
	"golang.org/x/sys/unix"
)

// Archive build settings query bounds: the time and JSON output of each
// query, how many output lines starting with '[' are tried as the settings
// array, and how many projects the scheme's targets may come from.
const (
	archiveSettingsTimeout   = 5 * time.Minute
	maxBuildSettingsBytes    = 32 << 20
	maxBuildSettingsAttempts = 16
	maxSettingsProjects      = 8
)

// DeferredEntitlementMacros are the build settings an entitlements value
// may keep, as $(NAME), for the signer to resolve from the provisioning
// profile's team (signer.resolveMacros): an unsigned build has no team.
var DeferredEntitlementMacros = []string{"AppIdentifierPrefix", "TeamIdentifierPrefix"}

// buildSettingName is a plain build setting reference's name; operators
// ($(NAME:op)), nesting and every other form are refused.
var buildSettingName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// archiveBuildSettings is what an ios_archive job's build settings say about
// its targets. Xcode's unsigned archive processes no entitlements
// (CODE_SIGNING_ALLOWED=NO writes no .xcent), so each target's
// CODE_SIGN_ENTITLEMENTS file, read from the checkout, is what its build
// requested.
type archiveBuildSettings struct {
	// workspace is the job workspace's canonical absolute path, which
	// xcodebuild's absolute paths (SRCROOT, PROJECT_FILE_PATH) start with.
	workspace string
	// rows are the settings of every target the queries listed: the
	// archive's scheme targets, then every target of their projects
	// (duplicates included).
	rows []map[string]string
}

// queryArchiveSettings runs an ios_archive job's build settings queries as
// the job, right after its archive, and returns the parsed settings for the
// root-side archive evidence: the archive action's targets
// (archiveSettingsRecipe), then every target of each of their projects
// (allTargetsRecipe), which lists the embedded extensions the scheme query
// omits. Each query's JSON goes to a bounded buffer, not the job log; its
// stderr goes to the log. Any failed query fails the job.
func (x *execution) queryArchiveSettings(ctx context.Context) (*archiveBuildSettings, error) {
	run := x.job.Profile.Run
	recipe, err := archiveSettingsRecipe(run)
	if err != nil {
		return nil, err
	}
	rows, err := x.buildSettings(ctx, recipe)
	if err != nil {
		return nil, fmt.Errorf("archive build settings: %w", err)
	}
	projects, err := settingsProjects(x.root, x.workspace, rows)
	if err != nil {
		return nil, err
	}
	for _, project := range projects {
		targets, err := x.buildSettings(ctx, allTargetsRecipe(run, project))
		if err != nil {
			return nil, fmt.Errorf("build settings of %s: %w", strconv.Quote(project), err)
		}
		rows = append(rows, targets...)
	}
	return &archiveBuildSettings{workspace: x.workspace, rows: rows}, nil
}

// buildSettings runs one build settings query recipe as the job, within
// archiveSettingsTimeout and maxBuildSettingsBytes, and parses its output.
func (x *execution) buildSettings(ctx context.Context, recipe model.Command) ([]map[string]string, error) {
	command, err := x.recipeCommand(recipe, 0)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, archiveSettingsTimeout)
	defer cancel()
	output := &boundedBuffer{max: maxBuildSettingsBytes}
	if _, err := x.invoke(ctx, command, output, x.stderr); err != nil || output.err != nil {
		return nil, errors.Join(err, output.err)
	}
	return parseBuildSettings(output.Bytes())
}

// archiveSettingsRecipe is an ios_archive run's scheme build settings query:
// the same xcodebuild invocation (container, scheme, configuration, SDK,
// destination, derived data, setting overrides and the archive action, so
// the scheme's Archive targets are the ones listed) without its
// -archivePath, listing the build settings as JSON.
func archiveSettingsRecipe(run model.Command) (model.Command, error) {
	n := len(run.Args)
	if n == 0 || run.Args[n-1] != "archive" {
		return model.Command{}, errors.New("ios_archive run is not an xcodebuild archive")
	}
	args := make([]string, 0, n+2)
	for i := 0; i < n; i++ {
		if run.Args[i] == "-archivePath" {
			i++
			continue
		}
		args = append(args, run.Args[i])
	}
	return model.Command{Executable: run.Executable, Args: append(args, "-showBuildSettings", "-json")}, nil
}

// allTargetsRecipe is the build settings query of every target of project
// (an absolute .xcodeproj path, settingsProjects) for an ios_archive run
// (archiveSettingsRecipe accepted): its configuration, SDK and setting
// overrides with -project project -alltargets in place of its container,
// scheme, destination, derived data, -archivePath and archive action, which
// xcodebuild does not take with -alltargets.
func allTargetsRecipe(run model.Command, project string) model.Command {
	n := len(run.Args)
	args := make([]string, 0, n+4)
	for i := 0; i < n-1; i++ {
		switch run.Args[i] {
		case "-workspace", "-project", "-scheme", "-destination", "-derivedDataPath", "-archivePath":
			i++
			continue
		}
		args = append(args, run.Args[i])
	}
	return model.Command{Executable: run.Executable, Args: append(args, "-project", project, "-alltargets", "-showBuildSettings", "-json")}
}

// settingsProjects returns the distinct PROJECT_FILE_PATH of the scheme
// query's rows, at most maxSettingsProjects: each must name a .xcodeproj
// directory below the workspace's checkout, reached without a symlink.
func settingsProjects(root *os.Root, workspace string, rows []map[string]string) ([]string, error) {
	var projects []string
	for _, settings := range rows {
		project := settings["PROJECT_FILE_PATH"]
		if slices.Contains(projects, project) {
			continue
		}
		rel, ok := strings.CutPrefix(project, workspace+"/")
		if !ok || path.Clean(rel) != rel || !strings.HasPrefix(rel, "checkout/") || path.Ext(rel) != ".xcodeproj" {
			return nil, archiveRefusal("build settings project %s is not an Xcode project below the checkout", strconv.Quote(project))
		}
		if err := noSymlinkPath(root, rel); err != nil {
			return nil, archiveRefusal("build settings project %s: %v", strconv.Quote(project), err)
		}
		if info, err := root.Stat(rel); err != nil || !info.IsDir() {
			return nil, archiveRefusal("build settings project %s is not a directory", strconv.Quote(project))
		}
		if len(projects) == maxSettingsProjects {
			return nil, archiveRefusal("the archive's targets come from more than %d projects", maxSettingsProjects)
		}
		projects = append(projects, project)
	}
	return projects, nil
}

// parseBuildSettings decodes `xcodebuild -showBuildSettings -json` output: a
// JSON array of {"target", "buildSettings"} objects with string settings,
// starting a line, after whatever xcodebuild prints first (package
// resolution); the first of at most maxBuildSettingsAttempts lines starting
// with '[' that decodes as one is used and what follows it is ignored. It
// returns each target's settings. Output without such an array, an empty
// array, and an entry without a target or settings are refused.
func parseBuildSettings(output []byte) ([]map[string]string, error) {
	attempts := 0
	for rest := output; len(rest) > 0 && attempts < maxBuildSettingsAttempts; {
		if rest[0] == '[' {
			attempts++
			if rows, ok := decodeBuildSettings(rest); ok {
				return rows, nil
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

func decodeBuildSettings(data []byte) ([]map[string]string, bool) {
	var entries []struct {
		Target   string            `json:"target"`
		Settings map[string]string `json:"buildSettings"`
	}
	if err := json.NewDecoder(bytes.NewReader(data)).Decode(&entries); err != nil || len(entries) == 0 {
		return nil, false
	}
	rows := make([]map[string]string, 0, len(entries))
	for _, entry := range entries {
		if entry.Target == "" || len(entry.Settings) == 0 {
			return nil, false
		}
		rows = append(rows, entry.Settings)
	}
	return rows, true
}

// entitlements returns the entitlements the build settings say a bundle
// requested, and whether any target produces it: the targets whose
// PRODUCT_BUNDLE_IDENTIFIER is the bundle's Info.plist CFBundleIdentifier,
// each of which must build a FULL_PRODUCT_NAME that is the bundle's
// directory name and request the same entitlements (targetEntitlements).
func (s *archiveBuildSettings) entitlements(ctx context.Context, workspace *os.File, device uint64, bundle SignableBundle, decode PlistDecoder) (entitlementsRequest, bool, error) {
	name := path.Base(bundle.Path)
	var request entitlementsRequest
	found := false
	for _, settings := range s.rows {
		if settings["PRODUCT_BUNDLE_IDENTIFIER"] != bundle.BundleID {
			continue
		}
		if product := settings["FULL_PRODUCT_NAME"]; product != name {
			return request, true, archiveRefusal("the target with bundle identifier %s builds %s, not %s", bundle.BundleID, strconv.Quote(product), strconv.Quote(bundle.Path))
		}
		target, err := s.targetEntitlements(ctx, workspace, device, settings, bundle, decode)
		if err != nil {
			return request, true, err
		}
		if found && target.digest != request.digest {
			return request, true, archiveRefusal("conflicting entitlements for %s (%s)", strconv.Quote(bundle.Path), bundle.BundleID)
		}
		request, found = target, true
	}
	return request, found, nil
}

// targetEntitlements reads one target's CODE_SIGN_ENTITLEMENTS file, as
// Xcode resolves it (a relative path from the target's SRCROOT), below the
// checkout (openCheckoutFile), decodes it with decode and expands its build
// setting references (expandEntitlements) within maxEntitlementsBytes. A
// target without CODE_SIGN_ENTITLEMENTS requested none.
func (s *archiveBuildSettings) targetEntitlements(ctx context.Context, workspace *os.File, device uint64, settings map[string]string, bundle SignableBundle, decode PlistDecoder) (entitlementsRequest, error) {
	name := settings["CODE_SIGN_ENTITLEMENTS"]
	if name == "" {
		canonical, digest, err := canonicalEntitlements([]byte("{}"))
		return entitlementsRequest{canonical, digest}, err
	}
	if strings.ContainsRune(name, '$') {
		return entitlementsRequest{}, archiveRefusal("CODE_SIGN_ENTITLEMENTS %s is not expanded", strconv.Quote(name))
	}
	if !path.IsAbs(name) {
		root := settings["SRCROOT"]
		if !path.IsAbs(root) {
			return entitlementsRequest{}, archiveRefusal("the target producing %s has no absolute SRCROOT", strconv.Quote(bundle.Path))
		}
		name = root + "/" + name
	}
	file, rel, err := openCheckoutFile(workspace, device, s.workspace, name)
	if err != nil {
		return entitlementsRequest{}, err
	}
	defer file.Close()
	decoded, err := readEntitlementsFile(ctx, file, rel, device, 0, decode)
	if err != nil {
		return entitlementsRequest{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(decoded))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil || decoder.More() {
		return entitlementsRequest{}, fmt.Errorf("entitlements %s: entitlements are not a JSON object", strconv.Quote(rel))
	}
	lookup := func(setting string) (string, bool) {
		if setting == "CFBundleIdentifier" {
			return bundle.BundleID, true
		}
		v, ok := settings[setting]
		return v, ok
	}
	budget := &expansionBudget{left: maxEntitlementsBytes}
	expanded, err := expandEntitlements(value, lookup, budget)
	if err != nil {
		return entitlementsRequest{}, archiveRefusal("entitlements %s: %v", strconv.Quote(rel), err)
	}
	// json.Marshal of the decoded object (sorted keys, json.Number verbatim)
	// is its canonical JSON, and the budget kept it within
	// maxEntitlementsBytes.
	canonical, err := json.Marshal(expanded)
	if err != nil {
		return entitlementsRequest{}, err
	}
	digest := sha256.Sum256(canonical)
	return entitlementsRequest{canonical, hex.EncodeToString(digest[:])}, nil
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

// expansionBudget is the JSON bytes an expanded entitlements plist may
// still take: every expanded piece is charged, as JSON-escaped, before it is
// written, so expansion never grows past the budget.
type expansionBudget struct{ left int }

func (b *expansionBudget) spend(n int) error {
	if n > b.left {
		b.left = 0
		return fmt.Errorf("expanded entitlements exceed %d bytes", maxEntitlementsBytes)
	}
	b.left -= n
	return nil
}

// jsonStringLen is at least the length of s's JSON encoding, quotes
// excluded, as json.Marshal writes it.
func jsonStringLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\n' || c == '\r' || c == '\t':
				n += 2
			case c < 0x20 || c == '<' || c == '>' || c == '&':
				n += 6
			default:
				n++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 || r == '\u2028' || r == '\u2029' {
			n += 6
		} else {
			n += size
		}
		i += size
	}
	return n
}

// expandEntitlements expands the build setting references in every string
// value of a decoded entitlements plist (expandBuildSettings), as Xcode does
// when it processes entitlements, charging budget for at least the JSON
// encoding of the result (keys, punctuation and separators included). A
// key holding '$' is refused.
func expandEntitlements(value any, lookup func(string) (string, bool), budget *expansionBudget) (any, error) {
	switch v := value.(type) {
	case string:
		if err := budget.spend(3); err != nil {
			return nil, err
		}
		return expandBuildSettings(v, lookup, budget)
	case []any:
		if err := budget.spend(3); err != nil {
			return nil, err
		}
		out := make([]any, len(v))
		for i, item := range v {
			expanded, err := expandEntitlements(item, lookup, budget)
			if err != nil {
				return nil, err
			}
			out[i] = expanded
		}
		return out, nil
	case map[string]any:
		if err := budget.spend(3); err != nil {
			return nil, err
		}
		out := make(map[string]any, len(v))
		for key, item := range v {
			if strings.ContainsRune(key, '$') {
				return nil, fmt.Errorf("key %q holds a build setting reference", key)
			}
			if err := budget.spend(jsonStringLen(key) + 3); err != nil {
				return nil, err
			}
			expanded, err := expandEntitlements(item, lookup, budget)
			if err != nil {
				return nil, err
			}
			out[key] = expanded
		}
		return out, nil
	case json.Number:
		return v, budget.spend(len(v) + 1)
	case bool, nil:
		return v, budget.spend(6)
	}
	return nil, fmt.Errorf("unsupported entitlements value %T", value)
}

// expandBuildSettings replaces each $(NAME) or ${NAME} in s with the value
// lookup gives NAME, except the DeferredEntitlementMacros, which stay as
// $(NAME) for the signer, charging budget for each piece before writing it.
// Unlike Xcode, which expands an undefined setting to nothing, it refuses
// one, and it refuses operators ($(NAME:op)), nested references, a value
// that itself holds '$', and any other '$': the result holds no '$' but in a
// deferred macro.
func expandBuildSettings(s string, lookup func(string) (string, bool), budget *expansionBudget) (string, error) {
	var out strings.Builder
	write := func(piece string) error {
		if err := budget.spend(jsonStringLen(piece)); err != nil {
			return err
		}
		out.WriteString(piece)
		return nil
	}
	for rest := s; ; {
		i := strings.IndexByte(rest, '$')
		if i < 0 {
			if err := write(rest); err != nil {
				return "", err
			}
			return out.String(), nil
		}
		if err := write(rest[:i]); err != nil {
			return "", err
		}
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
		if slices.Contains(DeferredEntitlementMacros, name) {
			if err := write("$(" + name + ")"); err != nil {
				return "", err
			}
			continue
		}
		value, ok := lookup(name)
		if !ok {
			return "", fmt.Errorf("build setting %s in %q is not defined", name, s)
		}
		if strings.ContainsRune(value, '$') {
			return "", fmt.Errorf("build setting %s in %q is not expanded", name, s)
		}
		if err := write(value); err != nil {
			return "", err
		}
	}
}
