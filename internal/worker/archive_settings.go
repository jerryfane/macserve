package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jerryfane/macserve/internal/evidence"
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
	// scheme are the settings of the archive action's scheme targets
	// (archiveSettingsRecipe); all are those of every target of their
	// projects (allTargetsRecipe, duplicates included), consulted only for
	// a bundle no scheme row produces.
	scheme, all []map[string]string
	// failures are the queries that ended with a clean, ordinary non-zero
	// exit ("project settings query failed (exit 65)"): they list no rows,
	// so a bundle no listed row produces is unresolved with them in its
	// reason.
	failures []string
}

// queryArchiveSettings runs an ios_archive job's build settings queries as
// the job, right after its archive, and returns the parsed settings for the
// root-side archive evidence: the archive action's targets
// (archiveSettingsRecipe), then every target of each of their projects the
// worker may query (settingsProjects, allTargetsRecipe), which lists the
// embedded extensions the scheme query omits. Each query's JSON goes to a
// bounded buffer, not the job log; its stderr goes to the log. A query that
// ends with a clean, ordinary non-zero exit lists nothing and is recorded
// in failures: the archive itself is valid, so this holds for the scheme
// query too (then no project is queried and every bundle without an
// .xcent is unresolved). A cancelled, timed-out, contaminated or oversized
// query, one whose cleanup is not confirmed, and a successful query
// without a settings array fail the job.
func (x *execution) queryArchiveSettings(ctx context.Context) (*archiveBuildSettings, error) {
	run := x.job.Profile.Run
	recipe, err := archiveSettingsRecipe(run)
	if err != nil {
		return nil, err
	}
	scheme, failure, err := x.buildSettings(ctx, recipe)
	if err != nil {
		return nil, fmt.Errorf("archive build settings: %w", err)
	}
	settings := &archiveBuildSettings{workspace: x.workspace, scheme: scheme}
	if failure != "" {
		settings.failures = append(settings.failures, "scheme settings query failed ("+failure+")")
	}
	all := allTargetsRecipe(run)
	for _, project := range settingsProjects(x.root, x.workspace, scheme) {
		targets, failure, err := x.buildSettings(ctx, all, "-project", project, "-alltargets", "-showBuildSettings", "-json")
		if err != nil {
			return nil, fmt.Errorf("build settings of %s: %w", strconv.Quote(project), err)
		}
		if failure != "" {
			settings.failures = append(settings.failures, "project settings query failed ("+failure+")")
		}
		settings.all = append(settings.all, targets...)
	}
	return settings, nil
}

// buildSettings runs one build settings query as the job, within
// archiveSettingsTimeout and maxBuildSettingsBytes, and parses its output:
// recipe with its placeholders substituted, then the literal arguments as
// they are (a validated path may hold a placeholder's text). A clean,
// ordinary non-zero exit (ordinaryNonZeroExit: not cancelled or timed out,
// cleanup confirmed, no contamination) within the output bound returns no
// rows and the failure ("exit 65"); any other failure is an error.
func (x *execution) buildSettings(ctx context.Context, recipe model.Command, literal ...string) ([]map[string]string, string, error) {
	command, err := x.recipeCommand(recipe, literal, 0)
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, archiveSettingsTimeout)
	defer cancel()
	output := &boundedBuffer{max: maxBuildSettingsBytes}
	result, ordinary, err := x.invokeRaw(ctx, command, output, x.stderr)
	if output.err != nil {
		return nil, "", errors.Join(err, output.err)
	}
	if err != nil {
		if ordinary {
			return nil, fmt.Sprintf("exit %d", result.ExitCode), nil
		}
		return nil, "", err
	}
	rows, err := parseBuildSettings(output.Bytes())
	return rows, "", err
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

// allTargetsRecipe is the start of the build settings query of every target
// of one project for an ios_archive run (archiveSettingsRecipe accepted):
// its configuration, SDK and setting overrides, without its container,
// scheme, destination, derived data, -archivePath and archive action, which
// xcodebuild does not take with -alltargets. The caller appends -project
// <project> -alltargets -showBuildSettings -json literally.
func allTargetsRecipe(run model.Command) model.Command {
	n := len(run.Args)
	args := make([]string, 0, n)
	for i := 0; i < n-1; i++ {
		switch run.Args[i] {
		case "-workspace", "-project", "-scheme", "-destination", "-derivedDataPath", "-archivePath":
			i++
			continue
		}
		args = append(args, run.Args[i])
	}
	return model.Command{Executable: run.Executable, Args: args}
}

// settingsProjects returns, in row order, the distinct PROJECT_FILE_PATH of
// the scheme query's rows that name a .xcodeproj directory below the
// workspace's checkout, reached without a symlink, at most
// maxSettingsProjects. Any other project is not queried, so a bundle only
// it produces stays unresolved.
func settingsProjects(root *os.Root, workspace string, rows []map[string]string) []string {
	var projects []string
	for _, settings := range rows {
		if len(projects) == maxSettingsProjects {
			break
		}
		project := settings["PROJECT_FILE_PATH"]
		if slices.Contains(projects, project) {
			continue
		}
		rel, ok := strings.CutPrefix(project, workspace+"/")
		if !ok || path.Clean(rel) != rel || !strings.HasPrefix(rel, "checkout/") || path.Ext(rel) != ".xcodeproj" || noSymlinkPath(root, rel) != nil {
			continue
		}
		if info, err := root.Stat(rel); err != nil || !info.IsDir() {
			continue
		}
		projects = append(projects, project)
	}
	return projects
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

// entitlementsResolution is what the build settings say a bundle
// requested: the request and its source (EntitlementsFromBuildSettings or
// EntitlementsNoneDeclared), or EntitlementsUnresolved and why.
type entitlementsResolution struct {
	request entitlementsRequest
	source  string
	reason  string
}

// unresolved is an unresolved resolution for reason, made a valid manifest
// reason (unresolvedReason).
func unresolved(reason string) entitlementsResolution {
	return entitlementsResolution{source: EntitlementsUnresolved, reason: unresolvedReason(reason)}
}

// entitlements resolves the entitlements a bundle requested from the rows
// producing it (producingRows): the scheme rows', or, when no scheme row
// produces it, the all-targets rows'. A scheme row that could not be checked
// (a hard failure) may be the bundle's target, so without a producing scheme
// row it fails the archive: no other target speaks for it. Each producing row's request is read
// (targetEntitlements): rows that agree resolve the bundle; rows that
// disagree, a row whose entitlements file the settings do not name exactly,
// is missing from the checkout or holds a reference the worker cannot
// expand exactly, or no producing row (with the failed queries, if any)
// leave it unresolved. Resolution never fails the archive: only an unsafe
// entitlements or Info.plist file in the checkout, a decoder that fails itself
// (readCheckoutPlist) or an expansion past maxEntitlementsBytes is an error,
// and a file that changed while it was read is evidence.ErrChanged for the
// caller's Reread.
func (s *archiveBuildSettings) entitlements(ctx context.Context, workspace *os.File, device uint64, bundle SignableBundle, decode PlistDecoder) (entitlementsResolution, error) {
	rows, schemeErr := s.producingRows(ctx, workspace, device, s.scheme, bundle, decode)
	if schemeErr != nil && (len(rows) == 0 || errors.Is(schemeErr, evidence.ErrChanged)) {
		return entitlementsResolution{}, schemeErr
	}
	var allErr error
	if len(rows) == 0 {
		rows, allErr = s.producingRows(ctx, workspace, device, s.all, bundle, decode)
	}
	if len(rows) == 0 {
		if allErr != nil {
			return entitlementsResolution{}, allErr
		}
		return unresolved(strings.Join(append([]string{"no producing target in build settings"}, s.failures...), "; ")), nil
	}
	// Every producing row is read before deciding, so neither a hard
	// failure nor the resolution depends on the rows' order.
	var resolved entitlementsResolution
	var failures []error
	var reasons []string
	differ := false
	for _, settings := range rows {
		target, err := s.targetEntitlements(ctx, workspace, device, settings, bundle, decode)
		switch {
		case err != nil:
			failures = append(failures, err)
		case target.source == EntitlementsUnresolved:
			reasons = append(reasons, target.reason)
		case resolved.source == "":
			resolved = target
		case target.request.digest != resolved.request.digest:
			differ = true
		case target.source == EntitlementsFromBuildSettings:
			resolved.source = target.source
		}
	}
	if err := firstError(failures...); err != nil {
		return entitlementsResolution{}, err
	}
	if len(reasons) > 0 {
		return unresolved(slices.Min(reasons)), nil
	}
	if differ {
		return unresolved("producing targets request different entitlements"), nil
	}
	return resolved, nil
}

// firstError is the non-nil error among errs with the least message, so
// which one a caller reports never depends on the order it met them in. An
// evidence.ErrChanged goes before any other error: the read is repeated
// before another failure decides.
func firstError(errs ...error) error {
	var first error
	firstChanged := false
	for _, err := range errs {
		if err == nil {
			continue
		}
		changed := errors.Is(err, evidence.ErrChanged)
		if first == nil || changed && !firstChanged || changed == firstChanged && err.Error() < first.Error() {
			first, firstChanged = err, changed
		}
	}
	return first
}

// unprovenFile is a checkout or generated file the worker cannot read as
// evidence without any safety violation: a path not below a directory its
// kind may lie in (never opened), a missing, unreadable, special, oversized
// or malformed file, or an unsafe generated one (readInfoPlist). It proves
// nothing; the caller skips the row or leaves the bundle unresolved.
type unprovenFile struct{ err error }

func (e *unprovenFile) Error() string { return e.err.Error() }
func (e *unprovenFile) Unwrap() error { return e.err }

func unprovenf(format string, args ...any) error {
	return &unprovenFile{fmt.Errorf(format, args...)}
}

// isUnproven reports whether err is an unprovenFile. A bare fs.ErrNotExist is
// not: it may be the decoder's own executable that is missing.
func isUnproven(err error) bool {
	var unproven *unprovenFile
	return errors.As(err, &unproven)
}

// linkedOrMountedFile is readCheckoutPlist's refusal of a regular file with
// another link or on another device.
type linkedOrMountedFile struct{ err error }

func (e *linkedOrMountedFile) Error() string { return e.err.Error() }
func (e *linkedOrMountedFile) Unwrap() error { return e.err }

// openFailure classifies an open error below a workspace directory: a
// missing or unreadable component proves nothing (unprovenFile); anything
// else, such as a symlink (O_NOFOLLOW) or a mount point, is a refusal.
func openFailure(err error, format string, args ...any) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
		return unprovenf(format, append(args, err)...)
	}
	return archiveRefusal(format, append(args, err)...)
}

// producingRows returns the rows that produce bundle: those whose
// FULL_PRODUCT_NAME is the bundle's directory name and whose
// PRODUCT_BUNDLE_IDENTIFIER is its Info.plist CFBundleIdentifier or, when
// no row of that product has that identifier, those without
// PRODUCT_BUNDLE_IDENTIFIER whose own Info.plist proves the identifier
// (infoPlistIdentity). Any other row is no match, never evidence against
// one. All unnamed rows are checked before deciding: a row's hard failure
// (an unsafe Info.plist) is returned, alongside any matches, only to be
// reported when no row proves the bundle, so the outcome never depends on
// row order. An Info.plist that changed while it was read (evidence.ErrChanged)
// says nothing about its row yet: it is returned without matches, so that the
// caller's Reread reads all rows again.
func (s *archiveBuildSettings) producingRows(ctx context.Context, workspace *os.File, device uint64, rows []map[string]string, bundle SignableBundle, decode PlistDecoder) ([]map[string]string, error) {
	name := path.Base(bundle.Path)
	var matches, unnamed []map[string]string
	for _, settings := range rows {
		if settings["FULL_PRODUCT_NAME"] != name {
			continue
		}
		switch settings["PRODUCT_BUNDLE_IDENTIFIER"] {
		case bundle.BundleID:
			matches = append(matches, settings)
		case "":
			unnamed = append(unnamed, settings)
		}
	}
	if len(matches) > 0 {
		return matches, nil
	}
	var failures []error
	for _, settings := range unnamed {
		proven, err := s.infoPlistIdentity(ctx, workspace, device, settings, bundle, decode)
		if errors.Is(err, evidence.ErrChanged) {
			return nil, err
		}
		if err != nil {
			failures = append(failures, err)
		}
		if proven {
			matches = append(matches, settings)
		}
	}
	return matches, firstError(failures...)
}

// infoPlistIdentity reports whether a row's effective Info.plist proves it
// produces bundle: its INFOPLIST_FILE, as Xcode resolves it (a relative
// path from the row's SRCROOT) and readInfoPlist reads it, has a
// CFBundleIdentifier that, expanded against the row's settings
// (expandBuildSettings), is the bundle's. A row without that file, a path
// or identifier the worker cannot expand exactly, a file that proves nothing
// (isUnproven) and any other identifier prove nothing; only an unsafe file in
// the checkout and a decoder that fails itself are errors.
func (s *archiveBuildSettings) infoPlistIdentity(ctx context.Context, workspace *os.File, device uint64, settings map[string]string, bundle SignableBundle, decode PlistDecoder) (bool, error) {
	name := settings["INFOPLIST_FILE"]
	if name == "" || strings.ContainsRune(name, '$') {
		return false, nil
	}
	if !path.IsAbs(name) {
		root := settings["SRCROOT"]
		if !path.IsAbs(root) {
			return false, nil
		}
		name = root + "/" + name
	}
	decoded, err := s.readInfoPlist(ctx, workspace, device, name, decode)
	if isUnproven(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var info map[string]any
	if err := json.Unmarshal(decoded, &info); err != nil || info == nil {
		return false, nil
	}
	identifier, ok := info["CFBundleIdentifier"].(string)
	if !ok {
		return false, nil
	}
	lookup := func(setting string) (string, bool) {
		v, ok := settings[setting]
		return v, ok
	}
	expanded, err := expandBuildSettings(identifier, lookup, &expansionBudget{left: maxEntitlementsBytes})
	return err == nil && expanded == bundle.BundleID, nil
}

// readInfoPlist reads and decodes the Info.plist at the absolute path name,
// below the checkout or, when a build phase generated it, below the job's own
// derived data (openWorkspaceFile, readCheckoutPlist). Build tools may link
// files in derived data, so one there that cannot be opened, for whatever
// reason, or that is a linkedOrMountedFile is an unprovenFile, where the checkout's
// would be a refusal.
func (s *archiveBuildSettings) readInfoPlist(ctx context.Context, workspace *os.File, device uint64, name string, decode PlistDecoder) ([]byte, error) {
	file, rel, top, err := openWorkspaceFile(workspace, device, s.workspace, name, "Info.plist", "checkout", "derived-data")
	generated := top == "derived-data"
	if err != nil {
		if generated {
			return nil, &unprovenFile{err}
		}
		return nil, err
	}
	defer file.Close()
	decoded, err := readCheckoutPlist(ctx, file, rel, device, 0, "Info.plist", decode)
	if linked := (*linkedOrMountedFile)(nil); generated && errors.As(err, &linked) {
		return nil, &unprovenFile{err}
	}
	return decoded, err
}

// targetEntitlements reads one producing target's CODE_SIGN_ENTITLEMENTS
// file, as Xcode resolves it (a relative path from the target's SRCROOT),
// below the checkout (openWorkspaceFile), decodes it with decode and expands
// its build setting references (expandEntitlements) within
// maxEntitlementsBytes. A target without CODE_SIGN_ENTITLEMENTS requested
// none; one whose CODE_SIGN_ENTITLEMENTS is not expanded, or relative
// without an absolute SRCROOT, names no file exactly, one whose file is
// missing from the checkout (a signing-only build phase may generate it)
// gives no evidence, a path not below the checkout (never read), an
// unreadable, special, oversized or malformed file (isUnproven) proves
// nothing, and a file holding a reference the worker cannot expand exactly
// (unexpandableReference) says not exactly what it requests: unresolved.
// An unsafe path (a symlink, hard link or mount point), a decoder that fails
// itself and an expansion past maxEntitlementsBytes are errors, whatever else
// the plist holds.
func (s *archiveBuildSettings) targetEntitlements(ctx context.Context, workspace *os.File, device uint64, settings map[string]string, bundle SignableBundle, decode PlistDecoder) (entitlementsResolution, error) {
	name := settings["CODE_SIGN_ENTITLEMENTS"]
	if name == "" {
		canonical, digest, err := canonicalEntitlements([]byte("{}"))
		return entitlementsResolution{request: entitlementsRequest{canonical, digest}, source: EntitlementsNoneDeclared}, err
	}
	if strings.ContainsRune(name, '$') {
		return unresolved("CODE_SIGN_ENTITLEMENTS of the producing target is not expanded"), nil
	}
	if !path.IsAbs(name) {
		root := settings["SRCROOT"]
		if !path.IsAbs(root) {
			return unresolved("the producing target has no absolute SRCROOT"), nil
		}
		name = root + "/" + name
	}
	file, rel, _, err := openWorkspaceFile(workspace, device, s.workspace, name, "entitlements", "checkout")
	if errors.Is(err, fs.ErrNotExist) {
		return unresolved(fmt.Sprintf("entitlements %s of the producing target do not exist", strconv.Quote(strings.TrimPrefix(name, s.workspace+"/")))), nil
	}
	if isUnproven(err) {
		return unresolved(err.Error()), nil
	}
	if err != nil {
		return entitlementsResolution{}, err
	}
	defer file.Close()
	decoded, err := readCheckoutPlist(ctx, file, rel, device, 0, "entitlements", decode)
	if isUnproven(err) {
		return unresolved(err.Error()), nil
	}
	if err != nil {
		return entitlementsResolution{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(decoded))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value == nil || decoder.More() {
		return unresolved(fmt.Sprintf("entitlements %s: entitlements are not a JSON object", strconv.Quote(rel))), nil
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
		return entitlementsResolution{}, archiveRefusal("entitlements %s: %v", strconv.Quote(rel), err)
	}
	if budget.unexpandable != nil {
		return unresolved(fmt.Sprintf("entitlements %s: %v", strconv.Quote(rel), budget.unexpandable)), nil
	}
	// The budget kept the canonical JSON within maxEntitlementsBytes.
	canonical, digest, err := encodeEntitlements(expanded)
	if err != nil {
		return entitlementsResolution{}, err
	}
	return entitlementsResolution{request: entitlementsRequest{canonical, digest}, source: EntitlementsFromBuildSettings}, nil
}

// openWorkspaceFile opens the kind file at the absolute slash path name,
// which must lie below one of the workspace's directories tops ("checkout",
// "derived-data"), one component at a time from the workspace descriptor:
// never through a symlink or mount point (openDirAt), with ".." returning
// only to a directory already opened and never above the first, so the path
// means what it would to the kernel. It returns the file, opened without
// following a symlink, its workspace-relative path and, also with an error,
// top: the one of tops the path enters, "" for none. A missing component
// (also wrapping fs.ErrNotExist), an unreadable one and a path not below any
// of tops, never opened, are unprovenFile; any other failure, such as a
// symlink or mount point on the way, is a refusal.
func openWorkspaceFile(workspace *os.File, device uint64, workspacePath, name, kind string, tops ...string) (_ *os.File, rel, top string, _ error) {
	outside := unprovenf("%s %s are not a file below the %s", kind, strconv.Quote(name), strings.Join(tops, " or "))
	below, ok := strings.CutPrefix(name, workspacePath+"/")
	if !ok {
		return nil, "", "", outside
	}
	parts := strings.Split(below, "/")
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
				return nil, "", top, outside
			}
			dirs[len(dirs)-1].Close()
			dirs, names = dirs[:len(dirs)-1], names[:len(names)-1]
			continue
		case len(names) == 0:
			if !slices.Contains(tops, part) {
				return nil, "", "", outside
			}
			top = part
		}
		parent := workspace
		if len(dirs) > 0 {
			parent = dirs[len(dirs)-1]
		}
		dir, err := openDirAt(parent, part, device)
		if err != nil {
			return nil, "", top, openFailure(err, "%s %s: open %s: %w", kind, strconv.Quote(name), strconv.Quote(strings.Join(append(names, part), "/")))
		}
		dirs, names = append(dirs, dir), append(names, part)
	}
	if len(names) == 0 || leaf == "" || leaf == "." || leaf == ".." {
		return nil, "", top, outside
	}
	rel = strings.Join(append(names, leaf), "/")
	fd, err := unix.Openat(int(dirs[len(dirs)-1].Fd()), leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, "", top, openFailure(err, "%s %s: open %s: %w", kind, strconv.Quote(name), strconv.Quote(rel))
	}
	return os.NewFile(uintptr(fd), rel), rel, top, nil
}

// expansionBudget is the canonical JSON bytes an expanded entitlements plist
// may still take: every piece is charged at its exact encoded size before it
// is written, so expansion never grows past the budget and a plist whose
// canonical JSON is exactly maxEntitlementsBytes fits. unexpandable is the
// first unexpandableReference expandEntitlements met, in key order.
type expansionBudget struct {
	left         int
	unexpandable error
}

// note records err in b when it is an unexpandableReference, the first one
// only, and returns nil for it: expansion goes on, so a hard failure later
// in the plist still fails it. Any other error is returned.
func (b *expansionBudget) note(err error) error {
	if reference := (*unexpandableReference)(nil); errors.As(err, &reference) {
		if b.unexpandable == nil {
			b.unexpandable = err
		}
		return nil
	}
	return err
}

func (b *expansionBudget) spend(n int) error {
	if n > b.left {
		b.left = 0
		return fmt.Errorf("expanded entitlements exceed %d bytes", maxEntitlementsBytes)
	}
	b.left -= n
	return nil
}

// jsonStringLen is the length of s's JSON encoding, quotes excluded, as
// json.Marshal writes valid UTF-8 (HTML-safe, U+2028 and U+2029 escaped).
// Every string it is given is valid UTF-8: the plist and build settings
// decoders replace invalid bytes with U+FFFD before expansion. An invalid
// byte, which encoders write either as \ufffd or as the 3-byte U+FFFD
// depending on the Go release, is charged the larger 6.
func jsonStringLen(s string) int {
	n := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t':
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
// when it processes entitlements, charging budget exactly the canonical JSON
// of the result: brackets and quotes, a comma between elements, keys with
// their colons, and each string piece as escaped. Keys are visited in
// sorted order. A key holding '$' or a string the worker cannot expand
// exactly is recorded in budget.unexpandable (its value left empty) and
// expansion continues, so the error, an expansion past the budget, never
// depends on which came first.
func expandEntitlements(value any, lookup func(string) (string, bool), budget *expansionBudget) (any, error) {
	switch v := value.(type) {
	case string:
		if err := budget.spend(2); err != nil {
			return nil, err
		}
		expanded, err := expandBuildSettings(v, lookup, budget)
		return expanded, budget.note(err)
	case []any:
		if err := budget.spend(2 + max(len(v)-1, 0)); err != nil {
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
		if err := budget.spend(2 + max(len(v)-1, 0)); err != nil {
			return nil, err
		}
		out := make(map[string]any, len(v))
		for _, key := range slices.Sorted(maps.Keys(v)) {
			item := v[key]
			if strings.ContainsRune(key, '$') {
				if err := budget.note(unexpandable("key %q holds a build setting reference", clip(key, 64))); err != nil {
					return nil, err
				}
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
		return v, budget.spend(len(v))
	case bool:
		if v {
			return v, budget.spend(len("true"))
		}
		return v, budget.spend(len("false"))
	case nil:
		return v, budget.spend(len("null"))
	}
	return nil, fmt.Errorf("unsupported entitlements value %T", value)
}

// unexpandableReference is a build setting reference in an entitlements
// plist the worker cannot expand exactly: the bundle is unresolved, not the
// archive refused.
type unexpandableReference struct{ message string }

func (e *unexpandableReference) Error() string { return e.message }

func unexpandable(format string, args ...any) error {
	return &unexpandableReference{fmt.Sprintf(format, args...)}
}

// expandBuildSettings replaces each $(NAME) or ${NAME} in s with the value
// lookup gives NAME, except the team prefix macros (TeamPrefixMacros), which
// stay as $(NAME) for the signer, charging budget for each piece before
// writing it. Unlike Xcode, which expands an undefined setting to nothing,
// it refuses one, and it refuses operators ($(NAME:op)), nested references,
// a value that itself holds '$', and any other '$' (unexpandableReference):
// the result holds no '$' but in a team prefix macro. After a reference whose
// end is certain it still charges the rest of s, so known pieces past the
// budget are that error wherever the reference stands; the first
// unexpandableReference is returned otherwise.
func expandBuildSettings(s string, lookup func(string) (string, bool), budget *expansionBudget) (string, error) {
	var out strings.Builder
	var unresolved error
	refuse := func(format string, args ...any) {
		if unresolved == nil {
			unresolved = unexpandable(format, args...)
		}
	}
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
			if unresolved != nil {
				return "", unresolved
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
			refuse("unsupported '$' in %q", clip(s, 64))
			return "", unresolved
		}
		end := strings.IndexByte(rest, closing)
		if end < 0 {
			refuse("unterminated build setting reference in %q", clip(s, 64))
			return "", unresolved
		}
		name := rest[1:end]
		rest = rest[end+1:]
		if !buildSettingName.MatchString(name) {
			refuse("unsupported build setting reference in %q", clip(s, 64))
			if strings.ContainsRune(name, '$') {
				return "", unresolved // nested: where it ends is not certain
			}
			continue
		}
		if slices.Contains(teamPrefixMacros[:], name) {
			if err := write("$(" + name + ")"); err != nil {
				return "", err
			}
			continue
		}
		value, ok := lookup(name)
		if !ok {
			refuse("build setting %s in %q is not defined", clip(name, 64), clip(s, 64))
			continue
		}
		if j := strings.IndexByte(value, '$'); j >= 0 {
			// Its text before the '$' is known, and charging it bounds how
			// often a long value is scanned.
			if err := write(value[:j]); err != nil {
				return "", err
			}
			refuse("build setting %s in %q is not expanded", clip(name, 64), clip(s, 64))
			continue
		}
		if err := write(value); err != nil {
			return "", err
		}
	}
}
