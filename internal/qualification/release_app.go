package qualification

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/deploy"
	"github.com/jerryfane/macserve/internal/keyholder"
	"github.com/jerryfane/macserve/internal/maintenance"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/signer"
)

const (
	// releaseAppCap bounds the release apps added since the owner's approval.
	releaseAppCap = 64
	// releaseAppDir holds one record per release-app rebind and the anchor
	// it replaced. It is outside the config directory, whose every file is
	// an anchor binding, and outside the anchor, whose format older
	// binaries read strictly.
	releaseAppDir    = sessionParent + "/release-app-rebinds"
	releaseAppSchema = 1
	registryPath     = configDir + "/profiles.json"
)

// releaseAppPaths are the only files a new release app changes.
var releaseAppPaths = []string{deploy.ControllerConfigPath, deploy.ReleaseScopePath, deploy.SignerPolicyPath}

// ReleaseAppOptions names the reviewed app and the configuration before it.
type ReleaseAppOptions struct {
	Repository string // lowercase owner/name
	BundleID   string // the app; its extensions are BundleID.*
	Before     string // protected directory with the three files before the change
}

// ReleaseApp is the one release app a rebind found added.
type ReleaseApp struct {
	Repository   string   `json:"repository"`
	RepositoryID int64    `json:"repository_id"`
	BundleIDs    []string `json:"bundle_ids"` // the app, then its extensions
	TeamID       string   `json:"team_id"`
}

// ReleaseAppFile is one changed file's digests.
type ReleaseAppFile struct {
	Before string `json:"before_sha256"`
	After  string `json:"after_sha256"`
}

// ReleaseAppRecord is written before the anchor changes. It took effect only
// if the anchor binds its after digests.
type ReleaseAppRecord struct {
	Schema             int                       `json:"schema"`
	At                 time.Time                 `json:"at"`
	App                ReleaseApp                `json:"app"`
	Session            string                    `json:"session"`
	ApprovedAt         time.Time                 `json:"approved_at"`
	Files              map[string]ReleaseAppFile `json:"files"`
	Profiles           map[string]string         `json:"provisioning_profiles_sha256"`
	AnchorBeforeSHA256 string                    `json:"anchor_before_sha256"`
	AnchorAfterSHA256  string                    `json:"anchor_after_sha256"`
}

// ReleaseAppResult is qualify rebind-release-app's one-line JSON output.
type ReleaseAppResult struct {
	Result string `json:"result"` // "rebound" or "already-bound"
	ReleaseApp
	AnchorBeforeSHA256 string `json:"anchor_before_sha256"`
	AnchorSHA256       string `json:"anchor_sha256"`
	// Record and PreviousAnchor are the protected record and the anchor
	// bytes the rebind replaced.
	Record         string `json:"record"`
	PreviousAnchor string `json:"previous_anchor"`
}

// ReleaseAppLedger is native setup's record of the anchor. Check runs before
// the anchor changes and Record after, both under the anchor lock, with the
// unchanged controller release digest.
type ReleaseAppLedger interface {
	Check(controllerRelease string) error
	Record(controllerRelease, anchorSHA256 string) error
}

// releaseAppHost is what a rebind reads and writes. read and write refuse
// files that are not root-protected.
type releaseAppHost struct {
	read     func(path string) ([]byte, error)
	bindings func() (map[string]string, error)
	health   func() error
	makeDir  func(dir string) error
	list     func(dir string) ([]string, error)
	// write replaces path atomically, staging in releaseAppDir.
	write   func(path string, b []byte) error
	profile func(policy signer.Policy, bundleID string, raw []byte, now time.Time) error
	now     func() time.Time
}

// RebindReleaseApp keeps the owner's approval over a configuration to which
// the root administrator added exactly one release app: one release-scope.json
// repository, that app's bundles in signer-policy.json and at most its
// repository pin in controller.json. The template, toolchain, repository owner,
// Apple team and certificate must already be approved, and every other binding
// must equal the anchor. Only the anchor's digests of those files change, so
// its format does not. Everything is checked, live health included, before
// anything is written; re-running after an interruption completes the rebind.
func RebindReleaseApp(ctx context.Context, o ReleaseAppOptions, ledger ReleaseAppLedger) (ReleaseAppResult, error) {
	if err := rootOnly(); err != nil {
		return ReleaseAppResult{}, err
	}
	unlock, err := anchorLock()
	if err != nil {
		return ReleaseAppResult{}, fmt.Errorf("activation anchor busy: %w", err)
	}
	defer unlock()
	return systemReleaseAppHost(ctx).rebind(o, ledger)
}

func systemReleaseAppHost(ctx context.Context) releaseAppHost {
	return releaseAppHost{
		read:     protectedRead,
		bindings: currentBindings,
		health:   func() error { return installedHealth(ctx) },
		makeDir:  makeProtectedDirectory,
		list: func(dir string) ([]string, error) {
			if err := protectedDirectory(dir); err != nil {
				return nil, err
			}
			return directoryNames(dir)
		},
		write:   func(path string, b []byte) error { return replaceStaged(releaseAppDir, path, b, 0600) },
		profile: signer.Policy.CheckProfile,
		now:     time.Now,
	}
}

func directoryNames(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names := make([]string, len(entries))
	for i, entry := range entries {
		names[i] = entry.Name()
	}
	return names, nil
}

func makeProtectedDirectory(dir string) error {
	if err := protectedDirectory(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return protectedDirectory(dir)
}

// rebind is RebindReleaseApp under the anchor lock.
func (h releaseAppHost) rebind(o ReleaseAppOptions, ledger ReleaseAppLedger) (ReleaseAppResult, error) {
	refuse := func(err error) (ReleaseAppResult, error) {
		return ReleaseAppResult{}, fmt.Errorf("release app rebind refused, nothing changed: %w", err)
	}
	if o.Repository == "" || o.BundleID == "" || !cleanPath(o.Before) {
		return refuse(errors.New("a repository, a bundle ID and a clean absolute directory with the previous files are required"))
	}
	anchorRaw, err := h.read(anchorPath)
	if err != nil {
		return refuse(fmt.Errorf("activation anchor unavailable (the owner's approve-and-start writes it): %w", err))
	}
	var a ActivationAnchor
	if err := decode(anchorRaw, &a); err != nil {
		return refuse(fmt.Errorf("activation anchor: %w", err))
	}
	if err := validAnchor(a); err != nil {
		return refuse(err)
	}
	if a.Schema != anchorSchema || a.Release == nil {
		return refuse(errors.New("activation anchor predates the two-binary anchor (schema 1 or 2); the owner's approve writes a rebindable anchor"))
	}
	if err := ledger.Check(a.Release.Controller); err != nil {
		return refuse(err)
	}
	live, err := h.bindings()
	if err != nil {
		return refuse(err)
	}
	before := make(map[string][]byte, len(releaseAppPaths))
	for _, path := range releaseAppPaths {
		if a.Bindings[path] == "" || live[path] == "" {
			return refuse(fmt.Errorf("%s must be approved and installed; release signing is not configured", path))
		}
		if before[path], err = h.read(filepath.Join(o.Before, filepath.Base(path))); err != nil {
			return refuse(fmt.Errorf("previous %s: %w", filepath.Base(path), err))
		}
	}
	records, err := h.records(a)
	if err != nil {
		return refuse(err)
	}
	anchorSHA := digest(anchorRaw)
	changed := bindingChanges(a.Bindings, live)
	if len(changed) == 0 {
		for name, r := range records {
			if !r.committed(a, o, before) {
				continue
			}
			return h.finish(ReleaseAppResult{Result: "already-bound", ReleaseApp: r.App, AnchorBeforeSHA256: r.AnchorBeforeSHA256, AnchorSHA256: anchorSHA, Record: filepath.Join(releaseAppDir, name), PreviousAnchor: previousAnchorPath(r.AnchorBeforeSHA256)}, a.Release.Controller, ledger)
		}
		return refuse(errors.New("the configuration equals the owner's approval, so no release app was added"))
	}
	for _, path := range changed {
		if !slices.Contains(releaseAppPaths, path) {
			return refuse(fmt.Errorf("the configuration changed beyond one added release app: %v", changed))
		}
	}
	after := make(map[string][]byte, len(releaseAppPaths))
	for _, path := range releaseAppPaths {
		if digest(before[path]) != a.Bindings[path] {
			return refuse(fmt.Errorf("previous %s is not the approved file", filepath.Base(path)))
		}
		if after[path], err = h.read(path); err != nil {
			return refuse(err)
		}
		if digest(after[path]) != live[path] {
			return refuse(fmt.Errorf("%s changed while it was read", path))
		}
	}
	registryRaw, err := h.read(registryPath)
	if err != nil {
		return refuse(err)
	}
	if digest(registryRaw) != a.Bindings[registryPath] {
		return refuse(fmt.Errorf("%s is not the approved file", registryPath))
	}
	registry, err := profiles.Parse(registryRaw)
	if err != nil {
		return refuse(err)
	}
	app, policy, err := addedReleaseApp(before, after, registry, a.Parameters.Profiles, o)
	if err != nil {
		return refuse(err)
	}
	now := h.now().UTC()
	record := ReleaseAppRecord{Schema: releaseAppSchema, At: now, App: app, Session: a.Session, ApprovedAt: a.ApprovedAt, Files: map[string]ReleaseAppFile{}, Profiles: map[string]string{}, AnchorBeforeSHA256: anchorSHA}
	for _, bundle := range app.BundleIDs {
		path := policy.Apps[bundle].ProfilePath
		raw, err := h.read(path)
		if err != nil {
			return refuse(fmt.Errorf("provisioning profile %s: %w", path, err))
		}
		if err := h.profile(policy, bundle, raw, now); err != nil {
			return refuse(err)
		}
		record.Profiles[bundle] = digest(raw)
	}
	next := a
	next.Bindings = maps.Clone(a.Bindings)
	for _, path := range changed {
		next.Bindings[path] = live[path]
		record.Files[path] = ReleaseAppFile{Before: a.Bindings[path], After: live[path]}
	}
	if err := validAnchor(next); err != nil {
		return refuse(err)
	}
	nextRaw, err := encode(next)
	if err != nil {
		return refuse(err)
	}
	record.AnchorAfterSHA256 = digest(nextRaw)
	recordRaw, err := encode(record)
	if err != nil {
		return refuse(err)
	}
	name := record.AnchorAfterSHA256 + ".json"
	// An interrupted attempt at this same rebind does not count twice.
	if _, retry := records[name]; !retry && len(records) >= releaseAppCap {
		return refuse(fmt.Errorf("release app cap reached (%d since the owner's approval); the owner must approve again", releaseAppCap))
	}
	if err := h.health(); err != nil {
		return refuse(fmt.Errorf("the installed qualification is not valid now: %w", err))
	}
	result := ReleaseAppResult{Result: "rebound", ReleaseApp: app, AnchorBeforeSHA256: anchorSHA, AnchorSHA256: record.AnchorAfterSHA256, Record: filepath.Join(releaseAppDir, name), PreviousAnchor: previousAnchorPath(anchorSHA)}
	err = commitAnchor(anchorRaw, nextRaw, func() ([]byte, error) { return h.read(anchorPath) }, func() error {
		if err := h.makeDir(releaseAppDir); err != nil {
			return err
		}
		if err := h.write(result.PreviousAnchor, anchorRaw); err != nil {
			return err
		}
		if err := h.write(result.Record, recordRaw); err != nil {
			return err
		}
		again, err := h.bindings()
		if err != nil {
			return err
		}
		if drift := bindingChanges(next.Bindings, again); len(drift) != 0 {
			return fmt.Errorf("the configuration changed during the rebind: %v", drift)
		}
		return nil
	}, func(b []byte) error { return h.write(anchorPath, b) })
	if err != nil {
		return ReleaseAppResult{}, fmt.Errorf("release app rebind not completed (the anchor is the old or the complete new one; re-run it): %w", err)
	}
	return h.finish(result, a.Release.Controller, ledger)
}

// finish records the anchor in the setup ledger and runs the activation
// check (the bindings again, then live health). The anchor is already in
// place; a failure here is completed by a re-run.
func (h releaseAppHost) finish(result ReleaseAppResult, controllerRelease string, ledger ReleaseAppLedger) (ReleaseAppResult, error) {
	if err := ledger.Record(controllerRelease, result.AnchorSHA256); err != nil {
		return ReleaseAppResult{}, fmt.Errorf("the anchor binds the release app, but recording it failed; re-run the rebind: %w", err)
	}
	err := func() error {
		raw, err := h.read(anchorPath)
		if err != nil {
			return err
		}
		var a ActivationAnchor
		if err := decode(raw, &a); err != nil {
			return err
		}
		if err := validAnchor(a); err != nil {
			return err
		}
		live, err := h.bindings()
		if err != nil {
			return err
		}
		if changed := bindingChanges(a.Bindings, live); len(changed) != 0 {
			return fmt.Errorf("configuration changed since the rebind: %v", changed)
		}
		return h.health()
	}()
	if err != nil {
		return ReleaseAppResult{}, fmt.Errorf("the anchor binds the release app, but the activation check failed; correct it and re-run the rebind: %w", err)
	}
	return result, nil
}

func previousAnchorPath(sha256 string) string {
	return filepath.Join(releaseAppDir, sha256+".anchor")
}

// records are the release-app records of a's approval, by file name.
func (h releaseAppHost) records(a ActivationAnchor) (map[string]ReleaseAppRecord, error) {
	names, err := h.list(releaseAppDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]ReleaseAppRecord{}
	for _, name := range names {
		if filepath.Ext(name) != ".json" {
			continue
		}
		raw, err := h.read(filepath.Join(releaseAppDir, name))
		if err != nil {
			return nil, err
		}
		var r ReleaseAppRecord
		if err := decode(raw, &r); err != nil {
			return nil, fmt.Errorf("release app record %s: %w", name, err)
		}
		if r.Schema != releaseAppSchema || name != r.AnchorAfterSHA256+".json" {
			return nil, fmt.Errorf("release app record %s is not valid", name)
		}
		if r.Session == a.Session && r.ApprovedAt.Equal(a.ApprovedAt) {
			out[name] = r
		}
	}
	return out, nil
}

// committed reports whether r is the requested rebind and a binds its result.
func (r ReleaseAppRecord) committed(a ActivationAnchor, o ReleaseAppOptions, before map[string][]byte) bool {
	if r.App.Repository != o.Repository || len(r.App.BundleIDs) == 0 || r.App.BundleIDs[0] != o.BundleID || len(r.Files) == 0 {
		return false
	}
	for path := range r.Files {
		if !slices.Contains(releaseAppPaths, path) {
			return false
		}
	}
	for _, path := range releaseAppPaths {
		want := digest(before[path])
		if f, ok := r.Files[path]; ok {
			if f.Before != want {
				return false
			}
			want = f.After
		}
		if a.Bindings[path] != want {
			return false
		}
	}
	return true
}

// addedReleaseApp returns the one release app after adds to before, with the
// new signer policy, or why the change is anything else. qualified are the
// template digests the owner approved.
func addedReleaseApp(before, after map[string][]byte, registry *profiles.Registry, qualified map[string]string, o ReleaseAppOptions) (ReleaseApp, signer.Policy, error) {
	var policy signer.Policy
	refuse := func(format string, args ...any) (ReleaseApp, signer.Policy, error) {
		return ReleaseApp{}, signer.Policy{}, fmt.Errorf(format, args...)
	}
	repositories, err := addedMembers("release-scope.json", before[deploy.ReleaseScopePath], after[deploy.ReleaseScopePath], "repositories")
	if err != nil {
		return refuse("%w", err)
	}
	if len(repositories) != 1 || repositories[0] != o.Repository {
		return refuse("release-scope.json must add exactly the repository %s, but adds %d: %v", o.Repository, len(repositories), repositories)
	}
	bundles, err := addedMembers("signer-policy.json", before[deploy.SignerPolicyPath], after[deploy.SignerPolicyPath], "apps")
	if err != nil {
		return refuse("%w", err)
	}
	if !slices.Contains(bundles, o.BundleID) {
		return refuse("signer-policy.json must add the app %s, but adds %v", o.BundleID, bundles)
	}
	pins, err := addedMembers("controller.json", before[deploy.ControllerConfigPath], after[deploy.ControllerConfigPath], "receipt", "repositories")
	if err != nil {
		return refuse("%w", err)
	}
	if len(pins) > 1 || len(pins) == 1 && pins[0] != o.Repository {
		return refuse("controller.json may add only the repository pin of %s, but adds %v", o.Repository, pins)
	}

	// The daemons must accept the new files.
	var scope keyholder.ReleaseScope
	if err := decode(after[deploy.ReleaseScopePath], &scope); err != nil {
		return refuse("release-scope.json: %w", err)
	}
	if err := scope.Validate(); err != nil {
		return refuse("%w", err)
	}
	if err := decode(after[deploy.SignerPolicyPath], &policy); err != nil {
		return refuse("signer-policy.json: %w", err)
	}
	if err := policy.Validate(); err != nil {
		return refuse("%w", err)
	}
	controller, err := controllerconfig.ParseConfig(bytes.NewReader(after[deploy.ControllerConfigPath]))
	if err != nil {
		return refuse("controller.json: %w", err)
	}

	entry, owner := scope.Repositories[o.Repository], strings.SplitN(o.Repository, "/", 2)[0]
	if err := approvedTemplate(entry, o.Repository, owner, registry, qualified); err != nil {
		return refuse("%w", err)
	}
	for name, id := range controller.Receipt.Repositories {
		if (name == o.Repository) != (id == entry.RepositoryID) {
			return refuse("controller.json pins %s to repository ID %d, which contradicts the release scope", name, id)
		}
	}
	if controller.Receipt.Repositories[o.Repository] == 0 && !slices.Contains(controller.Receipt.Owners, owner) {
		return refuse("controller.json neither pins %s nor approves its owner", o.Repository)
	}

	app := ReleaseApp{Repository: o.Repository, RepositoryID: entry.RepositoryID, BundleIDs: []string{o.BundleID}, TeamID: policy.Apps[o.BundleID].TeamID}
	for _, id := range bundles {
		if id != o.BundleID {
			if !strings.HasPrefix(id, o.BundleID+".") {
				return refuse("signer-policy.json adds a second app: %s is not an extension of %s", id, o.BundleID)
			}
			app.BundleIDs = append(app.BundleIDs, id)
		}
		added := policy.Apps[id]
		if added.TeamID != app.TeamID {
			return refuse("%s and %s are of different Apple teams", o.BundleID, id)
		}
		if want := deploy.SignerProfilesDir + "/" + id + ".mobileprovision"; added.ProfilePath != want {
			return refuse("the provisioning profile of %s must be %s", id, want)
		}
	}
	// Apple compares bundle IDs without case. An ID inside an approved app
	// (or around one) would change what that app may contain.
	for id := range policy.Apps {
		if slices.Contains(bundles, id) {
			continue
		}
		for _, added := range bundles {
			if sameOrInside(added, id) || sameOrInside(id, added) {
				return refuse("the new bundle ID %s overlaps the approved app %s", added, id)
			}
		}
	}
	return app, policy, nil
}

func sameOrInside(id, app string) bool {
	id, app = strings.ToLower(id), strings.ToLower(app)
	return id == app || strings.HasPrefix(id, app+".")
}

// approvedTemplate requires entry to name an archive template (or profile)
// the owner's qualification covers, with its exact toolchain, that admits the
// repository.
func approvedTemplate(entry keyholder.ReleaseEntry, repository, owner string, registry *profiles.Registry, qualified map[string]string) error {
	digest := registry.Digests()[entry.ProfileID]
	if digest == "" || qualified[entry.ProfileID] != digest || entry.ProfileDigest != digest {
		return fmt.Errorf("release-scope.json: template %s is not the approved one", entry.ProfileID)
	}
	check := func(version int, kind model.Kind, xcode model.Xcode, flutter *model.FlutterPin, admitted bool) error {
		switch {
		case kind != model.IOSArchive:
			return fmt.Errorf("release-scope.json: %s does not build release archives", entry.ProfileID)
		case entry.ProfileVersion != version || entry.Xcode != xcode || (entry.Flutter == nil) != (flutter == nil) || flutter != nil && *entry.Flutter != *flutter:
			return fmt.Errorf("release-scope.json: the version or toolchain of %s differs from the approved template", repository)
		case !admitted:
			return fmt.Errorf("template %s does not admit %s", entry.ProfileID, repository)
		}
		return nil
	}
	for _, t := range registry.Templates() {
		if t.ID == entry.ProfileID {
			return check(t.Version, t.Kind, t.Xcode, t.Flutter, slices.Contains(t.Owners, owner))
		}
	}
	for _, p := range registry.List() {
		if p.ID == entry.ProfileID {
			return check(p.Version, p.Kind, p.Xcode, nil, p.Repo == repository)
		}
	}
	return fmt.Errorf("release-scope.json: template %s is not the approved one", entry.ProfileID)
}

// addedMembers returns, sorted, the members after adds to the JSON object at
// path in before. Every other value in the document, at any level, must have
// the same bytes (whitespace between tokens apart).
func addedMembers(name string, before, after []byte, path ...string) ([]string, error) {
	was, err := rawMembers(before)
	if err != nil {
		return nil, fmt.Errorf("previous %s: %w", name, err)
	}
	now, err := rawMembers(after)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	for _, key := range path {
		wasNext, nowNext := was[key], now[key]
		delete(was, key)
		delete(now, key)
		if extra, err := keptMembers(name, was, now); err != nil {
			return nil, err
		} else if len(extra) != 0 {
			return nil, fmt.Errorf("%s adds %v, which is not part of a release app", name, extra)
		}
		if was, err = nestedMembers(wasNext); err != nil {
			return nil, fmt.Errorf("previous %s %s: %w", name, key, err)
		}
		if now, err = nestedMembers(nowNext); err != nil {
			return nil, fmt.Errorf("%s %s: %w", name, key, err)
		}
	}
	return keptMembers(name, was, now)
}

// nestedMembers is rawMembers of a member that may be absent or null, as an
// owners-only receipt configuration's repositories are.
func nestedMembers(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return map[string]json.RawMessage{}, nil
	}
	return rawMembers(raw)
}

// keptMembers requires every member of was unchanged in now and returns the
// members now adds, sorted.
func keptMembers(name string, was, now map[string]json.RawMessage) ([]string, error) {
	for _, key := range slices.Sorted(maps.Keys(was)) {
		value, ok := now[key]
		if !ok {
			return nil, fmt.Errorf("%s removes %s", name, key)
		}
		if !bytes.Equal(value, was[key]) {
			return nil, fmt.Errorf("%s changes %s", name, key)
		}
	}
	var added []string
	for key := range now {
		if _, ok := was[key]; !ok {
			added = append(added, key)
		}
	}
	slices.Sort(added)
	return added, nil
}

// rawMembers are the compact members of one JSON object without duplicate
// keys.
func rawMembers(raw []byte) (map[string]json.RawMessage, error) {
	if err := uniqueJSON(raw); err != nil {
		return nil, err
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		return nil, err
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal(compact.Bytes(), &out); err != nil {
		return nil, errors.New("not a JSON object")
	}
	if out == nil {
		return nil, errors.New("not a JSON object")
	}
	return out, nil
}

// installedHealth evaluates the installed qualification against the live host.
func installedHealth(ctx context.Context) error {
	mc, err := maintenance.LoadConfig(maintenancePath)
	if err != nil {
		return err
	}
	_, err = maintenance.Check(ctx, mc)
	return err
}
