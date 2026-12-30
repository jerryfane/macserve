package qualification

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/deploy"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/keyholder"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/signer"
)

const (
	appTeam    = "AAAAAAAAAA"
	otherTeam  = "BBBBBBBBBB"
	oldBundle  = "com.example.old"
	newBundle  = "com.example.new"
	oldRepo    = "acme/old"
	newRepo    = "acme/new"
	beforeDir  = "/private/before"
	archiveID  = "org-archive-v1"
	flutterID  = "org-flutter-v1"
	buildID    = "org-build-v1"
	macID      = "org-mac-v1"
	deployFile = configDir + "/deploy.env"
)

var (
	appPin       = model.FlutterPin{Version: "3.41.10", SDKSHA256: strings.Repeat("1", 64), RubySHA256: strings.Repeat("2", 64), CocoaPodsVersion: "1.17.0", GemsSHA256: strings.Repeat("3", 64)}
	appTemplates = []model.Template{
		{ID: archiveID, Version: 1, Kind: model.IOSArchive, Owners: []string{"acme"}, Xcode: model.Xcode{Version: "27.0", Build: "27A100"}, DeveloperDir: "/Applications/Xcode.app/Contents/Developer"},
		{ID: flutterID, Version: 2, Kind: model.IOSArchive, Owners: []string{"acme"}, Xcode: model.Xcode{Version: "27.0", Build: "27A100"}, DeveloperDir: "/Applications/Xcode.app/Contents/Developer", Flutter: &appPin},
		{ID: buildID, Version: 1, Kind: model.Build, Owners: []string{"acme"}, Xcode: model.Xcode{Version: "27.0", Build: "27A100"}, DeveloperDir: "/Applications/Xcode.app/Contents/Developer"},
		{ID: macID, Version: 1, Kind: model.MacApp, Owners: []string{"acme"}, Xcode: model.Xcode{Version: "27.0", Build: "27A100"}, DeveloperDir: "/Applications/Xcode.app/Contents/Developer"},
	}
)

// appWorld is an approved Mac's files below a temporary root. crash names the
// write at which the process dies.
type appWorld struct {
	t         testing.TB
	root      string
	anchor    []byte
	digests   map[string]string
	crash     string
	healthErr error
	onHealth  func()
	onScan    func(map[string]string) // edits what a binding scan reports
	recorded  []string
	checkErr  error
	recordErr error
	at        time.Time
}

type crashed struct{ step string }

func newAppWorld(t testing.TB) *appWorld {
	t.Helper()
	w := &appWorld{t: t, root: t.TempDir(), at: time.Now().UTC()}
	registry, err := profiles.New([]model.Profile{}, appTemplates)
	if err != nil {
		t.Fatal(err)
	}
	w.digests = registry.Digests()
	w.write(registryPath, map[string]any{"profiles": []any{}, "templates": appTemplates})
	w.write(deploy.ReleaseScopePath, keyholder.ReleaseScope{Schema: keyholder.ReleaseScopeSchema, Repositories: map[string]keyholder.ReleaseEntry{
		oldRepo:       w.entry(11, archiveID),
		"acme/second": w.entry(12, flutterID),
	}})
	w.write(deploy.SignerPolicyPath, signer.Policy{Identities: map[string]string{appTeam: strings.Repeat("A", 40), otherTeam: strings.Repeat("B", 40)}, Apps: map[string]signer.AppPolicy{
		oldBundle:            appPolicy(oldBundle, appTeam),
		"com.example.second": appPolicy("com.example.second", otherTeam),
	}})
	c := controllerconfig.Config{Root: "/service/data", Socket: "/service/run/worker.sock", JobUID: 502, OwnerUID: 501, ProfilesFile: registryPath, TLSCertificate: "/service/tls.crt", TLSKey: "/service/tls.key", HealthFile: "/service/health.json", Listen: "100.64.0.1:9443",
		Principals: []controllerconfig.Principal{{ID: "agents", TokenSHA256: strings.Repeat("4", 64), Repositories: []string{"acme/*"}, Scopes: []string{"build"}}},
		Receipt:    controllerconfig.ReceiptConfig{KeyID: "k", PrivateKeyFile: "/service/receipt.key", ServiceID: "s", HostID: "h", Repositories: map[string]int64{oldRepo: 11, "acme/second": 12}, Owners: []string{"acme"}},
		GitHub: &controllerconfig.GitHubConfig{AppID: 1, Installations: map[string]int64{"acme": 2}, PrivateKeyFile: "/service/app.pem",
			Policies: []githubwire.Policy{{Owner: "acme", OwnerID: 900, AuthorIDs: []int64{1}, DefaultBranch: true, Profiles: []string{"org-build-v1"}, PolicyRevision: 1}}}}
	w.write(deploy.ControllerConfigPath, c)
	w.write(deployFile, "env")
	w.write(configDir+"/lanes.json", "1")
	w.write(installedHelper, "helper")
	w.write(installedController, "controller")
	for _, id := range []string{newBundle, newBundle + ".widgets", newBundle + ".share", "com.example.third"} {
		w.write(deploy.SignerProfilesDir+"/"+id+".mobileprovision", id)
	}
	if err := os.MkdirAll(w.path(sessionParent), 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range releaseAppPaths {
		w.writeRaw(beforeDir+"/"+filepath.Base(path), w.read(path))
	}
	bindings, err := w.host().bindings()
	if err != nil {
		t.Fatal(err)
	}
	a := carryAnchorFixture()
	a.Bindings, a.Parameters.Profiles = bindings, w.digests
	a.Release = &CarryBinaries{Macserve: bindings[installedHelper], Controller: bindings[installedController]}
	w.write(anchorPath, a)
	w.anchor = w.read(anchorPath)
	return w
}

func appPolicy(bundle, team string) signer.AppPolicy {
	return signer.AppPolicy{ProfilePath: deploy.SignerProfilesDir + "/" + bundle + ".mobileprovision", TeamID: team, RequiredEntitlements: []string{"aps-environment"}}
}

func (w *appWorld) entry(id int64, template string) keyholder.ReleaseEntry {
	for _, t := range appTemplates {
		if t.ID == template {
			return keyholder.ReleaseEntry{RepositoryID: id, ProfileID: t.ID, ProfileVersion: t.Version, ProfileDigest: w.digests[t.ID], Xcode: t.Xcode, Flutter: t.Flutter}
		}
	}
	w.t.Fatal(template)
	return keyholder.ReleaseEntry{}
}

func (w *appWorld) path(p string) string { return filepath.Join(w.root, p) }
func (w *appWorld) read(p string) []byte {
	w.t.Helper()
	b, err := os.ReadFile(w.path(p))
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}
func (w *appWorld) write(p string, v any) {
	w.t.Helper()
	b, err := encode(v)
	if err != nil {
		w.t.Fatal(err)
	}
	w.writeRaw(p, b)
}
func (w *appWorld) writeRaw(p string, b []byte) {
	w.t.Helper()
	if err := os.MkdirAll(filepath.Dir(w.path(p)), 0700); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(w.path(p), b, 0600); err != nil {
		w.t.Fatal(err)
	}
}

// guard is the protected-file rule with the test's user in root's place.
func guard(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return errors.New("unprotected file")
	}
	return nil
}

func (w *appWorld) host() releaseAppHost {
	read := func(p string) ([]byte, error) {
		if err := guard(w.path(p)); err != nil {
			return nil, err
		}
		return os.ReadFile(w.path(p))
	}
	die := func(when, p string) {
		if w.crash == when+" "+stepName(p) {
			panic(crashed{w.crash})
		}
	}
	write := func(stage, p string, b []byte) error {
		die("before", p)
		if w.crash == "during "+stepName(p) {
			// Killed inside swapFile: a partial temporary file stays.
			if err := os.WriteFile(w.path(stage+"/.qualification-1"), b[:len(b)/2], 0600); err != nil {
				return err
			}
			panic(crashed{w.crash})
		}
		if err := swapFile(w.path(stage), w.path(p), b); err != nil {
			return err
		}
		die("after", p)
		return nil
	}
	return releaseAppHost{
		read: read,
		bindings: func() (map[string]string, error) {
			out := map[string]string{}
			for _, dir := range []string{configDir, binDir} {
				names, err := directoryNames(w.path(dir))
				if err != nil {
					return nil, err
				}
				for _, name := range names {
					if dir == configDir && slices.Contains(mutableConfig, name) {
						continue
					}
					b, err := read(dir + "/" + name)
					if err != nil {
						return nil, fmt.Errorf("%s: %w", name, err)
					}
					out[dir+"/"+name] = digest(b)
				}
			}
			if w.onScan != nil {
				w.onScan(out)
			}
			return out, nil
		},
		health: func() error {
			if w.onHealth != nil {
				w.onHealth()
			}
			return w.healthErr
		},
		makeDir: func(p string) error {
			die("before", p)
			if err := os.Mkdir(w.path(p), 0700); err != nil && !errors.Is(err, fs.ErrExist) {
				return err
			}
			die("after", p)
			return nil
		},
		list:        func(p string) ([]string, error) { return directoryNames(w.path(p)) },
		write:       func(p string, b []byte) error { return write(filepath.Dir(p), p, b) },
		writeAnchor: func(b []byte) error { return write(sessionParent, anchorPath, b) },
		profile: func(policy signer.Policy, bundle string, raw []byte, _ time.Time) error {
			if policy.Apps[bundle].TeamID == "" || string(raw) != `"`+bundle+`"` {
				return errors.New("provisioning profile is not valid")
			}
			return nil
		},
		now: func() time.Time { w.at = w.at.Add(time.Second); return w.at },
	}
}

func stepName(p string) string {
	switch {
	case p == anchorPath:
		return "anchor"
	case p == releaseAppDir:
		return "directory"
	case strings.HasSuffix(p, ".anchor"):
		return "previous anchor"
	}
	return "record"
}

func (w *appWorld) Check(controller string) error {
	if controller != digest(w.read(installedController)) {
		return errors.New("wrong controller")
	}
	return w.checkErr
}
func (w *appWorld) Record(controller, anchor string) error {
	if w.crash == "before ledger" {
		panic(crashed{w.crash})
	}
	if w.recordErr != nil {
		return w.recordErr
	}
	if anchor != digest(w.read(anchorPath)) {
		return errors.New("stale anchor")
	}
	w.recorded = append(w.recorded, controller+" "+anchor)
	if w.crash == "after ledger" {
		panic(crashed{w.crash})
	}
	return nil
}

func (w *appWorld) options() ReleaseAppOptions {
	return ReleaseAppOptions{Repository: newRepo, BundleID: newBundle, Before: beforeDir}
}
func (w *appWorld) rebind() (ReleaseAppResult, error) { return w.host().rebind(w.options(), w) }

func (w *appWorld) bound() error {
	var a ActivationAnchor
	if err := decode(w.read(anchorPath), &a); err != nil {
		return err
	}
	if err := validAnchor(a); err != nil {
		return err
	}
	live, err := w.host().bindings()
	if err != nil {
		return err
	}
	if changed := bindingChanges(a.Bindings, live); len(changed) != 0 {
		return fmt.Errorf("changed: %v", changed)
	}
	return nil
}

func (w *appWorld) refused(t testing.TB, want string) {
	t.Helper()
	if _, err := w.rebind(); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "nothing changed") {
		t.Fatalf("got %v, want refusal %q", err, want)
	}
	if !bytes.Equal(w.read(anchorPath), w.anchor) {
		t.Fatal("refusal changed the anchor")
	}
	if _, err := os.Lstat(w.path(releaseAppDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("refusal wrote a record")
	}
	if len(w.recorded) != 0 {
		t.Fatal("refusal reached the setup ledger")
	}
}

func edit[T any](w *appWorld, path string, change func(*T)) {
	w.t.Helper()
	var v T
	if err := json.Unmarshal(w.read(path), &v); err != nil {
		w.t.Fatal(err)
	}
	change(&v)
	w.write(path, v)
}
func (w *appWorld) scope(change func(map[string]keyholder.ReleaseEntry)) {
	edit(w, deploy.ReleaseScopePath, func(s *keyholder.ReleaseScope) { change(s.Repositories) })
}
func (w *appWorld) policy(change func(*signer.Policy)) { edit(w, deploy.SignerPolicyPath, change) }
func (w *appWorld) config(change func(*controllerconfig.Config)) {
	edit(w, deploy.ControllerConfigPath, change)
}
func (w *appWorld) addApp() {
	w.scope(func(m map[string]keyholder.ReleaseEntry) { m[newRepo] = w.entry(20, archiveID) })
	w.policy(func(p *signer.Policy) { p.Apps[newBundle] = appPolicy(newBundle, appTeam) })
}
func (w *appWorld) addPin() {
	w.config(func(c *controllerconfig.Config) { c.Receipt.Repositories[newRepo] = 20 })
}

// The accepted change: one app, with or without extensions, a Flutter
// template with defines, and its pin. Only the changed files' digests move;
// the anchor an older binary reads keeps its fields.
func TestRebindReleaseAppAccepts(t *testing.T) {
	for name, tc := range map[string]struct {
		change  func(*appWorld)
		files   []string
		bundles []string
	}{
		"owner form": {func(w *appWorld) { w.addApp() }, []string{deploy.ReleaseScopePath, deploy.SignerPolicyPath}, []string{newBundle}},
		"profile under another name": {func(w *appWorld) {
			w.addApp()
			a := appPolicy("example", appTeam)
			w.write(a.ProfilePath, newBundle)
			w.policy(func(p *signer.Policy) { p.Apps[newBundle] = a })
		}, []string{deploy.ReleaseScopePath, deploy.SignerPolicyPath}, []string{newBundle}},
		"pinned, extensions, Flutter": {func(w *appWorld) {
			w.addApp()
			w.addPin()
			w.scope(func(m map[string]keyholder.ReleaseEntry) {
				e := w.entry(20, flutterID)
				e.DartDefines = map[string]string{"API": "x"}
				m[newRepo] = e
			})
			w.policy(func(p *signer.Policy) {
				p.Apps[newBundle+".widgets"] = appPolicy(newBundle+".widgets", appTeam)
				p.Apps[newBundle+".share"] = appPolicy(newBundle+".share", appTeam)
			})
		}, releaseAppPaths, []string{newBundle, newBundle + ".share", newBundle + ".widgets"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAppWorld(t)
			tc.change(w)
			r, err := w.rebind()
			if err != nil {
				t.Fatal(err)
			}
			if r.Result != "rebound" || r.RepositoryID != 20 || r.TeamID != appTeam || !slices.Equal(r.BundleIDs, tc.bundles) || r.AnchorSHA256 != digest(w.read(anchorPath)) {
				t.Fatalf("result %+v", r)
			}
			if err := w.bound(); err != nil {
				t.Fatal(err)
			}
			var was, now ActivationAnchor
			if err := errors.Join(decode(w.anchor, &was), decode(w.read(anchorPath), &now)); err != nil {
				t.Fatal(err)
			}
			if changed := bindingChanges(was.Bindings, now.Bindings); !slices.Equal(changed, slices.Sorted(slices.Values(tc.files))) {
				t.Fatalf("rebound %v", changed)
			}
			now.Bindings = was.Bindings
			if restored, _ := encode(now); !bytes.Equal(restored, w.anchor) {
				t.Fatal("the rebind changed more of the anchor than the bindings")
			}
			if !bytes.Equal(w.read(r.PreviousAnchor), w.anchor) {
				t.Fatal("the replaced anchor was not preserved")
			}
			var record ReleaseAppRecord
			if err := decode(w.read(r.Record), &record); err != nil {
				t.Fatal(err)
			}
			if record.AnchorBeforeSHA256 != digest(w.anchor) || len(record.Files) != len(tc.files) || len(record.Profiles) != len(tc.bundles) {
				t.Fatalf("record %+v", record)
			}
			again, err := w.rebind()
			if err != nil || again.Result != "already-bound" || again.AnchorSHA256 != r.AnchorSHA256 {
				t.Fatalf("re-run %+v %v", again, err)
			}
		})
	}
}

// Another whole app can follow in its own rebind, from the new approved files.
func TestRebindReleaseAppTwiceInSequence(t *testing.T) {
	w := newAppWorld(t)
	w.addApp()
	if _, err := w.rebind(); err != nil {
		t.Fatal(err)
	}
	for _, path := range releaseAppPaths {
		w.writeRaw(beforeDir+"/"+filepath.Base(path), w.read(path))
	}
	w.addThird()
	o := ReleaseAppOptions{Repository: "acme/third", BundleID: "com.example.third", Before: beforeDir}
	if r, err := w.host().rebind(o, w); err != nil || r.Result != "rebound" {
		t.Fatalf("%+v %v", r, err)
	}
	if err := w.bound(); err != nil {
		t.Fatal(err)
	}
}

func (w *appWorld) addThird() {
	w.scope(func(m map[string]keyholder.ReleaseEntry) { m["acme/third"] = w.entry(30, archiveID) })
	w.policy(func(p *signer.Policy) { p.Apps["com.example.third"] = appPolicy("com.example.third", appTeam) })
}

// badChanges are changes on top of one valid app that must refuse, each with
// the reason. The property test mixes them.
var badChanges = map[string]struct {
	change func(*appWorld)
	want   string
}{
	"two apps": {func(w *appWorld) { w.addThird() }, "must add exactly the repository"},
	"second bundle": {func(w *appWorld) {
		w.policy(func(p *signer.Policy) { p.Apps["com.example.third"] = appPolicy("com.example.third", appTeam) })
	}, "second app"},
	"second scope": {func(w *appWorld) {
		w.scope(func(m map[string]keyholder.ReleaseEntry) { m["acme/third"] = w.entry(30, archiveID) })
	}, "must add exactly the repository"},
	"removed app":   {func(w *appWorld) { w.policy(func(p *signer.Policy) { delete(p.Apps, "com.example.second") }) }, "removes com.example.second"},
	"removed scope": {func(w *appWorld) { w.scope(func(m map[string]keyholder.ReleaseEntry) { delete(m, "acme/second") }) }, "removes acme/second"},
	"changed app team": {func(w *appWorld) {
		w.policy(func(p *signer.Policy) { p.Apps[oldBundle] = appPolicy(oldBundle, otherTeam) })
	}, "changes " + oldBundle},
	"changed app entitlements": {func(w *appWorld) {
		w.policy(func(p *signer.Policy) { a := p.Apps[oldBundle]; a.RequiredEntitlements = nil; p.Apps[oldBundle] = a })
	}, "changes " + oldBundle},
	"changed scope": {func(w *appWorld) {
		w.scope(func(m map[string]keyholder.ReleaseEntry) {
			e := m[oldRepo]
			e.DartDefines = map[string]string{"A": "b"}
			m[oldRepo] = e
		})
	}, "changes " + oldRepo},
	"changed certificate": {func(w *appWorld) {
		w.policy(func(p *signer.Policy) { p.Identities[appTeam] = strings.Repeat("C", 40) })
	}, "changes identities"},
	"added team": {func(w *appWorld) {
		w.policy(func(p *signer.Policy) { p.Identities["CCCCCCCCCC"] = strings.Repeat("C", 40) })
	}, "changes identities"},
	"changed old pin": {func(w *appWorld) { w.config(func(c *controllerconfig.Config) { c.Receipt.Repositories[oldRepo] = 99 }) }, "changes " + oldRepo},
	"removed old pin": {func(w *appWorld) {
		w.config(func(c *controllerconfig.Config) { delete(c.Receipt.Repositories, oldRepo) })
	}, "removes " + oldRepo},
	"foreign pin": {func(w *appWorld) {
		w.config(func(c *controllerconfig.Config) { c.Receipt.Repositories["evil/x"] = 98 })
	}, "may add only the repository pin"},
	"wrong pin ID": {func(w *appWorld) { w.config(func(c *controllerconfig.Config) { c.Receipt.Repositories[newRepo] = 97 }) }, "contradicts the release scope"},
	"principal": {func(w *appWorld) {
		w.config(func(c *controllerconfig.Config) { c.Principals[0].Scopes = append(c.Principals[0].Scopes, "release") })
	}, "changes principals"},
	"owners": {func(w *appWorld) {
		w.config(func(c *controllerconfig.Config) { c.Receipt.Owners = append(c.Receipt.Owners, "evil") })
	}, "changes owners"},
	"listener":        {func(w *appWorld) { w.config(func(c *controllerconfig.Config) { c.Listen = "100.64.0.2:9443" }) }, "changes listen"},
	"new setting":     {func(w *appWorld) { w.config(func(c *controllerconfig.Config) { c.MaxConcurrentJobs = 2 }) }, "not part of a release app"},
	"other config":    {func(w *appWorld) { w.write(deployFile, "env2") }, "beyond one added release app"},
	"added config":    {func(w *appWorld) { w.write(configDir+"/extra.json", 1) }, "beyond one added release app"},
	"removed config":  {func(w *appWorld) { _ = os.Remove(w.path(deployFile)) }, "beyond one added release app"},
	"root binary":     {func(w *appWorld) { w.write(installedHelper, "helper2") }, "beyond one added release app"},
	"registry":        {func(w *appWorld) { w.write(registryPath, map[string]any{"profiles": []any{}}) }, "beyond one added release app"},
	"writable config": {func(w *appWorld) { _ = os.Chmod(w.path(deploy.SignerPolicyPath), 0666) }, "unprotected file"},
	"writable profile": {func(w *appWorld) {
		_ = os.Chmod(w.path(deploy.SignerProfilesDir+"/"+newBundle+".mobileprovision"), 0620)
	}, "unprotected file"},
	"missing profile": {func(w *appWorld) {
		_ = os.Remove(w.path(deploy.SignerProfilesDir + "/" + newBundle + ".mobileprovision"))
	}, "no such file"},
	"invalid profile": {func(w *appWorld) { w.write(deploy.SignerProfilesDir+"/"+newBundle+".mobileprovision", "x") }, "not valid"},
	"unqualified":     {func(w *appWorld) { w.healthErr = errors.New("qualification mismatch") }, "not valid now"},
}

func TestRebindReleaseAppRefusesOtherDifferences(t *testing.T) {
	for name, tc := range badChanges {
		t.Run(name, func(t *testing.T) {
			w := newAppWorld(t)
			w.addApp()
			tc.change(w)
			w.refused(t, tc.want)
		})
	}
}

// Refusals about the added app itself, the inputs and the approval.
func TestRebindReleaseAppRefusesInvalidAppOrApproval(t *testing.T) {
	entry := func(change func(*keyholder.ReleaseEntry)) func(*appWorld) {
		return func(w *appWorld) {
			w.addApp()
			w.scope(func(m map[string]keyholder.ReleaseEntry) { e := m[newRepo]; change(&e); m[newRepo] = e })
		}
	}
	app := func(id string, change func(*signer.AppPolicy)) func(*appWorld) {
		return func(w *appWorld) {
			w.addApp()
			w.policy(func(p *signer.Policy) { a := appPolicy(id, appTeam); change(&a); p.Apps[id] = a })
		}
	}
	anchor := func(change func(*ActivationAnchor)) func(*appWorld) {
		return func(w *appWorld) {
			w.addApp()
			var a ActivationAnchor
			if err := decode(w.anchor, &a); err != nil {
				w.t.Fatal(err)
			}
			change(&a)
			w.write(anchorPath, a)
			w.anchor = w.read(anchorPath)
		}
	}
	for name, tc := range map[string]struct {
		change func(*appWorld)
		want   string
	}{
		"no change":    {func(w *appWorld) {}, "no release app was added"},
		"removed only": {func(w *appWorld) { w.policy(func(p *signer.Policy) { delete(p.Apps, "com.example.second") }) }, "adds 0"},
		"scope only": {func(w *appWorld) {
			w.addApp()
			w.writeRaw(deploy.SignerPolicyPath, w.read(beforeDir+"/signer-policy.json"))
		}, "must add the app"},
		"policy only": {func(w *appWorld) {
			w.addApp()
			w.writeRaw(deploy.ReleaseScopePath, w.read(beforeDir+"/release-scope.json"))
		}, "must add exactly the repository"},
		"template digest": {entry(func(e *keyholder.ReleaseEntry) { e.ProfileDigest = strings.Repeat("9", 64) }), "not the approved one"},
		"build template": {func(w *appWorld) {
			w.addApp()
			w.scope(func(m map[string]keyholder.ReleaseEntry) { m[newRepo] = w.entry(20, buildID) })
		}, "does not build iOS archives"},
		"Mac app template": {func(w *appWorld) {
			w.addApp()
			w.scope(func(m map[string]keyholder.ReleaseEntry) { m[newRepo] = w.entry(20, macID) })
		}, "does not build iOS archives"},
		"unknown template":        {entry(func(e *keyholder.ReleaseEntry) { e.ProfileID = "other" }), "not the approved one"},
		"template version":        {entry(func(e *keyholder.ReleaseEntry) { e.ProfileVersion = 9 }), "differs from the approved template"},
		"Xcode":                   {entry(func(e *keyholder.ReleaseEntry) { e.Xcode.Build = "27A999" }), "differs from the approved template"},
		"Flutter pin":             {entry(func(e *keyholder.ReleaseEntry) { p := appPin; e.Flutter = &p }), "differs from the approved template"},
		"duplicate repo ID":       {entry(func(e *keyholder.ReleaseEntry) { e.RepositoryID = 11 }), "unique numeric ID"},
		"new team without cert":   {app(newBundle, func(a *signer.AppPolicy) { a.TeamID = "CCCCCCCCCC" }), "no identity"},
		"foreign profile path":    {app(newBundle, func(a *signer.AppPolicy) { a.ProfilePath = "/tmp/x.mobileprovision" }), "must be directly in"},
		"nested profile path":     {app(newBundle, func(a *signer.AppPolicy) { a.ProfilePath = deploy.SignerProfilesDir + "/x/y.mobileprovision" }), "must be directly in"},
		"unclean profile path":    {app(newBundle, func(a *signer.AppPolicy) { a.ProfilePath = deploy.SignerProfilesDir + "/../x.mobileprovision" }), "signer policy: app"},
		"extension of other team": {app(newBundle+".widgets", func(a *signer.AppPolicy) { a.TeamID = otherTeam }), "different Apple teams"},
		"unapproved template":     {anchor(func(a *ActivationAnchor) { a.Parameters.Profiles = map[string]string{} }), "not the approved one"},
		"old anchor schema":       {anchor(func(a *ActivationAnchor) { a.Schema, a.Release = singleBinarySchema, nil }), "predates"},
		"unsupported anchor":      {anchor(func(a *ActivationAnchor) { a.Session = "" }), "unsupported activation anchor"},
		"no anchor":               {func(w *appWorld) { w.addApp(); w.write(anchorPath, "x"); w.anchor = w.read(anchorPath) }, "activation anchor"},
		"wrong before files": {func(w *appWorld) {
			w.addApp()
			w.writeRaw(beforeDir+"/signer-policy.json", append(w.read(beforeDir+"/signer-policy.json"), '\n'))
		}, "not the approved file"},
		"writable before file": {func(w *appWorld) { w.addApp(); _ = os.Chmod(w.path(beforeDir+"/controller.json"), 0602) }, "unprotected file"},
		"before file symlink": {func(w *appWorld) {
			w.addApp()
			p := w.path(beforeDir + "/controller.json")
			_ = os.Rename(p, p+".real")
			_ = os.Symlink(p+".real", p)
		}, "unprotected file"},
		"writable anchor": {func(w *appWorld) { w.addApp(); _ = os.Chmod(w.path(anchorPath), 0660) }, "unprotected file"},
		"duplicate key": {func(w *appWorld) {
			w.addApp()
			w.writeRaw(deploy.SignerPolicyPath, bytes.Replace(w.read(deploy.SignerPolicyPath), []byte(`"identities"`), []byte(`"identities":{},"identities"`), 1))
		}, "duplicate"},
		"duplicate controller key": {func(w *appWorld) {
			w.addApp()
			w.writeRaw(deploy.ControllerConfigPath, bytes.Replace(w.read(deploy.ControllerConfigPath), []byte(`"listen"`), []byte(`"listen":"100.64.0.9:1","listen"`), 1))
		}, "duplicate"},
		"unknown field": {func(w *appWorld) {
			w.addApp()
			w.writeRaw(deploy.SignerPolicyPath, bytes.Replace(w.read(deploy.SignerPolicyPath), []byte(`"identities"`), []byte(`"extra":1,"identities"`), 1))
		}, "not part of a release app"},
		"setup ledger": {func(w *appWorld) { w.addApp(); w.checkErr = errors.New("a macserve upgrade is running") }, "upgrade is running"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAppWorld(t)
			tc.change(w)
			w.refused(t, tc.want)
		})
	}
	t.Run("wrong owner", func(t *testing.T) {
		if os.Geteuid() != 0 {
			t.Skip("needs root to change an owner")
		}
		w := newAppWorld(t)
		w.addApp()
		if err := os.Chown(w.path(deploy.ReleaseScopePath), 12345, -1); err != nil {
			t.Fatal(err)
		}
		w.refused(t, "unprotected file")
	})
}

// The new app must not reach into an approved one, whatever the case of its
// bundle ID, nor need an owner or a template that is not approved.
func TestRebindReleaseAppRefusesOverlapAndForeignOwner(t *testing.T) {
	for _, bundle := range []string{oldBundle + ".widgets", "COM.example.OLD.widgets", "com.example"} {
		t.Run(bundle, func(t *testing.T) {
			w := newAppWorld(t)
			w.scope(func(m map[string]keyholder.ReleaseEntry) { m[newRepo] = w.entry(20, archiveID) })
			w.policy(func(p *signer.Policy) { p.Apps[bundle] = appPolicy(bundle, appTeam) })
			w.write(deploy.SignerProfilesDir+"/"+bundle+".mobileprovision", bundle)
			if _, err := w.host().rebind(ReleaseAppOptions{Repository: newRepo, BundleID: bundle, Before: beforeDir}, w); err == nil || !strings.Contains(err.Error(), "overlaps the approved app") {
				t.Fatalf("got %v", err)
			}
		})
	}
	w := newAppWorld(t)
	w.addApp()
	w.scope(func(m map[string]keyholder.ReleaseEntry) { m["evil/new"] = m[newRepo]; delete(m, newRepo) })
	w.config(func(c *controllerconfig.Config) { c.Receipt.Repositories["evil/new"] = 20 })
	if _, err := w.host().rebind(ReleaseAppOptions{Repository: "evil/new", BundleID: newBundle, Before: beforeDir}, w); err == nil || !strings.Contains(err.Error(), "does not admit") {
		t.Fatalf("got %v", err)
	}
}

// A repository that no pin and no approved owner names could never release.
func TestRebindReleaseAppNeedsPinWithoutOwner(t *testing.T) {
	w := newAppWorld(t)
	w.config(func(c *controllerconfig.Config) { c.Receipt.Owners, c.GitHub = nil, nil })
	w.writeRaw(beforeDir+"/controller.json", w.read(deploy.ControllerConfigPath))
	var a ActivationAnchor
	if err := decode(w.anchor, &a); err != nil {
		t.Fatal(err)
	}
	a.Bindings[deploy.ControllerConfigPath] = digest(w.read(deploy.ControllerConfigPath))
	w.write(anchorPath, a)
	w.anchor = w.read(anchorPath)
	w.addApp()
	w.refused(t, "neither pins")
	w.addPin()
	if _, err := w.rebind(); err != nil {
		t.Fatal(err)
	}
}

// The digest to be bound comes from the binding scan, the validated bytes
// from a read. When they differ, even if every scan agrees, nothing vouches
// for the scanned file and the rebind must refuse.
func TestRebindReleaseAppBindsOnlyValidatedBytes(t *testing.T) {
	for _, path := range releaseAppPaths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			w := newAppWorld(t)
			w.addApp()
			w.onScan = func(live map[string]string) { live[path] = digest([]byte("other content")) }
			w.refused(t, path+" changed while it was read")
		})
	}
}

func (w *appWorld) dies(t testing.TB) {
	t.Helper()
	defer func() {
		if r := recover(); r != (crashed{w.crash}) {
			t.Fatalf("no crash at %q: %v", w.crash, r)
		}
	}()
	_, err := w.rebind()
	t.Fatalf("finished past %q: %v", w.crash, err)
}

// Killed at any write, the anchor is the old or the complete new one; then
// both ways out work: re-running with the same arguments, and restoring the
// three files with the old anchor.
func TestRebindReleaseAppCrashRecovery(t *testing.T) {
	steps := []string{"before directory", "after directory", "before previous anchor", "during previous anchor", "after previous anchor", "before record", "during record", "after record", "before anchor", "during anchor", "after anchor", "before ledger", "after ledger"}
	for i, step := range steps {
		t.Run(step, func(t *testing.T) {
			w := newAppWorld(t)
			w.addApp()
			w.addPin()
			w.crash = step
			w.dies(t)
			w.crash = ""
			committed := i >= slices.Index(steps, "after anchor")
			if old := bytes.Equal(w.read(anchorPath), w.anchor); old == committed {
				t.Fatalf("old anchor in place: %v", old)
			}
			if committed {
				if err := w.bound(); err != nil {
					t.Fatal(err)
				}
			}
			saved := map[string][]byte{}
			for _, path := range append(slices.Clone(releaseAppPaths), anchorPath) {
				saved[path] = w.read(path)
			}
			// Restore.
			for _, path := range releaseAppPaths {
				w.writeRaw(path, w.read(beforeDir+"/"+filepath.Base(path)))
			}
			if committed {
				w.writeRaw(anchorPath, w.read(previousAnchorPath(digest(w.anchor))))
			}
			if err := w.bound(); err != nil {
				t.Fatalf("restored: %v", err)
			}
			// Re-run instead.
			for path, b := range saved {
				w.writeRaw(path, b)
			}
			w.recorded = nil
			r, err := w.rebind()
			if err != nil {
				t.Fatal(err)
			}
			want := "rebound"
			if committed {
				want = "already-bound"
			}
			if r.Result != want || len(w.recorded) != 1 || !strings.HasSuffix(w.recorded[0], digest(w.read(anchorPath))) || !bytes.Equal(w.read(r.PreviousAnchor), w.anchor) {
				t.Fatalf("result %+v, ledger %v", r, w.recorded)
			}
			if err := w.bound(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A failure after the anchor is reported and completed by a re-run; a change
// or a lost anchor during the rebind stops it before the anchor.
func TestRebindReleaseAppLateFailures(t *testing.T) {
	w := newAppWorld(t)
	w.addApp()
	w.recordErr = errors.New("disk full")
	if _, err := w.rebind(); err == nil || !strings.Contains(err.Error(), "re-run the rebind") {
		t.Fatalf("got %v", err)
	}
	w.recordErr = nil
	w.healthErr = errors.New("unhealthy")
	if _, err := w.rebind(); err == nil || !strings.Contains(err.Error(), "activation check failed") {
		t.Fatalf("got %v", err)
	}
	w.healthErr = nil
	if r, err := w.rebind(); err != nil || r.Result != "already-bound" {
		t.Fatalf("%+v %v", r, err)
	}
	// An old record that cannot be read refuses before the anchor changes.
	broken := newAppWorld(t)
	broken.addApp()
	if err := os.MkdirAll(broken.path(releaseAppDir), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(broken.path(releaseAppDir+"/old.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := broken.rebind(); err == nil || !strings.Contains(err.Error(), "nothing changed: release app record old.json") {
		t.Fatalf("got %v", err)
	}
	if !bytes.Equal(broken.read(anchorPath), broken.anchor) {
		t.Fatal("the refusal changed the anchor")
	}
	// The same record does not vouch for another app or other old files.
	o := w.options()
	o.BundleID = oldBundle
	if _, err := w.host().rebind(o, w); err == nil || !strings.Contains(err.Error(), "no release app was added") {
		t.Fatalf("got %v", err)
	}
	scope := w.read(beforeDir + "/release-scope.json")
	w.writeRaw(beforeDir+"/release-scope.json", []byte("{}"))
	if _, err := w.rebind(); err == nil || !strings.Contains(err.Error(), "no release app was added") {
		t.Fatalf("got %v", err)
	}
	// Nor for a later approval of the same configuration.
	w.writeRaw(beforeDir+"/release-scope.json", scope)
	edit(w, anchorPath, func(a *ActivationAnchor) { a.ApprovedAt = a.ApprovedAt.Add(time.Second) })
	if _, err := w.rebind(); err == nil || !strings.Contains(err.Error(), "no release app was added") {
		t.Fatalf("got %v", err)
	}

	for name, change := range map[string]func(*appWorld){
		"configuration": func(w *appWorld) { w.write(deployFile, "env2") },
		"anchor":        func(w *appWorld) { w.writeRaw(anchorPath, append(w.read(anchorPath), '\n')) },
	} {
		t.Run(name+" changed meanwhile", func(t *testing.T) {
			w := newAppWorld(t)
			w.addApp()
			var during []byte
			w.onHealth = func() { change(w); during = w.read(anchorPath) }
			if _, err := w.rebind(); err == nil || !strings.Contains(err.Error(), "changed during") {
				t.Fatalf("got %v", err)
			}
			if !bytes.Equal(w.read(anchorPath), during) {
				t.Fatal("anchor replaced")
			}
		})
	}
}

// TestRebindReleaseAppProperty: over seeded random mixes of changes, a rebind
// is accepted exactly when the change is one valid app (with or without its
// pin, extensions and reformatting), and otherwise writes nothing.
func TestRebindReleaseAppProperty(t *testing.T) {
	const seed, rounds = 20261223, 400
	rng := rand.New(rand.NewPCG(seed, 0))
	names := slices.Sorted(maps.Keys(badChanges))
	accepted := 0
	for round := range rounds {
		w := newAppWorld(t)
		var trail []string
		valid := rng.IntN(8) != 0
		if valid {
			w.addApp()
			trail = append(trail, "app")
			if rng.IntN(2) == 0 {
				w.addPin()
				trail = append(trail, "pin")
			}
			for _, ext := range []string{".widgets", ".share"} {
				if rng.IntN(3) == 0 {
					w.policy(func(p *signer.Policy) { p.Apps[newBundle+ext] = appPolicy(newBundle+ext, appTeam) })
					trail = append(trail, ext)
				}
			}
		}
		if rng.IntN(2) == 0 {
			for range 1 + rng.IntN(3) {
				name := names[rng.IntN(len(names))]
				trail = append(trail, name)
				valid = false
				badChanges[name].change(w)
			}
		}
		if rng.IntN(3) == 0 {
			path := releaseAppPaths[rng.IntN(len(releaseAppPaths))]
			var compact bytes.Buffer
			if err := json.Compact(&compact, w.read(path)); err != nil {
				t.Fatal(err)
			}
			// Keeps the file's mode, so an unprotected file stays one.
			w.writeRaw(path, compact.Bytes())
			trail = append(trail, "compact "+filepath.Base(path))
		}
		r, err := w.rebind()
		if (err == nil) != valid {
			t.Fatalf("seed %d round %d %v: accepted %v, want %v (%v)", seed, round, trail, err == nil, valid, err)
		}
		if valid {
			accepted++
			if err := w.bound(); err != nil || r.Result != "rebound" {
				t.Fatalf("round %d %v: %+v %v", round, trail, r, err)
			}
			continue
		}
		if !bytes.Equal(w.read(anchorPath), w.anchor) {
			t.Fatalf("round %d %v: refusal changed the anchor", round, trail)
		}
		if _, err := os.Lstat(w.path(releaseAppDir)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("round %d %v: refusal wrote a record", round, trail)
		}
	}
	if accepted < rounds/4 || accepted > 3*rounds/4 {
		t.Fatalf("accepted %d of %d: the generator is one-sided", accepted, rounds)
	}
}

// The real host refuses, before use, files and directories that are not
// root-protected; the temporary directory never is.
func TestReleaseAppSystemHostRequiresProtection(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0777); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	h := systemReleaseAppHost(t.Context())
	_, readErr := h.read(file)
	_, listErr := h.list(dir)
	for name, err := range map[string]error{"read": readErr, "list": listErr, "makeDir": h.makeDir(filepath.Join(dir, "new")), "write": h.write(file, []byte("y"))} {
		if err == nil || !strings.Contains(err.Error(), "root-owned") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if b, _ := os.ReadFile(file); string(b) != "x" {
		t.Fatal("unprotected file written")
	}
	if _, err := os.Lstat(filepath.Join(dir, "new")); err == nil {
		t.Fatal("directory made in an unprotected one")
	}
}
