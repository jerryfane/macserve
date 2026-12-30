package signer

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/receipt"
)

const fixtureNotaryID = "01234567-89ab-cdef-0123-456789abcdef"

// fakeMacTools records every call by its path below the work directory. An
// image is a file whose content fakeMacTools remembers as a directory copy.
type fakeMacTools struct {
	calls  []string
	images map[string]string
	// fail returns the error of a call, by its record.
	fail func(call string) error
	// addToImage is an extra file each created image holds.
	addToImage string
	mounted    int
}

func (f *fakeMacTools) call(verb, name string) error {
	if _, rest, ok := strings.Cut(name, "/work/"); ok {
		_, name, _ = strings.Cut(rest, "/")
	}
	record := verb + " " + name
	f.calls = append(f.calls, record)
	if f.fail != nil {
		return f.fail(record)
	}
	return nil
}

func (f *fakeMacTools) SignDeveloperID(_ context.Context, path, identity, _ string, runtime bool) error {
	if identity != strings.Repeat("D", 40) || runtime == (filepath.Ext(path) == ".dmg") {
		return errors.New("wrong identity or runtime option")
	}
	return f.call("sign", path)
}

func (f *fakeMacTools) VerifyDeveloperID(_ context.Context, path, team, bundleID string, runtime bool) error {
	if team != fixtureTeam || (bundleID == "com.example.desk") != (filepath.Ext(path) == ".app") || runtime == (filepath.Ext(path) == ".dmg") {
		return errors.New("wrong team, identifier or runtime option")
	}
	return f.call("verify", path)
}

func (f *fakeMacTools) Notarize(_ context.Context, path string, key NotaryKey) (string, error) {
	if key.KeyID != "ABCDE12345" {
		return "", errors.New("wrong notary key")
	}
	return fixtureNotaryID, f.call("notarize", path)
}

func (f *fakeMacTools) Staple(_ context.Context, path string) error { return f.call("staple", path) }

func (f *fakeMacTools) Assess(_ context.Context, path string, _ bool) error {
	return f.call("assess", path)
}

func (f *fakeMacTools) Zip(_ context.Context, app, target string) error {
	out, err := os.Create(target)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)
	parent := filepath.Dir(app)
	err = filepath.Walk(app, func(name string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = strings.TrimPrefix(name, parent+"/")
		if info.IsDir() {
			header.Name += "/"
		}
		w, err := zw.CreateHeader(header)
		if err != nil || info.IsDir() {
			return err
		}
		body, err := os.ReadFile(name)
		if err == nil {
			_, err = w.Write(body)
		}
		return err
	})
	return errors.Join(err, zw.Close(), out.Close(), f.call("zip", target))
}

func (f *fakeMacTools) CreateImage(_ context.Context, volume, source, target string) error {
	copied := target + ".content"
	if err := os.CopyFS(copied, os.DirFS(source)); err != nil {
		return err
	}
	if f.addToImage != "" {
		if err := os.WriteFile(filepath.Join(copied, f.addToImage), nil, 0o600); err != nil {
			return err
		}
	}
	if f.images == nil {
		f.images = map[string]string{}
	}
	f.images[target] = copied
	return errors.Join(os.WriteFile(target, []byte("image of "+volume), 0o600), f.call("image", target))
}

func (f *fakeMacTools) Mount(_ context.Context, image, at string) (func() error, error) {
	if err := f.call("mount", image); err != nil {
		return nil, err
	}
	f.mounted++
	return func() error { f.mounted--; return nil }, os.CopyFS(at, os.DirFS(f.images[image]))
}

// macWorld is a signer whose policy allows com.example.desk, with a job's
// app ZIP in its inbox.
type macWorld struct {
	*world
	mac *fakeMacTools
	app []byte
}

func newMacWorld(t *testing.T, entries []zipEntry) *macWorld {
	t.Helper()
	w := &macWorld{world: newWorld(t), mac: &fakeMacTools{}}
	w.policy = macPolicy(w.world)
	w.tools.identities = append(w.tools.identities, strings.Repeat("D", 40))
	w.app = zipOf(t, entries)
	target := MacRequestPath(w.config.Inbox, w.jobID)
	if err := os.WriteFile(target, w.app, 0o600); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *macWorld) request(mutate ...receiptSpec) Request {
	macJob := func(p *receipt.Payload) {
		release := model.ReleaseRequest{BuildName: "1.2.3", BuildNumber: "45"}
		p.Request.Kind, p.Request.Repo, p.Repository.Name = model.MacApp, "example-org/desk", "example-org/desk"
		p.Request.Release, p.Release = &release, &release
		p.SigningManifestSHA256, p.AppSHA256 = "", digestHex(w.app)
	}
	digest := func(p *receipt.Payload) {
		raw, err := json.Marshal(p.Request)
		if err != nil {
			w.t.Fatal(err)
		}
		p.RequestDigest = digestHex(raw)
	}
	mutate = append(append([]receiptSpec{macJob}, mutate...), digest)
	return Request{JobID: w.jobID, Receipt: jobReceipt(w.t, w.receiptKey, "controller", w.jobID, "", mutate...), ArchivePath: MacRequestPath(w.config.Inbox, w.jobID)}
}

func (w *macWorld) signMac(req Request) (*SignedMacApp, error) {
	w.t.Helper()
	return w.engineWithMac().SignMacApp(context.Background(), req)
}

func (w *macWorld) engineWithMac() *Engine {
	w.t.Helper()
	engine, err := NewEngine(Options{Config: w.config, Policy: w.policy, Tools: w.tools, Mac: w.mac, PrivateKey: w.signerKey, ReceiptKeys: map[string]ed25519.PublicKey{"controller": w.receiptKey.Public().(ed25519.PublicKey)}, KeychainSecret: fixtureSecr, Now: func() time.Time { return fixtureNow }})
	if err != nil {
		w.t.Fatal(err)
	}
	return engine
}

// requireNoWork requires a failed signing to leave neither files nor mounts.
func (w *macWorld) requireNoWork() {
	w.t.Helper()
	entries, err := os.ReadDir(filepath.Join(w.config.StateDir, "work"))
	if err != nil && !errors.Is(err, os.ErrNotExist) || len(entries) != 0 || w.mac.mounted != 0 {
		w.t.Errorf("left %d work directories and %d mounts, %v", len(entries), w.mac.mounted, err)
	}
}

func TestSignMacApp(t *testing.T) {
	w := newMacWorld(t, macAppEntries())
	req := w.request()
	signed, err := w.signMac(req)
	if err != nil {
		t.Fatal(err)
	}
	helper, desk := "/Desk.app/Contents/Resources/bin/helper", "/Desk.app"
	if want := []string{
		"sign tree" + helper, "sign tree" + desk, "verify tree" + helper, "verify tree" + desk,
		"zip notarize.zip", "notarize notarize.zip", "staple tree" + desk, "zip App-signed.zip",
		"image App.dmg", "sign App.dmg", "notarize App.dmg", "staple App.dmg",
		"verify App.dmg", "assess App.dmg", "mount App.dmg",
		"verify verify" + helper, "verify verify" + desk, "assess verify" + desk,
		"verify mount" + helper, "verify mount" + desk, "assess mount" + desk,
	}; !slices.Equal(w.mac.calls, want) {
		t.Fatalf("steps\n%s\nwant\n%s", strings.Join(w.mac.calls, "\n"), strings.Join(want, "\n"))
	}
	keys := map[string]ed25519.PublicKey{w.config.KeyID: w.signerKey.Public().(ed25519.PublicKey)}
	p, err := VerifyMacReceipt(signed.Receipt, keys)
	if err != nil {
		t.Fatal(err)
	}
	if p.JobID != w.jobID || p.JobReceiptSHA256 != digestHex(req.Receipt) || p.Repository.Name != "example-org/desk" || p.BuildName != "1.2.3" || p.BuildNumber != "45" || p.BundleID != "com.example.desk" || p.App.SHA256 != digestHex(w.app) || p.App.SizeBytes != int64(len(w.app)) || p.TeamID != fixtureTeam || p.ZipNotarization != fixtureNotaryID || p.ImageNotarization != fixtureNotaryID {
		t.Fatalf("receipt %+v", p)
	}
	for ref, file := range map[DigestRef]*os.File{p.Zip: signed.Zip, p.Image: signed.Image} {
		body, err := io.ReadAll(file)
		if err != nil || digestHex(body) != ref.SHA256 || int64(len(body)) != ref.SizeBytes {
			t.Fatalf("%s is not the file its receipt names: %v", ref.Name, err)
		}
	}
	for name, change := range map[string]func(*MacReceiptPayload){
		"zip name":     func(p *MacReceiptPayload) { p.Zip.Name = IPAArtifact },
		"image digest": func(p *MacReceiptPayload) { p.Image.SHA256 = "" },
		"notary id":    func(p *MacReceiptPayload) { p.ImageNotarization = "" },
	} {
		changed := p
		change(&changed)
		raw, err := sealReceipt(changed, w.config.KeyID, w.signerKey)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyMacReceipt(raw, keys); err == nil {
			t.Errorf("receipt with a wrong %s accepted", name)
		}
	}
	// Neither receipt kind is accepted as the other.
	if _, err := VerifyReceipt(signed.Receipt, keys); err == nil {
		t.Fatal("a macOS receipt was accepted as an ipa's")
	}
	if err := signed.Close(); err != nil {
		t.Fatal(err)
	}
	w.requireNoWork()
}

func TestSignMacAppRefusals(t *testing.T) {
	plist := func(old, new string) []zipEntry {
		entries := macAppEntries()
		for i := range entries {
			entries[i].body = strings.Replace(entries[i].body, old, new, 1)
		}
		return entries
	}
	for name, tc := range map[string]struct {
		entries []zipEntry
		mutate  receiptSpec
		change  func(*macWorld, *Request)
		want    string
	}{
		"iOS archive receipt": {mutate: func(p *receipt.Payload) { p.Request.Kind = model.IOSArchive }, want: "not a mac_app release receipt"},
		"failed job":          {mutate: func(p *receipt.Payload) { p.State = model.Failed }, want: "job receipt"},
		"another job": {mutate: func(p *receipt.Payload) {
			p.JobID, p.AttemptID, p.Approval.AttemptID = "job-2", "job-2", "job-2"
			p.Manifest.URL = strings.Replace(p.Manifest.URL, "job-1", "job-2", 1)
		}, want: "job receipt is for job"},
		"another app zip":    {mutate: func(p *receipt.Payload) { p.AppSHA256 = strings.Repeat("a", 64) }, want: "SHA-256"},
		"another repository": {mutate: func(p *receipt.Payload) { p.Request.Repo, p.Repository.Name = "example-org/other", "example-org/other" }, want: "does not allow app"},
		"another bundle":     {entries: plist("com.example.desk", "com.example.evil"), want: "does not allow app"},
		"another version":    {entries: plist("1.2.3", "1.2.4"), want: "the release is 1.2.3 (45)"},
		"another build":      {entries: plist(">45<", ">46<"), want: "the release is 1.2.3 (45)"},
		"forged receipt": {change: func(w *macWorld, r *Request) {
			r.Receipt = bytes.Replace(r.Receipt, []byte(`"1.2.3"`), []byte(`"1.2.4"`), 1)
		}, want: "signature does not verify"},
		"another path":   {change: func(w *macWorld, r *Request) { r.ArchivePath += "x" }, want: "the app must be"},
		"a manifest":     {change: func(w *macWorld, r *Request) { r.ManifestPath = r.ArchivePath }, want: "without a manifest"},
		"no Mac app":     {change: func(w *macWorld, r *Request) { w.policy.MacApps = nil }, want: "allows no macOS app"},
		"no identity":    {change: func(w *macWorld, r *Request) { w.tools.identities = []string{fixtureIdentity()} }, want: "no valid Developer ID identity"},
		"linked app zip": {change: func(w *macWorld, r *Request) { w.linkApp() }, want: "archive"},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.entries == nil {
				tc.entries = macAppEntries()
			}
			if tc.mutate == nil {
				tc.mutate = func(*receipt.Payload) {}
			}
			w := newMacWorld(t, tc.entries)
			req := w.request(tc.mutate)
			if tc.change != nil {
				tc.change(w, &req)
			}
			_, err := w.signMac(req)
			requireRefusal(t, err, tc.want)
			if len(w.mac.calls) != 0 {
				t.Errorf("tools ran: %v", w.mac.calls)
			}
			w.requireNoWork()
		})
	}
}

// linkApp replaces the inbox ZIP with a symlink to the same bytes.
func (w *macWorld) linkApp() {
	w.t.Helper()
	target := MacRequestPath(w.config.Inbox, w.jobID)
	if err := errors.Join(os.Rename(target, target+".real"), os.Symlink(target+".real", target)); err != nil {
		w.t.Fatal(err)
	}
}

// Every failing step ends the signing without an output, a work directory or
// a mounted image.
func TestSignMacAppStopsAtAFailedStep(t *testing.T) {
	w := newMacWorld(t, macAppEntries())
	signed, err := w.signMac(w.request())
	if err != nil {
		t.Fatal(err)
	}
	signed.Close()
	for i, step := range w.mac.calls {
		w := newMacWorld(t, macAppEntries())
		w.mac.fail = func(call string) error {
			if call == step {
				return errors.New("step failed")
			}
			return nil
		}
		if _, err := w.signMac(w.request()); err == nil || !strings.Contains(err.Error(), "step failed") {
			t.Errorf("%s: %v", step, err)
		}
		if len(w.mac.calls) != i+1 {
			t.Errorf("%s: %d steps ran, want %d", step, len(w.mac.calls), i+1)
		}
		w.requireNoWork()
	}
	w = newMacWorld(t, macAppEntries())
	w.mac.addToImage = "surprise"
	if _, err := w.signMac(w.request()); err == nil || !strings.Contains(err.Error(), "disk image holds") {
		t.Errorf("extra file in the image: %v", err)
	}
	w.requireNoWork()
}

// notarytool accepts a whole number with one unit as its time limit.
func TestNotarizeCommand(t *testing.T) {
	dir := t.TempDir()
	xcrun, args := filepath.Join(dir, "xcrun"), filepath.Join(dir, "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + args + "'\necho '<plist version=\"1.0\"><dict><key>id</key><string>" + fixtureNotaryID + "</string><key>status</key><string>Accepted</string></dict></plist>'\n"
	if err := os.WriteFile(xcrun, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	key := NotaryKey{Path: "/keys/k.p8", KeyID: "ABCDE12345", Issuer: fixtureNotaryID}
	if id, err := (ExecTools{Home: dir, xcrun: xcrun}).Notarize(t.Context(), "/work/app.zip", key); err != nil || id != fixtureNotaryID {
		t.Fatalf("%q %v", id, err)
	}
	got, err := os.ReadFile(args)
	if err != nil {
		t.Fatal(err)
	}
	want := "notarytool submit /work/app.zip --key /keys/k.p8 --key-id ABCDE12345 --issuer " + fixtureNotaryID + " --wait --timeout 600s --output-format plist"
	if line := strings.Join(strings.Fields(string(got)), " "); line != want {
		t.Fatalf("ran %q, want %q", line, want)
	}
}

func TestNotaryVerdict(t *testing.T) {
	plist := func(status, id string) []byte {
		return []byte(`<plist version="1.0"><dict><key>id</key><string>` + id + `</string><key>status</key><string>` + status + `</string></dict></plist>`)
	}
	if id, err := notaryVerdict(plist("Accepted", fixtureNotaryID)); err != nil || id != fixtureNotaryID {
		t.Fatalf("%q %v", id, err)
	}
	for _, out := range [][]byte{plist("Invalid", fixtureNotaryID), plist("In Progress", fixtureNotaryID), plist("Accepted", ""), []byte("Accepted"), nil} {
		if id, err := notaryVerdict(out); err == nil {
			t.Errorf("%s accepted as %q", out, id)
		}
	}
}

func TestSignatureDescription(t *testing.T) {
	const good = "CodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1+7 location=embedded\nTimestamp=30 Dec 2026 at 05:00:00\nTeamIdentifier=ABCDE12345\n"
	if err := checkDescription(good, "ABCDE12345", true); err != nil {
		t.Fatal(err)
	}
	for _, change := range [][2]string{{"(runtime)", "(none)"}, {"Timestamp=30 Dec 2026 at 05:00:00", "Timestamp=none"}, {"Timestamp=", "Signed Time="}, {"ABCDE12345", "ABCDE123456"}, {"TeamIdentifier=ABCDE12345", "TeamIdentifier=not set"}} {
		if checkDescription(strings.Replace(good, change[0], change[1], 1), "ABCDE12345", true) == nil {
			t.Errorf("accepted with %s", change[1])
		}
	}
	if err := checkDescription(strings.Replace(good, "(runtime)", "(none)", 1), "ABCDE12345", false); err != nil {
		t.Errorf("a disk image needs no hardened runtime: %v", err)
	}
	if want := filepath.Join("/in", "job", profiles.MacAppArtifact); MacRequestPath("/in", "job") != want {
		t.Errorf("request path is not %s", want)
	}
}
