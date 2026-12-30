package signer

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// macPolicy adds a macOS app with its Developer ID identity to the
// fixture's iOS policy.
func macPolicy(w *world) Policy {
	p := w.policy
	p.DeveloperID = map[string]string{fixtureTeam: strings.Repeat("d", 40)}
	p.MacApps = map[string]MacAppPolicy{"com.example.desk": {Repository: "example-org/desk", TeamID: fixtureTeam}}
	p.NotaryKeys = map[string]NotaryKey{fixtureTeam: {Path: "/Library/macserve/var/signer/notary/key.p8", KeyID: "ABCDE12345", Issuer: "01234567-89ab-cdef-0123-456789abcdef"}}
	return p
}

func TestPolicyKeepsMacAppsApart(t *testing.T) {
	if err := macPolicy(newWorld(t)).Validate(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		mutate func(*Policy)
		want   string
	}{
		"distribution identity as Developer ID": {func(p *Policy) { p.DeveloperID[fixtureTeam] = fixtureIdentity() }, "listed twice"},
		"no Developer ID identity":              {func(p *Policy) { p.DeveloperID = nil }, "no Developer ID identity"},
		"relative notary key path": {func(p *Policy) {
			key := p.NotaryKeys[fixtureTeam]
			key.Path = "key.p8"
			p.NotaryKeys[fixtureTeam] = key
		}, "no valid notary key"},
		"no notary key": {func(p *Policy) { p.NotaryKeys = nil }, "no valid notary key"},
		"bundle of both kinds": {func(p *Policy) {
			p.MacApps[appID] = p.MacApps["com.example.desk"]
		}, "iOS and a macOS app"},
		"no repository": {func(p *Policy) { p.MacApps["com.example.desk"] = MacAppPolicy{TeamID: fixtureTeam} }, "mac app"},
		"uppercase repository": {func(p *Policy) {
			p.MacApps["com.example.desk"] = MacAppPolicy{Repository: "Example-Org/Desk", TeamID: fixtureTeam}
		}, "mac app"},
	} {
		p := macPolicy(newWorld(t))
		tc.mutate(&p)
		if err := p.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The signer does not start without the Developer ID identity its policy names.
func TestReadyRequiresDeveloperIDIdentity(t *testing.T) {
	w := newWorld(t)
	w.policy = macPolicy(w)
	w.newEngine()
	if err := w.engine.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "no valid Developer ID identity") {
		t.Fatalf("ready without the identity: %v", err)
	}
}

// The signer does not start unless the notary key is a file only it can read.
func TestReadyRequiresPrivateNotaryKey(t *testing.T) {
	w := newWorld(t)
	w.policy = macPolicy(w)
	path := filepath.Join(w.dir, "notary.p8")
	key := w.policy.NotaryKeys[fixtureTeam]
	key.Path = path
	w.policy.NotaryKeys[fixtureTeam] = key
	w.tools.identities = append(w.tools.identities, strings.Repeat("D", 40))
	w.newEngine()
	if err := w.engine.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "notary key of team") {
		t.Fatalf("ready without the key file: %v", err)
	}
	if err := os.WriteFile(path, []byte("key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.engine.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := w.engine.Ready(t.Context()); err == nil || !strings.Contains(err.Error(), "mode 0600") {
		t.Fatalf("ready with a readable key: %v", err)
	}
}
