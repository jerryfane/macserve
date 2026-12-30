package signer

import (
	"strings"
	"testing"
)

// macPolicy adds a macOS app with its Developer ID identity to the
// fixture's iOS policy.
func macPolicy(w *world) Policy {
	p := w.policy
	p.DeveloperID = map[string]string{fixtureTeam: strings.Repeat("d", 40)}
	p.MacApps = map[string]MacAppPolicy{"com.example.desk": {Repository: "example-org/desk", TeamID: fixtureTeam}}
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
	w.tools.identities = append(w.tools.identities, strings.Repeat("D", 40))
	if err := w.engine.Ready(t.Context()); err != nil {
		t.Fatal(err)
	}
}
