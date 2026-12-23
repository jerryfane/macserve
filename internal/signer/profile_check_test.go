package signer

import (
	"strings"
	"testing"
	"time"
)

// CheckProfile must refuse, before an app is approved, the provisioning
// profiles the signer would refuse when it signs.
func TestPolicyCheckProfile(t *testing.T) {
	const bundle = "com.example.new"
	policy := func(required ...string) Policy {
		return Policy{Identities: map[string]string{fixtureTeam: fixtureIdentity()}, Apps: map[string]AppPolicy{bundle: {ProfilePath: "/p", TeamID: fixtureTeam, RequiredEntitlements: required}}}
	}
	expired, foreign, otherCert, otherTeam, large := defaultProfile(bundle), defaultProfile("com.example.other"), defaultProfile(bundle), defaultProfile(bundle), defaultProfile(bundle)
	large.extraEntitles = "<key>x</key><string>" + strings.Repeat("x", maxProfileBytes) + "</string>"
	expired.expires = fixtureNow.Add(-time.Hour)
	otherCert.certificate = []byte("other")
	otherTeam.team = "ZZZZZ12345"
	for name, tc := range map[string]struct {
		policy Policy
		bundle string
		raw    []byte
		ok     bool
	}{
		"valid":               {policy(), bundle, cmsWrap(defaultProfile(bundle).xml()), true},
		"granted entitlement": {policy("application-identifier"), bundle, cmsWrap(defaultProfile(bundle).xml()), true},
		"missing entitlement": {policy("com.apple.developer.not-granted"), bundle, cmsWrap(defaultProfile(bundle).xml()), false},
		"unknown app":         {policy(), "com.example.other", cmsWrap(foreign.xml()), false},
		"expired":             {policy(), bundle, cmsWrap(expired.xml()), false},
		"another app's":       {policy(), bundle, cmsWrap(foreign.xml()), false},
		"other certificate":   {policy(), bundle, cmsWrap(otherCert.xml()), false},
		"other team":          {policy(), bundle, cmsWrap(otherTeam.xml()), false},
		"not a profile":       {policy(), bundle, []byte("x"), false},
		"oversized":           {policy(), bundle, cmsWrap(large.xml()), false},
	} {
		if err := tc.policy.CheckProfile(tc.bundle, tc.raw, fixtureNow); (err == nil) != tc.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}
