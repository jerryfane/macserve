package signer

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"
)

// issueDeveloperID issues a certificate named like a Developer ID
// Application one, with Apple's marker extension only when marked.
func (ca testCA) issueDeveloperID(t *testing.T, public *rsa.PublicKey, team string, marked bool) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: developerIDPrefix + " NOTED FZC (" + team + ")", OrganizationalUnit: []string{team}},
		NotBefore:    fixtureNow.Add(-time.Hour), NotAfter: fixtureNow.Add(365 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if marked {
		template.ExtraExtensions = []pkix.Extension{{Id: oidDeveloperID, Critical: true, Value: []byte{5, 0}}}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// One team holds a key of each kind; neither blocks or replaces the other.
func TestDeveloperIDKeyIsSeparateFromDistribution(t *testing.T) {
	apple := newTestCA(t, "Apple Inc.")
	c, tools, distribution := pendingWorld(t)
	if _, err := ImportCertificate(t.Context(), c, tools, secondTeam, Distribution, apple.issue(t, certSpec{public: distribution, team: secondTeam}), fixtureNow); err != nil {
		t.Fatal(err)
	}
	before, err := readPending(c, secondTeam, Distribution)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam, Kind: DeveloperID}, fixtureNow)
	if err != nil {
		t.Fatalf("the distribution identity blocks a Developer ID key: %v", err)
	}
	public := parseCSR(t, csr).PublicKey.(*rsa.PublicKey)
	result, err := ImportCertificate(t.Context(), c, tools, secondTeam, DeveloperID, apple.issueDeveloperID(t, public, secondTeam, true), fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	after, err := readPending(c, secondTeam, Distribution)
	if err != nil || after.PublicKeySHA256 != before.PublicKeySHA256 || after.IdentitySHA1 != before.IdentitySHA1 || after.IdentitySHA1 == result.IdentitySHA1 {
		t.Fatalf("distribution marker %+v, before %+v, %v", after, before, err)
	}
	// Without markers only the keychain's identities can refuse a second key.
	for _, kind := range []CertificateKind{Distribution, DeveloperID} {
		if err := wipeAndRemove(pendingPath(c, secondTeam, kind)); err != nil {
			t.Fatal(err)
		}
		if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam, Kind: kind}, fixtureNow); err == nil || !strings.Contains(err.Error(), "already has identity") {
			t.Fatalf("second key of kind %q: %v", kind, err)
		}
	}
}

func TestDeveloperIDCertificateRules(t *testing.T) {
	apple := newTestCA(t, "Apple Inc.")
	c, tools, distribution := pendingWorld(t)
	csr, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam, Kind: DeveloperID}, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	public := parseCSR(t, csr).PublicKey.(*rsa.PublicKey)
	for name, tc := range map[string]struct {
		kind CertificateKind
		cert []byte
		want string
	}{
		"distribution certificate for the Developer ID key": {DeveloperID, apple.issue(t, certSpec{public: public, team: secondTeam}), "not a Developer ID Application"},
		"name without Apple's marker":                       {DeveloperID, apple.issueDeveloperID(t, public, secondTeam, false), "not a Developer ID Application"},
		"Developer ID certificate for the distribution key": {Distribution, apple.issueDeveloperID(t, distribution, secondTeam, true), "not an Apple Distribution"},
		"the other kind's key":                              {DeveloperID, apple.issueDeveloperID(t, distribution, secondTeam, true), "not for the pending key"},
	} {
		if _, err := ImportCertificate(t.Context(), c, tools, secondTeam, tc.kind, tc.cert, fixtureNow); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if tools.imports != 0 {
		t.Fatalf("%d refused certificates reached the keychain", tools.imports)
	}
}
