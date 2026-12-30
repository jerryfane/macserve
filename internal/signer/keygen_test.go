package signer

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeKeyTools stands in for security. It keeps the keys it was given and,
// like the keychain, lists a certificate as an identity only when it holds
// the certificate's private key.
type fakeKeyTools struct {
	t          *testing.T
	keys       []*rsa.PrivateKey
	identities []IdentityInfo
	// keyFiles are the paths ImportPrivateKey was given.
	keyFiles []string
	// secrets holds every secret passed to a method; none may reach a path.
	importKeyErr  error
	partitionErr  error
	certImportErr error
	// ignoreCert makes ImportCertificate succeed without listing anything.
	ignoreCert bool
	// imports counts ImportCertificate calls.
	imports int
}

func (f *fakeKeyTools) UnlockKeychain(context.Context, string, string) error { return nil }

func (f *fakeKeyTools) ListIdentities(context.Context, string) ([]IdentityInfo, error) {
	return f.identities, nil
}

func (f *fakeKeyTools) ImportPrivateKey(_ context.Context, _ string, keyFile string) error {
	f.t.Helper()
	f.keyFiles = append(f.keyFiles, keyFile)
	if f.importKeyErr != nil {
		return f.importKeyErr
	}
	info, err := os.Stat(keyFile)
	if err != nil {
		return err
	}
	dir, err := os.Stat(filepath.Dir(keyFile))
	if err != nil {
		return err
	}
	if info.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 {
		f.t.Fatalf("key file mode %v in directory mode %v", info.Mode().Perm(), dir.Mode().Perm())
	}
	raw, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "RSA PRIVATE KEY" {
		f.t.Fatalf("key file is not a PEM RSA key: %q", raw)
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	f.keys = append(f.keys, key)
	return nil
}

func (f *fakeKeyTools) AllowCodesign(context.Context, string, string) error { return f.partitionErr }

func (f *fakeKeyTools) ImportCertificate(_ context.Context, _, certFile string) error {
	f.imports++
	if f.certImportErr != nil {
		return f.certImportErr
	}
	if f.ignoreCert {
		return nil
	}
	raw, err := os.ReadFile(certFile)
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return err
	}
	for _, key := range f.keys {
		if key.PublicKey.Equal(cert.PublicKey) {
			sum := sha1.Sum(cert.Raw)
			f.identities = append(f.identities, IdentityInfo{SHA1: strings.ToUpper(hex.EncodeToString(sum[:])), Name: cert.Subject.CommonName})
			return nil
		}
	}
	return errors.New("no private key for the certificate")
}

// keyWorld is a signer state directory with an initialised keychain.
func keyWorld(t *testing.T) (Config, *fakeKeyTools) {
	t.Helper()
	w := newWorld(t)
	if _, err := Init(t.Context(), w.config, w.tools); err != nil {
		t.Fatal(err)
	}
	return w.config, &fakeKeyTools{t: t}
}

func requireNoKeyResidue(t *testing.T, c Config, tools *fakeKeyTools) {
	t.Helper()
	for _, path := range tools.keyFiles {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("private key file %s left behind: %v", path, err)
		}
		if _, err := os.Lstat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("private key directory %s left behind: %v", filepath.Dir(path), err)
		}
	}
	leftovers, _ := filepath.Glob(filepath.Join(c.StateDir, keygenTempPrefix+"*"))
	more, _ := filepath.Glob(filepath.Join(c.StateDir, importTempPrefix+"*"))
	if len(leftovers)+len(more) != 0 {
		t.Fatalf("work directories left: %v %v", leftovers, more)
	}
}

func parseCSR(t *testing.T, csrPEM []byte) *x509.CertificateRequest {
	t.Helper()
	block, rest := pem.Decode(csrPEM)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		t.Fatalf("output is not one PEM CSR: %q", csrPEM)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	return csr
}

func TestGenerateKeyKeepsKeyInKeychainOnly(t *testing.T) {
	c, tools := keyWorld(t)
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	out, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam, Email: "ops@example.com", Organization: "NOTED FZC"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "PRIVATE KEY") {
		t.Fatal("output carries a private key")
	}
	csr := parseCSR(t, out)
	if csr.Subject.CommonName != "macserve signer "+secondTeam || csr.Subject.Organization[0] != "NOTED FZC" {
		t.Fatalf("subject %v", csr.Subject)
	}
	public, ok := csr.PublicKey.(*rsa.PublicKey)
	if !ok || public.N.BitLen() != 2048 {
		t.Fatalf("csr key %T", csr.PublicKey)
	}
	if len(tools.keys) != 1 || !tools.keys[0].PublicKey.Equal(public) {
		t.Fatal("the keychain did not get the CSR's key")
	}
	requireNoKeyResidue(t, c, tools)
	marker, err := readPending(c, secondTeam, Distribution)
	if err != nil || marker == nil {
		t.Fatalf("marker %v %v", marker, err)
	}
	fingerprint, _ := publicKeyFingerprint(public)
	if marker.PublicKeySHA256 != fingerprint || !marker.CreatedAt.Equal(now) || marker.IdentitySHA1 != "" {
		t.Fatalf("marker %+v", marker)
	}
	info, err := os.Stat(pendingPath(c, secondTeam, Distribution))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("marker mode %v %v", info, err)
	}
	// Nothing below state_dir holds the private key's bytes.
	der := x509.MarshalPKCS1PrivateKey(tools.keys[0])
	filepath.WalkDir(c.StateDir, func(path string, entry os.DirEntry, err error) error {
		if err == nil && entry.Type().IsRegular() {
			data, _ := os.ReadFile(path)
			if strings.Contains(string(data), string(der[:64])) || strings.Contains(string(data), "RSA PRIVATE KEY") {
				t.Fatalf("%s holds private key material", path)
			}
		}
		return nil
	})
}

func TestGenerateKeyRefusesExistingUnlessReplaced(t *testing.T) {
	c, tools := keyWorld(t)
	first, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow); err == nil || !strings.Contains(err.Error(), "--replace") {
		t.Fatalf("rerun: %v", err)
	}
	if len(tools.keys) != 1 {
		t.Fatalf("refused rerun made %d keys", len(tools.keys))
	}
	// Another team is independent.
	if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: fixtureTeam}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	second, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam, Replace: true}, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) == string(second) {
		t.Fatal("replace reused the key")
	}
	marker, _ := readPending(c, secondTeam, Distribution)
	fingerprint, _ := publicKeyFingerprint(parseCSR(t, second).PublicKey)
	if marker.PublicKeySHA256 != fingerprint {
		t.Fatal("marker still names the replaced key")
	}
	requireNoKeyResidue(t, c, tools)
}

func TestGenerateKeyRefusesTeamWithIdentity(t *testing.T) {
	c, tools := keyWorld(t)
	tools.identities = []IdentityInfo{{SHA1: strings.Repeat("A", 40), Name: "Apple Distribution: NOTED FZC (" + secondTeam + ")"}}
	if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow); err == nil || !strings.Contains(err.Error(), "already has identity") {
		t.Fatalf("identity from a .p12: %v", err)
	}
	if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: fixtureTeam}, fixtureNow); err != nil {
		t.Fatalf("other team: %v", err)
	}
	if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam, Replace: true}, fixtureNow); err != nil {
		t.Fatal(err)
	}
}

// A failure at any step leaves no key file, no work directory and no
// marker, and returns no CSR.
func TestGenerateKeyFailureLeavesNothing(t *testing.T) {
	for name, setup := range map[string]func(*fakeKeyTools){
		"import fails":    func(f *fakeKeyTools) { f.importKeyErr = errors.New("security: refused") },
		"partition fails": func(f *fakeKeyTools) { f.partitionErr = errors.New("security: refused") },
	} {
		t.Run(name, func(t *testing.T) {
			c, tools := keyWorld(t)
			setup(tools)
			out, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow)
			if err == nil || out != nil {
				t.Fatalf("out %q err %v", out, err)
			}
			requireNoKeyResidue(t, c, tools)
			if marker, _ := readPending(c, secondTeam, Distribution); marker != nil {
				t.Fatal("marker written for a failed key")
			}
			// The team can still make a key afterwards without --replace.
			tools.importKeyErr, tools.partitionErr = nil, nil
			if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestGenerateKeyRemovesStaleWorkDirectoriesAndValidates(t *testing.T) {
	c, tools := keyWorld(t)
	stale := filepath.Join(c.StateDir, keygenTempPrefix+"killed")
	if err := os.Mkdir(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "key.pem"), []byte("old key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale directory kept: %v", err)
	}
	for name, opts := range map[string]KeygenOptions{
		"short team":  {Team: "abc"},
		"lower team":  {Team: "rkvp5cd83d"},
		"bad email":   {Team: secondTeam, Email: "nobody"},
		"control":     {Team: secondTeam, CommonName: "a\nb"},
		"long common": {Team: secondTeam, CommonName: strings.Repeat("x", 65)},
	} {
		if _, err := GenerateKey(t.Context(), c, tools, opts, fixtureNow); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

// issuer is a stand-in for Apple's WWDR intermediate.
type testCA struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newTestCA(t *testing.T, organization string) testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Apple Worldwide Developer Relations Certification Authority", Organization: []string{organization}},
		NotBefore: fixtureNow.Add(-5 * 365 * 24 * time.Hour), NotAfter: fixtureNow.Add(5 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCA{cert: cert, key: key}
}

type certSpec struct {
	public    *rsa.PublicKey
	team      string
	commonTag string
	notBefore time.Time
	notAfter  time.Time
}

func (ca testCA) issue(t *testing.T, spec certSpec) []byte {
	t.Helper()
	if spec.commonTag == "" {
		spec.commonTag = "Apple Distribution: NOTED FZC (" + spec.team + ")"
	}
	if spec.notBefore.IsZero() {
		spec.notBefore, spec.notAfter = fixtureNow.Add(-time.Hour), fixtureNow.Add(365*24*time.Hour)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: spec.commonTag, OrganizationalUnit: []string{spec.team}, Organization: []string{"NOTED FZC"}, Country: []string{"AE"}},
		NotBefore:    spec.notBefore, NotAfter: spec.notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, spec.public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// pendingWorld has a pending key for the second team and the public key of
// that key.
func pendingWorld(t *testing.T) (Config, *fakeKeyTools, *rsa.PublicKey) {
	t.Helper()
	c, tools := keyWorld(t)
	out, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	return c, tools, parseCSR(t, out).PublicKey.(*rsa.PublicKey)
}

func TestImportCertificateRules(t *testing.T) {
	apple := newTestCA(t, "Apple Inc.")
	other := newTestCA(t, "Mallory Ltd")
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		build func(public *rsa.PublicKey) []byte
		team  string
		want  string
	}{
		{"wrong key", func(*rsa.PublicKey) []byte {
			return apple.issue(t, certSpec{public: &stranger.PublicKey, team: secondTeam})
		}, secondTeam, "not for the pending key"},
		{"wrong team", func(p *rsa.PublicKey) []byte { return apple.issue(t, certSpec{public: p, team: "ABCDE12345"}) }, secondTeam, "is not " + secondTeam},
		{"development certificate", func(p *rsa.PublicKey) []byte {
			return apple.issue(t, certSpec{public: p, team: secondTeam, commonTag: "Apple Development: Jane Doe (ABCDE12345)"})
		}, secondTeam, "not an Apple Distribution"},
		{"not issued by Apple", func(p *rsa.PublicKey) []byte {
			return other.issue(t, certSpec{public: p, team: secondTeam})
		}, secondTeam, "is not Apple"},
		{"expired", func(p *rsa.PublicKey) []byte {
			return apple.issue(t, certSpec{public: p, team: secondTeam, notBefore: fixtureNow.Add(-2 * 365 * 24 * time.Hour), notAfter: fixtureNow.Add(-time.Hour)})
		}, secondTeam, "not valid now"},
		{"team without pending key", func(p *rsa.PublicKey) []byte { return apple.issue(t, certSpec{public: p, team: "ABCDE12345"}) }, "ABCDE12345", "no pending key"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, tools, public := pendingWorld(t)
			_, err := ImportCertificate(t.Context(), c, tools, tc.team, Distribution, tc.build(public), fixtureNow)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v; want %q", err, tc.want)
			}
			if tools.imports != 0 || len(tools.identities) != 0 {
				t.Fatal("a refused certificate reached the keychain")
			}
			if marker, _ := readPending(c, secondTeam, Distribution); marker == nil || marker.IdentitySHA1 != "" {
				t.Fatalf("marker changed: %+v", marker)
			}
		})
	}
	for name, raw := range map[string][]byte{"garbage": []byte("not a certificate"), "empty": nil} {
		c, tools, _ := pendingWorld(t)
		if _, err := ImportCertificate(t.Context(), c, tools, secondTeam, Distribution, raw, fixtureNow); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestImportCertificateImportsAndIsRepeatable(t *testing.T) {
	apple := newTestCA(t, "Apple Inc.")
	for name, encode := range map[string]func([]byte) []byte{"der": func(der []byte) []byte { return der }, "pem": pemCert} {
		t.Run(name, func(t *testing.T) {
			c, tools, public := pendingWorld(t)
			der := apple.issue(t, certSpec{public: public, team: secondTeam})
			want := certIdentity(der)
			result, err := ImportCertificate(t.Context(), c, tools, secondTeam, Distribution, encode(der), fixtureNow)
			if err != nil {
				t.Fatal(err)
			}
			if result.TeamID != secondTeam || result.IdentitySHA1 != want {
				t.Fatalf("result %+v; want identity %s", result, want)
			}
			if len(tools.identities) != 1 || tools.identities[0].SHA1 != want {
				t.Fatalf("keychain identities %v", tools.identities)
			}
			requireNoKeyResidue(t, c, tools)
			marker, _ := readPending(c, secondTeam, Distribution)
			if marker.IdentitySHA1 != want || marker.ImportedAt == nil {
				t.Fatalf("marker %+v", marker)
			}
			// A repeat prints the same identity and imports nothing.
			again, err := ImportCertificate(t.Context(), c, tools, secondTeam, Distribution, encode(der), fixtureNow)
			if err != nil || again != result || tools.imports != 1 {
				t.Fatalf("repeat %+v %v after %d imports", again, err, tools.imports)
			}
			// The team's key now has an identity: keygen refuses without --replace.
			if _, err := GenerateKey(t.Context(), c, tools, KeygenOptions{Team: secondTeam}, fixtureNow); err == nil {
				t.Fatal("keygen over an imported identity")
			}
		})
	}
}

func TestImportCertificateNeedsListedIdentity(t *testing.T) {
	apple := newTestCA(t, "Apple Inc.")
	c, tools, public := pendingWorld(t)
	tools.ignoreCert = true
	der := apple.issue(t, certSpec{public: public, team: secondTeam})
	if _, err := ImportCertificate(t.Context(), c, tools, secondTeam, Distribution, der, fixtureNow); err == nil || !strings.Contains(err.Error(), "does not list identity") {
		t.Fatalf("unlisted identity: %v", err)
	}
	if marker, _ := readPending(c, secondTeam, Distribution); marker.IdentitySHA1 != "" {
		t.Fatal("marker records an identity the keychain does not list")
	}
	// A repeat after the keychain now lists it succeeds even if security
	// refuses the duplicate import.
	tools.ignoreCert = false
	tools.certImportErr = errors.New("already exists in the keychain")
	tools.identities = []IdentityInfo{{SHA1: certIdentity(der), Name: "Apple Distribution: NOTED FZC (" + secondTeam + ")"}}
	result, err := ImportCertificate(t.Context(), c, tools, secondTeam, Distribution, der, fixtureNow)
	if err != nil || result.IdentitySHA1 != certIdentity(der) {
		t.Fatalf("repeat %+v %v", result, err)
	}
}

func TestParseNamedIdentities(t *testing.T) {
	out := []byte(`  1) 1B19192636BDFF18B441495C549D46DD3102084A "Apple Distribution: NOTED FZC (RKVP5CD83D)"
  2) 0000000000000000000000000000000000000001 "iPhone Distribution: Example (ABCDE12345)"
     2 valid identities found
`)
	got := parseNamedIdentities(out)
	if len(got) != 2 || got[0].SHA1 != "1B19192636BDFF18B441495C549D46DD3102084A" || got[0].Name != "Apple Distribution: NOTED FZC (RKVP5CD83D)" || got[1].Name != "iPhone Distribution: Example (ABCDE12345)" {
		t.Fatalf("identities %+v", got)
	}
}

// security gets the key only as a file, imports it non-extractable, and the
// keychain secret reaches it on standard input, never in argv.
func TestExecKeyToolsArgvCarriesNoSecret(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + log + "\ncat >> " + log + "\n"
	binary := filepath.Join(dir, "security")
	if err := os.WriteFile(binary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	tools := ExecTools{Home: dir, security: binary}
	secret := strings.Repeat("k", 64)
	keychain := filepath.Join(dir, "signing.keychain-db")
	if err := tools.ImportPrivateKey(t.Context(), keychain, filepath.Join(dir, "key.pem")); err != nil {
		t.Fatal(err)
	}
	if err := tools.AllowCodesign(t.Context(), keychain, secret); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "import "+filepath.Join(dir, "key.pem")) || !strings.Contains(lines[0], " -x ") || !strings.Contains(lines[0], "-T /usr/bin/codesign") {
		t.Fatalf("import invocation %q", lines)
	}
	if lines[1] != "-i" || !strings.Contains(lines[2], "set-key-partition-list") || !strings.Contains(lines[2], secret) {
		t.Fatalf("partition invocation %q: secret must be on stdin only", lines[1:])
	}
	if strings.Contains(lines[0], secret) || strings.Contains(lines[1], secret) {
		t.Fatal("secret in argv")
	}
}
