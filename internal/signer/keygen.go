package signer

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// pendingDirName is the signer-owned 0700 directory, below state_dir,
	// that holds one marker per team.
	pendingDirName = "pending-keys"
	// The 0700 work directories signer-keygen and signer-import-cert create
	// below state_dir are named with these prefixes and always removed.
	keygenTempPrefix = "keygen-"
	importTempPrefix = "import-"
	rsaKeyBits       = 2048
	maxSubjectField  = 64
	// MaxCertificateLen bounds a certificate file (ParseCertificate).
	MaxCertificateLen = 1 << 20
)

var (
	oidEmailAddress = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}
	// oidDeveloperID marks a Developer ID Application leaf certificate.
	oidDeveloperID = asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 1, 13}
)

// CertificateKind is what a team's key signs. A team may have one key of
// each kind, with separate markers and identities.
type CertificateKind string

const (
	// Distribution is the Apple Distribution identity for App Store ipas.
	Distribution CertificateKind = ""
	// DeveloperID is the Developer ID Application identity for macOS apps
	// distributed outside the App Store.
	DeveloperID CertificateKind = "developer_id"

	developerIDPrefix = "Developer ID Application:"
)

// PendingKey is the marker, kept in the signer state directory, of the key
// signer-keygen made for a team. It holds no secret: the fingerprint of the
// public key lets signer-import-cert accept only the certificate Apple
// issued for that key.
type PendingKey struct {
	TeamID string          `json:"team_id"`
	Kind   CertificateKind `json:"kind,omitempty"`
	// PublicKeySHA256 is the hex SHA-256 of the key's PKIX public key DER.
	PublicKeySHA256 string    `json:"public_key_sha256"`
	CreatedAt       time.Time `json:"created_at"`
	// IdentitySHA1 and ImportedAt are set once the certificate is imported.
	IdentitySHA1 string     `json:"identity_sha1,omitempty"`
	ImportedAt   *time.Time `json:"imported_at,omitempty"`
}

// KeygenOptions are signer-keygen's inputs. Apple ignores the subject of a
// CSR but requires one that parses.
type KeygenOptions struct {
	// Team is the 10-character Apple team ID the key is for.
	Team string
	Kind CertificateKind
	// CommonName defaults to "macserve signer <Team>".
	CommonName   string
	Email        string
	Organization string
	// Replace discards an existing pending key marker or identity of the
	// team (see GenerateKey).
	Replace bool
}

func (o KeygenOptions) subject() (pkix.Name, error) {
	name := pkix.Name{CommonName: o.CommonName}
	if name.CommonName == "" {
		name.CommonName = "macserve signer " + o.Team
	}
	for field, value := range map[string]string{"common name": name.CommonName, "email": o.Email, "organization": o.Organization} {
		if len(value) > maxSubjectField || strings.ContainsFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return name, fmt.Errorf("%s must be at most %d characters, without control characters", field, maxSubjectField)
		}
	}
	if o.Organization != "" {
		name.Organization = []string{o.Organization}
	}
	if o.Email != "" {
		if !strings.Contains(o.Email, "@") {
			return name, errors.New("email is not an address")
		}
		name.ExtraNames = []pkix.AttributeTypeAndValue{{Type: oidEmailAddress, Value: o.Email}}
	}
	return name, nil
}

func publicKeyFingerprint(public crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func pendingPath(c Config, team string, kind CertificateKind) string {
	name := team
	if kind != Distribution {
		name += "." + string(kind)
	}
	return filepath.Join(c.StateDir, pendingDirName, name+".json")
}

// preparePending creates the marker directory if absent, requires it to be
// private, takes its exclusive lock (so two runs cannot race on a team) and
// removes work directories an earlier killed run may have left behind. The
// returned function releases the lock.
func preparePending(c Config) (func(), error) {
	if err := privateDir(c.StateDir); err != nil {
		return nil, err
	}
	dir := filepath.Join(c.StateDir, pendingDirName)
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	if err := privateDir(dir); err != nil {
		return nil, err
	}
	lock, err := lockFile(filepath.Join(dir, ".lock"), "another signer-keygen or signer-import-cert is running")
	if err != nil {
		return nil, err
	}
	release := func() { lock.Close() }
	for _, prefix := range []string{keygenTempPrefix, importTempPrefix} {
		stale, _ := filepath.Glob(filepath.Join(c.StateDir, prefix+"*"))
		for _, path := range stale {
			if err := wipeAndRemove(path); err != nil {
				release()
				return nil, fmt.Errorf("remove stale work directory: %w", err)
			}
		}
	}
	return release, nil
}

// lockFile takes the exclusive lock on path, creating the file if absent, and
// fails with the message held while another process has it. Closing the file
// releases the lock.
func lockFile(path, held string) (*os.File, error) {
	lock, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|noFollow, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errors.New(held)
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return lock, nil
}

// readPending returns the team's marker of kind, or nil when there is none.
func readPending(c Config, team string, kind CertificateKind) (*PendingKey, error) {
	path := pendingPath(c, team, kind)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err := privateFile(path); err != nil {
		return nil, err
	}
	raw, err := readInput(path, 64<<10)
	if err != nil {
		return nil, err
	}
	var marker PendingKey
	if err := decodeStrict(raw, &marker); err != nil {
		return nil, fmt.Errorf("pending key marker %s: %w", path, err)
	}
	if marker.TeamID != team || marker.Kind != kind {
		return nil, fmt.Errorf("pending key marker %s is for team %s, kind %q", path, marker.TeamID, marker.Kind)
	}
	return &marker, nil
}

// writePending replaces the team's marker atomically, mode 0600.
func writePending(c Config, marker PendingKey) error {
	raw, err := json.Marshal(marker)
	if err != nil {
		return err
	}
	path := pendingPath(c, marker.TeamID, marker.Kind)
	temp := path + ".tmp"
	if err := os.Remove(temp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := createPrivate(temp, append(raw, '\n')); err != nil {
		os.Remove(temp)
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		os.Remove(temp)
		return err
	}
	return nil
}

// wipeAndRemove overwrites every regular file below path with zeros, then
// removes path. The overwrite is best effort (a copy-on-write filesystem
// may keep old blocks); the removal must succeed.
func wipeAndRemove(path string) error {
	filepath.WalkDir(path, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		file, err := os.OpenFile(name, os.O_WRONLY|noFollow, 0)
		if err != nil {
			return nil
		}
		file.Write(make([]byte, info.Size()))
		file.Sync()
		file.Close()
		return nil
	})
	return os.RemoveAll(path)
}

// GenerateKey creates a team's RSA-2048 signing key inside the signer
// keychain and returns the PEM PKCS#10 certificate request for the Apple
// Developer portal.
//
// The key is generated in this process, written once to a 0600 file in a
// fresh 0700 directory below state_dir, imported into the keychain as a
// non-extractable key that codesign may use, and the directory is then
// overwritten and removed, on success and on every error path. It is never
// an argument of any command and never leaves the signer-owned directory;
// only the CSR (public key and signature) is returned. A marker with the
// public key's fingerprint records the pending key for ImportCertificate.
//
// GenerateKey refuses when the team already has a marker or a valid
// identity of the same kind in the keychain; the other kind's are ignored.
// With opts.Replace it makes a new key and marker
// instead: the old marker is dropped, so only the new key's certificate
// can be imported, while an old identity stays in the keychain and keeps
// signing until the policy names the new one (delete it by hand with
// security delete-identity once unused). An old key never finished by a
// certificate stays in the keychain, non-extractable and unused.
func GenerateKey(ctx context.Context, c Config, tools KeyTools, opts KeygenOptions, now time.Time) (csrPEM []byte, err error) {
	if !teamPattern.MatchString(opts.Team) {
		return nil, errors.New("team must be a 10-character Apple team ID")
	}
	subject, err := opts.subject()
	if err != nil {
		return nil, err
	}
	release, err := preparePending(c)
	if err != nil {
		return nil, err
	}
	defer release()
	secret, err := ReadSecret(c.KeychainSecretFile)
	if err != nil {
		return nil, err
	}
	if err := privateFile(c.Keychain); err != nil {
		return nil, fmt.Errorf("signer keychain: %w (run signer-init first)", err)
	}
	if err := tools.UnlockKeychain(ctx, c.Keychain, secret); err != nil {
		return nil, fmt.Errorf("unlock signer keychain: %w", err)
	}
	if !opts.Replace {
		marker, err := readPending(c, opts.Team, opts.Kind)
		if err != nil {
			return nil, err
		}
		if marker != nil {
			return nil, fmt.Errorf("team %s already has a key made %s (identity %q); use --replace to make a new one", opts.Team, marker.CreatedAt.Format(time.RFC3339), marker.IdentitySHA1)
		}
		identities, err := tools.ListIdentities(ctx, c.Keychain)
		if err != nil {
			return nil, fmt.Errorf("list signer identities: %w", err)
		}
		for _, identity := range identities {
			if strings.Contains(identity.Name, "("+opts.Team+")") && strings.HasPrefix(identity.Name, developerIDPrefix) == (opts.Kind == DeveloperID) {
				return nil, fmt.Errorf("the signer keychain already has identity %s for team %s; use --replace to make a new key", identity.SHA1, opts.Team)
			}
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, rsaKeyBits)
	if err != nil {
		return nil, err
	}
	request, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, SignatureAlgorithm: x509.SHA256WithRSA}, key)
	if err != nil {
		return nil, err
	}
	fingerprint, err := publicKeyFingerprint(&key.PublicKey)
	if err != nil {
		return nil, err
	}
	temp, err := os.MkdirTemp(c.StateDir, keygenTempPrefix)
	if err != nil {
		return nil, err
	}
	defer func() {
		if cleanup := wipeAndRemove(temp); cleanup != nil {
			err = errors.Join(err, fmt.Errorf("private key work directory %s was not removed: %w", temp, cleanup))
			csrPEM = nil
		}
	}()
	keyFile := filepath.Join(temp, "key.pem")
	if err := createPrivate(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})); err != nil {
		return nil, err
	}
	if err := tools.ImportPrivateKey(ctx, c.Keychain, keyFile); err != nil {
		return nil, fmt.Errorf("import key into signer keychain: %w", err)
	}
	if err := tools.AllowCodesign(ctx, c.Keychain, secret); err != nil {
		return nil, fmt.Errorf("allow codesign to use the signer keychain keys: %w", err)
	}
	if err := writePending(c, PendingKey{TeamID: opts.Team, Kind: opts.Kind, PublicKeySHA256: fingerprint, CreatedAt: now.UTC().Truncate(time.Second)}); err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: request}), nil
}

// ImportResult is what signer-import-cert prints for the policy.
type ImportResult struct {
	TeamID       string `json:"team_id"`
	IdentitySHA1 string `json:"identity_sha1"`
}

// ParseCertificate decodes a certificate file, DER or PEM.
func ParseCertificate(raw []byte) (*x509.Certificate, error) {
	if len(raw) > MaxCertificateLen {
		return nil, errors.New("certificate file is too large")
	}
	der := raw
	if block, rest := pem.Decode(raw); block != nil {
		if block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			return nil, errors.New("PEM must hold exactly one CERTIFICATE")
		}
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	return cert, nil
}

// CheckCertificate requires cert to be the valid Apple Distribution
// certificate of team for the key that marker records. The chain to Apple's
// root is not verified here: the keychain does that when it lists the
// identity as valid.
func CheckCertificate(cert *x509.Certificate, marker PendingKey, team string, now time.Time) error {
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return errors.New("certificate does not carry an RSA key")
	}
	fingerprint, err := publicKeyFingerprint(public)
	if err != nil {
		return err
	}
	if fingerprint != marker.PublicKeySHA256 {
		return fmt.Errorf("certificate is not for the pending key of team %s (public key %s, pending %s)", team, fingerprint, marker.PublicKeySHA256)
	}
	if !slices.Contains(cert.Subject.OrganizationalUnit, team) {
		return fmt.Errorf("certificate team (subject OU) %q is not %s", cert.Subject.OrganizationalUnit, team)
	}
	cn := cert.Subject.CommonName
	if marker.Kind == DeveloperID {
		if !strings.HasPrefix(cn, developerIDPrefix) || !slices.ContainsFunc(cert.Extensions, func(e pkix.Extension) bool { return e.Id.Equal(oidDeveloperID) }) {
			return fmt.Errorf("certificate %q is not a Developer ID Application certificate", cn)
		}
	} else if !strings.HasPrefix(cn, "Apple Distribution:") && !strings.HasPrefix(cn, "iPhone Distribution:") {
		return fmt.Errorf("certificate %q is not an Apple Distribution certificate", cn)
	}
	if !slices.Contains(cert.Issuer.Organization, "Apple Inc.") {
		return fmt.Errorf("certificate issuer %q is not Apple", cert.Issuer.String())
	}
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return fmt.Errorf("certificate is not valid now (%s to %s)", cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// ImportCertificate imports the Apple-issued certificate of team into the
// signer keychain, after CheckCertificate against the team's pending key,
// and returns the identity SHA-1 for signer-policy.json. It is safe to
// repeat: an identity already in the keychain is not imported again.
func ImportCertificate(ctx context.Context, c Config, tools KeyTools, team string, kind CertificateKind, raw []byte, now time.Time) (result ImportResult, err error) {
	if !teamPattern.MatchString(team) {
		return result, errors.New("team must be a 10-character Apple team ID")
	}
	cert, err := ParseCertificate(raw)
	if err != nil {
		return result, err
	}
	release, err := preparePending(c)
	if err != nil {
		return result, err
	}
	defer release()
	marker, err := readPending(c, team, kind)
	if err != nil {
		return result, err
	}
	if marker == nil {
		return result, fmt.Errorf("team %s has no pending key; run signer-keygen first", team)
	}
	if err := CheckCertificate(cert, *marker, team, now); err != nil {
		return result, err
	}
	sum := sha1.Sum(cert.Raw)
	identity := strings.ToUpper(hex.EncodeToString(sum[:]))
	secret, err := ReadSecret(c.KeychainSecretFile)
	if err != nil {
		return result, err
	}
	if err := privateFile(c.Keychain); err != nil {
		return result, fmt.Errorf("signer keychain: %w", err)
	}
	if err := tools.UnlockKeychain(ctx, c.Keychain, secret); err != nil {
		return result, fmt.Errorf("unlock signer keychain: %w", err)
	}
	listed := func() (bool, error) {
		identities, err := tools.ListIdentities(ctx, c.Keychain)
		if err != nil {
			return false, fmt.Errorf("list signer identities: %w", err)
		}
		return slices.ContainsFunc(identities, func(i IdentityInfo) bool { return i.SHA1 == identity }), nil
	}
	found, err := listed()
	if err != nil {
		return result, err
	}
	if !found {
		temp, mkErr := os.MkdirTemp(c.StateDir, importTempPrefix)
		if mkErr != nil {
			return result, mkErr
		}
		defer func() { err = errors.Join(err, wipeAndRemove(temp)) }()
		certFile := filepath.Join(temp, "certificate.cer")
		if err := createPrivate(certFile, cert.Raw); err != nil {
			return result, err
		}
		// A repeat after an earlier import that did not list may be refused
		// as a duplicate; only the keychain listing decides.
		importErr := tools.ImportCertificate(ctx, c.Keychain, certFile)
		if found, err = listed(); err != nil {
			return result, err
		}
		if !found {
			intermediate := "Apple WWDR"
			if kind == DeveloperID {
				intermediate = "Developer ID Certification Authority"
			}
			return result, errors.Join(fmt.Errorf("the signer keychain does not list identity %s after the import: the certificate is not valid for code signing there (missing %s intermediate certificate, or not issued for the pending key)", identity, intermediate), importErr)
		}
	}
	imported := now.UTC().Truncate(time.Second)
	marker.IdentitySHA1, marker.ImportedAt = identity, &imported
	if err := writePending(c, *marker); err != nil {
		return result, err
	}
	return ImportResult{TeamID: team, IdentitySHA1: identity}, nil
}
