package signer

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

// IdentityInfo is one valid code-signing identity of a keychain.
type IdentityInfo struct {
	// SHA1 is the certificate SHA-1 in upper-case hex.
	SHA1 string
	// Name is the certificate common name security prints,
	// "Apple Distribution: Example Ltd (ABCDE12345)".
	Name string
}

// KeyTools is what signer-keygen and signer-import-cert need from the
// system, behind an interface so the tests need no macOS. The private key
// is handed over only as a file in a signer-owned 0700 directory that the
// caller removes; nothing secret is an argument.
type KeyTools interface {
	// UnlockKeychain unlocks keychain with secret.
	UnlockKeychain(ctx context.Context, keychain, secret string) error
	// ListIdentities lists every valid code-signing identity in keychain.
	ListIdentities(ctx context.Context, keychain string) ([]IdentityInfo, error)
	// ImportPrivateKey imports the PEM RSA private key in keyFile into
	// keychain as a non-extractable key that codesign may use.
	ImportPrivateKey(ctx context.Context, keychain, keyFile string) error
	// AllowCodesign lets codesign use the keychain's keys without a
	// prompt (set-key-partition-list), authorised by the keychain secret.
	AllowCodesign(ctx context.Context, keychain, secret string) error
	// ImportCertificate imports the DER certificate in certFile into
	// keychain, which pairs it with its private key as an identity.
	ImportCertificate(ctx context.Context, keychain, certFile string) error
}

var namedIdentityLine = regexp.MustCompile(`^\s*\d+\)\s+([0-9A-F]{40})\s+"(.*)"\s*$`)

func (t ExecTools) ListIdentities(ctx context.Context, keychain string) ([]IdentityInfo, error) {
	out, err := t.run(ctx, nil, t.securityBinary(), "find-identity", "-v", "-p", "codesigning", keychain)
	if err != nil {
		return nil, err
	}
	return parseNamedIdentities(out), nil
}

// parseNamedIdentities reads security find-identity lines
// `  1) <SHA-1> "name"`.
func parseNamedIdentities(out []byte) []IdentityInfo {
	var identities []IdentityInfo
	for line := range strings.SplitSeq(string(out), "\n") {
		if match := namedIdentityLine.FindStringSubmatch(line); match != nil {
			identities = append(identities, IdentityInfo{SHA1: match[1], Name: match[2]})
		}
	}
	return identities
}

// ImportPrivateKey runs security import with -x, so the key can never be
// exported again, and -T codesign. The key file is the only place the key
// is read from; security prints no key material.
func (t ExecTools) ImportPrivateKey(ctx context.Context, keychain, keyFile string) error {
	if !toolPathPattern.MatchString(keychain) || !toolPathPattern.MatchString(keyFile) {
		return errors.New("keychain or key path has unsupported characters")
	}
	_, err := t.run(ctx, nil, t.securityBinary(), "import", keyFile, "-k", keychain, "-t", "priv", "-f", "openssl", "-x", "-T", codesignPath)
	return err
}

// AllowCodesign runs set-key-partition-list through security -i, so the
// keychain secret is on standard input and not in argv. It is the last
// command of its own invocation, whose exit status is the command's: with a
// wrong secret or a missing keychain security -i exits 1 (checked on macOS
// 27.0). It relies on that status alone, not on securityScript, because
// set-key-partition-list also prints when it succeeds. Any output is
// dropped, never returned: it may quote the command line.
func (t ExecTools) AllowCodesign(ctx context.Context, keychain, secret string) error {
	if err := checkKeychainArgs(keychain, secret); err != nil {
		return err
	}
	_, _, err := t.runOutputs(ctx, securityInput([]string{"set-key-partition-list -S apple-tool:,apple: -s -k " + secret + " " + keychain}), t.securityBinary(), "-i")
	if err != nil {
		return errors.New("security set-key-partition-list failed")
	}
	return nil
}

func (t ExecTools) ImportCertificate(ctx context.Context, keychain, certFile string) error {
	if !toolPathPattern.MatchString(keychain) || !toolPathPattern.MatchString(certFile) {
		return errors.New("keychain or certificate path has unsupported characters")
	}
	_, err := t.run(ctx, nil, t.securityBinary(), "import", certFile, "-k", keychain, "-t", "cert", "-f", "x509", "-T", codesignPath)
	return err
}

func (t ExecTools) securityBinary() string {
	if t.security != "" {
		return t.security
	}
	return securityPath
}
