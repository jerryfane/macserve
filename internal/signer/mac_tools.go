package signer

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// NotaryKey is an App Store Connect API key used only by notarytool. Path
// names its private key file, readable by the signer account alone.
type NotaryKey struct {
	Path   string `json:"key_path"`
	KeyID  string `json:"key_id"`
	Issuer string `json:"issuer_id"`
}

// MacTools is every Apple tool a Developer ID signing runs besides Tools.
// Tests substitute fakes.
type MacTools interface {
	// SignDeveloperID signs path with a secure timestamp and no
	// entitlements; runtime also enables the hardened runtime, which
	// programs and apps need and disk images do not take.
	SignDeveloperID(ctx context.Context, path, identity, keychain string, runtime bool) error
	// VerifyDeveloperID requires path to be signed with a Developer ID
	// Application certificate of team and a secure timestamp. A non-empty
	// bundleID must be its identifier; runtime also requires the hardened
	// runtime and no entitlements, in both slices.
	VerifyDeveloperID(ctx context.Context, path, team, bundleID string, runtime bool) error
	// Notarize submits path to Apple, waits for the verdict and returns the
	// submission ID. Anything but Accepted is an error.
	Notarize(ctx context.Context, path string, key NotaryKey) (string, error)
	// Staple attaches Apple's ticket to path and validates it.
	Staple(ctx context.Context, path string) error
	// Assess requires Gatekeeper to accept path as notarized Developer ID.
	Assess(ctx context.Context, path string, diskImage bool) error
	// Zip packs the app directory into the new file target.
	Zip(ctx context.Context, app, target string) error
	// CreateImage makes a compressed disk image of the directory source.
	CreateImage(ctx context.Context, volume, source, target string) error
	// Mount attaches image read-only at the empty directory at and returns
	// the function that detaches it.
	Mount(ctx context.Context, image, at string) (detach func() error, err error)
}

const (
	dittoPath   = "/usr/bin/ditto"
	hdiutilPath = "/usr/bin/hdiutil"
	spctlPath   = "/usr/sbin/spctl"
	xcrunPath   = "/usr/bin/xcrun"
	// notaryWait bounds Apple's verdict on one submission. A signing makes
	// two, and an ipa signing waiting behind it must stay within Client's
	// timeout.
	notaryWait = 10 * time.Minute
)

var (
	notaryIDPattern = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)
	// notaryKeyIDPattern is an App Store Connect API key ID.
	notaryKeyIDPattern = regexp.MustCompile(`^[A-Z0-9]{10}$`)
	runtimePattern     = regexp.MustCompile(`(?m)^CodeDirectory .*flags=0x[0-9a-fA-F]+\(([^)]*,)?runtime(,[^)]*)?\)`)
	timestampPattern   = regexp.MustCompile(`(?m)^Timestamp=(.+)$`)
)

func (t ExecTools) SignDeveloperID(ctx context.Context, path, identity, keychain string, runtime bool) error {
	args := []string{"--force", "--sign", identity, "--keychain", keychain, "--timestamp"}
	if runtime {
		args = append(args, "--options", "runtime")
	}
	_, err := t.run(ctx, nil, codesignPath, append(args, "--", path)...)
	return err
}

// developerIDRequirement is the code requirement of a Developer ID
// Application signature of team, for bundleID when not empty.
func developerIDRequirement(team, bundleID string) string {
	requirement := `anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = "` + team + `"`
	if bundleID != "" {
		requirement += ` and identifier "` + bundleID + `"`
	}
	return requirement
}

func (t ExecTools) VerifyDeveloperID(ctx context.Context, path, team, bundleID string, runtime bool) error {
	verify := []string{"--verify", "--strict"}
	slices := [][]string{nil}
	if runtime {
		verify = append(verify, "--deep", "--all-architectures")
		slices = [][]string{{"--arch=arm64"}, {"--arch=x86_64"}}
	}
	// Without the leading "=" codesign takes the requirement for a file name.
	verify = append(verify, "-R", "="+developerIDRequirement(team, bundleID), "--", path)
	if _, err := t.run(ctx, nil, codesignPath, verify...); err != nil {
		return err
	}
	for _, slice := range slices {
		args := append([]string{"-d", "--verbose=4"}, slice...)
		// codesign describes a signature on standard error.
		_, description, err := t.runOutputs(ctx, nil, codesignPath, append(args, "--", path)...)
		if err != nil {
			return fmt.Errorf("codesign -d: %w", err)
		}
		if err := checkDescription(string(description), team, runtime); err != nil {
			return err
		}
		if !runtime {
			continue
		}
		args = append([]string{"-d", "--entitlements", "-", "--xml"}, slice...)
		entitlements, err := t.run(ctx, nil, codesignPath, append(args, "--", path)...)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(entitlements)) != "" {
			return errors.New("signature carries entitlements")
		}
	}
	return nil
}

// checkDescription checks codesign's description of one signature.
func checkDescription(description, team string, runtime bool) error {
	if !slices.Contains(strings.Split(description, "\n"), "TeamIdentifier="+team) {
		return errors.New("signature is not of team " + team)
	}
	if stamp := timestampPattern.FindStringSubmatch(description); stamp == nil || strings.EqualFold(strings.TrimSpace(stamp[1]), "none") {
		return errors.New("signature has no secure timestamp")
	}
	if runtime && !runtimePattern.MatchString(description) {
		return errors.New("signature lacks the hardened runtime")
	}
	return nil
}

func (t ExecTools) Notarize(ctx context.Context, path string, key NotaryKey) (string, error) {
	t.Timeout = notaryWait + time.Minute
	// notarytool takes one whole number with one unit, not Go's "10m0s".
	wait := fmt.Sprintf("%ds", int(notaryWait.Seconds()))
	out, err := t.run(ctx, nil, t.xcrunBinary(), "notarytool", "submit", path, "--key", key.Path, "--key-id", key.KeyID, "--issuer", key.Issuer, "--wait", "--timeout", wait, "--output-format", "plist")
	if err != nil {
		return "", err
	}
	return notaryVerdict(out)
}

// notaryVerdict returns the submission ID of an accepted submission from
// notarytool's property list.
func notaryVerdict(out []byte) (string, error) {
	decoded, err := decodePlist(out)
	if err != nil {
		return "", fmt.Errorf("notarytool: %w", err)
	}
	result, _ := decoded.(map[string]any)
	id, _ := result["id"].(string)
	status, _ := result["status"].(string)
	if !notaryIDPattern.MatchString(id) {
		return "", errors.New("notarytool gave no submission ID")
	}
	if status != "Accepted" {
		return "", fmt.Errorf("Apple did not accept submission %s: status %q", id, status)
	}
	return id, nil
}

func (t ExecTools) Staple(ctx context.Context, path string) error {
	for _, step := range []string{"staple", "validate"} {
		if _, err := t.run(ctx, nil, t.xcrunBinary(), "stapler", step, path); err != nil {
			return err
		}
	}
	return nil
}

func (t ExecTools) xcrunBinary() string {
	if t.xcrun != "" {
		return t.xcrun
	}
	return xcrunPath
}

func (t ExecTools) Assess(ctx context.Context, path string, diskImage bool) error {
	args := []string{"--assess", "--verbose=4", "--type", "execute", path}
	if diskImage {
		args = []string{"--assess", "--verbose=4", "--type", "open", "--context", "context:primary-signature", path}
	}
	stdout, stderr, err := t.runOutputs(ctx, nil, spctlPath, args...)
	if err != nil {
		return fmt.Errorf("Gatekeeper: %w: %s", err, strings.TrimSpace(string(stderr)))
	}
	if !slices.Contains(strings.Split(string(stdout)+"\n"+string(stderr), "\n"), "source=Notarized Developer ID") {
		return errors.New("Gatekeeper does not call it notarized Developer ID")
	}
	return nil
}

func (t ExecTools) Zip(ctx context.Context, app, target string) error {
	_, err := t.run(ctx, nil, dittoPath, "-c", "-k", "--sequesterRsrc", "--keepParent", app, target)
	return err
}

func (t ExecTools) CreateImage(ctx context.Context, volume, source, target string) error {
	if _, err := t.run(ctx, nil, hdiutilPath, "create", "-volname", volume, "-srcfolder", source, "-fs", "APFS", "-format", "UDZO", target); err != nil {
		return err
	}
	_, err := t.run(ctx, nil, hdiutilPath, "verify", target)
	return err
}

func (t ExecTools) Mount(ctx context.Context, image, at string) (func() error, error) {
	// A signing that is being stopped must still detach its image, and a
	// failed attach may have mounted it.
	detach := func() error {
		_, err := t.run(context.WithoutCancel(ctx), nil, hdiutilPath, "detach", at)
		return err
	}
	if _, err := t.run(ctx, nil, hdiutilPath, "attach", "-readonly", "-nobrowse", "-noautoopen", "-mountpoint", at, image); err != nil {
		_ = detach()
		return nil, err
	}
	return detach, nil
}
