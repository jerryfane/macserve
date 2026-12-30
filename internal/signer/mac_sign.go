package signer

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/receipt"
	"github.com/jerryfane/macserve/internal/worker"
)

// Artifact names of a signed macOS app's two forms.
const (
	MacZipArtifact   = "App-signed.zip"
	MacImageArtifact = "App.dmg"
)

// macAppNamePattern bounds an app's directory name, which also names its
// disk image volume.
var macAppNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}\.app$`)

// MacReceiptPayload is what a signer receipt attests for a macOS app: the
// job and its receipt, the exact unsigned ZIP, the identity, Apple's two
// notarization submissions and the resulting ZIP and disk image.
type MacReceiptPayload struct {
	Schema            int             `json:"schema"`
	JobID             string          `json:"job_id"`
	JobReceiptSHA256  string          `json:"job_receipt_sha256"`
	Repository        RepositoryRef   `json:"repository"`
	Commit            string          `json:"commit"`
	BuildName         string          `json:"build_name"`
	BuildNumber       string          `json:"build_number"`
	BundleID          string          `json:"bundle_id"`
	App               DigestRef       `json:"app"`
	IdentitySHA1      string          `json:"identity_sha1"`
	TeamID            string          `json:"team_id"`
	Zip               DigestRef       `json:"zip"`
	ZipNotarization   string          `json:"zip_notarization"`
	Image             DigestRef       `json:"image"`
	ImageNotarization string          `json:"image_notarization"`
	SignedAt          time.Time       `json:"signed_at"`
	Signer            SignerReference `json:"signer"`
}

// SignedMacApp is a completed macOS signing. Zip and Image are open at
// offset 0; Close removes the signing's private work directory.
type SignedMacApp struct {
	Receipt    []byte
	Payload    MacReceiptPayload
	Zip, Image *os.File
	work       string
}

// Close releases both files and the signing's work directory.
func (s *SignedMacApp) Close() error {
	return errors.Join(s.Zip.Close(), s.Image.Close(), os.RemoveAll(s.work))
}

// MacRequestPath is the inbox path a macOS request for jobID must name.
func MacRequestPath(inbox, jobID string) string {
	return filepath.Join(inbox, jobID, profiles.MacAppArtifact)
}

// SignMacApp verifies req, whose receipt must be a succeeded mac_app job's,
// and turns its unsigned app into a signed, notarized and stapled ZIP and
// disk image. The steps are fixed: nothing from the repository runs, and the
// app gets no entitlements. A *RefusalError reports inputs the signer will
// not sign; other errors are signer, tool or Apple failures.
func (e *Engine) SignMacApp(ctx context.Context, req Request) (*SignedMacApp, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, tools, mac := e.options.Config, e.options.Tools, e.options.Mac
	if mac == nil || len(e.options.Policy.MacApps) == 0 {
		return nil, refusal("the signing policy allows no macOS app")
	}
	if !jobIDPattern.MatchString(req.JobID) {
		return nil, refusal("job id")
	}
	if req.ArchivePath != MacRequestPath(c.Inbox, req.JobID) || req.ManifestPath != "" {
		return nil, refusal("the app must be %s, without a manifest", MacRequestPath(c.Inbox, req.JobID))
	}
	payload, err := receipt.Verify(req.Receipt, e.options.ReceiptKeys)
	if err != nil {
		return nil, refusal("job receipt signature does not verify with a pinned key")
	}
	if err := receipt.ValidateMacRelease(payload); err != nil {
		return nil, refusal("job receipt: %v", err)
	}
	if payload.JobID != req.JobID {
		return nil, refusal("job receipt is for job %s", payload.JobID)
	}
	work, err := e.workDir(req.JobID)
	if err != nil {
		return nil, err
	}
	signed := false
	defer func() {
		if !signed {
			os.RemoveAll(work)
		}
	}()

	// The app: a private copy with the receipt's SHA-256, unpacked and
	// checked from that copy only.
	treeDir := filepath.Join(work, "tree")
	bundle, size, err := unpackMacApp(ctx, req.ArchivePath, payload.AppSHA256, filepath.Join(work, "input.zip"), treeDir)
	if err != nil {
		return nil, err
	}
	app, ok := e.options.Policy.MacApps[bundle.bundleID]
	if !ok || app.Repository != payload.Repository.Name {
		return nil, refusal("the signing policy does not allow app %q from %s", bundle.bundleID, payload.Repository.Name)
	}
	if release := payload.Release; bundle.version != release.BuildName || bundle.build != release.BuildNumber {
		return nil, refusal("the app is version %q (%q), the release is %s (%s)", bundle.version, bundle.build, release.BuildName, release.BuildNumber)
	}
	identity := strings.ToUpper(e.options.Policy.DeveloperID[app.TeamID])
	key := e.options.Policy.NotaryKeys[app.TeamID]
	if err := tools.UnlockKeychain(ctx, c.Keychain, e.options.KeychainSecret); err != nil {
		return nil, fmt.Errorf("unlock signer keychain: %w", err)
	}
	identities, err := tools.Identities(ctx, c.Keychain)
	if err != nil {
		return nil, fmt.Errorf("list signer identities: %w", err)
	}
	if !slices.Contains(identities, identity) {
		return nil, refusal("signer keychain has no valid Developer ID identity %s for team %s", identity, app.TeamID)
	}

	// Sign the programs, then the app around them.
	appDir := filepath.Join(treeDir, bundle.app)
	for _, program := range bundle.executables {
		if err := mac.SignDeveloperID(ctx, filepath.Join(treeDir, program), identity, c.Keychain, true); err != nil {
			return nil, fmt.Errorf("sign %s: %w", program, err)
		}
	}
	if err := mac.SignDeveloperID(ctx, appDir, identity, c.Keychain, true); err != nil {
		return nil, fmt.Errorf("sign %s: %w", bundle.app, err)
	}
	if err := e.verifyMacApp(ctx, treeDir, bundle, app.TeamID); err != nil {
		return nil, err
	}

	// Notarize a throwaway ZIP: a ZIP cannot carry Apple's ticket, so the
	// ticket is stapled to the app and the released ZIP made after that.
	upload := filepath.Join(work, "notarize.zip")
	if err := mac.Zip(ctx, appDir, upload); err != nil {
		return nil, fmt.Errorf("zip for notarization: %w", err)
	}
	zipID, err := mac.Notarize(ctx, upload, key)
	if err != nil {
		return nil, fmt.Errorf("notarize the app: %w", err)
	}
	if err := errors.Join(os.Remove(upload), mac.Staple(ctx, appDir)); err != nil {
		return nil, fmt.Errorf("staple the app: %w", err)
	}
	zipPath, imagePath := filepath.Join(work, MacZipArtifact), filepath.Join(work, MacImageArtifact)
	if err := mac.Zip(ctx, appDir, zipPath); err != nil {
		return nil, fmt.Errorf("zip the app: %w", err)
	}
	// The disk image holds the app and a link to /Applications.
	source := filepath.Join(work, "image")
	if err := os.Mkdir(source, 0o755); err != nil {
		return nil, err
	}
	if err := errors.Join(os.Rename(appDir, filepath.Join(source, bundle.app)), os.Symlink("/Applications", filepath.Join(source, "Applications"))); err != nil {
		return nil, err
	}
	if err := mac.CreateImage(ctx, strings.TrimSuffix(bundle.app, ".app"), source, imagePath); err != nil {
		return nil, fmt.Errorf("create disk image: %w", err)
	}
	if err := mac.SignDeveloperID(ctx, imagePath, identity, c.Keychain, false); err != nil {
		return nil, fmt.Errorf("sign disk image: %w", err)
	}
	imageID, err := mac.Notarize(ctx, imagePath, key)
	if err != nil {
		return nil, fmt.Errorf("notarize disk image: %w", err)
	}
	if err := mac.Staple(ctx, imagePath); err != nil {
		return nil, fmt.Errorf("staple disk image: %w", err)
	}

	// Check what a user receives, not the directory it was made from.
	if err := e.verifyMacOutputs(ctx, work, zipPath, imagePath, bundle, app.TeamID); err != nil {
		return nil, err
	}
	result := MacReceiptPayload{
		Schema: ReceiptSchema, JobID: req.JobID, JobReceiptSHA256: sum(req.Receipt),
		Repository: RepositoryRef{ID: payload.Repository.ID, Name: payload.Repository.Name}, Commit: payload.Source.Commit,
		BuildName: payload.Release.BuildName, BuildNumber: payload.Release.BuildNumber, BundleID: bundle.bundleID,
		App:          DigestRef{Name: profiles.MacAppArtifact, SHA256: payload.AppSHA256, SizeBytes: size},
		IdentitySHA1: identity, TeamID: app.TeamID, ZipNotarization: zipID, ImageNotarization: imageID,
		SignedAt: e.options.Now().UTC().Truncate(time.Second), Signer: SignerReference{KeyID: c.KeyID},
	}
	zipFile, zipRef, err := openOutput(ctx, zipPath)
	if err != nil {
		return nil, err
	}
	imageFile, imageRef, err := openOutput(ctx, imagePath)
	if err != nil {
		zipFile.Close()
		return nil, err
	}
	result.Zip, result.Image = zipRef, imageRef
	envelope, err := sealReceipt(result, c.KeyID, e.options.PrivateKey)
	if err != nil {
		return nil, errors.Join(err, zipFile.Close(), imageFile.Close())
	}
	signed = true
	return &SignedMacApp{Receipt: envelope, Payload: result, Zip: zipFile, Image: imageFile, work: work}, nil
}

// unpackMacApp copies the app ZIP at source to the new file target,
// requires its SHA-256 to be want, unpacks the copy into the new directory
// treeDir, removes the copy, and returns the checked app and the ZIP's size.
func unpackMacApp(ctx context.Context, source, want, target, treeDir string) (macBundle, int64, error) {
	info, err := os.Lstat(source)
	if err != nil {
		return macBundle{}, 0, refusal("app zip: %v", err)
	}
	size := info.Size()
	if size <= 0 || size > maxMacAppExpandedBytes {
		return macBundle{}, 0, refusal("app zip has %d bytes", size)
	}
	file, err := copyArchive(ctx, source, target, worker.SealedArchive{SHA256: want, SizeBytes: size})
	if err != nil {
		return macBundle{}, 0, err
	}
	defer os.Remove(target)
	defer file.Close()
	bundle, err := unpackInto(ctx, file, size, treeDir)
	return bundle, size, err
}

// unpackInto unpacks the app ZIP file into the new directory dir and checks
// the app.
func unpackInto(ctx context.Context, file *os.File, size int64, dir string) (macBundle, error) {
	if err := os.Mkdir(dir, 0o700); err != nil {
		return macBundle{}, err
	}
	tree, err := os.OpenRoot(dir)
	if err != nil {
		return macBundle{}, err
	}
	defer tree.Close()
	app, err := extractMacApp(ctx, file, size, tree)
	if err != nil {
		return macBundle{}, err
	}
	return inspectMacApp(tree, app)
}

// verifyMacApp requires the app below dir and each of its programs to carry
// a Developer ID signature of team.
func (e *Engine) verifyMacApp(ctx context.Context, dir string, b macBundle, team string) error {
	for _, program := range b.executables {
		if err := e.options.Mac.VerifyDeveloperID(ctx, filepath.Join(dir, program), team, "", true); err != nil {
			return fmt.Errorf("verify %s: %w", program, err)
		}
	}
	if err := e.options.Mac.VerifyDeveloperID(ctx, filepath.Join(dir, b.app), team, b.bundleID, true); err != nil {
		return fmt.Errorf("verify %s: %w", b.app, err)
	}
	return nil
}

// verifyMacOutputs unpacks the released ZIP and mounts the released disk
// image and requires the same signed, notarized app in both.
func (e *Engine) verifyMacOutputs(ctx context.Context, work, zipPath, imagePath string, want macBundle, team string) (returned error) {
	mac := e.options.Mac
	file, err := os.OpenFile(zipPath, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	unpacked := filepath.Join(work, "verify")
	got, err := unpackInto(ctx, file, info.Size(), unpacked)
	if err != nil {
		return fmt.Errorf("released zip: %w", err)
	}
	if got.app != want.app || got.bundleID != want.bundleID || got.version != want.version || got.build != want.build || !slices.Equal(got.executables, want.executables) {
		return errors.New("released zip holds another app")
	}
	if err := mac.VerifyDeveloperID(ctx, imagePath, team, "", false); err != nil {
		return fmt.Errorf("verify disk image: %w", err)
	}
	if err := mac.Assess(ctx, imagePath, true); err != nil {
		return fmt.Errorf("disk image: %w", err)
	}
	mount := filepath.Join(work, "mount")
	if err := os.Mkdir(mount, 0o700); err != nil {
		return err
	}
	detach, err := mac.Mount(ctx, imagePath, mount)
	if err != nil {
		return fmt.Errorf("mount disk image: %w", err)
	}
	defer func() { returned = errors.Join(returned, detach()) }()
	entries, err := os.ReadDir(mount)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		// macOS adds .fseventsd to a volume it writes.
		if name := entry.Name(); name != want.app && name != "Applications" && name != ".fseventsd" {
			return fmt.Errorf("disk image holds %q", name)
		}
	}
	if link, err := os.Readlink(filepath.Join(mount, "Applications")); err != nil || link != "/Applications" {
		return errors.New("disk image does not link to /Applications")
	}
	for _, dir := range []string{unpacked, mount} {
		if err := e.verifyMacApp(ctx, dir, want, team); err != nil {
			return err
		}
		if err := mac.Assess(ctx, filepath.Join(dir, want.app), false); err != nil {
			return fmt.Errorf("released app: %w", err)
		}
	}
	return nil
}

// openOutput opens a finished output and returns it at offset 0 with its
// name, digest and size.
func openOutput(ctx context.Context, name string) (*os.File, DigestRef, error) {
	file, err := os.OpenFile(name, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, DigestRef{}, err
	}
	hash := sha256.New()
	size, err := io.Copy(hash, &contextReader{ctx, file})
	if err == nil && (size == 0 || size > MaxIPABytes) {
		err = fmt.Errorf("%s has %d bytes", filepath.Base(name), size)
	}
	if err == nil {
		_, err = file.Seek(0, io.SeekStart)
	}
	if err != nil {
		return nil, DigestRef{}, errors.Join(err, file.Close())
	}
	return file, DigestRef{Name: filepath.Base(name), SHA256: hex.EncodeToString(hash.Sum(nil)), SizeBytes: size}, nil
}

// VerifyMacReceipt authenticates a canonical macOS signer receipt with the
// pinned signer keys and returns its payload. Like VerifyReceipt it does not
// check the payload against any job.
func VerifyMacReceipt(raw []byte, keys map[string]ed25519.PublicKey) (MacReceiptPayload, error) {
	var p MacReceiptPayload
	keyID, err := openReceipt(raw, keys, &p)
	if err != nil {
		return MacReceiptPayload{}, err
	}
	valid := func(d DigestRef, name string) bool { return d.Name == name && sha64(d.SHA256) && d.SizeBytes > 0 }
	if p.Schema != ReceiptSchema || p.Signer.KeyID != keyID || !sha64(p.JobReceiptSHA256) || p.BundleID == "" || !valid(p.App, profiles.MacAppArtifact) || !valid(p.Zip, MacZipArtifact) || !valid(p.Image, MacImageArtifact) || !notaryIDPattern.MatchString(p.ZipNotarization) || !notaryIDPattern.MatchString(p.ImageNotarization) {
		return MacReceiptPayload{}, errInvalidReceipt
	}
	return p, nil
}
