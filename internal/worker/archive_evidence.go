package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"golang.org/x/sys/unix"
)

// ArchiveEvidenceTimeout bounds an ios_archive job's root-side archive
// evidence: building the signing manifest, sealing the archive and
// collecting both exports; and a build-for-testing job's root-side test
// products: sealing test-products.tar and collecting it. A multi-gigabyte
// tar does not fit the cleanup budget, so this is a separate window after
// the job's processes have stopped; the controller's finalizing window must
// include it.
const ArchiveEvidenceTimeout = 15 * time.Minute

// Plist decoding bounds for the default decoder.
const (
	plistTimeout       = 30 * time.Second
	maxPlistJSONBytes  = 4 << 20
	maxIntermediateRun = 1_000_000
)

// archiveIntermediates is where xcodebuild archive, run with
// -derivedDataPath ${DERIVED_DATA}, keeps each target's intermediates,
// including the requested entitlements <bundle>.xcent when Xcode processed
// them (a signing build; the worker's unsigned archive writes none, so its
// build settings name each target's entitlements file instead).
var archiveIntermediates = []string{"derived-data", "Build", "Intermediates.noindex", "ArchiveIntermediates"}

// plutilJSON is the default Options.PlistJSON: /usr/bin/plutil, run by the
// worker itself (never as the job user, never through the job runner) with
// the plist on stdin, a fixed environment, a short timeout and bounded
// output.
func plutilJSON(ctx context.Context, data []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, plistTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", "-")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.WaitDelay = 100 * time.Millisecond
	cmd.Stdin = bytes.NewReader(data)
	stdout, stderr := &boundedBuffer{max: maxPlistJSONBytes}, &boundedBuffer{max: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Run(); err != nil {
		failure := errors.Join(fmt.Errorf("plutil: %w: %s", err, strings.TrimSpace(stderr.String())), stdout.err, ctx.Err())
		// Only plutil's own exit, or its output passing the limit, is a
		// verdict on the bytes; a timeout, signal or failed launch is not.
		var exit *exec.ExitError
		if ctx.Err() == nil && (stdout.err != nil || errors.As(err, &exit) && exit.Exited()) {
			return nil, fmt.Errorf("%w: %w", ErrMalformedPlist, failure)
		}
		return nil, failure
	}
	return stdout.Bytes(), nil
}

// archiveEvidence builds an ios_archive job's signing manifest and sealed
// archive root-side, after the job UID has stopped, and writes both into the
// protected evidence root as profiles.ArchiveArtifact and
// profiles.SigningManifestArtifact. The workspace is hostile: its archive
// and derived data are opened descriptor-relative on the workspace device,
// and nothing the job could plant in the workspace is exported.
func (x *execution) archiveEvidence(ctx context.Context, settings *archiveBuildSettings) (returned error) {
	release := x.job.Profile.Release
	if release == nil {
		return errors.New("ios_archive job has no release")
	}
	workspace, err := x.engine.workspaces.OpenFile(x.job.ID, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer workspace.Close()
	maxBytes := x.engine.options.MaxArtifactBytes
	tree, m, err := archiveManifest(ctx, workspace, *release, x.engine.options.PlistJSON, archiveLimits{entries: maxArchiveEntries, bytes: maxBytes}, settings)
	if err != nil {
		return err
	}
	defer tree.root.Close()
	file, err := x.evidenceRoot.OpenFile(profiles.ArchiveArtifact, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, x.evidenceRoot.Remove(profiles.ArchiveArtifact))
		}
	}()
	m.Archive, m.Executables, err = sealArchive(ctx, tree, file, maxBytes)
	if err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	encoded, err := EncodeSigningManifest(m, *release)
	if err != nil {
		return err
	}
	manifest, err := x.evidenceRoot.OpenFile(profiles.SigningManifestArtifact, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = manifest.Write(encoded)
	if err == nil {
		err = manifest.Sync()
	}
	if err = errors.Join(err, manifest.Close()); err != nil {
		return errors.Join(err, x.evidenceRoot.Remove(profiles.SigningManifestArtifact))
	}
	x.archiveSealed = true
	return nil
}

// archiveManifest opens the workspace's profiles.ArchivePath on the
// workspace device, scans it within limits and returns the scanned tree
// (whose root the caller closes) with its signing manifest, entitlements
// and their provenance included; Archive and Executables are left to the
// sealer. A bundle's requested entitlements are its .xcent
// (archiveEntitlements), which only a bundle whose directory name no other
// signable bundle of the archive has can claim (an .xcent is named for its
// product only), or else what its producing target's build settings say
// (archiveBuildSettings.entitlements). A bundle they do not resolve is
// sealed unresolved, without entitlements, which a signer refuses to sign;
// only a real error (an unsafe or malformed entitlements file, an
// expansion past the budget) refuses the archive.
func archiveManifest(ctx context.Context, workspace *os.File, release model.ReleaseRequest, decode PlistDecoder, limits archiveLimits, settings *archiveBuildSettings) (*archiveTree, SigningManifest, error) {
	var top unix.Stat_t
	if err := fstatFD(int(workspace.Fd()), &top); err != nil {
		return nil, SigningManifest{}, err
	}
	device := uint64(top.Dev)
	root, err := openDirAt(workspace, profiles.ArchivePath, device)
	if err != nil {
		return nil, SigningManifest{}, fmt.Errorf("open %s: %w", profiles.ArchivePath, err)
	}
	tree, err := scanTree(ctx, root, device, limits, nil)
	var m SigningManifest
	if err == nil {
		m, err = buildSigningManifest(ctx, tree, release, decode)
	}
	if err == nil {
		counts := make(map[string]int, len(m.Bundles))
		for _, b := range m.Bundles {
			counts[path.Base(b.Path)]++
		}
		unique := make(map[string]bool, len(counts))
		for name, n := range counts {
			unique[name] = n == 1
		}
		var requested requestedEntitlements
		requested, err = archiveEntitlements(ctx, workspace, device, unique, decode)
		for i := 0; err == nil && i < len(m.Bundles); i++ {
			b := &m.Bundles[i]
			if request, ok := requested[path.Base(b.Path)]; ok {
				b.Entitlements, b.EntitlementsSHA256, b.EntitlementsSource = request.canonical, request.digest, EntitlementsFromXcent
				continue
			}
			var resolved entitlementsResolution
			if resolved, err = settings.entitlements(ctx, workspace, device, *b, decode); err != nil {
				break
			}
			b.EntitlementsSource, b.UnresolvedReason = resolved.source, resolved.reason
			if resolved.source != EntitlementsUnresolved {
				b.Entitlements, b.EntitlementsSHA256 = resolved.request.canonical, resolved.request.digest
			}
		}
	}
	if err != nil {
		root.Close()
		return nil, m, err
	}
	return tree, m, nil
}

// archiveEntitlements reads the entitlements each named bundle's build
// requested: every regular file <name>.xcent below derived data's
// ArchiveIntermediates with a Release-iphoneos path component, decoded with
// decode and canonicalized. A bundle without one requested none; differing
// files for one bundle name refuse the archive. Symlinks are never followed
// (Xcode links products into BuildProductsPath); an .xcent symlink, hard
// link or special file, and any mount point, refuse. So does an .xcent an
// inconsistent read had listed and the last one did not find, and, unless every
// bundle has its file, a directory lost before it was listed.
func archiveEntitlements(ctx context.Context, workspace *os.File, device uint64, names map[string]bool, decode PlistDecoder) (requestedEntitlements, error) {
	requested := func(rel string) bool {
		bundle, isXcent := strings.CutSuffix(path.Base(rel), ".xcent")
		return isXcent && names[bundle] && slices.Contains(strings.Split(path.Dir(rel), "/"), "Release-iphoneos")
	}
	var found requestedEntitlements
	// The .xcent files any read listed, true until the current one read them,
	// and the directories, true until a read listed their entries.
	missing := map[string]bool{}
	err := evidence.Reread(ctx, func() error {
		found = requestedEntitlements{}
		for rel := range missing {
			missing[rel] = missing[rel] || requested(rel)
		}
		dir := workspace
		for _, part := range archiveIntermediates {
			next, err := openDirAt(dir, part, device)
			if dir != workspace {
				dir.Close()
			}
			if errors.Is(err, unix.ENOENT) {
				return nil
			}
			if err != nil {
				return fmt.Errorf("open %s: %w", strconv.Quote(part), err)
			}
			dir = next
		}
		defer dir.Close()
		dirs, err := walkDescriptors(ctx, dir, device, maxIntermediateRun, func(dir string, entries []os.DirEntry) {
			missing[dir] = false
			for _, entry := range entries {
				if rel := path.Join(dir, entry.Name()); entry.IsDir() || requested(rel) {
					missing[rel] = true
				}
			}
		}, func(parent *os.File, name, rel string, stat *unix.Stat_t) (bool, error) {
			mode := stat.Mode & unix.S_IFMT
			if !requested(rel) {
				return mode == unix.S_IFDIR, nil
			}
			bundle := strings.TrimSuffix(name, ".xcent")
			if mode != unix.S_IFREG || uint64(stat.Nlink) != 1 {
				return false, archiveRefusal("entitlements %s are not a singly linked regular file (mode %o)", strconv.Quote(rel), mode)
			}
			if stat.Size > maxInfoPlistBytes {
				return false, archiveRefusal("entitlements %s exceed %d bytes", strconv.Quote(rel), maxInfoPlistBytes)
			}
			fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
			if err != nil {
				return false, fmt.Errorf("open entitlements %s: %w", strconv.Quote(rel), err)
			}
			file := os.NewFile(uintptr(fd), name)
			defer file.Close()
			decoded, err := readCheckoutPlist(ctx, file, rel, device, uint64(stat.Ino), "entitlements", decode)
			var unproven *unprovenFile
			if errors.As(err, &unproven) {
				// Xcode wrote this file: it must be readable.
				return false, archiveRefusal("%w", err)
			}
			if err != nil {
				return false, err
			}
			canonical, digest, err := canonicalEntitlements(decoded)
			if err != nil {
				return false, fmt.Errorf("entitlements %s: %w", strconv.Quote(rel), err)
			}
			if previous, ok := found[bundle]; ok && previous.digest != digest {
				return false, archiveRefusal("conflicting entitlements for %s", strconv.Quote(bundle))
			}
			found[bundle] = entitlementsRequest{canonical, digest}
			missing[rel] = false
			return false, nil
		})
		if err != nil {
			return err
		}
		return recheckDirs(ctx, dir, device, dirs)
	})
	if err != nil {
		return nil, err
	}
	complete := true
	for bundle, unique := range names {
		_, ok := found[bundle]
		complete = complete && (ok || !unique)
	}
	for rel, lost := range missing {
		if lost && (requested(rel) || !complete) {
			return nil, archiveRefusal("%s vanished, which held or may have held requested entitlements", strconv.Quote(rel))
		}
	}
	return found, nil
}

// readCheckoutPlist reads and decodes an opened kind plist (entitlements,
// Info.plist) at rel: still a singly linked regular file on the workspace device (and, when
// ino is non-zero, the inode the caller listed) of at most maxInfoPlistBytes.
// Diagnostics name the file by kind. A file that is special, oversized or
// malformed (ErrMalformedPlist) is unprovenFile: it proves nothing, and the
// caller decides what that means; a hard link, another device or a changed
// inode is a refusal, and a decoder that failed itself is an error.
func readCheckoutPlist(ctx context.Context, file *os.File, rel string, device, ino uint64, kind string, decode PlistDecoder) ([]byte, error) {
	var opened unix.Stat_t
	if err := fstatFD(int(file.Fd()), &opened); err != nil {
		return nil, fmt.Errorf("stat %s %s: %w", kind, strconv.Quote(rel), err)
	}
	if ino == 0 && opened.Nlink == 0 {
		return nil, unprovenf("%s %s were deleted while opening", kind, strconv.Quote(rel))
	}
	mode := opened.Mode & unix.S_IFMT
	if mode != unix.S_IFREG || ino != 0 && uint64(opened.Ino) != ino || uint64(opened.Dev) != device || uint64(opened.Nlink) != 1 {
		switch {
		case ino != 0:
			return nil, archiveChanged(rel)
		case mode == unix.S_IFREG:
			return nil, &linkedOrMountedFile{archiveRefusal("%s %s are not a singly linked regular file", kind, strconv.Quote(rel))}
		}
		return nil, unprovenf("%s %s are not a singly linked regular file (mode %o)", kind, strconv.Quote(rel), mode)
	}
	if opened.Size > maxInfoPlistBytes {
		return nil, unprovenf("%s %s exceed %d bytes", kind, strconv.Quote(rel), maxInfoPlistBytes)
	}
	node := archiveNode{rel: rel, size: opened.Size, dev: uint64(opened.Dev), ino: uint64(opened.Ino), ctim: opened.Ctim}
	raw, err := node.read(ctx, file)
	if err != nil {
		return nil, err
	}
	decoded, err := decode(ctx, raw)
	if err != nil {
		if errors.Is(err, ErrMalformedPlist) {
			return nil, unprovenf("%s %s: decode: %w", kind, strconv.Quote(rel), err)
		}
		return nil, fmt.Errorf("decode %s: %w", strconv.Quote(rel), err)
	}
	return decoded, nil
}
