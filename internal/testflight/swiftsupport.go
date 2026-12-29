package testflight

import (
	"archive/tar"
	"archive/zip"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	archiveArtifact     = "App.xcarchive.tar"
	archiveSwiftSupport = "App.xcarchive/SwiftSupport/iphoneos"
)

// swiftLibraries are the file names of the Swift runtime libraries the
// signed app embeds for older iOS versions, from the signer receipt.
func swiftLibraries(dylibs []string) map[string]bool {
	names := make(map[string]bool)
	for _, dylib := range dylibs {
		if name := path.Base(dylib); path.Base(path.Dir(dylib)) == "Frameworks" && strings.HasPrefix(name, "libswift") {
			names[name] = true
		}
	}
	return names
}

// withSwiftSupport returns the file to upload. App Store Connect refuses an
// ipa whose app embeds Swift runtime libraries unless Apple's own signed
// copies lie in SwiftSupport/iphoneos beside Payload (error 90426). The
// signer packs only Payload, so they are added here from the job's archive,
// where Xcode put them; the signer receipt binds that archive's digest. The
// ipa's own entries are copied unchanged, so the app's signature is not
// touched. An app without such libraries is uploaded as signed.
func withSwiftSupport(ctx context.Context, api *apiClient, jobID, dir string, signed *signedIPA, logf func(string, ...any)) (_ *signedIPA, returned error) {
	missing := swiftLibraries(signed.receipt.Dylibs)
	if len(missing) == 0 {
		return signed, nil
	}
	archive, _, err := fetchArtifact(ctx, api, jobID, dir, archiveArtifact, signed.receipt.Archive, logf)
	if err != nil {
		return nil, err
	}
	defer archive.Close()
	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	ipa, err := zip.NewReader(signed.file, signed.size)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(dir, "App-SwiftSupport.ipa"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	defer func() {
		if returned != nil {
			file.Close()
		}
	}()
	sha, sum := sha256.New(), md5.New()
	out := zip.NewWriter(io.MultiWriter(file, sha, sum))
	for _, entry := range ipa.File {
		if err := out.Copy(entry); err != nil {
			return nil, err
		}
	}
	add := func(name string, method uint16, mode fs.FileMode) (io.Writer, error) {
		header := &zip.FileHeader{Name: name, Method: method, Modified: ipa.File[0].Modified}
		header.SetMode(mode)
		return out.CreateHeader(header)
	}
	for _, name := range []string{"SwiftSupport/", "SwiftSupport/iphoneos/"} {
		if _, err := add(name, zip.Store, fs.ModeDir|0o755); err != nil {
			return nil, err
		}
	}
	for reader := tar.NewReader(archive); ; {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", archiveArtifact, err)
		}
		if header.Typeflag != tar.TypeReg || path.Dir(header.Name) != archiveSwiftSupport {
			continue
		}
		name := path.Base(header.Name)
		w, err := add("SwiftSupport/iphoneos/"+name, zip.Deflate, 0o755)
		if err != nil {
			return nil, err
		}
		if _, err := io.Copy(w, reader); err != nil {
			return nil, fmt.Errorf("%s: %w", archiveArtifact, err)
		}
		delete(missing, name)
	}
	for name := range missing {
		return nil, fmt.Errorf("the app embeds %s, but the job's archive has no %s/%s: App Store Connect would refuse the ipa", clean(name), archiveSwiftSupport, clean(name))
	}
	if err := errors.Join(out.Close(), file.Sync()); err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	content := *signed
	content.file, content.size = file, info.Size()
	content.sha256, content.md5 = hex.EncodeToString(sha.Sum(nil)), hex.EncodeToString(sum.Sum(nil))
	return &content, nil
}
