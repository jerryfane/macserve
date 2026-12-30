package signer

import (
	"archive/zip"
	"context"
	"debug/macho"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Bounds of a macOS app ZIP's content.
const (
	maxMacAppEntries       = 20000
	maxMacAppExpandedBytes = 4 << 30
	maxInfoPlistBytes      = 1 << 20
)

// resourceDirs are the extensions of directories that hold resources, not
// code. Any other directory with an extension may be a code bundle, which
// would need a signature of its own.
var resourceDirs = []string{".lproj", ".nib", ".storyboardc"}

// macBundle is one unpacked macOS app: its directory name, its bundle
// identifier and version, and its Mach-O files in signing order, the main
// executable excluded because signing the bundle signs it.
type macBundle struct {
	app         string
	bundleID    string
	version     string
	build       string
	executable  string
	executables []string
}

// extractMacApp unpacks a macOS app ZIP into the empty directory dest:
// exactly one top-level <name>.app tree of directories and regular files
// with clean, unique, case-distinct names. The AppleDouble copies ditto adds
// below __MACOSX hold only extended attributes, which a signed app must not
// carry, so they are left out. It returns the app's directory name.
func extractMacApp(ctx context.Context, file *os.File, size int64, dest *os.Root) (string, error) {
	reader, err := zip.NewReader(file, size)
	if err != nil {
		return "", refusal("app zip: %v", err)
	}
	if len(reader.File) > maxMacAppEntries {
		return "", refusal("app zip has more than %d entries", maxMacAppEntries)
	}
	app := ""
	folded := map[string]bool{}
	var expanded uint64
	buffer := make([]byte, 1<<20)
	for _, f := range reader.File {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		mode := f.Mode()
		name := strings.TrimSuffix(f.Name, "/")
		if mode.IsDir() != strings.HasSuffix(f.Name, "/") || !safeArchiveName(name) {
			return "", refusal("app zip entry %s", strconv.Quote(f.Name))
		}
		top, _, _ := strings.Cut(name, "/")
		if top == "__MACOSX" {
			continue
		}
		if app == "" {
			app = top
		}
		if top != app || path.Ext(app) != ".app" {
			return "", refusal("app zip entry %s is outside its one app", strconv.Quote(name))
		}
		key := strings.ToLower(name)
		if folded[key] {
			return "", refusal("app zip entry %s is duplicated or collides by case", strconv.Quote(name))
		}
		folded[key] = true
		if mode.IsDir() {
			if err := dest.MkdirAll(name, 0o755); err != nil {
				return "", refusal("app zip directory %s: %v", strconv.Quote(name), err)
			}
			continue
		}
		if !mode.IsRegular() || mode&(fs.ModeSetuid|fs.ModeSetgid|fs.ModeSticky) != 0 {
			return "", refusal("app zip entry %s is not a plain regular file", strconv.Quote(name))
		}
		if f.UncompressedSize64 > maxMacAppExpandedBytes || expanded+f.UncompressedSize64 > maxMacAppExpandedBytes {
			return "", refusal("app zip expands beyond %d bytes", int64(maxMacAppExpandedBytes))
		}
		expanded += f.UncompressedSize64
		perm := fs.FileMode(0o644)
		if mode.Perm()&0o111 != 0 {
			perm = 0o755
		}
		if err := dest.MkdirAll(path.Dir(name), 0o755); err != nil {
			return "", refusal("app zip entry %s: %v", strconv.Quote(name), err)
		}
		if err := extractZipFile(f, dest, name, perm, buffer); err != nil {
			return "", err
		}
	}
	if app == "" {
		return "", refusal("app zip has no app")
	}
	return app, nil
}

// inspectMacApp checks the unpacked app: everything is below Contents, no
// nested code bundle, every Mach-O file is an executable holding arm64 and
// x86_64, and Info.plist names an executable that exists.
func inspectMacApp(tree *os.Root, app string) (macBundle, error) {
	b := macBundle{app: app}
	if !macAppNamePattern.MatchString(app) {
		return b, refusal("app name %s", strconv.Quote(app))
	}
	contents := path.Join(app, "Contents")
	err := fs.WalkDir(tree.FS(), app, func(current string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if current == app || current == contents && d.IsDir() {
			return nil
		}
		if !strings.HasPrefix(current, contents+"/") {
			return refusal("app has %s outside Contents", strconv.Quote(current))
		}
		if d.IsDir() {
			if ext := path.Ext(current); ext != "" && !slices.Contains(resourceDirs, ext) {
				return refusal("app has a nested bundle %s", strconv.Quote(current))
			}
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		code, err := universalCode(tree, current)
		if err != nil {
			return err
		}
		if !code {
			return nil
		}
		if info.Mode().Perm()&0o111 == 0 {
			return refusal("app program %s is not executable", strconv.Quote(current))
		}
		b.executables = append(b.executables, current)
		return nil
	})
	if err != nil {
		return b, err
	}
	raw, err := readRootFile(tree, path.Join(contents, "Info.plist"), maxInfoPlistBytes)
	if err != nil {
		return b, refusal("app Info.plist: %v", err)
	}
	decoded, err := decodePlist(raw)
	if err != nil {
		return b, refusal("app Info.plist: %v", err)
	}
	plist, ok := decoded.(map[string]any)
	if !ok {
		return b, refusal("app Info.plist is not a dictionary")
	}
	name, _ := plist["CFBundleExecutable"].(string)
	b.bundleID, _ = plist["CFBundleIdentifier"].(string)
	b.version, _ = plist["CFBundleShortVersionString"].(string)
	b.build, _ = plist["CFBundleVersion"].(string)
	b.executable = path.Join(contents, "MacOS", name)
	at := slices.Index(b.executables, b.executable)
	if name == "" || strings.Contains(name, "/") || at < 0 {
		return b, refusal("app Info.plist names executable %s, which is not a program in Contents/MacOS", strconv.Quote(name))
	}
	b.executables = slices.Delete(b.executables, at, at+1)
	return b, nil
}

// universalCode reports whether name is a Mach-O file, and refuses one that
// is not a universal arm64 and x86_64 executable.
func universalCode(tree *os.Root, name string) (bool, error) {
	file, err := tree.OpenFile(name, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return false, err
	}
	defer file.Close()
	var magic [4]byte
	if _, err := io.ReadFull(file, magic[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, nil
		}
		return false, err
	}
	const fat64 = macho.MagicFat + 1
	big, little := binary.BigEndian.Uint32(magic[:]), binary.LittleEndian.Uint32(magic[:])
	if big != macho.MagicFat {
		for _, thin := range []uint32{macho.Magic32, macho.Magic64, fat64, macho.MagicFat} {
			if big == thin || little == thin {
				return false, refusal("app program %s is not a universal file", strconv.Quote(name))
			}
		}
		return false, nil
	}
	fat, err := macho.NewFatFile(file)
	if err != nil {
		return false, refusal("app program %s: %v", strconv.Quote(name), err)
	}
	var cpus []macho.Cpu
	for _, arch := range fat.Arches {
		if arch.Type != macho.TypeExec {
			return false, refusal("app program %s is not an executable", strconv.Quote(name))
		}
		cpus = append(cpus, arch.FatArchHeader.Cpu)
	}
	slices.Sort(cpus)
	if !slices.Equal(cpus, []macho.Cpu{macho.CpuAmd64, macho.CpuArm64}) {
		return false, refusal("app program %s must hold exactly arm64 and x86_64", strconv.Quote(name))
	}
	return true, nil
}
