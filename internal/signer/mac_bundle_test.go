package signer

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type zipEntry struct {
	name string
	mode fs.FileMode
	body string
}

// universalFile is a universal Mach-O file with one empty slice per CPU.
func universalFile(kind macho.Type, cpus ...macho.Cpu) string {
	out := binary.BigEndian.AppendUint32(nil, macho.MagicFat)
	out = binary.BigEndian.AppendUint32(out, uint32(len(cpus)))
	const slice = 32
	start := 8 + 20*len(cpus)
	for i, cpu := range cpus {
		for _, v := range []uint32{uint32(cpu), 0, uint32(start + i*slice), slice, 0} {
			out = binary.BigEndian.AppendUint32(out, v)
		}
	}
	for _, cpu := range cpus {
		for _, v := range []uint32{macho.Magic64, uint32(cpu), 0, uint32(kind), 0, 0, 0, 0} {
			out = binary.LittleEndian.AppendUint32(out, v)
		}
	}
	return string(out)
}

const deskPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Desk</string>
<key>CFBundleIdentifier</key><string>com.example.desk</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundleVersion</key><string>45</string>
</dict></plist>`

// macAppEntries is a valid app ZIP as ditto writes it.
func macAppEntries() []zipEntry {
	program := universalFile(macho.TypeExec, macho.CpuAmd64, macho.CpuArm64)
	return []zipEntry{
		{"Desk.app/", fs.ModeDir | 0o755, ""},
		{"Desk.app/Contents/", fs.ModeDir | 0o755, ""},
		{"Desk.app/Contents/Info.plist", 0o644, deskPlist},
		{"__MACOSX/Desk.app/Contents/._Info.plist", 0o644, "attributes"},
		{"Desk.app/Contents/MacOS/Desk", 0o755, program},
		{"Desk.app/Contents/Resources/empty.txt", 0o600, ""},
		{"Desk.app/Contents/Resources/bin/helper", 0o755, program},
	}
}

func zipOf(t *testing.T, entries []zipEntry) []byte {
	t.Helper()
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, e := range entries {
		header := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode.IsDir() {
			header.Method = zip.Store
		}
		header.SetMode(e.mode)
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(e.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// openMacApp unpacks and checks entries as an app ZIP and returns the
// bundle and the directory it was unpacked into.
func openMacApp(t *testing.T, entries []zipEntry) (macBundle, string, error) {
	t.Helper()
	dir := t.TempDir()
	raw := zipOf(t, entries)
	name, tree := filepath.Join(dir, "App.zip"), filepath.Join(dir, "tree")
	if err := os.WriteFile(name, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	b, err := unpackInto(t.Context(), file, int64(len(raw)), tree)
	return b, tree, err
}

func TestMacAppBundle(t *testing.T) {
	b, tree, err := openMacApp(t, macAppEntries())
	if err != nil {
		t.Fatal(err)
	}
	if b.app != "Desk.app" || b.bundleID != "com.example.desk" || b.version != "1.2.3" || b.build != "45" || b.executable != "Desk.app/Contents/MacOS/Desk" || !slices.Equal(b.executables, []string{"Desk.app/Contents/Resources/bin/helper"}) {
		t.Fatalf("bundle %+v", b)
	}
	if _, err := os.Stat(filepath.Join(tree, "__MACOSX")); err == nil {
		t.Fatal("AppleDouble files were unpacked")
	}
}

// Localization and compiled interface folders hold resources, not code.
func TestMacAppBundleTakesResourceFolders(t *testing.T) {
	entries := append(macAppEntries(),
		zipEntry{"Desk.app/Contents/Resources/en.lproj/InfoPlist.strings", 0o644, "x"},
		zipEntry{"Desk.app/Contents/Resources/Base.lproj/Main.storyboardc/Info.plist", 0o644, "x"},
		zipEntry{"Desk.app/Contents/Resources/Base.lproj/Menu.nib/keyedobjects.nib", 0o644, "x"})
	if _, _, err := openMacApp(t, entries); err != nil {
		t.Fatal(err)
	}
}

func TestMacAppBundleRefusals(t *testing.T) {
	program := universalFile(macho.TypeExec, macho.CpuAmd64, macho.CpuArm64)
	replace := func(name, body string) func([]zipEntry) []zipEntry {
		return func(entries []zipEntry) []zipEntry {
			for i := range entries {
				if entries[i].name == name {
					entries[i].body = body
				}
			}
			return entries
		}
	}
	add := func(added ...zipEntry) func([]zipEntry) []zipEntry {
		return func(entries []zipEntry) []zipEntry { return append(entries, added...) }
	}
	const helper = "Desk.app/Contents/Resources/bin/helper"
	for name, tc := range map[string]struct {
		change func([]zipEntry) []zipEntry
		want   string
	}{
		"link":              {add(zipEntry{"Desk.app/Contents/link", fs.ModeSymlink | 0o777, "/etc/passwd"}), "not a plain regular file"},
		"setuid":            {add(zipEntry{"Desk.app/Contents/root", fs.ModeSetuid | 0o755, "x"}), "not a plain regular file"},
		"parent path":       {add(zipEntry{"Desk.app/../../out", 0o644, "x"}), "app zip entry"},
		"second app":        {add(zipEntry{"Other.app/Contents/x", 0o644, "x"}), "outside its one app"},
		"case collision":    {add(zipEntry{"Desk.app/contents/info.plist", 0o644, "x"}), "collides by case"},
		"beside Contents":   {add(zipEntry{"Desk.app/extra", 0o644, "x"}), "outside Contents"},
		"nested bundle":     {add(zipEntry{"Desk.app/Contents/Frameworks/X.framework/X", 0o644, "x"}), "nested bundle"},
		"resource bundle":   {add(zipEntry{"Desk.app/Contents/Resources/Desk_Desk.bundle/x", 0o644, "x"}), "nested bundle"},
		"library":           {add(zipEntry{"Desk.app/Contents/Resources/lib", 0o755, universalFile(macho.TypeDylib, macho.CpuAmd64, macho.CpuArm64)}), "not an executable"},
		"hidden program":    {add(zipEntry{"Desk.app/Contents/Resources/tool", 0o644, program}), "is not executable"},
		"one slice":         {replace(helper, universalFile(macho.TypeExec, macho.CpuArm64)), "exactly arm64 and x86_64"},
		"extra slice":       {replace(helper, universalFile(macho.TypeExec, macho.CpuAmd64, macho.CpuArm64, macho.CpuPpc)), "exactly arm64 and x86_64"},
		"thin program":      {replace(helper, program[len(program)-32:]), "not a universal file"},
		"no main program":   {replace("Desk.app/Contents/MacOS/Desk", "#!/bin/sh\n"), "not a program in Contents/MacOS"},
		"plist not a dict":  {replace("Desk.app/Contents/Info.plist", `<plist version="1.0"><string>x</string></plist>`), "not a dictionary"},
		"executable a path": {replace("Desk.app/Contents/Info.plist", strings.Replace(deskPlist, ">Desk<", ">../Resources/bin/helper<", 1)), "not a program in Contents/MacOS"},
		"nothing":           {func([]zipEntry) []zipEntry { return nil }, "has no app"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := openMacApp(t, tc.change(macAppEntries()))
			requireRefusal(t, err, tc.want)
		})
	}
}
