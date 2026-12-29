package testflight

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

const swiftLibrary = "libswiftCompatibilitySpan.dylib"

// swiftFixture is a signed job whose app embeds swiftLibrary and whose
// archive holds files (App.xcarchive.tar entry names to contents).
func swiftFixture(t *testing.T, files map[string]string) *fixture {
	t.Helper()
	f := validFixture(t)
	var archive bytes.Buffer
	w := tar.NewWriter(&archive)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	f.archive = archive.Bytes()
	f.payload.Archive.SHA256, f.payload.Archive.SizeBytes = hexSHA256(f.archive), int64(len(f.archive))
	f.payload.Dylibs = []string{"Products/Applications/Example.app/Frameworks/" + swiftLibrary}
	return f
}

func zipContents(t *testing.T, data []byte) map[string]string {
	t.Helper()
	r, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatal(err)
	}
	contents := make(map[string]string)
	for _, entry := range r.File {
		if _, duplicate := contents[entry.Name]; duplicate {
			t.Fatalf("duplicate entry %s", entry.Name)
		}
		body, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(body)
		body.Close()
		if err != nil {
			t.Fatal(err)
		}
		contents[entry.Name] = string(raw)
	}
	return contents
}

// App Store Connect refuses an app with embedded Swift libraries unless
// Apple's copies from the archive lie beside Payload (error 90426).
func TestUploadAddsSwiftSupport(t *testing.T) {
	f := swiftFixture(t, map[string]string{
		"App.xcarchive/SwiftSupport/iphoneos/" + swiftLibrary:                        "apple-signed",
		"App.xcarchive/Products/Applications/Example.app/Frameworks/" + swiftLibrary: "unsigned",
	})
	ev, err := f.run()
	if err != nil {
		t.Fatal(err)
	}
	want := zipContents(t, f.ipa)
	want["SwiftSupport/"], want["SwiftSupport/iphoneos/"] = "", ""
	want["SwiftSupport/iphoneos/"+swiftLibrary] = "apple-signed"
	received := f.ascState.received
	got := zipContents(t, received)
	if len(got) != len(want) {
		t.Fatalf("uploaded %d entries, want %d", len(got), len(want))
	}
	for name, body := range want {
		if uploaded, ok := got[name]; !ok || uploaded != body {
			t.Fatalf("entry %s missing or changed", name)
		}
	}
	if ev.IPASHA256 != hexSHA256(f.ipa) || ev.UploadSHA256 != hexSHA256(received) || ev.UploadSize != int64(len(received)) {
		t.Fatalf("evidence %+v", ev)
	}
}

// A Watch app's libraries belong in SwiftSupport/watchos: Apple's iOS copy
// of the same name does not stand in for them (#470).
func TestSwiftSupportPerPlatform(t *testing.T) {
	phone := map[string]string{"App.xcarchive/SwiftSupport/iphoneos/" + swiftLibrary: "ios"}
	watch := "Products/Applications/Example.app/Watch/Watch.app/Frameworks/" + swiftLibrary

	f := swiftFixture(t, phone)
	f.payload.Dylibs = append(f.payload.Dylibs, watch)
	if _, err := f.run(); err == nil || !strings.Contains(err.Error(), "SwiftSupport/watchos/"+swiftLibrary) {
		t.Fatalf("missing watchos library: %v", err)
	}
	if len(f.ascState.log) != 0 {
		t.Fatalf("App Store Connect contacted: %v", f.ascState.log)
	}

	phone["App.xcarchive/SwiftSupport/watchos/"+swiftLibrary] = "watch"
	f = swiftFixture(t, phone)
	f.payload.Dylibs = append(f.payload.Dylibs, watch)
	if _, err := f.run(); err != nil {
		t.Fatal(err)
	}
	got := zipContents(t, f.ascState.received)
	for platform, body := range map[string]string{"iphoneos": "ios", "watchos": "watch"} {
		if _, ok := got["SwiftSupport/"+platform+"/"]; !ok || got["SwiftSupport/"+platform+"/"+swiftLibrary] != body {
			t.Fatalf("SwiftSupport/%s missing or wrong", platform)
		}
	}
}

func TestRefusesUnprovenSwiftSupport(t *testing.T) {
	library := map[string]string{"App.xcarchive/SwiftSupport/iphoneos/" + swiftLibrary: "apple-signed"}
	for name, test := range map[string]struct {
		files  map[string]string
		mutate func(*fixture)
		want   string
	}{
		"library not in archive": {map[string]string{"App.xcarchive/SwiftSupport/iphoneos/libswiftCore.dylib": "other"}, func(*fixture) {}, "the app embeds " + swiftLibrary},
		"archive changed": {library, func(f *fixture) {
			f.archive = bytes.Clone(f.archive)
			f.archive[len(f.archive)/2] ^= 1
		}, "differs from the signer receipt"},
		"archive expired": {library, func(f *fixture) { f.archive = nil }, "HTTP 404"},
	} {
		t.Run(name, func(t *testing.T) {
			f := swiftFixture(t, test.files)
			test.mutate(f)
			if _, err := f.run(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v, want %q", err, test.want)
			}
			if len(f.ascState.log) != 0 || f.keyringCalls != 0 {
				t.Fatalf("App Store Connect contacted: %v, keyring %d", f.ascState.log, f.keyringCalls)
			}
		})
	}
}
