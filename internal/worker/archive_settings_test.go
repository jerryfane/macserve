package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"golang.org/x/sys/unix"
)

// notedEntitlements is a Flutter Runner.entitlements as the checkout holds
// it, with the build setting references Xcode expands; notedRequested is
// what the build requests from it for com.example.app.
const (
	notedEntitlements = `{"com.apple.developer.associated-domains":["applinks:noted-test-web.azurewebsites.net"],"com.apple.developer.applesignin":["Default"],"com.apple.developer.in-app-payments":["merchant.noted.customer"],"keychain-access-groups":["$(AppIdentifierPrefix)$(PRODUCT_BUNDLE_IDENTIFIER)","${TeamIdentifierPrefix}shared"],"com.apple.security.application-groups":["group.${CFBundleIdentifier}"]}`
	notedRequested    = `{"com.apple.developer.associated-domains":["applinks:noted-test-web.azurewebsites.net"],"com.apple.developer.applesignin":["Default"],"com.apple.developer.in-app-payments":["merchant.noted.customer"],"keychain-access-groups":["$(AppIdentifierPrefix)com.example.app","$(TeamIdentifierPrefix)shared"],"com.apple.security.application-groups":["group.com.example.app"]}`
)

// target is a build settings row of a target building product with bundle
// identifier id from the checkout dir's App.xcodeproj, with extra settings.
func target(dir, product, id string, extra map[string]string) map[string]string {
	settings := map[string]string{"FULL_PRODUCT_NAME": product, "PRODUCT_BUNDLE_IDENTIFIER": id, "SRCROOT": dir, "PROJECT_FILE_PATH": dir + "/App.xcodeproj"}
	for k, v := range extra {
		settings[k] = v
	}
	return settings
}

// fixtureTargets are the archiveFixture targets' build settings rows: App
// from the checkout dir with extra settings, and Widget and Watch, which
// request no entitlements.
func fixtureTargets(dir string, extra map[string]string) []map[string]string {
	return []map[string]string{
		target(dir, "App.app", "com.example.app", extra),
		target(dir, "Widget.appex", "com.example.app.widget", nil),
		target(dir, "Watch.app", "com.example.app.watchkitapp", nil),
	}
}

// fixtureSettings are build settings for archiveFixture whose targets
// request no entitlements but by .xcent.
func fixtureSettings() *archiveBuildSettings {
	return &archiveBuildSettings{rows: fixtureTargets("/nonexistent/checkout", nil)}
}

// settingsJob runs an archive template job on a checkout with files (and
// App.xcodeproj) whose archive writes archive and whose build settings
// queries list scheme(dir) for the scheme and all(dir) for -alltargets, dir
// being the query's checkout. It returns the result, the signing manifest
// of a successful job and the queries run.
func settingsJob(t *testing.T, archive map[string]archiveFile, files map[string]string, scheme, all func(dir string) []map[string]string) (Result, SigningManifest, error, []Command) {
	t.Helper()
	var archived Command
	var queries []Command
	runner := &fakeRunner{}
	play := archiveHook(t, archive, &archived)
	runner.hook = func(ctx context.Context, c Command, out, errw io.Writer) (bool, ProcessResult, error) {
		if !slices.Contains(c.Args, "-showBuildSettings") {
			return play(ctx, c, out, errw)
		}
		queries = append(queries, c)
		rows := scheme(c.Dir)
		if slices.Contains(c.Args, "-alltargets") {
			rows = all(c.Dir)
		}
		writeBuildSettings(t, out, rows)
		return true, ProcessResult{CleanupOK: true}, nil
	}
	engine := archiveEngine(t, runner)
	job := archiveTemplateJob(t)
	checkout := map[string]string{".macserve.json": archiveConfig, "App.xcodeproj/project.pbxproj": "// !$*UTF8*$!\n"}
	for name, content := range files {
		checkout[name] = content
	}
	source, data := checkoutFixture(t, checkout)
	result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
	var m SigningManifest
	if err == nil && result.State == model.Succeeded {
		for _, artifact := range result.Artifacts {
			if artifact.Name != profiles.SigningManifestArtifact {
				continue
			}
			path, err := engine.ArtifactPath(job.ID, artifact.ID)
			if err != nil {
				t.Fatal(err)
			}
			manifest, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if m, err = ParseSigningManifest(manifest, fixtureRelease); err != nil {
				t.Fatal(err)
			}
		}
	}
	return result, m, err, queries
}

// writeBuildSettings writes rows as xcodebuild -showBuildSettings -json
// does, after a preamble.
func writeBuildSettings(t *testing.T, out io.Writer, rows []map[string]string) {
	t.Helper()
	entries := make([]map[string]any, len(rows))
	for i, settings := range rows {
		entries[i] = map[string]any{"target": strings.TrimSuffix(settings["FULL_PRODUCT_NAME"], filepath.Ext(settings["FULL_PRODUCT_NAME"])) + "Target", "buildSettings": settings}
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(out, "Command line invocation:\n    xcodebuild -showBuildSettings\n\nResolve Package Graph\n\n%s\n", data)
}

// wantEntitlements fails unless each bundle of m (by its workspace path) requests the
// entitlements want gives it.
func wantEntitlements(t *testing.T, m SigningManifest, want map[string]string) {
	t.Helper()
	if len(m.Bundles) != len(want) {
		t.Fatalf("bundles %+v, want %d", m.Bundles, len(want))
	}
	for _, bundle := range m.Bundles {
		requested, digest := canonical(t, want[profiles.ArchivePath+"/"+bundle.Path])
		if !bytes.Equal(bundle.Entitlements, requested) || bundle.EntitlementsSHA256 != digest {
			t.Fatalf("%s requests %s, want %s", bundle.Path, bundle.Entitlements, requested)
		}
	}
}

// Xcode's unsigned archive (CODE_SIGNING_ALLOWED=NO) writes no .xcent, so an
// archive job reads each target's CODE_SIGN_ENTITLEMENTS from the checkout.
// The scheme query repeats the archive's xcodebuild invocation with its
// archive action (so the Archive targets are listed, not the Run ones) and
// lists only the root app, like Xcode's; the -alltargets query of its
// project lists the embedded extensions. The signing manifest requests the
// entitlements expanded, the profile-resolved prefixes left to the signer.
func TestArchiveJobRequestsCodeSignEntitlementsWithoutXcent(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	app := func(dir string) map[string]string {
		return target(dir, "App.app", "com.example.app", map[string]string{"CODE_SIGN_ENTITLEMENTS": "App/App.entitlements"})
	}
	result, m, err, queries := settingsJob(t, files, map[string]string{
		"App/App.entitlements":       notedEntitlements,
		"Widget/Widget.entitlements": `{"com.apple.security.application-groups":["group.com.example"]}`,
	}, func(dir string) []map[string]string {
		return []map[string]string{app(dir)}
	}, func(dir string) []map[string]string {
		return []map[string]string{
			app(dir),
			target(dir, "Widget.appex", "com.example.app.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "/Widget/Widget.entitlements"}),
			target(dir, "Watch.app", "com.example.app.watchkitapp", nil),
			target(dir, "Lib.framework", "com.example.lib", nil),
			target(dir, "AppTests.xctest", "com.example.app.tests", nil),
			app(dir),
		}
	})
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job failed: %+v %v", result, err)
	}
	wantEntitlements(t, m, map[string]string{
		fixtureApp:                               notedRequested,
		fixtureApp + "/PlugIns/Widget.appex":     `{"com.apple.security.application-groups":["group.com.example"]}`,
		fixtureApp + "/Frameworks/Lib.framework": `{}`,
		fixtureApp + "/Watch/Watch.app":          `{}`,
	})
	if len(queries) != 2 {
		t.Fatalf("%d build settings queries", len(queries))
	}
	checkout := queries[0].Dir
	workspace := filepath.Dir(checkout)
	wantScheme := []string{"xcodebuild", "-project", "App.xcodeproj", "-scheme", "App", "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-derivedDataPath", filepath.Join(workspace, "derived-data"), "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "archive", "-showBuildSettings", "-json", "-jobs", "4", "CODE_SIGNING_ALLOWED=NO"}
	wantAll := []string{"xcodebuild", "-configuration", "Release", "-sdk", "iphoneos", "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "-project", checkout + "/App.xcodeproj", "-alltargets", "-showBuildSettings", "-json", "-jobs", "4", "CODE_SIGNING_ALLOWED=NO"}
	for i, want := range [][]string{wantScheme, wantAll} {
		if q := queries[i]; q.Executable != "/usr/bin/xcrun" || !slices.Equal(q.Args, want) || q.Dir != checkout {
			t.Fatalf("build settings query %s %q in %s\nwant %q", q.Executable, q.Args, q.Dir, want)
		}
	}
}

// Bundles are matched to their targets by bundle identifier, not by name:
// two extensions named Share.appex, each from its own target, request
// their own entitlements.
func TestArchiveJobMatchesSameNamedExtensionsByBundleIdentifier(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	appShare, watchShare := fixtureApp+"/PlugIns/Share.appex", fixtureApp+"/Watch/Watch.app/PlugIns/Share.appex"
	files[appShare+"/Info.plist"] = bundlePlist("com.example.app.share", "Share", "XPC!", "1.4.0", "42")
	files[appShare+"/Share"] = archiveFile{machOBinary, 0755}
	files[watchShare+"/Info.plist"] = bundlePlist("com.example.app.watchkitapp.share", "Share", "XPC!", "1.4.0", "42")
	files[watchShare+"/Share"] = archiveFile{machOBinary, 0755}
	targets := func(dir string) []map[string]string {
		return append(fixtureTargets(dir, nil),
			target(dir, "Share.appex", "com.example.app.share", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Share/Share.entitlements"}),
			target(dir, "Share.appex", "com.example.app.watchkitapp.share", map[string]string{"CODE_SIGN_ENTITLEMENTS": "WatchShare/Share.entitlements"}))
	}
	result, m, err, _ := settingsJob(t, files, map[string]string{
		"Share/Share.entitlements":      `{"com.apple.security.application-groups":["group.com.example.share"]}`,
		"WatchShare/Share.entitlements": `{"com.apple.security.application-groups":["group.com.example.watch"]}`,
	}, func(dir string) []map[string]string { return fixtureTargets(dir, nil)[:1] }, targets)
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job failed: %+v %v", result, err)
	}
	wantEntitlements(t, m, map[string]string{
		fixtureApp:                               `{}`,
		fixtureApp + "/PlugIns/Widget.appex":     `{}`,
		fixtureApp + "/Frameworks/Lib.framework": `{}`,
		fixtureApp + "/Watch/Watch.app":          `{}`,
		appShare:                                 `{"com.apple.security.application-groups":["group.com.example.share"]}`,
		watchShare:                               `{"com.apple.security.application-groups":["group.com.example.watch"]}`,
	})
}

// An app or app extension with no .xcent and no target in either query
// fails the archive job: nothing says what entitlements its build
// requested, so it is never sealed as requesting none.
func TestArchiveJobRefusesBundleWithoutTarget(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	targets := func(dir string) []map[string]string {
		return slices.DeleteFunc(fixtureTargets(dir, nil), func(s map[string]string) bool { return s["FULL_PRODUCT_NAME"] == "Widget.appex" })
	}
	result, _, err, _ := settingsJob(t, files, nil, targets, targets)
	if err == nil || !strings.Contains(err.Error(), `"Products/Applications/App.app/PlugIns/Widget.appex" (com.example.app.widget) has no .xcent and no build settings target`) || result.State != model.Failed {
		t.Fatalf("archive job with an unknown extension: %+v %v", result, err)
	}
}

// A long build setting referenced many times in an entitlements file is
// refused once its expansion passes the entitlements size limit, before
// the worker allocates the whole expansion.
func TestArchiveJobBoundsEntitlementsExpansion(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	refs := strings.Repeat(`"$(BIG)",`, 4000)
	entitlements := `{"keychain-access-groups":[` + strings.TrimSuffix(refs, ",") + `]}`
	targets := func(dir string) []map[string]string {
		return fixtureTargets(dir, map[string]string{"CODE_SIGN_ENTITLEMENTS": "App/App.entitlements", "BIG": strings.Repeat("a", 60<<10)})
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	result, _, err, _ := settingsJob(t, files, map[string]string{"App/App.entitlements": entitlements}, targets, targets)
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "exceed") || result.State != model.Failed {
		t.Fatalf("archive job with a 240 MB expansion: %+v %v", result, err)
	}
	// The expansion alone would take 4000 × 60 KiB = 240 MB.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 64<<20 {
		t.Fatalf("refusing the expansion allocated %d bytes", allocated)
	}
}

// A failed build settings query fails the archive job.
func TestArchiveJobFailsWhenBuildSettingsQueryFails(t *testing.T) {
	for _, failing := range []string{"-scheme", "-alltargets"} {
		var archive Command
		runner := &fakeRunner{}
		play := archiveHook(t, archiveFixture(), &archive)
		runner.hook = func(ctx context.Context, c Command, out, errw io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "-showBuildSettings") && slices.Contains(c.Args, failing) {
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			return play(ctx, c, out, errw)
		}
		engine := archiveEngine(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": archiveConfig, "App.xcodeproj/project.pbxproj": ""})
		result, err := engine.Execute(context.Background(), archiveTemplateJob(t), source, bytes.NewReader(data), nil, nil)
		if err == nil || !strings.Contains(err.Error(), "build settings") || result.State != model.Failed {
			t.Fatalf("archive job with a failed %s settings query: %+v %v", failing, result, err)
		}
		for _, artifact := range result.Artifacts {
			if !strings.HasPrefix(artifact.Name, "evidence/") {
				t.Fatalf("exported %s", artifact.Name)
			}
		}
	}
}

// settingsFixture is archiveFixture without the .xcent, with the App
// target's entitlements in the checkout.
func settingsFixture(entitlements string) map[string]archiveFile {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	files["checkout/App/App.entitlements"] = archiveFile{entitlements, 0644}
	return files
}

// appEntitlements is the App target's CODE_SIGN_ENTITLEMENTS in the
// checkout, with overrides.
func appEntitlements(overrides map[string]string) map[string]string {
	settings := map[string]string{"CODE_SIGN_ENTITLEMENTS": "App/App.entitlements"}
	for k, v := range overrides {
		settings[k] = v
	}
	return settings
}

func manifestEntitlements(t *testing.T, m SigningManifest, name string) json.RawMessage {
	t.Helper()
	for _, bundle := range m.Bundles {
		if filepath.Base(bundle.Path) == name {
			return bundle.Entitlements
		}
	}
	t.Fatalf("no bundle %s", name)
	return nil
}

// The build settings' entitlements are expanded per target, a target
// without CODE_SIGN_ENTITLEMENTS requests none, and an .xcent, when Xcode
// wrote one, wins.
func TestArchiveManifestReadsBuildSettingsEntitlements(t *testing.T) {
	dir, workspace := archiveWorkspace(t, settingsFixture(notedEntitlements))
	settings := &archiveBuildSettings{workspace: dir, rows: fixtureTargets(dir+"/checkout", appEntitlements(nil))}
	tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
	if err != nil {
		t.Fatal(err)
	}
	tree.root.Close()
	if want, _ := canonical(t, notedRequested); !bytes.Equal(manifestEntitlements(t, m, "App.app"), want) {
		t.Fatalf("App.app requests %s", manifestEntitlements(t, m, "App.app"))
	}
	if none, _ := canonical(t, `{}`); !bytes.Equal(manifestEntitlements(t, m, "Widget.appex"), none) {
		t.Fatalf("Widget.appex requests %s", manifestEntitlements(t, m, "Widget.appex"))
	}

	files := archiveFixture()
	files["checkout/App/App.entitlements"] = archiveFile{notedEntitlements, 0644}
	dir, workspace = archiveWorkspace(t, files)
	settings = &archiveBuildSettings{workspace: dir, rows: fixtureTargets(dir+"/checkout", appEntitlements(nil))}
	tree, m, err = archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
	if err != nil {
		t.Fatal(err)
	}
	tree.root.Close()
	if want, _ := canonical(t, `{"aps-environment":"production","com.apple.security.application-groups":["group.com.example"]}`); !bytes.Equal(manifestEntitlements(t, m, "App.app"), want) {
		t.Fatalf("App.app with an .xcent requests %s", manifestEntitlements(t, m, "App.app"))
	}
}

// Entitlements outside the checkout or reached through a symlink, a file
// that is not a singly linked regular file, a reference the worker cannot
// expand exactly or whose expansion passes the size limit, an app no target
// produces, a target building another product under the bundle's
// identifier and targets that disagree all refuse the archive.
func TestArchiveManifestRefusesUnsafeBuildSettingsEntitlements(t *testing.T) {
	for name, tc := range map[string]struct {
		entitlements string
		targets      func(dir string) []map[string]string
		special      func(t *testing.T, dir string)
		want         string
	}{
		"relative escape":            {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "../App.xcarchive/Info.plist"}), want: "not a file below the checkout"},
		"escape to checkout":         {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": ".."}), want: "not a file below the checkout"},
		"absolute outside workspace": {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "/etc/hosts"}), want: "not a file below the checkout"},
		"sibling workspace": {targets: func(dir string) []map[string]string {
			return app(map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "x/checkout/App/App.entitlements"})(dir)
		}, want: "not a file below the checkout"},
		"outside checkout": {targets: func(dir string) []map[string]string {
			return app(map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "/App.xcarchive/Info.plist"})(dir)
		}, want: "not a file below the checkout"},
		"symlinked file": {special: func(t *testing.T, dir string) {
			replaceWithSymlink(t, filepath.Join(dir, "checkout/App/App.entitlements"), "../Other.entitlements")
			writeFile(t, filepath.Join(dir, "checkout/Other.entitlements"), notedEntitlements)
		}, want: "symbolic links"},
		"symlinked directory": {special: func(t *testing.T, dir string) {
			if err := os.Rename(filepath.Join(dir, "checkout/App"), filepath.Join(dir, "checkout/Real")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("Real", filepath.Join(dir, "checkout/App")); err != nil {
				t.Fatal(err)
			}
		}, want: `open \"checkout/App\"`},
		"dot-dot through a symlink": {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "link/../App/App.entitlements"}), special: func(t *testing.T, dir string) {
			if err := os.Symlink(filepath.Join(dir, "App.xcarchive"), filepath.Join(dir, "checkout/link")); err != nil {
				t.Fatal(err)
			}
		}, want: `open \"checkout/link\"`},
		"hard link": {special: func(t *testing.T, dir string) {
			if err := os.Link(filepath.Join(dir, "checkout/App/App.entitlements"), filepath.Join(dir, "checkout/Copy.entitlements")); err != nil {
				t.Fatal(err)
			}
		}, want: "not a singly linked regular file"},
		"fifo": {special: func(t *testing.T, dir string) {
			path := filepath.Join(dir, "checkout/App/App.entitlements")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := unix.Mkfifo(path, 0644); err != nil {
				t.Fatal(err)
			}
		}, want: "not a singly linked regular file"},
		"directory":          {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "App"}), want: "not a singly linked regular file"},
		"oversized":          {entitlements: `{"k":"` + strings.Repeat("a", maxInfoPlistBytes) + `"}`, want: "exceed"},
		"not an object":      {entitlements: `["a"]`, want: "not a JSON object"},
		"undefined setting":  {entitlements: `{"keychain-access-groups":["$(NOT_A_SETTING)"]}`, want: "NOT_A_SETTING in"},
		"operator":           {entitlements: `{"keychain-access-groups":["$(PRODUCT_BUNDLE_IDENTIFIER:rfc1034identifier)"]}`, want: "unsupported build setting reference"},
		"nested reference":   {entitlements: `{"keychain-access-groups":["$($(PRODUCT_BUNDLE_IDENTIFIER))"]}`, want: "unsupported build setting reference"},
		"bare dollar":        {entitlements: `{"keychain-access-groups":["$PRODUCT_BUNDLE_IDENTIFIER"]}`, want: "unsupported '$'"},
		"unterminated":       {entitlements: `{"keychain-access-groups":["$(PRODUCT_BUNDLE_IDENTIFIER"]}`, want: "unterminated"},
		"unexpanded value":   {targets: app(map[string]string{"GROUP": "$(BASE).app"}), entitlements: `{"keychain-access-groups":["$(GROUP)"]}`, want: "is not expanded"},
		"reference in a key": {entitlements: `{"$(PRODUCT_BUNDLE_IDENTIFIER)":true}`, want: "holds a build setting reference"},
		"unexpanded path":    {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "$(SRCROOT)/App/App.entitlements"}), want: "is not expanded"},
		"relative SRCROOT":   {targets: app(map[string]string{"SRCROOT": "checkout"}), want: "no absolute SRCROOT"},
		"no root app target": {targets: func(dir string) []map[string]string {
			return app(nil)(dir)[1:]
		}, want: `\"Products/Applications/App.app\" (com.example.app) has no .xcent and no build settings target`},
		"no extension target": {targets: func(dir string) []map[string]string {
			return slices.Delete(app(nil)(dir), 1, 2)
		}, want: `\"Products/Applications/App.app/PlugIns/Widget.appex\" (com.example.app.widget) has no .xcent`},
		"identifier of another product": {targets: app(map[string]string{"FULL_PRODUCT_NAME": "Other.app"}), want: `com.example.app builds \"Other.app\", not \"Products/Applications/App.app\"`},
		"conflicting targets": {targets: func(dir string) []map[string]string {
			return append(app(nil)(dir), app(map[string]string{"CODE_SIGN_ENTITLEMENTS": ""})(dir)[0])
		}, want: `conflicting entitlements for \"Products/Applications/App.app\"`},
		"expansion budget":         {targets: app(map[string]string{"BIG": strings.Repeat("a", 1<<10)}), entitlements: `{"keychain-access-groups":[` + strings.Repeat(`"$(BIG)",`, 64) + `"x"]}`, want: "expanded entitlements exceed 65536 bytes"},
		"escaped expansion budget": {targets: app(map[string]string{"BIG": strings.Repeat("<", 11<<10)}), entitlements: `{"a":"$(BIG)"}`, want: "expanded entitlements exceed 65536 bytes"},
	} {
		t.Run(name, func(t *testing.T) {
			entitlements := notedEntitlements
			if tc.entitlements != "" {
				entitlements = tc.entitlements
			}
			dir, workspace := archiveWorkspace(t, settingsFixture(entitlements))
			if tc.special != nil {
				tc.special(t, dir)
			}
			targets := app(nil)
			if tc.targets != nil {
				targets = tc.targets
			}
			settings := &archiveBuildSettings{workspace: dir, rows: targets(dir)}
			tree, _, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if err == nil {
				tree.root.Close()
			}
			if err == nil || !strings.Contains(fmt.Sprintf("%q", err.Error()), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

// app is the fixture's targets in workspace dir, App's settings with
// appEntitlements(overrides).
func app(overrides map[string]string) func(dir string) []map[string]string {
	return func(dir string) []map[string]string {
		return fixtureTargets(dir+"/checkout", appEntitlements(overrides))
	}
}

// Expansion stays within its budget: the expanded plist's JSON never
// exceeds what was charged, so a plist at the limit expands and one byte
// more is refused, and refusing a huge expansion allocates little.
func TestExpandEntitlementsBudget(t *testing.T) {
	lookup := func(name string) (string, bool) { return strings.Repeat("é<", 1000), name == "V" }
	value := map[string]any{"k": []any{"$(V)", json.Number("1"), true, nil, map[string]any{"x\n": "$(V)"}}}
	budget := &expansionBudget{left: maxEntitlementsBytes}
	expanded, err := expandEntitlements(value, lookup, budget)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	if charged := maxEntitlementsBytes - budget.left; len(encoded) > charged {
		t.Fatalf("encoded %d bytes, charged %d", len(encoded), charged)
	}
	huge := strings.Repeat("a", 1<<20)
	refs := make([]any, 1000)
	for i := range refs {
		refs[i] = "$(V)"
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err = expandEntitlements(map[string]any{"k": refs}, func(string) (string, bool) { return huge, true }, &expansionBudget{left: maxEntitlementsBytes})
	runtime.ReadMemStats(&after)
	if err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Fatalf("1 GB expansion: %v", err)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 1<<20 {
		t.Fatalf("refusing a 1 GB expansion allocated %d bytes", allocated)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func replaceWithSymlink(t *testing.T, path, target string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

// The scheme query is the archive invocation, archive action included,
// without its archive path; the all-targets query keeps only its
// configuration, SDK and settings.
func TestArchiveSettingsRecipe(t *testing.T) {
	run := model.Command{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "-workspace", "ios/Runner.xcworkspace", "-scheme", "Runner", "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-archivePath", "${WORKSPACE}/App.xcarchive", "-derivedDataPath", "${DERIVED_DATA}", "CODE_SIGNING_ALLOWED=NO", "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "archive"}}
	got, err := archiveSettingsRecipe(run)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"xcodebuild", "-workspace", "ios/Runner.xcworkspace", "-scheme", "Runner", "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-derivedDataPath", "${DERIVED_DATA}", "CODE_SIGNING_ALLOWED=NO", "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "archive", "-showBuildSettings", "-json"}
	if got.Executable != run.Executable || !slices.Equal(got.Args, want) {
		t.Fatalf("query %s %q\nwant %q", got.Executable, got.Args, want)
	}
	all := allTargetsRecipe(run, "/w/checkout/ios/Runner.xcodeproj")
	wantAll := []string{"xcodebuild", "-configuration", "Release", "-sdk", "iphoneos", "CODE_SIGNING_ALLOWED=NO", "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "-project", "/w/checkout/ios/Runner.xcodeproj", "-alltargets", "-showBuildSettings", "-json"}
	if all.Executable != run.Executable || !slices.Equal(all.Args, wantAll) {
		t.Fatalf("all-targets query %s %q\nwant %q", all.Executable, all.Args, wantAll)
	}
	if _, err := archiveSettingsRecipe(model.Command{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "build"}}); err == nil {
		t.Fatal("a non-archive run got a settings query")
	}
}

func TestParseBuildSettings(t *testing.T) {
	array := `[{"target":"App","buildSettings":{"FULL_PRODUCT_NAME":"App.app","SRCROOT":"/w/checkout"}},{"target":"Tests","buildSettings":{"FULL_PRODUCT_NAME":"Tests.xctest"}},{"target":"Agg","buildSettings":{"SRCROOT":"/w"}}]`
	want := []map[string]string{
		{"FULL_PRODUCT_NAME": "App.app", "SRCROOT": "/w/checkout"},
		{"FULL_PRODUCT_NAME": "Tests.xctest"},
		{"SRCROOT": "/w"},
	}
	for name, tc := range map[string]struct {
		output string
		ok     bool
	}{
		"bare":            {array, true},
		"preamble":        {"Resolve Package Graph\n[warning] stale\n[]\n" + array + "\n", true},
		"trailing":        {array + "\n** done **\n[1]\n", true},
		"empty":           {"", false},
		"empty array":     {"[]\n", false},
		"no target":       {`[{"buildSettings":{"FULL_PRODUCT_NAME":"App.app"}}]`, false},
		"no settings":     {`[{"target":"App","buildSettings":{}}]`, false},
		"non-string":      {`[{"target":"App","buildSettings":{"FULL_PRODUCT_NAME":1}}]`, false},
		"indented":        {"  " + array, false},
		"too many probes": {strings.Repeat("[x\n", maxBuildSettingsAttempts) + array, false},
		"last probe":      {strings.Repeat("[x\n", maxBuildSettingsAttempts-1) + array, true},
	} {
		got, err := parseBuildSettings([]byte(tc.output))
		if tc.ok && (err != nil || !reflect.DeepEqual(got, want)) || !tc.ok && err == nil {
			t.Errorf("%s: %v %v", name, got, err)
		}
	}
}

// Seeded property: xcodebuild output is any number of non-'[' lines, fewer
// than maxBuildSettingsAttempts lines starting with '[' that are no settings
// array, the array and anything; it parses to the array's targets' rows,
// and a mutated output never panics and never yields an empty row.
func TestParseBuildSettingsProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(261, 0))
	noise := []string{"", "Resolve Package Graph", "  [x]", "{\"a\":1}", "** BUILD **", "Command line invocation:", "\t[]"}
	probes := []string{"[", "[]", "[x]", `[{"target":""}]`, `[{"target":"A","buildSettings":{}}]`, `[{"target":"A","buildSettings":{"X":1}}]`, "[1,2"}
	products := []string{"App.app", "Widget.appex", "Lib.framework", "App Tests.xctest", ""}
	for i := range 300 {
		var output strings.Builder
		bracketLines := rng.IntN(maxBuildSettingsAttempts + 3)
		for range bracketLines {
			for range rng.IntN(3) {
				output.WriteString(noise[rng.IntN(len(noise))] + "\n")
			}
			output.WriteString(probes[rng.IntN(len(probes))] + "\n")
		}
		var entries []map[string]any
		var want []map[string]string
		for j := range 1 + rng.IntN(4) {
			product := products[rng.IntN(len(products))]
			settings := map[string]string{"SRCROOT": fmt.Sprintf("/w/%d", j)}
			if product != "" {
				settings["FULL_PRODUCT_NAME"] = product
			}
			want = append(want, settings)
			entries = append(entries, map[string]any{"target": fmt.Sprintf("T%d", j), "buildSettings": settings})
		}
		array, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		output.Write(array)
		output.WriteString("\n" + noise[rng.IntN(len(noise))] + probes[rng.IntN(len(probes))])
		got, err := parseBuildSettings([]byte(output.String()))
		if bracketLines < maxBuildSettingsAttempts {
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Fatalf("case %d: %q parsed to %v %v, want %v", i, output.String(), got, err, want)
			}
		} else if err == nil {
			t.Fatalf("case %d: %q parsed past %d probes", i, output.String(), maxBuildSettingsAttempts)
		}
		mutated := []byte(output.String())
		switch rng.IntN(3) {
		case 0:
			mutated = mutated[:rng.IntN(len(mutated)+1)]
		case 1:
			mutated[rng.IntN(len(mutated))] = "[]{}\",:\n$x"[rng.IntN(10)]
		default:
			at := rng.IntN(len(mutated) + 1)
			mutated = slices.Insert(mutated, at, []byte("\n[")...)
		}
		got, _ = parseBuildSettings(mutated)
		for _, settings := range got {
			if len(settings) == 0 {
				t.Fatalf("case %d: %q yielded an empty row", i, mutated)
			}
		}
	}
}

var referenceSetting = regexp.MustCompile(`\$\(([A-Za-z_][A-Za-z0-9_]*)\)|\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// referenceExpand is expandBuildSettings by regular expression: every '$'
// must start a plain, defined reference with a value free of '$', and the
// signer's macros stay as $(name).
func referenceExpand(s string, lookup func(string) (string, bool)) (string, bool) {
	var out strings.Builder
	last := 0
	for _, m := range referenceSetting.FindAllStringSubmatchIndex(s, -1) {
		if strings.ContainsRune(s[last:m[0]], '$') {
			return "", false
		}
		out.WriteString(s[last:m[0]])
		var name string
		if m[2] >= 0 {
			name = s[m[2]:m[3]]
		} else {
			name = s[m[4]:m[5]]
		}
		last = m[1]
		if name == "AppIdentifierPrefix" || name == "TeamIdentifierPrefix" {
			out.WriteString("$(" + name + ")")
			continue
		}
		value, ok := lookup(name)
		if !ok || strings.ContainsRune(value, '$') {
			return "", false
		}
		out.WriteString(value)
	}
	if strings.ContainsRune(s[last:], '$') {
		return "", false
	}
	out.WriteString(s[last:])
	return out.String(), true
}

// Seeded property: expandBuildSettings agrees with referenceExpand on
// strings built around reference boundaries, and what it returns holds no
// '$' outside the signer's macros.
func TestExpandBuildSettingsProperty(t *testing.T) {
	rng := rand.New(rand.NewPCG(261, 0))
	values := map[string]string{"PRODUCT_BUNDLE_IDENTIFIER": "com.example.app", "PRODUCT_NAME": "App", "EMPTY": "", "DOLLAR": "a$(B)", "_X1": "x"}
	lookup := func(name string) (string, bool) {
		if name == "CFBundleIdentifier" {
			return "com.example.app", true
		}
		v, ok := values[name]
		return v, ok
	}
	pieces := []string{"a", ".", "-", ":", "$", "(", ")", "{", "}", "$(", "${", "$$",
		"$(PRODUCT_BUNDLE_IDENTIFIER)", "${PRODUCT_NAME}", "$(AppIdentifierPrefix)", "${TeamIdentifierPrefix}",
		"$(CFBundleIdentifier)", "$(EMPTY)", "${_X1}", "$(UNDEFINED)", "$(DOLLAR)", "$(PRODUCT_NAME:lower)",
		"$()", "${}", "$(1X)", "$(PRODUCT_NAME}", "${PRODUCT_NAME)", "$(A B)", "$(PRODUCT_NAME", "group."}
	expanded := 0
	for i := range 400 {
		var s strings.Builder
		for range rng.IntN(6) {
			s.WriteString(pieces[rng.IntN(len(pieces))])
		}
		got, err := expandBuildSettings(s.String(), lookup, &expansionBudget{left: maxEntitlementsBytes})
		want, ok := referenceExpand(s.String(), lookup)
		if (err == nil) != ok || got != want {
			t.Fatalf("case %d: %q expanded to %q %v, want %q %v", i, s.String(), got, err, want, ok)
		}
		if ok {
			expanded++
		}
		stripped := strings.NewReplacer("$(AppIdentifierPrefix)", "", "$(TeamIdentifierPrefix)", "").Replace(got)
		if strings.ContainsRune(stripped, '$') {
			t.Fatalf("case %d: %q expanded to %q", i, s.String(), got)
		}
	}
	if expanded < 40 || expanded > 360 {
		t.Fatalf("%d of 400 cases expanded: the inputs miss a boundary", expanded)
	}
}

// Seeded property: openCheckoutFile opens a path, whatever its "", ".", ".."
// and symlink components, only when the kernel would resolve it, without a
// symlink, to the same file below the checkout; it refuses everything else.
func TestOpenCheckoutFileProperty(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"checkout/a/b/f", "checkout/a/f", "checkout/f", "f", "other/f"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, name), name)
	}
	for link, target := range map[string]string{"checkout/s": "a", "checkout/a/l": "f", "checkout/up": ".."} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	workspace := openWorkspace(t, dir)
	var stat unix.Stat_t
	if err := unix.Fstat(int(workspace.Fd()), &stat); err != nil {
		t.Fatal(err)
	}
	components := []string{"checkout", "a", "a", "b", "s", "l", "up", "other", "..", ".", "", "x"}
	opens := 0
	r := rand.New(rand.NewPCG(261, 1))
	for i := range 400 {
		parts := make([]string, 2+r.IntN(5))
		for j := range parts {
			parts[j] = components[r.IntN(len(components))]
		}
		if r.IntN(4) > 0 {
			parts[0] = "checkout"
		}
		if r.IntN(4) > 0 {
			parts[len(parts)-1] = "f"
		}
		name := dir + "/" + strings.Join(parts, "/")
		if r.IntN(20) == 0 {
			name = dir + "x/" + strings.Join(parts, "/")
		}
		file, rel, err := openCheckoutFile(workspace, uint64(stat.Dev), dir, name)
		wantRel, ok := walkCheckout(dir, name)
		if (err == nil) != ok || rel != wantRel {
			t.Fatalf("case %d: %q opened %q %v, want %q %v", i, name, rel, err, wantRel, ok)
		}
		if err != nil {
			continue
		}
		opens++
		opened, statErr := file.Stat()
		file.Close()
		resolved, lstatErr := os.Lstat(name)
		if statErr != nil || lstatErr != nil || !os.SameFile(opened, resolved) || filepath.Clean(name) != filepath.Join(dir, rel) || !strings.HasPrefix(rel, "checkout/") {
			t.Fatalf("case %d: %q opened %q, which the kernel resolves elsewhere (%v %v)", i, name, rel, statErr, lstatErr)
		}
	}
	if opens < 40 || opens > 360 {
		t.Fatalf("%d of 400 paths opened: the inputs miss a boundary", opens)
	}
}

// walkCheckout is the path openCheckoutFile should open for name, by
// lexical walk checked against the file system with Lstat.
func walkCheckout(dir, name string) (string, bool) {
	rel, ok := strings.CutPrefix(name, dir+"/")
	if !ok {
		return "", false
	}
	parts := strings.Split(rel, "/")
	var stack []string
	for _, part := range parts[:len(parts)-1] {
		switch {
		case part == "" || part == ".":
			continue
		case part == "..":
			if len(stack) < 2 {
				return "", false
			}
			stack = stack[:len(stack)-1]
			continue
		case len(stack) == 0 && part != "checkout":
			return "", false
		}
		info, err := os.Lstat(filepath.Join(dir, filepath.Join(append(stack, part)...)))
		if err != nil || !info.IsDir() {
			return "", false
		}
		stack = append(stack, part)
	}
	leaf := parts[len(parts)-1]
	if len(stack) == 0 || leaf == "" || leaf == "." || leaf == ".." {
		return "", false
	}
	rel = strings.Join(append(stack, leaf), "/")
	if info, err := os.Lstat(filepath.Join(dir, rel)); err != nil || info.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	return rel, true
}
