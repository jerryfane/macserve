package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/evidence"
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

// fixtureSettings are build settings for archiveFixture whose scheme rows
// produce App, Widget and Watch, requesting no entitlements, and no Lib.
func fixtureSettings() *archiveBuildSettings {
	return &archiveBuildSettings{scheme: fixtureTargets("/nonexistent/checkout", nil)}
}

// settingsJob runs an archive template job on a checkout with files (and
// App.xcodeproj) whose archive writes archive and whose build settings
// queries list scheme(dir) for the scheme and all(dir) for -alltargets, dir
// being the query's checkout; a query listing nil exits 65, cleanly. It
// returns the result, the signing manifest of a successful job and the
// queries run.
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
		if rows == nil {
			return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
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

// wantBundles fails unless each bundle of m (by its workspace path) records
// the entitlements source want gives it ([0]) and, resolved, requests the
// entitlements [1], or, unresolved, requests none for the reason [1].
func wantBundles(t *testing.T, m SigningManifest, want map[string][2]string) {
	t.Helper()
	if len(m.Bundles) != len(want) {
		t.Fatalf("bundles %+v, want %d", m.Bundles, len(want))
	}
	for _, bundle := range m.Bundles {
		w, ok := want[profiles.ArchivePath+"/"+bundle.Path]
		if !ok || bundle.EntitlementsSource != w[0] {
			t.Fatalf("%s entitlements source %q, want %q", bundle.Path, bundle.EntitlementsSource, w[0])
		}
		if w[0] == EntitlementsUnresolved {
			if bundle.UnresolvedReason != w[1] || bundle.Entitlements != nil || bundle.EntitlementsSHA256 != "" {
				t.Fatalf("unresolved %s requests %s (%s), want none for %q", bundle.Path, bundle.Entitlements, bundle.UnresolvedReason, w[1])
			}
			continue
		}
		requested, digest := canonical(t, w[1])
		if !bytes.Equal(bundle.Entitlements, requested) || bundle.EntitlementsSHA256 != digest || bundle.UnresolvedReason != "" {
			t.Fatalf("%s requests %s, want %s", bundle.Path, bundle.Entitlements, requested)
		}
	}
}

// appBundle is the fixture app's bundle in m.
func appBundle(t *testing.T, m SigningManifest) SignableBundle {
	t.Helper()
	for _, bundle := range m.Bundles {
		if profiles.ArchivePath+"/"+bundle.Path == fixtureApp {
			return bundle
		}
	}
	t.Fatalf("no %s in %+v", fixtureApp, m.Bundles)
	return SignableBundle{}
}

// noTarget is the reason a bundle no build settings row produces is
// unresolved.
const noTarget = "no producing target in build settings"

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
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsFromBuildSettings, notedRequested},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsFromBuildSettings, `{"com.apple.security.application-groups":["group.com.example"]}`},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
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
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
		appShare:                                 {EntitlementsFromBuildSettings, `{"com.apple.security.application-groups":["group.com.example.share"]}`},
		watchShare:                               {EntitlementsFromBuildSettings, `{"com.apple.security.application-groups":["group.com.example.watch"]}`},
	})
}

// An app extension embedded from a project neither query lists (no .xcent,
// no row producing it) does not fail the archive job: it is sealed as
// unresolved, requesting nothing, and the signer refuses it.
func TestArchiveJobRecordsBundleWithoutTargetUnresolved(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	result, m, err, _ := settingsJob(t, files, nil, func(dir string) []map[string]string {
		return fixtureTargets(dir, nil)[:1]
	}, func(dir string) []map[string]string {
		return []map[string]string{target(dir, "App.app", "com.example.app", nil), target(dir, "Watch.app", "com.example.app.watchkitapp", nil), target(dir, "Lib.framework", "com.example.lib", nil)}
	})
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job with an extension from an unlisted project failed: %+v %v", result, err)
	}
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsUnresolved, noTarget},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
	})
}

// An app whose Info.plist is checked in with a literal CFBundleIdentifier
// has a target without PRODUCT_BUNDLE_IDENTIFIER: its INFOPLIST_FILE holds
// the app's identifier, so it produces the app, which requests no
// entitlements.
func TestArchiveJobMatchesTargetWithLiteralInfoPlist(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	literal := func(dir string) map[string]string {
		settings := target(dir, "App.app", "", map[string]string{"INFOPLIST_FILE": "App/Info.plist"})
		delete(settings, "PRODUCT_BUNDLE_IDENTIFIER")
		return settings
	}
	result, m, err, _ := settingsJob(t, files, map[string]string{"App/Info.plist": `{"CFBundleIdentifier":"com.example.app"}`}, func(dir string) []map[string]string {
		return []map[string]string{literal(dir)}
	}, func(dir string) []map[string]string {
		return append(fixtureTargets(dir, nil)[1:], literal(dir), target(dir, "Lib.framework", "com.example.lib", nil))
	})
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job with a literal Info.plist failed: %+v %v", result, err)
	}
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
	})
}

// An app embeds a same-project extension the scheme query omits; the
// project-wide query lists its target without PRODUCT_BUNDLE_IDENTIFIER,
// its checked-in Info.plist holding the literal identifier: that proves it
// produces the extension, which requests no entitlements. With a legacy
// Widget.appex in the scheme, also without PRODUCT_BUNDLE_IDENTIFIER but
// another identifier in its Info.plist, the legacy row proves nothing and
// the real widget's exact project row, requesting an App Group, wins.
func TestReviewR4LiteralExtension(t *testing.T) {
	for _, schemeDecoy := range []bool{false, true} {
		t.Run(fmt.Sprint("schemeDecoy=", schemeDecoy), func(t *testing.T) {
			dir, workspace := archiveWorkspace(t, settingsFixture(`{}`))
			files := map[string]archiveFile{
				"checkout/Share/Info.plist":           {`{"CFBundleIdentifier":"com.example.app.widget"}`, 0644},
				"checkout/Legacy/Info.plist":          {`{"CFBundleIdentifier":"com.example.legacy.widget"}`, 0644},
				"checkout/Widget/Widget.entitlements": {`{"com.apple.security.application-groups":["group.com.example.app"]}`, 0644},
			}
			writeArchiveFiles(t, dir, files, sortedNames(files), 0755)
			checkout := dir + "/checkout"
			anonymous := func(plist string) map[string]string {
				settings := target(checkout, "Widget.appex", "", map[string]string{"INFOPLIST_FILE": plist})
				delete(settings, "PRODUCT_BUNDLE_IDENTIFIER")
				return settings
			}
			scheme := []map[string]string{target(checkout, "App.app", "com.example.app", nil)}
			all := []map[string]string{target(checkout, "App.app", "com.example.app", nil), target(checkout, "Watch.app", "com.example.app.watchkitapp", nil), target(checkout, "Lib.framework", "com.example.lib", nil)}
			want := [2]string{EntitlementsNoneDeclared, `{}`}
			if schemeDecoy {
				scheme = append(scheme, anonymous("Legacy/Info.plist"))
				all = append(all, target(checkout, "Widget.appex", "com.example.app.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Widget/Widget.entitlements"}))
				want = [2]string{EntitlementsFromBuildSettings, `{"com.apple.security.application-groups":["group.com.example.app"]}`}
			} else {
				all = append(all, anonymous("Share/Info.plist"))
			}
			settings := &archiveBuildSettings{workspace: dir, scheme: scheme, all: all}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if err != nil {
				t.Fatal(err)
			}
			tree.root.Close()
			wantBundles(t, m, map[string][2]string{
				fixtureApp:                               {EntitlementsNoneDeclared, `{}`},
				fixtureApp + "/PlugIns/Widget.appex":     want,
				fixtureApp + "/Frameworks/Lib.framework": {EntitlementsNoneDeclared, `{}`},
				fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
			})
		})
	}
}

// A CODE_SIGN_ENTITLEMENTS file a signing-only build phase generates is
// missing after the unsigned archive: the bundle is unresolved, naming the
// file, whether the file or a directory above it is missing; the archive
// and the other bundles stand.
func TestReviewR4MissingEntitlements(t *testing.T) {
	for _, name := range []string{"App/Generated.entitlements", "Generated/Sub/App.entitlements"} {
		t.Run(name, func(t *testing.T) {
			dir, workspace := archiveWorkspace(t, settingsFixture(`{}`))
			settings := &archiveBuildSettings{workspace: dir, scheme: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": name})(dir)}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if err != nil {
				t.Fatalf("missing entitlements failed the archive: %v", err)
			}
			tree.root.Close()
			wantBundles(t, m, map[string][2]string{
				fixtureApp:                               {EntitlementsUnresolved, `entitlements "checkout/` + name + `" of the producing target do not exist`},
				fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
				fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
				fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
			})
		})
	}
}

// An entitlements plist with both a reference the worker cannot expand and
// an expansion past maxEntitlementsBytes fails the archive every time,
// whichever key the map yields first.
func TestReviewR4MixedExpansion(t *testing.T) {
	big := strings.Repeat("a", 60<<10)
	for _, entitlements := range []string{
		`{"a":["$(NOT_A_SETTING)"],"z":["$(BIG)","$(BIG)"]}`,
		`{"a":["$(BIG)","$(BIG)"],"z":["$(NOT_A_SETTING)"]}`,
		`{"a":["$(BIG)","$(BIG)"],"$(KEY)":true}`,
	} {
		dir, workspace := archiveWorkspace(t, settingsFixture(entitlements))
		var stat unix.Stat_t
		if err := unix.Fstat(int(workspace.Fd()), &stat); err != nil {
			t.Fatal(err)
		}
		settings := &archiveBuildSettings{workspace: dir, scheme: app(map[string]string{"BIG": big})(dir)}
		bundle := SignableBundle{Path: "Products/Applications/App.app", BundleID: "com.example.app", PackageType: "APPL"}
		for i := range 64 {
			got, err := settings.entitlements(context.Background(), workspace, uint64(stat.Dev), bundle, jsonPlists)
			if err == nil || !strings.Contains(err.Error(), "exceed") {
				t.Fatalf("%s run %d: got %s (%s), %v; want the expansion refused", entitlements, i, got.source, got.reason, err)
			}
		}
	}
}

// The scheme's rows win: the archived ReleaseApp target's row resolves the
// app although -alltargets also lists LegacyApp, another product under the
// same identifier, and another App.app target requesting other
// entitlements. Neither is evidence against the scheme's producer.
func TestArchiveJobPrefersSchemeRows(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	release := func(dir string) map[string]string {
		return target(dir, "App.app", "com.example.app", map[string]string{"CODE_SIGN_ENTITLEMENTS": "App/App.entitlements"})
	}
	result, m, err, _ := settingsJob(t, files, map[string]string{
		"App/App.entitlements":    notedEntitlements,
		"Legacy/App.entitlements": `{"aps-environment":"development"}`,
	}, func(dir string) []map[string]string {
		return []map[string]string{release(dir)}
	}, func(dir string) []map[string]string {
		return append(fixtureTargets(dir, nil)[1:],
			target(dir, "Legacy.app", "com.example.app", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Legacy/App.entitlements"}),
			target(dir, "App.app", "com.example.app", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Legacy/App.entitlements"}),
			target(dir, "Lib.framework", "com.example.lib", nil))
	})
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job with a legacy target failed: %+v %v", result, err)
	}
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsFromBuildSettings, notedRequested},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
	})
}

// The -alltargets query names its project after the recipe's placeholders
// are substituted: a checkout directory literally named ${JOB_ID} is
// queried by that name, not by the job's ID.
func TestArchiveJobQueriesProjectPathLiterally(t *testing.T) {
	files := archiveFixture()
	project := func(dir string) string { return dir + "/${JOB_ID}/App.xcodeproj" }
	scheme := func(dir string) []map[string]string {
		return []map[string]string{target(dir, "App.app", "com.example.app", map[string]string{"PROJECT_FILE_PATH": project(dir)})}
	}
	result, _, err, queries := settingsJob(t, files, map[string]string{"${JOB_ID}/App.xcodeproj/project.pbxproj": "// !$*UTF8*$!\n"}, scheme, func(dir string) []map[string]string {
		return append(scheme(dir), fixtureTargets(dir, nil)[1:]...)
	})
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job failed: %+v %v", result, err)
	}
	if len(queries) != 2 {
		t.Fatalf("%d build settings queries", len(queries))
	}
	if i := slices.Index(queries[1].Args, "-project"); i < 0 || i+1 == len(queries[1].Args) || queries[1].Args[i+1] != project(queries[1].Dir) {
		t.Fatalf("all-targets query %q, want -project %s", queries[1].Args, project(queries[1].Dir))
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

// A clean, ordinary non-zero exit of a build settings query keeps the
// archive: the other query's rows still resolve what they produce, and a
// bundle no listed row produces is unresolved, its reason naming the failed
// query. A failed scheme query leaves no project to query, so every bundle
// without an .xcent is unresolved.
func TestArchiveJobKeepsArchiveWhenSettingsQueryExitsCleanly(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	result, m, err, queries := settingsJob(t, files, nil, func(dir string) []map[string]string {
		return fixtureTargets(dir, nil)[:1]
	}, func(string) []map[string]string { return nil })
	if err != nil || result.State != model.Succeeded || len(queries) != 2 {
		t.Fatalf("archive job with a failed project settings query: %+v %v (%d queries)", result, err, len(queries))
	}
	failed := noTarget + "; project settings query failed (exit 65)"
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsUnresolved, failed},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, failed},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsUnresolved, failed},
	})

	none := func(string) []map[string]string { return nil }
	result, m, err, queries = settingsJob(t, archiveFixture(), nil, none, none)
	if err != nil || result.State != model.Succeeded || len(queries) != 1 {
		t.Fatalf("archive job with a failed scheme settings query: %+v %v (%d queries)", result, err, len(queries))
	}
	failed = noTarget + "; scheme settings query failed (exit 65)"
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsFromXcent, `{"aps-environment":"production","com.apple.security.application-groups":["group.com.example"]}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsUnresolved, failed},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, failed},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsUnresolved, failed},
	})
}

// A build settings query whose cleanup is not confirmed, or that a signal
// ends, fails the archive job: it is not a clean failure.
func TestArchiveJobFailsWhenBuildSettingsQueryIsUnclean(t *testing.T) {
	for _, failing := range []string{"-scheme", "-alltargets"} {
		for _, outcome := range []ProcessResult{{ExitCode: 65}, {ExitCode: -1, Signal: "killed", CleanupOK: true}} {
			var archive Command
			runner := &fakeRunner{}
			play := archiveHook(t, archiveFixture(), &archive)
			runner.hook = func(ctx context.Context, c Command, out, errw io.Writer) (bool, ProcessResult, error) {
				if slices.Contains(c.Args, "-showBuildSettings") && slices.Contains(c.Args, failing) {
					return true, outcome, nil
				}
				if slices.Contains(c.Args, "-showBuildSettings") {
					writeBuildSettings(t, out, fixtureTargets(c.Dir, nil))
					return true, ProcessResult{CleanupOK: true}, nil
				}
				return play(ctx, c, out, errw)
			}
			engine := archiveEngine(t, runner)
			source, data := checkoutFixture(t, map[string]string{".macserve.json": archiveConfig, "App.xcodeproj/project.pbxproj": ""})
			result, err := engine.Execute(context.Background(), archiveTemplateJob(t), source, bytes.NewReader(data), nil, nil)
			if err == nil || !strings.Contains(err.Error(), "build settings") || result.State != model.Failed {
				t.Fatalf("archive job with a %+v %s settings query: %+v %v", outcome, failing, result, err)
			}
			for _, artifact := range result.Artifacts {
				if !strings.HasPrefix(artifact.Name, "evidence/") {
					t.Fatalf("exported %s", artifact.Name)
				}
			}
		}
	}
}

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

// The build settings' entitlements are expanded per target, a target
// without CODE_SIGN_ENTITLEMENTS requests none, and an .xcent, when Xcode
// wrote one, wins.
func TestArchiveManifestReadsBuildSettingsEntitlements(t *testing.T) {
	dir, workspace := archiveWorkspace(t, settingsFixture(notedEntitlements))
	settings := &archiveBuildSettings{workspace: dir, scheme: fixtureTargets(dir+"/checkout", appEntitlements(nil))}
	tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
	if err != nil {
		t.Fatal(err)
	}
	tree.root.Close()
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsFromBuildSettings, notedRequested},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
	})

	files := archiveFixture()
	files["checkout/App/App.entitlements"] = archiveFile{notedEntitlements, 0644}
	dir, workspace = archiveWorkspace(t, files)
	settings = &archiveBuildSettings{workspace: dir, scheme: fixtureTargets(dir+"/checkout", appEntitlements(nil))}
	tree, m, err = archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
	if err != nil {
		t.Fatal(err)
	}
	tree.root.Close()
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsFromXcent, `{"aps-environment":"production","com.apple.security.application-groups":["group.com.example"]}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
	})
}

// Entitlements reached through a symlink or a mount point, a hard link and
// an expansion past 64 KiB fail the archive: these are safety violations.
// Entitlements not below the checkout (never read) or a special, oversized
// or malformed file prove nothing: the app is sealed unresolved, saying
// why.
func TestArchiveManifestRefusesUnsafeBuildSettingsEntitlements(t *testing.T) {
	for name, tc := range map[string]struct {
		entitlements string
		targets      func(dir string) []map[string]string
		special      func(t *testing.T, dir string)
		want         string
		unresolved   bool
	}{
		"relative escape":            {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "../App.xcarchive/Info.plist"}), want: "not a file below the checkout", unresolved: true},
		"escape to checkout":         {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": ".."}), want: "not a file below the checkout", unresolved: true},
		"absolute outside workspace": {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "/etc/hosts"}), want: "not a file below the checkout", unresolved: true},
		"sibling workspace": {targets: func(dir string) []map[string]string {
			return app(map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "x/checkout/App/App.entitlements"})(dir)
		}, want: "not a file below the checkout", unresolved: true},
		"outside checkout": {targets: func(dir string) []map[string]string {
			return app(map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "/App.xcarchive/Info.plist"})(dir)
		}, want: "not a file below the checkout", unresolved: true},
		"derived data": {targets: func(dir string) []map[string]string {
			return app(map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "/derived-data/App.entitlements"})(dir)
		}, special: func(t *testing.T, dir string) {
			if err := os.MkdirAll(filepath.Join(dir, "derived-data"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(dir, "derived-data/App.entitlements"), notedEntitlements)
		}, want: "not a file below the checkout", unresolved: true},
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
		}, want: "not a singly linked regular file (mode 10000)", unresolved: true},
		"directory":                {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "App"}), want: "not a singly linked regular file (mode 40000)", unresolved: true},
		"oversized":                {entitlements: `{"k":"` + strings.Repeat("a", maxInfoPlistBytes) + `"}`, want: "exceed", unresolved: true},
		"not an object":            {entitlements: `["a"]`, want: "not a JSON object", unresolved: true},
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
			settings := &archiveBuildSettings{workspace: dir, scheme: targets(dir)}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if err == nil {
				tree.root.Close()
			}
			if tc.unresolved {
				if err != nil {
					t.Fatalf("unproven entitlements failed the archive: %v", err)
				}
				if b := appBundle(t, m); b.EntitlementsSource != EntitlementsUnresolved || !strings.Contains(b.UnresolvedReason, tc.want) {
					t.Fatalf("app %s %q, want unresolved with %s", b.EntitlementsSource, b.UnresolvedReason, tc.want)
				}
				return
			}
			if err == nil || !strings.Contains(fmt.Sprintf("%q", err.Error()), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

// Settings that leave unclear what a bundle requested (no producing row,
// producing rows that disagree, a CODE_SIGN_ENTITLEMENTS the settings do
// not name exactly) never fail the archive: the bundle is sealed
// unresolved, with the reason, and the others resolve.
func TestArchiveManifestLeavesUnclearBundlesUnresolved(t *testing.T) {
	for name, tc := range map[string]struct {
		targets func(dir string) []map[string]string
		bundle  string
		reason  string
	}{
		"unexpanded path":  {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "$(SRCROOT)/App/App.entitlements"}), bundle: fixtureApp, reason: "CODE_SIGN_ENTITLEMENTS of the producing target is not expanded"},
		"relative SRCROOT": {targets: app(map[string]string{"SRCROOT": "checkout"}), bundle: fixtureApp, reason: "the producing target has no absolute SRCROOT"},
		"no root app target": {targets: func(dir string) []map[string]string {
			return app(nil)(dir)[1:]
		}, bundle: fixtureApp, reason: noTarget},
		"no extension target": {targets: func(dir string) []map[string]string {
			return slices.Delete(app(nil)(dir), 1, 2)
		}, bundle: fixtureApp + "/PlugIns/Widget.appex", reason: noTarget},
		"identifier of another product": {targets: app(map[string]string{"FULL_PRODUCT_NAME": "Other.app"}), bundle: fixtureApp, reason: noTarget},
		"anonymous targets that differ": {targets: func(dir string) []map[string]string {
			rows := app(map[string]string{"PRODUCT_BUNDLE_IDENTIFIER": ""})(dir)
			return append(rows, app(map[string]string{"PRODUCT_BUNDLE_IDENTIFIER": "", "CODE_SIGN_ENTITLEMENTS": ""})(dir)[0])
		}, bundle: fixtureApp, reason: noTarget},
		"conflicting targets": {targets: func(dir string) []map[string]string {
			return append(app(nil)(dir), app(map[string]string{"CODE_SIGN_ENTITLEMENTS": ""})(dir)[0])
		}, bundle: fixtureApp, reason: "producing targets request different entitlements"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, workspace := archiveWorkspace(t, settingsFixture(notedEntitlements))
			settings := &archiveBuildSettings{workspace: dir, scheme: tc.targets(dir)}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if err != nil {
				t.Fatal(err)
			}
			tree.root.Close()
			want := map[string][2]string{
				fixtureApp:                               {EntitlementsFromBuildSettings, notedRequested},
				fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
				fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
				fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
			}
			want[tc.bundle] = [2]string{EntitlementsUnresolved, tc.reason}
			wantBundles(t, m, want)
		})
	}
}

// An -alltargets row without PRODUCT_BUNDLE_IDENTIFIER and without an
// INFOPLIST_FILE proving the identifier may be any unused target of that
// name: it never produces a bundle. The embedded Widget.appex, whose only
// same-named row is such a row, is unresolved, not none_declared.
func TestArchiveJobIgnoresAnonymousAllTargetsRow(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	unused := func(dir string) map[string]string {
		settings := target(dir, "Widget.appex", "", nil)
		delete(settings, "PRODUCT_BUNDLE_IDENTIFIER")
		return settings
	}
	result, m, err, _ := settingsJob(t, files, nil, func(dir string) []map[string]string {
		return fixtureTargets(dir, nil)[:1]
	}, func(dir string) []map[string]string {
		return []map[string]string{target(dir, "App.app", "com.example.app", nil), target(dir, "Watch.app", "com.example.app.watchkitapp", nil), target(dir, "Lib.framework", "com.example.lib", nil), unused(dir)}
	})
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job failed: %+v %v", result, err)
	}
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsUnresolved, noTarget},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
	})
}

// A reference in a selected, confined, well-formed entitlements plist that
// the worker cannot expand exactly leaves its bundle unresolved, with a
// bounded printable reason; the archive and the other bundles stand.
func TestArchiveManifestLeavesUnexpandableReferencesUnresolved(t *testing.T) {
	const prefix = `entitlements "checkout/App/App.entitlements": `
	for name, tc := range map[string]struct {
		entitlements string
		targets      func(dir string) []map[string]string
		want         string
	}{
		"undefined setting":  {entitlements: `{"keychain-access-groups":["$(NOT_A_SETTING)"]}`, want: `build setting NOT_A_SETTING in "$(NOT_A_SETTING)" is not defined`},
		"operator":           {entitlements: `{"keychain-access-groups":["$(PRODUCT_BUNDLE_IDENTIFIER:rfc1034identifier)"]}`, want: "unsupported build setting reference"},
		"nested reference":   {entitlements: `{"keychain-access-groups":["$($(PRODUCT_BUNDLE_IDENTIFIER))"]}`, want: "unsupported build setting reference"},
		"bare dollar":        {entitlements: `{"keychain-access-groups":["$PRODUCT_BUNDLE_IDENTIFIER"]}`, want: "unsupported '$'"},
		"unterminated":       {entitlements: `{"keychain-access-groups":["$(PRODUCT_BUNDLE_IDENTIFIER"]}`, want: "unterminated"},
		"unexpanded value":   {targets: app(map[string]string{"GROUP": "$(BASE).app"}), entitlements: `{"keychain-access-groups":["$(GROUP)"]}`, want: "build setting GROUP"},
		"reference in a key": {entitlements: `{"$(PRODUCT_BUNDLE_IDENTIFIER)":true}`, want: "holds a build setting reference"},
		"long and unicode":   {entitlements: `{"k":["é$(` + strings.Repeat("A", 5000) + `"]}`, want: "unterminated"},
	} {
		t.Run(name, func(t *testing.T) {
			dir, workspace := archiveWorkspace(t, settingsFixture(tc.entitlements))
			targets := app(nil)
			if tc.targets != nil {
				targets = tc.targets
			}
			settings := &archiveBuildSettings{workspace: dir, scheme: targets(dir)}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if err != nil {
				t.Fatal(err)
			}
			tree.root.Close()
			reason := m.Bundles[0].UnresolvedReason
			if m.Bundles[0].Path != "Products/Applications/App.app" || !strings.HasPrefix(reason, prefix) || !strings.Contains(reason, tc.want) || !reasonPattern.MatchString(reason) {
				t.Fatalf("%s reason %q, want %s…%s", m.Bundles[0].Path, reason, prefix, tc.want)
			}
			wantBundles(t, m, map[string][2]string{
				fixtureApp:                               {EntitlementsUnresolved, reason},
				fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
				fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
				fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
			})
		})
	}
}

// An .xcent is named for its product only: when an iOS and a watch
// Widget.appex are both archived, one Widget.appex.xcent certifies neither.
// The watch widget is resolved from its own target's row; the iOS widget,
// which no row produces, is unresolved. The uniquely named app keeps its
// .xcent.
func TestArchiveManifestDoesNotAttributeXcentToSameNamedBundles(t *testing.T) {
	files := archiveFixture()
	watchWidget := fixtureApp + "/Watch/Watch.app/PlugIns/Widget.appex"
	files[watchWidget+"/Info.plist"] = bundlePlist("com.example.app.watchkitapp.widget", "Widget", "XPC!", "1.4.0", "42")
	files[watchWidget+"/Widget"] = archiveFile{machOBinary, 0755}
	files[strings.TrimSuffix(appIntermediates, "/App.build")+"/Widget.build/Widget.appex.xcent"] = archiveFile{`{"com.apple.security.application-groups":["group.com.example.ios"]}`, 0644}
	files["checkout/WatchWidget/Widget.entitlements"] = archiveFile{`{"com.apple.security.application-groups":["group.com.example.watch"]}`, 0644}
	dir, workspace := archiveWorkspace(t, files)
	checkout := dir + "/checkout"
	targets := fixtureTargets(checkout, nil)
	settings := &archiveBuildSettings{workspace: dir, scheme: []map[string]string{
		targets[0], targets[2],
		target(checkout, "Widget.appex", "com.example.app.watchkitapp.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": "WatchWidget/Widget.entitlements"}),
	}}
	tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
	if err != nil {
		t.Fatal(err)
	}
	tree.root.Close()
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsFromXcent, `{"aps-environment":"production","com.apple.security.application-groups":["group.com.example"]}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsUnresolved, noTarget},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
		watchWidget:                              {EntitlementsFromBuildSettings, `{"com.apple.security.application-groups":["group.com.example.watch"]}`},
	})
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
	if charged := maxEntitlementsBytes - budget.left; len(encoded) != charged {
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
	all := allTargetsRecipe(run)
	wantAll := []string{"xcodebuild", "-configuration", "Release", "-sdk", "iphoneos", "CODE_SIGNING_ALLOWED=NO", "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42"}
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

// Seeded property: openWorkspaceFile opens a path, whatever its "", ".", ".."
// and symlink components, only when the kernel would resolve it, without a
// symlink, to the same file below top; it refuses everything else, also a
// file below the workspace's other directory.
func TestOpenWorkspaceFileProperty(t *testing.T) {
	for top, sibling := range map[string]string{"checkout": "derived-data", "derived-data": "checkout"} {
		t.Run(top, func(t *testing.T) { openWorkspaceFileProperty(t, top, sibling) })
	}
}

func openWorkspaceFileProperty(t *testing.T, top, sibling string) {
	dir := t.TempDir()
	for _, name := range []string{top + "/a/b/f", top + "/a/f", top + "/f", "f", sibling + "/f"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, name), name)
	}
	for link, target := range map[string]string{top + "/s": "a", top + "/a/l": "f", top + "/up": ".."} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	workspace := openWorkspace(t, dir)
	var stat unix.Stat_t
	if err := unix.Fstat(int(workspace.Fd()), &stat); err != nil {
		t.Fatal(err)
	}
	components := []string{top, "a", "a", "b", "s", "l", "up", sibling, "..", ".", "", "x"}
	opens := 0
	r := rand.New(rand.NewPCG(261, 1))
	for i := range 400 {
		parts := make([]string, 2+r.IntN(5))
		for j := range parts {
			parts[j] = components[r.IntN(len(components))]
		}
		if r.IntN(4) > 0 {
			parts[0] = top
		}
		if r.IntN(4) > 0 {
			parts[len(parts)-1] = "f"
		}
		name := dir + "/" + strings.Join(parts, "/")
		if r.IntN(20) == 0 {
			name = dir + "x/" + strings.Join(parts, "/")
		}
		file, rel, _, err := openWorkspaceFile(workspace, uint64(stat.Dev), dir, name, "entitlements", top)
		wantRel, ok := walkBelow(dir, top, name)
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
		if statErr != nil || lstatErr != nil || !os.SameFile(opened, resolved) || filepath.Clean(name) != filepath.Join(dir, rel) || !strings.HasPrefix(rel, top+"/") {
			t.Fatalf("case %d: %q opened %q, which the kernel resolves elsewhere (%v %v)", i, name, rel, statErr, lstatErr)
		}
	}
	if opens < 40 || opens > 360 {
		t.Fatalf("%d of 400 paths opened: the inputs miss a boundary", opens)
	}
}

// walkBelow is the path openWorkspaceFile should open for name below top,
// by lexical walk checked against the file system with Lstat.
func walkBelow(dir, top, name string) (string, bool) {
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
		case len(stack) == 0 && part != top:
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

// #265: known pieces past the budget are refused on either side of a
// reference the worker cannot expand; within it the first such reference is
// reported, and one whose end is not certain ends the count.
func TestExpandBuildSettingsChargesPastUnresolvedReference(t *testing.T) {
	big := strings.Repeat("a", 60<<10)
	lookup := func(name string) (string, bool) {
		value, ok := map[string]string{"BIG": big, "RAW": "$(BIG)", "PART": big + "$(BIG)"}[name]
		return value, ok
	}
	for s, want := range map[string]string{
		"$(BIG)$(BIG)$(NOT_A_SETTING)": "exceed",
		"$(NOT_A_SETTING)$(BIG)$(BIG)": "exceed",
		"$(RAW)$(BIG)$(BIG)":           "exceed",
		"$(PART)$(PART)":               "exceed",
		"$(BIG:lower)$(BIG)$(BIG)":     "exceed",
		"$(NOT_A_SETTING)$(RAW)$(BIG)": "NOT_A_SETTING in",
		"$(A$(B))$(BIG)$(BIG)":         "unsupported build setting reference",
		"$x$(BIG)$(BIG)":               "unsupported '$'",
	} {
		expanded, err := expandBuildSettings(s, lookup, &expansionBudget{left: maxEntitlementsBytes})
		if err == nil || expanded != "" || !strings.Contains(err.Error(), want) {
			t.Errorf("expanding %q: %d bytes, %v; want an error with %q", s, len(expanded), err, want)
		}
		if reference := (*unexpandableReference)(nil); errors.As(err, &reference) == (want == "exceed") {
			t.Errorf("expanding %q: wrong kind of error %T", s, err)
		}
	}
}

// The 64 KiB budget is exact: entitlements whose canonical JSON is
// exactly maxEntitlementsBytes are accepted, expanded or literal, and one
// byte more is refused, by the expansion and by the archive.
func TestEntitlementsBudgetEdges(t *testing.T) {
	// {"k":"…"} is 8 bytes around its value.
	for _, n := range []int{maxEntitlementsBytes - 8, maxEntitlementsBytes - 7} {
		fits := 8+n <= maxEntitlementsBytes
		big := strings.Repeat("a", n)
		budget := &expansionBudget{left: maxEntitlementsBytes}
		expanded, err := expandEntitlements(map[string]any{"k": "$(BIG)"}, func(name string) (string, bool) { return big, name == "BIG" }, budget)
		if (err == nil) != fits || (err != nil && !strings.Contains(err.Error(), "exceed")) {
			t.Fatalf("expanding to %d bytes: %v", 8+n, err)
		}
		if fits {
			if encoded, _ := json.Marshal(expanded); len(encoded) != maxEntitlementsBytes || budget.left != 0 {
				t.Fatalf("expanded to %d bytes, %d left", len(encoded), budget.left)
			}
		}
		for _, entitlements := range []string{`{"k":"$(BIG)"}`, `{"k":"` + big + `"}`} {
			dir, workspace := archiveWorkspace(t, settingsFixture(entitlements))
			settings := &archiveBuildSettings{workspace: dir, scheme: app(map[string]string{"BIG": big})(dir)}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if !fits {
				if err == nil || !strings.Contains(err.Error(), "exceed") {
					t.Fatalf("archived %d bytes of entitlements: %v", 8+n, err)
				}
				continue
			}
			if err != nil {
				t.Fatalf("archiving %d bytes of entitlements: %v", 8+n, err)
			}
			tree.root.Close()
			if b := m.Bundles[0]; len(b.Entitlements) != maxEntitlementsBytes || b.EntitlementsSource != EntitlementsFromBuildSettings {
				t.Fatalf("App.app requests %d bytes from %s", len(b.Entitlements), b.EntitlementsSource)
			}
		}
	}
}

// jsonPieces are valid UTF-8 string fragments encoding/json escapes, or
// not, in every way it can. Invalid UTF-8 never reaches expansion
// (TestDecodersNormalizeInvalidUTF8).
var jsonPieces = []string{"a", "é", "<", ">", "&", `"`, `\`, "\n", "\r", "\t", "\b", "\f", "\x00", "\x1f", "\x7f", "\u2028", "\u2029", "\ufffd", "😀", " "}

// The decoders feeding expansion (build settings rows, the decoded
// entitlements JSON) replace invalid UTF-8 with U+FFFD, so the exact-size
// contract only meets valid UTF-8; a raw invalid byte, which Go releases
// encode as \ufffd or as U+FFFD itself, is charged the larger.
func TestDecodersNormalizeInvalidUTF8(t *testing.T) {
	rows, err := parseBuildSettings([]byte("[{\"target\":\"T\",\"buildSettings\":{\"V\":\"a\xffb\xe2\x80\"}}]\n"))
	if err != nil || rows[0]["V"] != "a\ufffdb\ufffd\ufffd" {
		t.Fatalf("build settings %q %v", rows, err)
	}
	decoder := json.NewDecoder(strings.NewReader("{\"k\":\"a\xffb\"}"))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil || value["k"] != "a\ufffdb" {
		t.Fatalf("entitlements %q %v", value, err)
	}
	encoded, err := json.Marshal("\xff")
	if err != nil {
		t.Fatal(err)
	}
	if got := jsonStringLen("\xff"); got != 6 || len(encoded)-2 > got {
		t.Fatalf("jsonStringLen(\"\\xff\") = %d, encoded %s", got, encoded)
	}
}

// Seeded property: jsonStringLen is the length of encoding/json's encoding
// of a string, without its quotes.
func TestJSONStringLenProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(261, 3))
	for i := range 400 {
		var s strings.Builder
		for range r.IntN(12) {
			s.WriteString(jsonPieces[r.IntN(len(jsonPieces))])
		}
		encoded, err := json.Marshal(s.String())
		if err != nil {
			t.Fatal(err)
		}
		if got := jsonStringLen(s.String()); got != len(encoded)-2 {
			t.Fatalf("case %d: jsonStringLen(%q) = %d, encoded %s", i, s.String(), got, encoded)
		}
	}
}

// Seeded property: expandEntitlements charges exactly the length of the
// canonical JSON of what it returns.
func TestExpandEntitlementsChargeProperty(t *testing.T) {
	r := rand.New(rand.NewPCG(261, 4))
	text := func(refs bool) string {
		var s strings.Builder
		for range r.IntN(6) {
			if refs && r.IntN(4) == 0 {
				s.WriteString("$(V)")
				continue
			}
			s.WriteString(jsonPieces[r.IntN(len(jsonPieces))])
		}
		return s.String()
	}
	var value func(depth int) any
	value = func(depth int) any {
		switch k := r.IntN(7); {
		case k == 0 && depth < 3:
			m := map[string]any{}
			for range r.IntN(4) {
				m[text(false)] = value(depth + 1)
			}
			return m
		case k == 1 && depth < 3:
			a := make([]any, r.IntN(4))
			for i := range a {
				a[i] = value(depth + 1)
			}
			return a
		case k == 2:
			return json.Number([]string{"0", "-1", "3.25", "1e9"}[r.IntN(4)])
		case k == 3:
			return r.IntN(2) == 0
		case k == 4:
			return nil
		default:
			return text(true)
		}
	}
	for i := range 400 {
		v := text(false)
		lookup := func(name string) (string, bool) { return v, name == "V" }
		plist := map[string]any{}
		for range r.IntN(5) {
			plist[text(false)] = value(0)
		}
		budget := &expansionBudget{left: maxEntitlementsBytes}
		expanded, err := expandEntitlements(plist, lookup, budget)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		encoded, err := json.Marshal(expanded)
		if err != nil {
			t.Fatal(err)
		}
		if charged := maxEntitlementsBytes - budget.left; charged != len(encoded) {
			t.Fatalf("case %d: charged %d for %d bytes: %s", i, charged, len(encoded), encoded)
		}
	}
}

// Seeded property, its oracle built from explicit producer identities: each
// case chooses who produces the root app (a scheme row with its
// identifier, an -alltargets row with it, a scheme or -alltargets row
// without an identifier whose Info.plist proves it, or nobody), what each
// producer's CODE_SIGN_ENTITLEMENTS names, and decoys that never produce
// it (an unrelated same-named target, the identifier on another product,
// an -alltargets row with the identifier when the scheme has a producer,
// a same-named row without an identifier whose Info.plist is absent,
// missing, unexpandable or another bundle's), then asserts the sealed
// resolution: never an error, the producers' request, unresolved when no
// producer exists with any failed query in the reason.
func TestArchiveEntitlementsMatchProperty(t *testing.T) {
	dir := t.TempDir()
	checkout := dir + "/checkout"
	if err := os.MkdirAll(checkout, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"a": `{"k":"a"}`, "b": `{"k":"b"}`, "c": `{"k":"a"}`, "d": `{"g":"group.$(GROUP)"}`} {
		writeFile(t, checkout+"/"+name+".entitlements", content)
	}
	for name, content := range map[string]string{"own": `{"CFBundleIdentifier":"$(BASE).app"}`, "other": `{"CFBundleIdentifier":"com.example.other"}`, "macro": `{"CFBundleIdentifier":"$(PRODUCT_NAME:rfc1034identifier)"}`} {
		writeFile(t, checkout+"/"+name+".plist", content)
	}
	workspace := openWorkspace(t, dir)
	var stat unix.Stat_t
	if err := unix.Fstat(int(workspace.Fd()), &stat); err != nil {
		t.Fatal(err)
	}
	bundle := SignableBundle{Path: "Products/Applications/App.app", BundleID: "com.example.app", PackageType: "APPL"}
	const (
		schemeExact = iota
		allExact
		schemeAnonymous
		allAnonymous
		missing
	)
	// A producer's CODE_SIGN_ENTITLEMENTS choice: its value, and what it
	// requests (canonical JSON) or, when it names no file exactly, the
	// unresolved reason.
	type choice struct{ name, request, reason string }
	choices := []choice{
		{"", `{}`, ""},
		{"a.entitlements", `{"k":"a"}`, ""},
		{checkout + "/b.entitlements", `{"k":"b"}`, ""},
		{"c.entitlements", `{"k":"a"}`, ""},
		{"d.entitlements", `{"g":"group.1"}`, ""},
		{"$(SRCROOT)/a.entitlements", "", "CODE_SIGN_ENTITLEMENTS of the producing target is not expanded"},
		{"a.entitlements", "", "the producing target has no absolute SRCROOT"},
		{"missing.entitlements", "", `entitlements "checkout/missing.entitlements" of the producing target do not exist`},
	}
	row := func(product, id string, c choice) map[string]string {
		settings := map[string]string{"FULL_PRODUCT_NAME": product, "SRCROOT": checkout, "GROUP": "1"}
		if id != "absent" {
			settings["PRODUCT_BUNDLE_IDENTIFIER"] = id
		}
		if c.name != "" {
			settings["CODE_SIGN_ENTITLEMENTS"] = c.name
		}
		if c.reason == "the producing target has no absolute SRCROOT" {
			settings["SRCROOT"] = "checkout"
		}
		return settings
	}
	r := rand.New(rand.NewPCG(261, 2))
	counts := map[string]int{}
	// anonymous is a row of product without PRODUCT_BUNDLE_IDENTIFIER whose
	// INFOPLIST_FILE is plist ("" for none), absolute so a relative SRCROOT
	// does not matter.
	anonymous := func(product, plist string, c choice) map[string]string {
		settings := row(product, []string{"", "absent"}[r.IntN(2)], c)
		settings["BASE"] = "com.example"
		if plist != "" {
			settings["INFOPLIST_FILE"] = checkout + "/" + plist
		}
		return settings
	}
	decoy := choices[2]
	for i := range 600 {
		producer := r.IntN(5)
		var failures []string
		if r.IntN(4) == 0 {
			failures = []string{"project settings query failed (exit 65)"}
		}
		var scheme, all []map[string]string
		var produced []choice
		switch producer {
		case schemeExact, allExact:
			for range 1 + r.IntN(2) {
				c := choices[r.IntN(len(choices))]
				produced = append(produced, c)
				if producer == schemeExact {
					scheme = append(scheme, row("App.app", "com.example.app", c))
				} else {
					all = append(all, row("App.app", "com.example.app", c))
				}
			}
			if producer == schemeExact && r.IntN(2) == 0 {
				all = append(all, row("App.app", "com.example.app", decoy))
			}
		case schemeAnonymous, allAnonymous:
			c := choices[r.IntN(len(choices))]
			produced = append(produced, c)
			if producer == schemeAnonymous {
				scheme = append(scheme, anonymous("App.app", "own.plist", c))
			} else {
				all = append(all, anonymous("App.app", "own.plist", c))
			}
		}
		if r.IntN(2) == 0 {
			scheme = append(scheme, row("App.app", "com.example.other", decoy))
		}
		if r.IntN(2) == 0 {
			all = append(all, row("App.app", "com.example.other", decoy))
		}
		if r.IntN(2) == 0 {
			scheme = append(scheme, row("Other.app", "com.example.app", decoy))
		}
		if r.IntN(2) == 0 {
			all = append(all, anonymous("App.appex", "own.plist", decoy))
		}
		for _, rows := range []*[]map[string]string{&scheme, &all} {
			if r.IntN(2) == 0 {
				*rows = append(*rows, anonymous("App.app", []string{"", "other.plist", "macro.plist", "missing.plist"}[r.IntN(4)], decoy))
			}
		}
		r.Shuffle(len(scheme), func(i, j int) { scheme[i], scheme[j] = scheme[j], scheme[i] })
		r.Shuffle(len(all), func(i, j int) { all[i], all[j] = all[j], all[i] })

		settings := &archiveBuildSettings{workspace: dir, scheme: scheme, all: all, failures: failures}
		got, err := settings.entitlements(context.Background(), workspace, uint64(stat.Dev), bundle, jsonPlists)
		if err != nil {
			t.Fatalf("case %d: resolution failed the archive: %v", i, err)
		}
		counts[got.source]++
		fail := func(want string) {
			t.Fatalf("case %d (producer %d, produced %+v): got %s %s (%s), want %s\nscheme %v\nall %v", i, producer, produced, got.source, got.request.canonical, got.reason, want, scheme, all)
		}
		if len(produced) == 0 {
			if want := strings.Join(append([]string{noTarget}, failures...), "; "); got.source != EntitlementsUnresolved || got.reason != want {
				fail("unresolved: " + want)
			}
			continue
		}
		var reasons []string
		requests := map[string]bool{}
		declared := false
		for _, c := range produced {
			if c.reason != "" {
				reasons = append(reasons, c.reason)
				continue
			}
			requested, _ := canonical(t, c.request)
			requests[string(requested)] = true
			declared = declared || c.name != ""
		}
		switch {
		case len(reasons) > 0:
			if got.source != EntitlementsUnresolved || !slices.Contains(reasons, got.reason) {
				fail(fmt.Sprintf("unresolved: one of %q", reasons))
			}
		case len(requests) > 1:
			if got.source != EntitlementsUnresolved || got.reason != "producing targets request different entitlements" {
				fail("unresolved: different entitlements")
			}
		default:
			want := EntitlementsNoneDeclared
			if declared {
				want = EntitlementsFromBuildSettings
			}
			if got.source != want || !requests[string(got.request.canonical)] {
				fail(fmt.Sprintf("%s %v", want, requests))
			}
		}
	}
	if counts[EntitlementsUnresolved] == 0 || counts[EntitlementsFromBuildSettings] == 0 || counts[EntitlementsNoneDeclared] == 0 {
		t.Fatalf("outcomes %v do not cover every source", counts)
	}
}

// derivedInfoPlist is where a legacy target's build phase generates its
// Info.plist: job-local DerivedData, outside the checkout.
const derivedInfoPlist = "derived-data/Build/Intermediates.noindex/ArchiveIntermediates/App/IntermediateBuildFilesPath/App.build/Release-iphoneos/App.build/DerivedSources/App-Info.plist"

// anonymousTarget is a target row without PRODUCT_BUNDLE_IDENTIFIER whose
// INFOPLIST_FILE is plist.
func anonymousTarget(checkout, product, plist string, extra map[string]string) map[string]string {
	settings := target(checkout, product, "", extra)
	delete(settings, "PRODUCT_BUNDLE_IDENTIFIER")
	settings["INFOPLIST_FILE"] = plist
	return settings
}

// A legacy app without PRODUCT_BUNDLE_IDENTIFIER or entitlements whose
// INFOPLIST_FILE is generated into the job's DerivedData
// ($(DERIVED_FILE_DIR)) resolves (#270). A plist outside the job's checkout
// and DerivedData, one inside DerivedData that is linked or cannot be opened
// and an unreadable checked-in one prove nothing: the archive seals with the
// app unresolved.
func TestArchiveManifestSealsWithGeneratedInfoPlist(t *testing.T) {
	replaceDerived := func(link func(oldname, newname string) error) func(t *testing.T, dir string) string {
		return func(t *testing.T, dir string) string {
			plist := filepath.Join(dir, derivedInfoPlist)
			if err := os.Rename(plist, plist+".real"); err != nil {
				t.Fatal(err)
			}
			if err := link(plist+".real", plist); err != nil {
				t.Fatal(err)
			}
			return plist
		}
	}
	for name, plist := range map[string]func(t *testing.T, dir string) string{
		"derived data": func(_ *testing.T, dir string) string { return dir + "/" + derivedInfoPlist },
		"outside the job": func(t *testing.T, _ string) string {
			plist := filepath.Join(t.TempDir(), "derived-data", "Info.plist")
			if err := os.Mkdir(filepath.Dir(plist), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, plist, `{"CFBundleIdentifier":"com.example.app"}`)
			return plist
		},
		"elsewhere in the job": func(t *testing.T, dir string) string {
			writeFile(t, filepath.Join(dir, "Info.plist"), `{"CFBundleIdentifier":"com.example.app"}`)
			return dir + "/derived-data/../Info.plist"
		},
		"derived data over-long name": func(_ *testing.T, dir string) string {
			return dir + "/derived-data/" + strings.Repeat("a", 300) + "/Info.plist"
		},
		"derived data symlink":   replaceDerived(os.Symlink),
		"derived data hard link": replaceDerived(os.Link),
		"derived data symlinked directory": func(t *testing.T, dir string) string {
			if err := os.Symlink(filepath.Dir(filepath.Join(dir, derivedInfoPlist)), filepath.Join(dir, "derived-data/Link")); err != nil {
				t.Fatal(err)
			}
			return dir + "/derived-data/Link/App-Info.plist"
		},
		"unreadable": func(t *testing.T, dir string) string {
			if os.Geteuid() == 0 {
				t.Skip("root reads any file")
			}
			if err := os.Chmod(filepath.Join(dir, "checkout/App/Info.plist"), 0); err != nil {
				t.Fatal(err)
			}
			return "App/Info.plist"
		},
	} {
		t.Run(name, func(t *testing.T) {
			files := settingsFixture(`{}`)
			files[derivedInfoPlist] = archiveFile{`{"CFBundleIdentifier":"com.example.app"}`, 0644}
			files["checkout/App/Info.plist"] = archiveFile{`{"CFBundleIdentifier":"com.example.app"}`, 0644}
			dir, workspace := archiveWorkspace(t, files)
			checkout := dir + "/checkout"
			rows := fixtureTargets(checkout, nil)
			rows[0] = anonymousTarget(checkout, "App.app", plist(t, dir), nil)
			settings := &archiveBuildSettings{workspace: dir, scheme: rows, all: rows}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
			if err != nil {
				t.Fatalf("generated Info.plist failed the archive: %v", err)
			}
			tree.root.Close()
			app := [2]string{EntitlementsUnresolved, noTarget}
			if name == "derived data" {
				app = [2]string{EntitlementsNoneDeclared, `{}`}
			}
			wantBundles(t, m, map[string][2]string{
				fixtureApp:                               app,
				fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsNoneDeclared, `{}`},
				fixtureApp + "/Frameworks/Lib.framework": {EntitlementsUnresolved, noTarget},
				fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
			})
		})
	}
}

// An Info.plist path that enters the checkout and is unsafe there fails the
// archive, also when it would lead on into DerivedData.
func TestArchiveManifestRefusesUnsafeCheckoutInfoPlist(t *testing.T) {
	for name, tc := range map[string]struct {
		special func(dir string) error
		plist   string
		want    string
	}{
		"hard link": {func(dir string) error {
			return os.Link(filepath.Join(dir, "checkout/App/Info.plist"), filepath.Join(dir, "checkout/Copy.plist"))
		}, "checkout/App/Info.plist", "not a singly linked regular file"},
		"through a checkout symlink into derived data": {func(dir string) error {
			return os.Symlink("App", filepath.Join(dir, "checkout/link"))
		}, "checkout/link/../../" + derivedInfoPlist, `open "checkout/link"`},
	} {
		t.Run(name, func(t *testing.T) {
			files := settingsFixture(`{}`)
			files[derivedInfoPlist] = archiveFile{`{"CFBundleIdentifier":"com.example.app"}`, 0644}
			files["checkout/App/Info.plist"] = archiveFile{`{"CFBundleIdentifier":"com.example.app"}`, 0644}
			dir, workspace := archiveWorkspace(t, files)
			if err := tc.special(dir); err != nil {
				t.Fatal(err)
			}
			rows := fixtureTargets(dir+"/checkout", nil)
			rows[0] = anonymousTarget(dir+"/checkout", "App.app", dir+"/"+tc.plist, nil)
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, &archiveBuildSettings{workspace: dir, scheme: rows, all: rows})
			if err == nil {
				tree.root.Close()
				t.Fatalf("sealed: %+v", m.Bundles)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}

// A generated Info.plist that changes while it is read is an inconsistent
// read, which is read again, not a missing proof.
func TestArchiveManifestReadsAChangedGeneratedInfoPlistAgain(t *testing.T) {
	files := settingsFixture(`{}`)
	files[derivedInfoPlist] = archiveFile{`{"CFBundleIdentifier":"com.example.app"}`, 0644}
	dir, workspace := archiveWorkspace(t, files)
	var plist unix.Stat_t
	if err := unix.Lstat(filepath.Join(dir, derivedInfoPlist), &plist); err != nil {
		t.Fatal(err)
	}
	saved := fstatFD
	t.Cleanup(func() { fstatFD = saved })
	reads := 0
	fstatFD = func(fd int, st *unix.Stat_t) error {
		err := saved(fd, st)
		if st.Ino == plist.Ino && st.Dev == plist.Dev {
			for range reads {
				st.Ctim.Sec++
			}
			reads++
		}
		return err
	}
	rows := fixtureTargets(dir+"/checkout", nil)
	rows[0] = anonymousTarget(dir+"/checkout", "App.app", dir+"/"+derivedInfoPlist, nil)
	tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, &archiveBuildSettings{workspace: dir, scheme: rows, all: rows})
	if err == nil {
		tree.root.Close()
		t.Fatalf("sealed: %+v", m.Bundles)
	}
	if !errors.Is(err, evidence.ErrChanged) {
		t.Fatalf("got %v, want %v", err, evidence.ErrChanged)
	}
}

// An unrelated same-named scheme target generates its Info.plist into
// DerivedData: it proves another identifier, and the embedded extension's exact
// project row resolves it.
func TestArchiveManifestSkipsGeneratedInfoPlistDecoy(t *testing.T) {
	files := settingsFixture(`{}`)
	files[derivedInfoPlist] = archiveFile{`{"CFBundleIdentifier":"com.example.legacy.widget"}`, 0644}
	files["checkout/Widget/Widget.entitlements"] = archiveFile{`{"com.apple.security.application-groups":["group.com.example.app"]}`, 0644}
	dir, workspace := archiveWorkspace(t, files)
	checkout := dir + "/checkout"
	scheme := []map[string]string{target(checkout, "App.app", "com.example.app", nil), anonymousTarget(checkout, "Widget.appex", dir+"/"+derivedInfoPlist, nil)}
	all := []map[string]string{scheme[0], target(checkout, "Watch.app", "com.example.app.watchkitapp", nil), target(checkout, "Lib.framework", "com.example.lib", nil),
		target(checkout, "Widget.appex", "com.example.app.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Widget/Widget.entitlements"})}
	settings := &archiveBuildSettings{workspace: dir, scheme: scheme, all: all}
	tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
	if err != nil {
		t.Fatalf("generated decoy Info.plist failed the archive: %v", err)
	}
	tree.root.Close()
	wantBundles(t, m, map[string][2]string{
		fixtureApp:                               {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/PlugIns/Widget.appex":     {EntitlementsFromBuildSettings, `{"com.apple.security.application-groups":["group.com.example.app"]}`},
		fixtureApp + "/Frameworks/Lib.framework": {EntitlementsNoneDeclared, `{}`},
		fixtureApp + "/Watch/Watch.app":          {EntitlementsNoneDeclared, `{}`},
	})
}

// permutations calls f with every ordering of rows.
func permutations(rows []map[string]string, f func([]map[string]string)) {
	var permute func(int)
	permute = func(k int) {
		if k == len(rows) {
			f(slices.Clone(rows))
			return
		}
		for i := k; i < len(rows); i++ {
			rows[k], rows[i] = rows[i], rows[k]
			permute(k + 1)
			rows[k], rows[i] = rows[i], rows[k]
		}
	}
	permute(0)
}

// The outcome of sealing never depends on the settings rows' order: an
// anonymous row whose Info.plist lies behind a symlink (a refusal), one
// whose Info.plist is generated into DerivedData and one whose checked-in
// Info.plist prove the widget and resolve it in every order when they request
// the same entitlements, and leave it unresolved in every order when they do
// not; producing rows of which one names unexpanded entitlements and
// one symlinked entitlements fail in every order, with the same error.
func TestArchiveManifestIsRowOrderIndependent(t *testing.T) {
	files := settingsFixture(`{}`)
	files[derivedInfoPlist] = archiveFile{`{"CFBundleIdentifier":"com.example.app.widget"}`, 0644}
	files["checkout/Real/Info.plist"] = archiveFile{`{"CFBundleIdentifier":"com.example.app.widget"}`, 0644}
	files["checkout/Widget/Info.plist"] = archiveFile{`{"CFBundleIdentifier":"com.example.app.widget"}`, 0644}
	files["checkout/Widget/Widget.entitlements"] = archiveFile{`{"com.apple.security.application-groups":["group.com.example.app"]}`, 0644}
	dir, workspace := archiveWorkspace(t, files)
	checkout := dir + "/checkout"
	if err := os.Symlink("Real", filepath.Join(checkout, "Link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../Widget/Widget.entitlements", filepath.Join(checkout, "Real/Widget.entitlements")); err != nil {
		t.Fatal(err)
	}
	seal := func(rows []map[string]string) (string, error) {
		all := append(fixtureTargets(checkout, nil)[:1], target(checkout, "Watch.app", "com.example.app.watchkitapp", nil), target(checkout, "Lib.framework", "com.example.lib", nil))
		settings := &archiveBuildSettings{workspace: dir, scheme: all, all: append(slices.Clone(all), rows...)}
		tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
		if err != nil {
			return "", err
		}
		tree.root.Close()
		data, err := json.Marshal(m.Bundles)
		return string(data), err
	}

	requested := map[string]string{"CODE_SIGN_ENTITLEMENTS": "Widget/Widget.entitlements"}
	for want, generated := range map[string]map[string]string{
		"group.com.example.app":                            requested,
		"producing targets request different entitlements": nil,
	} {
		identity := []map[string]string{
			anonymousTarget(checkout, "Widget.appex", "Link/Info.plist", nil),
			anonymousTarget(checkout, "Widget.appex", dir+"/"+derivedInfoPlist, generated),
			anonymousTarget(checkout, "Widget.appex", "Widget/Info.plist", requested),
		}
		var first string
		permutations(identity, func(rows []map[string]string) {
			got, err := seal(rows)
			if err != nil {
				t.Fatalf("order %v failed the archive: %v", rows, err)
			}
			if !strings.Contains(got, want) {
				t.Fatalf("manifest lacks %q: %s", want, got)
			}
			if first == "" {
				first = got
			} else if got != first {
				t.Fatalf("manifest depends on row order:\n%s\n%s", first, got)
			}
		})
	}

	entitlements := []map[string]string{
		target(checkout, "Widget.appex", "com.example.app.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": "$(SRCROOT)/Widget/Widget.entitlements"}),
		target(checkout, "Widget.appex", "com.example.app.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Real/Widget.entitlements"}),
	}
	var firstErr error
	permutations(entitlements, func(rows []map[string]string) {
		_, err := seal(rows)
		if err == nil {
			t.Fatalf("order %v sealed symlinked entitlements", rows)
		}
		if firstErr == nil {
			firstErr = err
		} else if err.Error() != firstErr.Error() {
			t.Fatalf("error depends on row order: %v, %v", firstErr, err)
		}
	})
}

// A scheme target whose Info.plist lies behind a symlink may be the widget's:
// another target of the project that names the widget's identifier does not
// speak for it, so the archive fails (#268).
func TestArchiveManifestSchemeFailureIsNotMasked(t *testing.T) {
	files := settingsFixture(`{}`)
	files["checkout/Real/Info.plist"] = archiveFile{`{"CFBundleIdentifier":"com.example.app.widget"}`, 0644}
	files["checkout/Decoy/Decoy.entitlements"] = archiveFile{`{"com.apple.security.application-groups":["group.decoy"]}`, 0644}
	dir, workspace := archiveWorkspace(t, files)
	checkout := dir + "/checkout"
	if err := os.Symlink("Real", filepath.Join(checkout, "Link")); err != nil {
		t.Fatal(err)
	}
	scheme := []map[string]string{target(checkout, "App.app", "com.example.app", nil), target(checkout, "Watch.app", "com.example.app.watchkitapp", nil), target(checkout, "Lib.framework", "com.example.lib", nil),
		anonymousTarget(checkout, "Widget.appex", "Link/Info.plist", nil)}
	all := append(slices.Clone(scheme), target(checkout, "Widget.appex", "com.example.app.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Decoy/Decoy.entitlements"}))
	settings := &archiveBuildSettings{workspace: dir, scheme: scheme, all: all}
	tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, settings)
	if err == nil {
		tree.root.Close()
		t.Fatalf("the decoy target masked the scheme's failure: %+v", m.Bundles)
	}
	if !strings.Contains(err.Error(), "checkout/Link") {
		t.Fatalf("got %v, want the scheme target's failure", err)
	}
}

// A decoder that fails itself fails the archive; only malformed bytes leave
// the bundle unresolved (#268).
func TestArchiveManifestDecoderFailure(t *testing.T) {
	for name, tc := range map[string]struct {
		failure    error
		unresolved bool
	}{
		"timeout":   {failure: fmt.Errorf("plutil: %w", context.DeadlineExceeded)},
		"launch":    {failure: errors.New("plutil: fork/exec: resource temporarily unavailable")},
		"missing":   {failure: fmt.Errorf("plutil: %w", &fs.PathError{Op: "fork/exec", Path: "/usr/bin/plutil", Err: fs.ErrNotExist})},
		"malformed": {failure: fmt.Errorf("%w: bad", ErrMalformedPlist), unresolved: true},
	} {
		t.Run(name, func(t *testing.T) {
			const marker = `{"marker":"entitlements"}`
			dir, workspace := archiveWorkspace(t, settingsFixture(marker))
			decode := func(ctx context.Context, data []byte) ([]byte, error) {
				if string(data) == marker {
					return nil, tc.failure
				}
				return jsonPlists(ctx, data)
			}
			settings := &archiveBuildSettings{workspace: dir, scheme: app(nil)(dir)}
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, decode, fixtureLimits, settings)
			if err == nil {
				tree.root.Close()
			}
			if !tc.unresolved {
				if !errors.Is(err, tc.failure) {
					t.Fatalf("got %v, want the decoder's failure", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if b := appBundle(t, m); b.EntitlementsSource != EntitlementsUnresolved {
				t.Fatalf("app %s, want unresolved", b.EntitlementsSource)
			}
		})
	}
}

// A decoder that fails itself on a scheme target's Info.plist, checked in or
// generated, fails the archive too: a project target naming the bundle does
// not speak for it.
func TestArchiveManifestInfoPlistDecoderFailure(t *testing.T) {
	timeout := fmt.Errorf("plutil: %w", context.DeadlineExceeded)
	missing := fmt.Errorf("plutil: %w", &fs.PathError{Op: "fork/exec", Path: "/usr/bin/plutil", Err: fs.ErrNotExist})
	for name, tc := range map[string]struct {
		failure error
		plist   string
	}{
		"timeout":           {timeout, "checkout/Widget/Info.plist"},
		"missing":           {missing, "checkout/Widget/Info.plist"},
		"generated timeout": {timeout, derivedInfoPlist},
		"generated missing": {missing, derivedInfoPlist},
	} {
		t.Run(name, func(t *testing.T) {
			failure := tc.failure
			const marker = `{"CFBundleIdentifier":"com.example.app.widget","marker":true}`
			files := settingsFixture(`{}`)
			files[tc.plist] = archiveFile{marker, 0644}
			files["checkout/Decoy/Decoy.entitlements"] = archiveFile{`{"com.apple.security.application-groups":["group.decoy"]}`, 0644}
			dir, workspace := archiveWorkspace(t, files)
			checkout := dir + "/checkout"
			decode := func(ctx context.Context, data []byte) ([]byte, error) {
				if string(data) == marker {
					return nil, failure
				}
				return jsonPlists(ctx, data)
			}
			scheme := []map[string]string{target(checkout, "App.app", "com.example.app", nil), target(checkout, "Watch.app", "com.example.app.watchkitapp", nil), target(checkout, "Lib.framework", "com.example.lib", nil),
				anonymousTarget(checkout, "Widget.appex", dir+"/"+tc.plist, nil)}
			all := append(slices.Clone(scheme), target(checkout, "Widget.appex", "com.example.app.widget", map[string]string{"CODE_SIGN_ENTITLEMENTS": "Decoy/Decoy.entitlements"}))
			tree, m, err := archiveManifest(context.Background(), workspace, fixtureRelease, decode, fixtureLimits, &archiveBuildSettings{workspace: dir, scheme: scheme, all: all})
			if err == nil {
				tree.root.Close()
				t.Fatalf("the decoder's failure was ignored: %+v", m.Bundles)
			}
			if !errors.Is(err, failure) {
				t.Fatalf("got %v, want the decoder's failure", err)
			}
		})
	}
}

// plutil refusing the bytes is ErrMalformedPlist; plutil not running (on
// Linux it does not exist, elsewhere its context has ended) is not.
func TestPlutilFailureClasses(t *testing.T) {
	if runtime.GOOS == "darwin" {
		if _, err := plutilJSON(context.Background(), []byte("<plist><dict>")); !errors.Is(err, ErrMalformedPlist) {
			t.Fatalf("malformed plist: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	if runtime.GOOS == "darwin" {
		cancel()
	}
	defer cancel()
	if _, err := plutilJSON(ctx, []byte(`{}`)); err == nil || errors.Is(err, ErrMalformedPlist) {
		t.Fatalf("plutil that did not run: %v", err)
	}
}

// The shared plist reader names the file by the caller's kind.
func TestReadCheckoutPlistNamesKind(t *testing.T) {
	dir := t.TempDir()
	device := func(t *testing.T) uint64 {
		var stat unix.Stat_t
		if err := unix.Stat(dir, &stat); err != nil {
			t.Fatal(err)
		}
		return uint64(stat.Dev)
	}(t)
	for name, setup := range map[string]func(path string){
		"oversized": func(path string) { writeFile(t, path, strings.Repeat("a", maxInfoPlistBytes+1)) },
		"hard link": func(path string) {
			writeFile(t, path, `{}`)
			if err := os.Link(path, path+".copy"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".plist")
			setup(path)
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			_, err = readCheckoutPlist(context.Background(), file, "Info.plist", device, 0, "Info.plist", jsonPlists)
			if err == nil || !strings.HasPrefix(strings.TrimPrefix(err.Error(), "archive refused: "), `Info.plist "Info.plist"`) {
				t.Fatalf("got %v, want an Info.plist diagnostic", err)
			}
		})
	}
}
