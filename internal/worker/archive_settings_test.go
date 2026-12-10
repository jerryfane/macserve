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

// Xcode's unsigned archive (CODE_SIGNING_ALLOWED=NO) writes no .xcent, so an
// archive job reads each target's CODE_SIGN_ENTITLEMENTS from the checkout,
// found with a build settings query that repeats the archive's xcodebuild
// invocation, and the signing manifest requests them, build settings
// expanded and the profile-resolved prefixes left to the signer.
func TestArchiveJobRequestsCodeSignEntitlementsWithoutXcent(t *testing.T) {
	files := archiveFixture()
	delete(files, appIntermediates+"/App.app.xcent")
	var archive, query Command
	runner := &fakeRunner{}
	play := archiveHook(t, files, &archive)
	runner.hook = func(ctx context.Context, c Command, out, errw io.Writer) (bool, ProcessResult, error) {
		if !slices.Contains(c.Args, "-showBuildSettings") {
			return play(ctx, c, out, errw)
		}
		query = c
		settings := []map[string]any{
			{"target": "App", "buildSettings": map[string]string{"FULL_PRODUCT_NAME": "App.app", "SRCROOT": c.Dir, "CODE_SIGN_ENTITLEMENTS": "App/App.entitlements", "PRODUCT_BUNDLE_IDENTIFIER": "com.example.app"}},
			{"target": "Widget", "buildSettings": map[string]string{"FULL_PRODUCT_NAME": "Widget.appex", "SRCROOT": c.Dir, "CODE_SIGN_ENTITLEMENTS": c.Dir + "/Widget/Widget.entitlements"}},
			{"target": "Lib", "buildSettings": map[string]string{"FULL_PRODUCT_NAME": "Lib.framework", "SRCROOT": c.Dir}},
		}
		data, err := json.MarshalIndent(settings, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(out, "Command line invocation:\n    xcodebuild -showBuildSettings\n\nResolve Package Graph\n\n%s\n", data)
		return true, ProcessResult{CleanupOK: true}, nil
	}
	engine := archiveEngine(t, runner)
	job := archiveTemplateJob(t)
	source, data := checkoutFixture(t, map[string]string{
		".macserve.json":             archiveConfig,
		"App/App.entitlements":       notedEntitlements,
		"Widget/Widget.entitlements": `{"com.apple.security.application-groups":["group.com.example"]}`,
	})
	result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("archive job failed: %+v %v", result, err)
	}
	var manifest []byte
	for _, artifact := range result.Artifacts {
		if artifact.Name == profiles.SigningManifestArtifact {
			path, err := engine.ArtifactPath(job.ID, artifact.ID)
			if err != nil {
				t.Fatal(err)
			}
			if manifest, err = os.ReadFile(path); err != nil {
				t.Fatal(err)
			}
		}
	}
	m, err := ParseSigningManifest(manifest, fixtureRelease)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"App.app":       notedRequested,
		"Widget.appex":  `{"com.apple.security.application-groups":["group.com.example"]}`,
		"Lib.framework": `{}`,
		"Watch.app":     `{}`,
	}
	for _, bundle := range m.Bundles {
		requested, _ := canonical(t, want[filepath.Base(bundle.Path)])
		if !bytes.Equal(bundle.Entitlements, requested) {
			t.Fatalf("%s requests %s, want %s", bundle.Path, bundle.Entitlements, requested)
		}
	}
	workspace := filepath.Dir(archive.Dir)
	wantQuery := []string{"xcodebuild", "-project", "App.xcodeproj", "-scheme", "App", "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-derivedDataPath", filepath.Join(workspace, "derived-data"), "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "-showBuildSettings", "-json", "-jobs", "4", "CODE_SIGNING_ALLOWED=NO"}
	if query.Executable != "/usr/bin/xcrun" || !slices.Equal(query.Args, wantQuery) || query.Dir != archive.Dir {
		t.Fatalf("build settings query %s %q in %s\nwant %q in %s", query.Executable, query.Args, query.Dir, wantQuery, archive.Dir)
	}
}

// A failed build settings query fails the archive job.
func TestArchiveJobFailsWhenBuildSettingsQueryFails(t *testing.T) {
	var archive Command
	runner := &fakeRunner{}
	play := archiveHook(t, archiveFixture(), &archive)
	runner.hook = func(ctx context.Context, c Command, out, errw io.Writer) (bool, ProcessResult, error) {
		if slices.Contains(c.Args, "-showBuildSettings") {
			return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
		}
		return play(ctx, c, out, errw)
	}
	engine := archiveEngine(t, runner)
	source, data := checkoutFixture(t, map[string]string{".macserve.json": archiveConfig})
	result, err := engine.Execute(context.Background(), archiveTemplateJob(t), source, bytes.NewReader(data), nil, nil)
	if err == nil || !strings.Contains(err.Error(), "archive build settings") || result.State != model.Failed {
		t.Fatalf("archive job with a failed settings query: %+v %v", result, err)
	}
	for _, artifact := range result.Artifacts {
		if !strings.HasPrefix(artifact.Name, "evidence/") {
			t.Fatalf("exported %s", artifact.Name)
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

// appSettings are the App target's build settings in workspace dir, with
// overrides.
func appSettings(dir string, overrides map[string]string) map[string]string {
	settings := map[string]string{"FULL_PRODUCT_NAME": "App.app", "SRCROOT": dir + "/checkout", "CODE_SIGN_ENTITLEMENTS": "App/App.entitlements", "PRODUCT_BUNDLE_IDENTIFIER": "com.example.app"}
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

// The build settings' entitlements are expanded per target; a bundle no
// target produces (an embedded one) requests none, and an .xcent, when
// Xcode wrote one, wins.
func TestArchiveManifestReadsBuildSettingsEntitlements(t *testing.T) {
	dir, workspace := archiveWorkspace(t, settingsFixture(notedEntitlements))
	settings := &archiveBuildSettings{workspace: dir, products: map[string][]map[string]string{"App.app": {appSettings(dir, nil)}}}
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
	settings = &archiveBuildSettings{workspace: dir, products: map[string][]map[string]string{"App.app": {appSettings(dir, nil)}}}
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
// expand exactly, a root app no target produces and targets that disagree
// all refuse the archive.
func TestArchiveManifestRefusesUnsafeBuildSettingsEntitlements(t *testing.T) {
	for name, tc := range map[string]struct {
		entitlements string
		targets      func(dir string) map[string][]map[string]string
		special      func(t *testing.T, dir string)
		want         string
	}{
		"relative escape":            {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "../App.xcarchive/Info.plist"}), want: "not a file below the checkout"},
		"escape to checkout":         {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": ".."}), want: "not a file below the checkout"},
		"absolute outside workspace": {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "/etc/hosts"}), want: "not a file below the checkout"},
		"sibling workspace": {targets: func(dir string) map[string][]map[string]string {
			return map[string][]map[string]string{"App.app": {appSettings(dir, map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "x/checkout/App/App.entitlements"})}}
		}, want: "not a file below the checkout"},
		"outside checkout": {targets: func(dir string) map[string][]map[string]string {
			return map[string][]map[string]string{"App.app": {appSettings(dir, map[string]string{"CODE_SIGN_ENTITLEMENTS": dir + "/App.xcarchive/Info.plist"})}}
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
		"unexpanded value":   {targets: app(map[string]string{"PRODUCT_BUNDLE_IDENTIFIER": "$(BASE).app"}), entitlements: `{"keychain-access-groups":["$(PRODUCT_BUNDLE_IDENTIFIER)"]}`, want: "is not expanded"},
		"reference in a key": {entitlements: `{"$(PRODUCT_BUNDLE_IDENTIFIER)":true}`, want: "holds a build setting reference"},
		"unexpanded path":    {targets: app(map[string]string{"CODE_SIGN_ENTITLEMENTS": "$(SRCROOT)/App/App.entitlements"}), want: "is not expanded"},
		"relative SRCROOT":   {targets: app(map[string]string{"SRCROOT": "checkout"}), want: "no absolute SRCROOT"},
		"no root app target": {targets: func(dir string) map[string][]map[string]string {
			return map[string][]map[string]string{"Widget.appex": {appSettings(dir, map[string]string{"FULL_PRODUCT_NAME": "Widget.appex"})}}
		}, want: `no target producing \"App.app\"`},
		"conflicting targets": {targets: func(dir string) map[string][]map[string]string {
			return map[string][]map[string]string{"App.app": {appSettings(dir, nil), appSettings(dir, map[string]string{"CODE_SIGN_ENTITLEMENTS": ""})}}
		}, want: `conflicting entitlements for \"App.app\"`},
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
			settings := &archiveBuildSettings{workspace: dir, products: targets(dir)}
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

// app is the App target alone, with overrides.
func app(overrides map[string]string) func(dir string) map[string][]map[string]string {
	return func(dir string) map[string][]map[string]string {
		return map[string][]map[string]string{"App.app": {appSettings(dir, overrides)}}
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

// The query is the archive invocation without its action and archive path.
func TestArchiveSettingsRecipe(t *testing.T) {
	run := model.Command{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "-workspace", "ios/Runner.xcworkspace", "-scheme", "Runner", "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-archivePath", "${WORKSPACE}/App.xcarchive", "-derivedDataPath", "${DERIVED_DATA}", "CODE_SIGNING_ALLOWED=NO", "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "archive"}}
	got, err := archiveSettingsRecipe(run)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"xcodebuild", "-workspace", "ios/Runner.xcworkspace", "-scheme", "Runner", "-configuration", "Release", "-sdk", "iphoneos", "-destination", "generic/platform=iOS", "-derivedDataPath", "${DERIVED_DATA}", "CODE_SIGNING_ALLOWED=NO", "MARKETING_VERSION=1.4.0", "CURRENT_PROJECT_VERSION=42", "-showBuildSettings", "-json"}
	if got.Executable != run.Executable || !slices.Equal(got.Args, want) {
		t.Fatalf("query %s %q\nwant %q", got.Executable, got.Args, want)
	}
	if _, err := archiveSettingsRecipe(model.Command{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "build"}}); err == nil {
		t.Fatal("a non-archive run got a settings query")
	}
}

func TestParseBuildSettings(t *testing.T) {
	array := `[{"target":"App","buildSettings":{"FULL_PRODUCT_NAME":"App.app","SRCROOT":"/w/checkout"}},{"target":"Tests","buildSettings":{"FULL_PRODUCT_NAME":"Tests.xctest"}},{"target":"Agg","buildSettings":{"SRCROOT":"/w"}}]`
	want := map[string][]map[string]string{
		"App.app":      {{"FULL_PRODUCT_NAME": "App.app", "SRCROOT": "/w/checkout"}},
		"Tests.xctest": {{"FULL_PRODUCT_NAME": "Tests.xctest"}},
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
// array, the array and anything; it parses to the array's targets by
// product, and a mutated output never panics and never yields a product
// whose settings name another.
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
		want := map[string][]map[string]string{}
		for j := range 1 + rng.IntN(4) {
			product := products[rng.IntN(len(products))]
			settings := map[string]string{"SRCROOT": fmt.Sprintf("/w/%d", j)}
			if product != "" {
				settings["FULL_PRODUCT_NAME"] = product
				want[product] = append(want[product], settings)
			}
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
		for product, targets := range got {
			for _, settings := range targets {
				if product == "" || settings["FULL_PRODUCT_NAME"] != product {
					t.Fatalf("case %d: %q filed %v under %q", i, mutated, settings, product)
				}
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
		got, err := expandBuildSettings(s.String(), lookup)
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
