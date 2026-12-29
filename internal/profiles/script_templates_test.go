package profiles_test

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

// Like the test-template tests, these reach the script fields (kind, shard,
// script section, recipe) through their JSON spelling.

// scriptTemplate leaves its budgets to the kind's defaults.
const scriptTemplate = `{"id":"org-ios-sim-script-v1","version":1,"kind":"simulator_script","owners":["jerryfane","themartianapp"],"xcode":{"version":"27.1","build":"27A9275"},"developer_dir":"/Applications/Xcode.app/Contents/Developer",` +
	`"simulators":[{"runtime":"com.apple.CoreSimulator.SimRuntime.iOS-27-1","runtime_build":"24B100","device_type":"com.apple.CoreSimulator.SimDeviceType.iPhone-Duo"},{"runtime":"com.apple.CoreSimulator.SimRuntime.iOS-27-0","runtime_build":"24A434","device_type":"com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"}],"memory_limit_mib":32768}`

var duo = model.Simulator{Runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-1", RuntimeBuild: "24B100", DeviceType: "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo"}

const duoConfig = `{"version":1,"work_dir":".","project":"Herdr.xcodeproj","scheme":"Herdr","xcodegen":true,"resolve_packages":true,"script":{"shards":{"duo-screenshots":{"run":"Tools/ci/duo-screenshots.sh"}}}}`

func scriptRequest(t *testing.T, shard string) model.Request {
	return decode[model.Request](t, `{"repo":"themartianapp/herdrup","sha":"`+strings.Repeat("ab", 20)+`","kind":"simulator_script","profile":"org-ios-sim-script-v1","xcode":{"version":"27.1","build":"27A9275"},"shard":"`+shard+`"}`)
}

func TestNormalizeScriptTemplatePinsAndBudgets(t *testing.T) {
	r := templatesFile(t, buildTemplate+","+uiTemplate+","+scriptTemplate)
	got := r.Templates()[2]
	if got.Kind != model.SimulatorScript || len(got.Simulators) != 2 || got.DefaultTimeoutSeconds != 3600 || got.MaxTimeoutSeconds != 7200 {
		t.Fatalf("script template: %+v", got)
	}
	// The other kinds keep their defaults; an omitted UI-test maximum stays 3600.
	ui := r.Templates()[1]
	if ui.MaxTimeoutSeconds != 3600 {
		t.Fatalf("UI template budget changed: %+v", ui)
	}
	defaults, err := loadTemplates(strings.Replace(uiTemplate, `"default_timeout_seconds":2400,"max_timeout_seconds":3600,`, ``, 1))
	if err != nil || defaults.Templates()[0].DefaultTimeoutSeconds != 2400 || defaults.Templates()[0].MaxTimeoutSeconds != 3600 {
		t.Fatalf("UI template defaults: %+v %v", defaults, err)
	}
	if _, err := loadTemplates(strings.Replace(scriptTemplate, `"memory_limit_mib"`, `"max_timeout_seconds":7200,"memory_limit_mib"`, 1)); err != nil {
		t.Fatalf("7200-second script maximum refused: %v", err)
	}
	pin := pinJSON(duo)
	invalid := map[string]string{
		"no simulators":           withScriptSimulators(``),
		"empty simulators":        withScriptSimulators(`"simulators":[],`),
		"five simulators":         withScriptSimulators(`"simulators":[` + strings.Repeat(pin+",", 4) + strings.Replace(pin, "Duo", "Duo-2", 1) + `],`),
		"duplicate simulator":     withScriptSimulators(`"simulators":[` + pin + `,` + pin + `],`),
		"timeout above 7200":      strings.Replace(scriptTemplate, `"memory_limit_mib"`, `"max_timeout_seconds":7201,"memory_limit_mib"`, 1),
		"default above maximum":   strings.Replace(scriptTemplate, `"memory_limit_mib"`, `"default_timeout_seconds":5000,"max_timeout_seconds":4000,"memory_limit_mib"`, 1),
		"unit timeout above 3600": strings.Replace(unitTemplate, `"max_timeout_seconds":3600`, `"max_timeout_seconds":3601`, 1),
		"unknown script spelling": strings.Replace(scriptTemplate, `"simulator_script"`, `"script"`, 1),
	}
	for name, template := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := loadTemplates(template); err == nil {
				t.Fatalf("invalid template loaded: %s", template)
			}
		})
	}
}

func withScriptSimulators(member string) string {
	start, end := strings.Index(scriptTemplate, `"simulators"`), strings.Index(scriptTemplate, `"memory_limit_mib"`)
	return scriptTemplate[:start] + member + scriptTemplate[end:]
}

func TestExplicitProfilesCannotBeScriptJobs(t *testing.T) {
	installed, err := profiles.Load("testdata/installed-profiles.json")
	if err != nil {
		t.Fatal(err)
	}
	p := installed.List()[0]
	p.Kind, p.Simulator = model.SimulatorScript, &duo
	if _, err := profiles.New([]model.Profile{p}, nil); !errors.Is(err, profiles.ErrUnsupported) {
		t.Fatalf("explicit script profile: %v", err)
	}
}

func TestResolveScriptTemplateRequiresShardAndDefaultsSimulator(t *testing.T) {
	r := templatesFile(t, buildTemplate+","+scriptTemplate)
	a, err := r.Resolve(scriptRequest(t, "duo-screenshots"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Request.Simulator == nil || *a.Request.Simulator != duo || member(t, a.Request, "shard") != `"duo-screenshots"` || a.Request.TimeoutSeconds != 3600 {
		t.Fatalf("request not normalized: %+v", a.Request)
	}
	if a.Profile.Simulator == nil || *a.Profile.Simulator != duo || member(t, a.Profile, "shard") != `"duo-screenshots"` || member(t, a.Profile, "kind") != `"simulator_script"` || a.ProfileDigest != r.Digests()[a.Profile.ID] {
		t.Fatalf("snapshot: %+v", a.Profile)
	}
	single, err := profiles.ForSnapshot(a.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := single.Resolve(a.Request); err != nil || !reflect.DeepEqual(again, a) {
		t.Fatalf("snapshot does not re-admit identically: %+v %v", again, err)
	}
	// The kind's 7200-second maximum admits; one second more does not.
	long := scriptRequest(t, "duo-screenshots")
	long.TimeoutSeconds = 7200
	if b, err := r.Resolve(long); err != nil || b.Request.TimeoutSeconds != 7200 {
		t.Fatalf("7200-second script job: %+v %v", b.Request, err)
	}
	long.TimeoutSeconds = 7201
	if _, err := r.Resolve(long); !errors.Is(err, profiles.ErrInvalid) {
		t.Fatalf("timeout above the script maximum: %v", err)
	}
	unlisted := duo
	unlisted.RuntimeBuild = "24B101"
	refused := map[string]struct {
		request model.Request
		want    error
	}{
		"missing shard":      {scriptRequest(t, ""), profiles.ErrInvalid},
		"bad shard":          {scriptRequest(t, "Duo"), profiles.ErrInvalid},
		"unlisted simulator": {edit(t, scriptRequest(t, "duo-screenshots"), func(m map[string]any) { m["simulator"] = unlisted }), profiles.ErrUnsupported},
		"wrong kind":         {edit(t, scriptRequest(t, "duo-screenshots"), func(m map[string]any) { m["kind"] = "simulator_ui_test" }), profiles.ErrUnsupported},
		"kind on build":      {edit(t, templateRequest("themartianapp/herdrup"), func(m map[string]any) { m["kind"] = "simulator_script" }), profiles.ErrUnsupported},
		"unknown kind":       {edit(t, scriptRequest(t, "duo-screenshots"), func(m map[string]any) { m["kind"] = "script" }), profiles.ErrUnsupported},
	}
	for name, tc := range refused {
		t.Run(name, func(t *testing.T) {
			if _, err := r.Resolve(tc.request); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestParseRepoConfigScriptGrammar(t *testing.T) {
	got := parseConfig(t, duoConfig)
	if member(t, got, "script") != `{"shards":{"duo-screenshots":{"run":"Tools/ci/duo-screenshots.sh"}}}` {
		t.Fatalf("script section: %s", member(t, got, "script"))
	}
	// A configuration without a script section keeps its JSON shape.
	if member(t, parseConfig(t, herdrupConfig), "script") != "" {
		t.Fatal("script section appeared in a test configuration")
	}
	section := func(script string) string {
		return `{"version":1,"work_dir":".","project":"A.xcodeproj","scheme":"A","script":` + script + `}`
	}
	run := func(path string) string {
		return section(`{"shards":{"a":{"run":"` + path + `"}}}`)
	}
	parseConfig(t, run("run.sh"))
	parseConfig(t, run("a-b/c_d/e.f.sh"))
	for _, value := range []string{"false", "true"} {
		data := section(`{"shards":{"a":{"run":"x.sh","prebuild":` + value + `}}}`)
		if got := member(t, parseConfig(t, data), "script"); got != `{"shards":{"a":{"run":"x.sh","prebuild":`+value+`}}}` {
			t.Fatalf("prebuild %s section: %s", value, got)
		}
	}
	many := make([]string, 17)
	for i := range many {
		many[i] = `"s` + string(rune('a'+i)) + `":{"run":"x.sh"}`
	}
	refused := map[string]string{
		"absolute run":           run("/bin/run.sh"),
		"parent component":       run("../run.sh"),
		"inner parent component": run("a/../../run.sh"),
		"empty run":              run(""),
		"dot run":                run("."),
		"dot component":          run("./run.sh"),
		"inner dot component":    run("a/./run.sh"),
		"empty component":        run("a//run.sh"),
		"trailing slash":         run("tools/"),
		"dollar":                 run("$HOME/run.sh"),
		"glob":                   run("*.sh"),
		"backslash":              run(`a\\run.sh`),
		"NUL":                    run(`a\u0000.sh`),
		"too long":               run(strings.Repeat("a", 1025)),
		"no shards":              section(`{"shards":{}}`),
		"null shards":            section(`{"shards":null}`),
		"seventeen shards":       section(`{"shards":{` + strings.Join(many, ",") + `}}`),
		"bad shard name":         section(`{"shards":{"Duo":{"run":"x.sh"}}}`),
		"missing run":            section(`{"shards":{"a":{}}}`),
		"null run":               section(`{"shards":{"a":{"run":null}}}`),
		"run array":              section(`{"shards":{"a":{"run":["x.sh"]}}}`),
		"case-folded run":        section(`{"shards":{"a":{"Run":"x.sh"}}}`),
		"case-folded shards":     section(`{"Shards":{"a":{"run":"x.sh"}}}`),
		"unknown shard field":    section(`{"shards":{"a":{"run":"x.sh","args":["-x"]}}}`),
		"duplicate run":          section(`{"shards":{"a":{"run":"x.sh","run":"y.sh"}}}`),
		"duplicate shard":        section(`{"shards":{"a":{"run":"x.sh"},"a":{"run":"y.sh"}}}`),
		"selector list":          section(`{"shards":{"a":["T/C"]}}`),
		"prebuild string":        section(`{"shards":{"a":{"run":"x.sh","prebuild":"false"}}}`),
		"prebuild number":        section(`{"shards":{"a":{"run":"x.sh","prebuild":0}}}`),
		"prebuild null":          section(`{"shards":{"a":{"run":"x.sh","prebuild":null}}}`),
		"prebuild object":        section(`{"shards":{"a":{"run":"x.sh","prebuild":{}}}}`),
		"case-folded prebuild":   section(`{"shards":{"a":{"run":"x.sh","Prebuild":false}}}`),
		"duplicate prebuild":     section(`{"shards":{"a":{"run":"x.sh","prebuild":false,"prebuild":true}}}`),
		"null section":           section(`null`),
	}
	for name, data := range refused {
		t.Run(name, func(t *testing.T) {
			if _, err := profiles.ParseRepoConfig([]byte(data)); !errors.Is(err, profiles.ErrRepoConfig) {
				t.Fatalf("got %v for %s", err, data)
			}
		})
	}
}

func TestDeriveScriptArgvGolden(t *testing.T) {
	r := templatesFile(t, buildTemplate+","+scriptTemplate)
	a, err := r.Resolve(scriptRequest(t, "duo-screenshots"))
	if err != nil {
		t.Fatal(err)
	}
	derived, err := profiles.Derive(a.Profile, parseConfig(t, duoConfig))
	if err != nil {
		t.Fatal(err)
	}
	wantPrepare := []model.Command{
		{Executable: "/Library/macserve/tools/xcodegen", Args: []string{"generate", "--spec", "project.yml"}},
		{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "-project", "Herdr.xcodeproj", "-scheme", "Herdr", "-resolvePackageDependencies"}},
		{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "-project", "Herdr.xcodeproj", "-scheme", "Herdr", "-configuration", "Debug", "-sdk", "iphonesimulator", "-destination", "id=${SIMULATOR_ID}", "-derivedDataPath", "${DERIVED_DATA}", "build"}},
	}
	wantRun := model.Command{Executable: "/bin/bash", Args: []string{"${CHECKOUT}/Tools/ci/duo-screenshots.sh"}}
	if derived.WorkDir != "." || !reflect.DeepEqual(derived.Prepare, wantPrepare) || !reflect.DeepEqual(derived.Run, wantRun) || len(derived.RequiredTests) != 0 || !reflect.DeepEqual(derived.Artifacts, []model.ArtifactRule{{Path: "output", Required: true}}) {
		t.Fatalf("derived %q\nprepare %q\nrun %q\nrequired %q", derived.WorkDir, derived.Prepare, derived.Run, derived.RequiredTests)
	}
	derived.WorkDir, derived.Prepare, derived.Run, derived.Artifacts = "", nil, model.Command{}, nil
	if !reflect.DeepEqual(derived, a.Profile) {
		t.Fatalf("derivation changed the snapshot: %+v", derived)
	}
	// The script path is resolved against work_dir; without the optional
	// steps prepare is the simulator build alone.
	minimal := parseConfig(t, `{"version":1,"work_dir":"ios/app","workspace":"W.xcworkspace","scheme":"S","script":{"shards":{"duo-screenshots":{"run":"ci/shots.sh"}}}}`)
	got, err := profiles.Derive(a.Profile, minimal)
	if err != nil || got.WorkDir != "ios/app" || !reflect.DeepEqual(got.Run, model.Command{Executable: "/bin/bash", Args: []string{"${CHECKOUT}/ios/app/ci/shots.sh"}}) ||
		!reflect.DeepEqual(got.Prepare, []model.Command{{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "-workspace", "W.xcworkspace", "-scheme", "S", "-configuration", "Debug", "-sdk", "iphonesimulator", "-destination", "id=${SIMULATOR_ID}", "-derivedDataPath", "${DERIVED_DATA}", "build"}}}) {
		t.Fatalf("minimal derivation %+v %v", got, err)
	}
	for name, c := range map[string]string{
		"no script section":    `{"version":1,"work_dir":".","project":"A.xcodeproj","scheme":"A"}`,
		"test sections only":   herdrupConfig,
		"shard not configured": `{"version":1,"work_dir":".","project":"A.xcodeproj","scheme":"A","script":{"shards":{"other":{"run":"x.sh"}}}}`,
		"unparsed bad path":    `{"version":1,"work_dir":".","project":"A.xcodeproj","scheme":"A","script":{"shards":{"duo-screenshots":{"run":"../x.sh"}}}}`,
	} {
		if _, err := profiles.Derive(a.Profile, decode[model.RepoConfig](t, c)); !errors.Is(err, profiles.ErrRepoConfig) {
			t.Fatalf("%s: got %v, want a .macserve.json refusal", name, err)
		}
	}
	for name, snapshot := range map[string]model.Profile{
		"no shard":     edit(t, a.Profile, func(m map[string]any) { delete(m, "shard") }),
		"no simulator": edit(t, a.Profile, func(m map[string]any) { delete(m, "simulator") }),
	} {
		if _, err := profiles.Derive(snapshot, minimal); !errors.Is(err, profiles.ErrInvalid) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// Build derivation ignores the script section.
	b, err := r.Resolve(templateRequest("themartianapp/herdrup"))
	if err != nil {
		t.Fatal(err)
	}
	withScript, err1 := profiles.Derive(b.Profile, parseConfig(t, duoConfig))
	without, err2 := profiles.Derive(b.Profile, edit(t, parseConfig(t, duoConfig), func(m map[string]any) { delete(m, "script") }))
	if err1 != nil || err2 != nil || !reflect.DeepEqual(withScript, without) {
		t.Fatalf("build derivation saw the script section: %+v %v %v", withScript, err1, err2)
	}
}

func TestScriptPrebuildOptOut(t *testing.T) {
	r := templatesFile(t, scriptTemplate)
	a, err := r.Resolve(scriptRequest(t, "duo-screenshots"))
	if err != nil {
		t.Fatal(err)
	}
	withPrebuild := func(value string) string {
		return strings.Replace(duoConfig, `"run":"Tools/ci/duo-screenshots.sh"`, `"run":"Tools/ci/duo-screenshots.sh","prebuild":`+value, 1)
	}
	base, err := profiles.Derive(a.Profile, parseConfig(t, duoConfig))
	if err != nil {
		t.Fatal(err)
	}
	// Absent and true derive the same recipe as before the field existed, and
	// an absent field re-encodes exactly as before (so recipe evidence and its
	// digest inputs are unchanged).
	explicit, err := profiles.Derive(a.Profile, parseConfig(t, withPrebuild("true")))
	if err != nil || !reflect.DeepEqual(explicit, base) {
		t.Fatalf("prebuild:true changed the recipe: %+v %v", explicit, err)
	}
	encoded, err := json.Marshal(parseConfig(t, duoConfig).Script)
	if err != nil || string(encoded) != `{"shards":{"duo-screenshots":{"run":"Tools/ci/duo-screenshots.sh"}}}` {
		t.Fatalf("absent prebuild re-encoded as %s %v", encoded, err)
	}
	// false drops only the trailing simulator build; xcodegen and package
	// resolution stay.
	config := parseConfig(t, withPrebuild("false"))
	off, err := profiles.Derive(a.Profile, config)
	wantPrepare := []model.Command{
		{Executable: "/Library/macserve/tools/xcodegen", Args: []string{"generate", "--spec", "project.yml"}},
		{Executable: "/usr/bin/xcrun", Args: []string{"xcodebuild", "-project", "Herdr.xcodeproj", "-scheme", "Herdr", "-resolvePackageDependencies"}},
	}
	if err != nil || !reflect.DeepEqual(off.Prepare, wantPrepare) || !reflect.DeepEqual(off.Run, base.Run) || !reflect.DeepEqual(off.Artifacts, base.Artifacts) {
		t.Fatalf("prebuild:false derived %+v %v", off, err)
	}
	// The receipt re-derivation round-trips through JSON and verifies.
	recipe := model.RepoRecipe{ConfigSHA256: strings.Repeat("0", 64), Config: config, WorkDir: off.WorkDir, Prepare: off.Prepare, Run: off.Run, Shard: "duo-screenshots"}
	data, err := json.Marshal(recipe)
	if err != nil {
		t.Fatal(err)
	}
	var reported model.RepoRecipe
	if err := json.Unmarshal(data, &reported); err != nil {
		t.Fatal(err)
	}
	effective, err := profiles.Effective(a.Profile, &reported)
	if err != nil || !reflect.DeepEqual(effective, off) {
		t.Fatalf("effective %+v %v", effective, err)
	}
	// A recipe claiming the opt-out while its config keeps the build is refused.
	reported.Config = parseConfig(t, duoConfig)
	if _, err := profiles.Effective(a.Profile, &reported); err == nil {
		t.Fatal("recipe without the build verified against a prebuilding config")
	}
}

func TestEffectiveScriptRecipe(t *testing.T) {
	config := parseConfig(t, duoConfig)
	r := templatesFile(t, scriptTemplate)
	a, err := r.Resolve(scriptRequest(t, "duo-screenshots"))
	if err != nil {
		t.Fatal(err)
	}
	derived, err := profiles.Derive(a.Profile, config)
	if err != nil {
		t.Fatal(err)
	}
	recipe := map[string]any{"config_sha256": strings.Repeat("0", 64), "config": config, "work_dir": derived.WorkDir, "prepare": derived.Prepare, "run": derived.Run, "shard": "duo-screenshots"}
	reported := func(change func(map[string]any)) *model.RepoRecipe {
		r := edit(t, model.RepoRecipe{}, func(m map[string]any) {
			for k, v := range recipe {
				m[k] = v
			}
			if change != nil {
				change(m)
			}
		})
		return &r
	}
	effective, err := profiles.Effective(a.Profile, reported(nil))
	if err != nil || !reflect.DeepEqual(effective, derived) || len(effective.RequiredTests) != 0 {
		t.Fatalf("effective %+v %v", effective, err)
	}
	other := parseConfig(t, strings.Replace(duoConfig, "duo-screenshots.sh", "other.sh", 1))
	for name, change := range map[string]func(map[string]any){
		"other script": func(m map[string]any) {
			m["run"] = model.Command{Executable: "/bin/bash", Args: []string{"${CHECKOUT}/other.sh"}}
		},
		"other shell":          func(m map[string]any) { m["run"] = model.Command{Executable: "/bin/zsh", Args: derived.Run.Args} },
		"build cut":            func(m map[string]any) { m["prepare"] = derived.Prepare[:len(derived.Prepare)-1] },
		"required tests":       func(m map[string]any) { m["required_tests"] = []string{"T/C"} },
		"no shard":             func(m map[string]any) { delete(m, "shard") },
		"config script edited": func(m map[string]any) { m["config"] = other },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := profiles.Effective(a.Profile, reported(change)); err == nil {
				t.Fatal("mismatched recipe accepted")
			}
		})
	}
}

// "concurrent": true loads only on a script template, where it marks the
// admitted snapshot; it is part of the digest only when set, so a template
// without it keeps its digest, and false is the same template.
func TestConcurrentScriptTemplate(t *testing.T) {
	concurrent := strings.Replace(scriptTemplate, `"memory_limit_mib"`, `"concurrent":true,"memory_limit_mib"`, 1)
	r := templatesFile(t, buildTemplate+","+concurrent)
	if member(t, r.Templates()[1], "concurrent") != "true" {
		t.Fatalf("concurrent script template: %+v", r.Templates()[1])
	}
	a, err := r.Resolve(scriptRequest(t, "duo-screenshots"))
	if err != nil {
		t.Fatal(err)
	}
	if member(t, *a.Profile.Template, "concurrent") != "true" || a.ProfileDigest != r.Digests()["org-ios-sim-script-v1"] {
		t.Fatalf("admitted snapshot: %+v %s", a.Profile.Template, a.ProfileDigest)
	}
	plain := templatesFile(t, buildTemplate+","+scriptTemplate)
	explicitFalse := templatesFile(t, buildTemplate+","+strings.Replace(scriptTemplate, `"memory_limit_mib"`, `"concurrent":false,"memory_limit_mib"`, 1))
	base := plain.Digests()["org-ios-sim-script-v1"]
	// The digest origin/main computed for this template before the field
	// existed.
	if base != "ef6576e2497fd81362da513c0d1946e6c6ba4226e0e846ae2a5cda52900287d6" {
		t.Fatalf("template without the field changed digest: %s", base)
	}
	if r.Digests()["org-ios-sim-script-v1"] == base || explicitFalse.Digests()["org-ios-sim-script-v1"] != base {
		t.Fatalf("digests: concurrent %s, false %s, without %s", r.Digests()["org-ios-sim-script-v1"], explicitFalse.Digests()["org-ios-sim-script-v1"], base)
	}
	if without, err := plain.Resolve(scriptRequest(t, "duo-screenshots")); err != nil || member(t, *without.Profile.Template, "concurrent") != "" {
		t.Fatalf("snapshot without the field: %v", err)
	}
	for name, template := range map[string]string{
		"ui test":     strings.Replace(uiTemplate, `"memory_limit_mib"`, `"concurrent":true,"memory_limit_mib"`, 1),
		"unit test":   strings.Replace(unitTemplate, `"memory_limit_mib"`, `"concurrent":true,"memory_limit_mib"`, 1),
		"build":       strings.Replace(buildTemplate, `"version":1`, `"version":1,"concurrent":true`, 1),
		"ios_archive": strings.Replace(archiveTemplate, `"memory_limit_mib"`, `"concurrent":true,"memory_limit_mib"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(template, `"concurrent":true`) {
				t.Fatalf("fixture lacks the field: %s", template)
			}
			if _, err := loadTemplates(template); !errors.Is(err, profiles.ErrInvalid) || !strings.Contains(err.Error(), "only simulator_script templates may set concurrent") {
				t.Fatalf("concurrent %s template: %v", name, err)
			}
		})
	}
}

// A repository without an Xcode project names none: it gets its script jobs
// and no other template serves it, so pull requests get no build (#364).
func TestScriptOnlyRepoConfig(t *testing.T) {
	const data = `{"version":1,"work_dir":".","script":{"shards":{"check":{"run":"ci/check.sh","prebuild":false}}}}`
	config := parseConfig(t, data)
	if encoded, err := json.Marshal(config); err != nil || string(encoded) != data {
		t.Fatalf("re-encoded as %s %v", encoded, err)
	}
	a, err := templatesFile(t, scriptTemplate).Resolve(scriptRequest(t, "check"))
	if err != nil {
		t.Fatal(err)
	}
	derived, err := profiles.Derive(a.Profile, config)
	if err != nil {
		t.Fatal(err)
	}
	if want := (model.Command{Executable: "/bin/bash", Args: []string{"${CHECKOUT}/ci/check.sh"}}); len(derived.Prepare) != 0 || !reflect.DeepEqual(derived.Run, want) {
		t.Fatalf("prepare %+v run %+v", derived.Prepare, derived.Run)
	}
	recipe := model.RepoRecipe{ConfigSHA256: strings.Repeat("0", 64), Config: config, WorkDir: derived.WorkDir, Prepare: derived.Prepare, Run: derived.Run, Shard: "check"}
	if effective, err := profiles.Effective(a.Profile, &recipe); err != nil || !reflect.DeepEqual(effective, derived) {
		t.Fatalf("effective %+v %v", effective, err)
	}
	for _, kind := range []model.Kind{model.Build, model.UnitTest, model.SimulatorUITest, model.IOSArchive} {
		snapshot := a.Profile
		snapshot.Kind = kind
		if _, err := profiles.Derive(snapshot, config); !errors.Is(err, profiles.ErrUnsupported) {
			t.Errorf("%s template: %v", kind, err)
		}
	}
	with := func(member string) string { return strings.Replace(data, `"script"`, member+`,"script"`, 1) }
	for name, refused := range map[string]string{
		"no script":        `{"version":1,"work_dir":"."}`,
		"default prebuild": strings.Replace(data, `,"prebuild":false`, "", 1),
		"prebuild":         strings.Replace(data, "false", "true", 1),
		"one prebuild":     strings.Replace(data, `{"check"`, `{"app":{"run":"app.sh"},"check"`, 1),
		"scheme alone":     with(`"scheme":"App"`),
		"project alone":    with(`"project":"App.xcodeproj"`),
		"xcodegen":         with(`"xcodegen":true`),
		"packages":         with(`"resolve_packages":true`),
		"unit tests":       with(`"unit_test":{"shards":{"a":["T/C"]}}`),
		"ui tests":         with(`"ui_test":{"shards":{"a":["T/C"]}}`),
	} {
		if _, err := profiles.ParseRepoConfig([]byte(refused)); !errors.Is(err, profiles.ErrRepoConfig) {
			t.Errorf("%s: got %v for %s", name, err, refused)
		}
	}
}
