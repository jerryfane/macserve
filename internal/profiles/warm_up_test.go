package profiles_test

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

const warmUpConfig = `{"version":1,"work_dir":".","project":"A.xcodeproj","scheme":"A","unit_test":{` +
	`"shards":{"core":["AppTests/CoreTests"],"store":["AppTests/StoreTests"]},` +
	`"warm_up":{"store":"AppTests/StoreTests/loadsPlans()"}}}`

// A warm-up is the last prepare command: one test in a process of its own,
// with a result bundle of its own. The run and the required tests stay those
// of a shard without one.
func TestDeriveWarmUp(t *testing.T) {
	r := templatesFile(t, unitTemplate)
	with := parseConfig(t, warmUpConfig)
	without := parseConfig(t, warmUpConfig)
	without.UnitTest.WarmUp = nil
	const selector = "-only-testing:AppTests/StoreTests/loadsPlans()"
	built := testRequest(t, model.UnitTest, "store")
	consumer := built
	ref := consumerRef
	consumer.Products = &ref
	for name, tc := range map[string]struct {
		request model.Request
		warmUp  []string
	}{
		"built": {built, []string{"xcodebuild", "-project", "A.xcodeproj", "-scheme", "A", "-configuration", "Debug", "-sdk", "iphonesimulator",
			"-destination", "id=${SIMULATOR_ID}", "-derivedDataPath", "${DERIVED_DATA}", "CODE_SIGNING_ALLOWED=NO", "test-without-building",
			"-resultBundlePath", "${WORKSPACE}/warm-up.xcresult", selector}},
		"consumer": {consumer, []string{"xcodebuild", "test-without-building", "-xctestrun", "${PRODUCTS}/macserve.xctestrun",
			"-destination", "id=${SIMULATOR_ID}", "-resultBundlePath", "${WORKSPACE}/warm-up.xcresult", selector}},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := r.Resolve(tc.request)
			if err != nil {
				t.Fatal(err)
			}
			got, err := profiles.Derive(a.Profile, with)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := profiles.Derive(a.Profile, without)
			if err != nil {
				t.Fatal(err)
			}
			if len(got.Prepare) != len(plain.Prepare)+1 {
				t.Fatalf("prepare %q, without a warm-up %q", got.Prepare, plain.Prepare)
			}
			if last := got.Prepare[len(got.Prepare)-1]; last.Executable != "/usr/bin/xcrun" || !slices.Equal(last.Args, tc.warmUp) {
				t.Fatalf("warm-up %q", last)
			}
			// The warm-up test is built even when the job lists other tests.
			if name == "built" && !slices.Contains(got.Prepare[len(got.Prepare)-2].Args, selector) {
				t.Fatalf("build %q lacks the warm-up test", got.Prepare[len(got.Prepare)-2])
			}
			if !reflect.DeepEqual(got.Run, plain.Run) || !slices.Equal(got.RequiredTests, plain.RequiredTests) {
				t.Fatalf("run %q required %q", got.Run, got.RequiredTests)
			}
			recipe := &model.RepoRecipe{ConfigSHA256: strings.Repeat("a", 64), Config: with, WorkDir: got.WorkDir, Prepare: got.Prepare, Run: got.Run, Shard: "store", RequiredTests: got.RequiredTests}
			if _, err := profiles.Effective(a.Profile, recipe); err != nil {
				t.Fatal(err)
			}
			recipe.Prepare = plain.Prepare
			if _, err := profiles.Effective(a.Profile, recipe); err == nil {
				t.Fatal("a recipe that skipped its warm-up was accepted")
			}
		})
	}
	// Another shard of the section has none.
	a, err := r.Resolve(testRequest(t, model.UnitTest, "core"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := profiles.Derive(a.Profile, with)
	if err != nil {
		t.Fatal(err)
	}
	if want, err := profiles.Derive(a.Profile, without); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("shard core changed: %q %v", got.Prepare, err)
	}
}

func TestWarmUpRefusals(t *testing.T) {
	warm := `"warm_up":{"store":"AppTests/StoreTests/loadsPlans()"}`
	for name, replacement := range map[string]string{
		"unknown shard":  `"warm_up":{"shop":"AppTests/StoreTests/loadsPlans()"}`,
		"whole class":    `"warm_up":{"store":"AppTests/StoreTests"}`,
		"unknown target": `"warm_up":{"store":"OtherTests/StoreTests/loadsPlans()"}`,
		"option":         `"warm_up":{"store":"-quiet/StoreTests/loadsPlans()"}`,
		"empty":          `"warm_up":{"store":""}`,
		"list":           `"warm_up":{"store":["AppTests/StoreTests/loadsPlans()"]}`,
		"repeated shard": `"warm_up":{"store":"AppTests/StoreTests/a","store":"AppTests/StoreTests/b"}`,
		"case-folded":    `"Warm_Up":{"store":"AppTests/StoreTests/loadsPlans()"}`,
	} {
		if _, err := profiles.ParseRepoConfig([]byte(strings.Replace(warmUpConfig, warm, replacement, 1))); !errors.Is(err, profiles.ErrRepoConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := profiles.ParseRepoConfig([]byte(strings.Replace(warmUpConfig, `"unit_test"`, `"ui_test"`, 1))); !errors.Is(err, profiles.ErrRepoConfig) {
		t.Errorf("ui_test: %v", err)
	}
}
