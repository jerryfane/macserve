package profiles_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

func withOnly(t *testing.T, request model.Request, only ...string) model.Request {
	t.Helper()
	return edit(t, request, func(m map[string]any) { m["only"] = append([]string{}, only...) })
}

// A request's test list replaces the shard's selectors in every command and
// in the required tests, for a job that builds and for one that runs sealed
// test products; the rest of the recipe is the shard's.
func TestOnlyReplacesTheShardSelectors(t *testing.T) {
	r := templatesFile(t, uiTemplate+","+unitTemplate)
	config := parseConfig(t, herdrupConfig)
	products := testRequest(t, model.SimulatorUITest, "iphone-chrome")
	ref := consumerRef
	products.Products = &ref
	for name, tc := range map[string]struct {
		request model.Request
		only    []string
	}{
		"ui":       {testRequest(t, model.SimulatorUITest, "iphone-chrome"), []string{"HerdrUITests/ChatTests", "HerdrUITests/PairingLinkTests/testX"}},
		"products": {products, []string{"HerdrUITests/ChatTests"}},
		"unit":     {testRequest(t, model.UnitTest, "fonts"), []string{"HerdrFontTests/OtherTests"}},
	} {
		shard, err := r.Resolve(tc.request)
		if err != nil {
			t.Fatal(err)
		}
		listed, err := r.Resolve(withOnly(t, tc.request, tc.only...))
		if err != nil || !slices.Equal(listed.Request.Only, tc.only) || !slices.Equal(listed.Profile.Only, tc.only) || len(listed.Profile.RequiredTests) != 0 {
			t.Fatalf("%s admission: %+v %v", name, listed, err)
		}
		single, err := profiles.ForSnapshot(listed.Profile)
		if err != nil {
			t.Fatal(err)
		}
		if again, err := single.Resolve(listed.Request); err != nil || !reflect.DeepEqual(again, listed) {
			t.Fatalf("%s snapshot does not re-admit identically: %+v %v", name, again, err)
		}
		derived, err := profiles.Derive(listed.Profile, config)
		if err != nil {
			t.Fatal(err)
		}
		want, err := profiles.Derive(shard.Profile, config)
		if err != nil {
			t.Fatal(err)
		}
		relist := func(c *model.Command) {
			i := slices.IndexFunc(c.Args, func(arg string) bool { return strings.HasPrefix(arg, "-only-testing:") })
			if i < 0 {
				return
			}
			c.Args = c.Args[:i:i]
			for _, selector := range tc.only {
				c.Args = append(c.Args, "-only-testing:"+selector)
			}
		}
		relist(&want.Run)
		for i := range want.Prepare {
			relist(&want.Prepare[i])
		}
		want.Only, want.RequiredTests = tc.only, tc.only
		if !reflect.DeepEqual(derived, want) {
			t.Fatalf("%s derived\n%+v, want\n%+v", name, derived, want)
		}
		// The recipe evidence of the shard's run is not the list's.
		recipe := model.RepoRecipe{ConfigSHA256: strings.Repeat("c", 64), Config: config, WorkDir: derived.WorkDir, Prepare: derived.Prepare, Run: derived.Run, Shard: derived.Shard, RequiredTests: derived.RequiredTests}
		if _, err := profiles.Effective(listed.Profile, &recipe); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := profiles.Effective(shard.Profile, &recipe); err == nil {
			t.Fatalf("%s: a list's recipe passed as the shard's", name)
		}
	}
}

func TestOnlyRefusals(t *testing.T) {
	r := templatesFile(t, buildTemplate+","+uiTemplate)
	config := parseConfig(t, herdrupConfig)
	ui := testRequest(t, model.SimulatorUITest, "iphone-chrome")
	many := func(n int) (out []string) {
		for i := range n {
			out = append(out, fmt.Sprintf("HerdrUITests/T%d", i))
		}
		return out
	}
	long := func(n int) []string { // 32 selectors of n bytes
		out := many(32)
		for i, s := range out {
			s += strings.Repeat("a", 100) + "/test"
			out[i] = s + strings.Repeat("b", min(n-len(s), 124))
			out[i] = strings.Repeat("H", n-len(out[i])) + out[i]
		}
		return out
	}
	for name, only := range map[string][]string{
		"empty":            {},
		"too many":         many(33),
		"too long":         long(257),
		"repeated":         {"HerdrUITests/A", "HerdrUITests/A"},
		"repeated with ()": {"HerdrUITests/A/testX", "HerdrUITests/A/testX()"},
		"contained":        {"HerdrUITests/A", "HerdrUITests/A/testX"},
		"target only":      {"HerdrUITests"},
		"option":           {"-only-testing:HerdrUITests/A"},
		"empty selector":   {""},
	} {
		if _, err := r.Resolve(withOnly(t, ui, only...)); !errors.Is(err, profiles.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := r.Resolve(withOnly(t, ui, many(32)...)); err != nil {
		t.Errorf("32 selectors: %v", err)
	}
	if _, err := r.Resolve(withOnly(t, ui, long(256)...)); err != nil {
		t.Errorf("8192 bytes: %v", err)
	}
	if _, err := r.Resolve(withOnly(t, templateRequest("themartianapp/herdrup"), "HerdrUITests/A")); !errors.Is(err, profiles.ErrUnsupported) {
		t.Errorf("build: %v", err)
	}
	// A target of the other section is not one of this scheme's UI test
	// targets, and an unknown shard is refused although its selectors would
	// not run.
	for name, request := range map[string]model.Request{
		"other section's target": withOnly(t, ui, "HerdrUITests/A", "HerdrFontTests/FontTests"),
		"unknown shard":          withOnly(t, testRequest(t, model.SimulatorUITest, "missing"), "HerdrUITests/A"),
	} {
		admitted, err := r.Resolve(request)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := profiles.Derive(admitted.Profile, config); !errors.Is(err, profiles.ErrRepoConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Without a list the request keeps its bytes, and so its digest.
	admitted, err := r.Resolve(ui)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []any{admitted.Request, admitted.Profile} {
		if data, err := json.Marshal(v); err != nil || strings.Contains(string(data), `"only"`) {
			t.Errorf("a request without a list carries one: %s %v", data, err)
		}
	}
}
