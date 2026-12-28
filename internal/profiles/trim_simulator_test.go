package profiles_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

// trim_simulator loads only on a simulator_ui_test template without
// parallel_testing, whose clones would boot with every service.
func TestTrimSimulatorTemplateBounds(t *testing.T) {
	for name, tc := range map[string]struct{ template, want string }{
		"unit test template":    {withParallel(unitTemplate, `"trim_simulator":true`), "only simulator_ui_test templates may set trim_simulator"},
		"with parallel testing": {strings.Replace(withParallel(uiTemplate, `"trim_simulator":true,"parallel_testing":{"workers":2}`), `"memory_limit_mib":32768`, `"memory_limit_mib":49152`, 1), "trim_simulator does not work with parallel_testing"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadTemplates(tc.template); !errors.Is(err, profiles.ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q: %v", tc.want, err)
			}
		})
	}
}

// Only a template that sets trim_simulator gets a new digest, and the
// re-admitted snapshot keeps the opt-in.
func TestTrimSimulatorIsPartOfTheDigestOnlyWhenSet(t *testing.T) {
	const id = "org-ios-sim-uitest-v1"
	plain := templatesFile(t, uiTemplate).Digests()[id]
	off := templatesFile(t, withParallel(uiTemplate, `"trim_simulator":false`)).Digests()[id]
	trimmed := templatesFile(t, withParallel(uiTemplate, `"trim_simulator":true,"retry_failed_tests":{"iterations":2}`))
	digest := trimmed.Digests()[id]
	if off != plain || digest == plain {
		t.Fatalf("digests: plain %s, off %s, trimmed %s", plain, off, digest)
	}
	stock, err := templatesFile(t, uiTemplate).Resolve(testRequest(t, model.SimulatorUITest, "iphone-terminal"))
	if err != nil {
		t.Fatal(err)
	}
	if got := member(t, *stock.Profile.Template, "trim_simulator"); got != "" {
		t.Fatalf("a stock template spells trim_simulator %s, which changes its digest", got)
	}
	a, err := trimmed.Resolve(testRequest(t, model.SimulatorUITest, "iphone-terminal"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := profiles.ForSnapshot(a.Profile)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := again.Resolve(a.Request); err != nil || b.ProfileDigest != digest || !b.Profile.TrimmedSimulator() {
		t.Fatalf("re-admitted snapshot: %+v %v", b.Profile, err)
	}
}
