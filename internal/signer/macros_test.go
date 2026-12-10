package signer

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/worker"
)

// The signing manifest's team prefix macros are exactly
// $(AppIdentifierPrefix) and $(TeamIdentifierPrefix); each resolves to the
// profile's team prefix, and any other $(NAME), such as $(Foo), is an
// unresolved build setting, not a team prefix.
func TestResolveMacrosTeamPrefixContract(t *testing.T) {
	if got := worker.TeamPrefixMacros(); got != [2]string{"AppIdentifierPrefix", "TeamIdentifierPrefix"} {
		t.Fatalf("team prefix macros %q", got)
	}
	for _, macro := range []string{"$(AppIdentifierPrefix)", "$(TeamIdentifierPrefix)"} {
		got, err := resolveMacros(map[string]any{"keychain-access-groups": []any{macro + "com.example.app"}}, "TEAM123456.")
		want := map[string]any{"keychain-access-groups": []any{"TEAM123456.com.example.app"}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v %v, want %v", macro, got, err, want)
		}
	}
	if got, err := resolveMacros(map[string]any{"keychain-access-groups": []any{"$(Foo)com.example.app"}}, "TEAM123456."); err == nil || !strings.Contains(err.Error(), "unresolved build setting") {
		t.Fatalf("$(Foo): %v %v, want an unresolved build setting", got, err)
	}
}
