package signer

import (
	"reflect"
	"testing"

	"github.com/jerryfane/macserve/internal/worker"
)

// Every build setting the worker leaves in requested entitlements, as
// $(NAME), resolves to the profile's team prefix in the signer.
func TestResolveMacrosResolvesEveryWorkerDeferredMacro(t *testing.T) {
	for _, name := range worker.DeferredEntitlementMacros {
		got, err := resolveMacros(map[string]any{"keychain-access-groups": []any{"$(" + name + ")com.example.app"}}, "TEAM123456.")
		want := map[string]any{"keychain-access-groups": []any{"TEAM123456.com.example.app"}}
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("$(%s): %v %v, want %v", name, got, err, want)
		}
	}
}
