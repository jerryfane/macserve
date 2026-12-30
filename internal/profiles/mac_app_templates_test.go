package profiles_test

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

const (
	macAppTemplate = `{"id":"org-mac-app-v1","version":1,"kind":"mac_app","owners":["jerryfane"],"xcode":{"version":"27.1","build":"27A9275"},"developer_dir":"/Applications/Xcode.app/Contents/Developer"}`
	macAppRelease  = `,"release":{"build_name":"0.4.0","build_number":"7"}`
	macAppShard    = `,"shard":"mac-build"`
	macAppConfig   = `{"version":1,"work_dir":".","script":{"shards":{"mac-build":{"run":"scripts/mac-build-universal.sh","prebuild":false}}}}`
)

func macAppRequest(t *testing.T, members string) model.Request {
	t.Helper()
	return decode[model.Request](t, `{"repo":"jerryfane/reeldesk","sha":"`+strings.Repeat("ab", 20)+`","kind":"mac_app","profile":"org-mac-app-v1","xcode":{"version":"27.1","build":"27A9275"}`+members+`}`)
}

// A mac_app job runs exactly the shard's script, builds nothing first and
// exports only the app ZIP.
func TestMacAppRecipe(t *testing.T) {
	a, err := templatesFile(t, macAppTemplate).Resolve(macAppRequest(t, macAppShard+macAppRelease))
	if err != nil {
		t.Fatal(err)
	}
	if a.Profile.Simulator != nil || a.Request.Simulator != nil || a.Request.TimeoutSeconds != 3600 {
		t.Fatalf("admission %+v", a)
	}
	derived, err := profiles.Derive(a.Profile, parseConfig(t, macAppConfig))
	if err != nil {
		t.Fatal(err)
	}
	run := model.Command{Executable: "/bin/bash", Args: []string{"${CHECKOUT}/scripts/mac-build-universal.sh"}}
	artifacts := []model.ArtifactRule{{Path: "App.zip", Required: true}}
	if len(derived.Prepare) != 0 || !reflect.DeepEqual(derived.Run, run) || !reflect.DeepEqual(derived.Artifacts, artifacts) {
		t.Fatalf("derived %+v", derived)
	}
	built := `{"version":1,"work_dir":".","project":"App.xcodeproj","scheme":"App","script":{"shards":{"mac-build":{"run":"build.sh"}}}}`
	if _, err := profiles.Derive(a.Profile, parseConfig(t, built)); !errors.Is(err, profiles.ErrUnsupported) {
		t.Fatalf("a simulator prebuild was accepted: %v", err)
	}
	unreleased := a.Profile
	unreleased.Release = nil
	if _, err := profiles.Derive(unreleased, parseConfig(t, macAppConfig)); !errors.Is(err, profiles.ErrInvalid) {
		t.Fatalf("a snapshot without release was accepted: %v", err)
	}
}

func TestMacAppRequestRefusals(t *testing.T) {
	registry := templatesFile(t, macAppTemplate)
	for name, members := range map[string]string{
		"no release":   macAppShard,
		"no shard":     macAppRelease,
		"build zero":   macAppShard + `,"release":{"build_name":"1.0.0","build_number":"0"}`,
		"dart defines": macAppShard + `,"release":{"build_name":"0.4.0","build_number":"7","dart_defines":{"A":"b"}}`,
		"simulator":    macAppShard + macAppRelease + `,"simulator":{"runtime":"com.apple.CoreSimulator.SimRuntime.iOS-27-0","runtime_build":"24A434","device_type":"com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"}`,
	} {
		if _, err := registry.Resolve(macAppRequest(t, members)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
