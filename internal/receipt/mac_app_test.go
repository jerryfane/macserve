package receipt

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/worker"
)

// macAppFixture is a successful org mac_app template job at release 0.4.0 (7)
// that exported its app ZIP.
func macAppFixture(t *testing.T) (Options, model.Job, worker.Result, Expected) {
	t.Helper()
	options, job, result, expected := fixture(t, model.Build)
	template := model.Template{ID: "org-mac-app-v1", Version: 1, Kind: model.MacApp, Owners: []string{"example-org"}, Xcode: job.Profile.Xcode, DeveloperDir: job.Profile.DeveloperDir, DefaultTimeoutSeconds: 300, MaxTimeoutSeconds: 600, MemoryLimitMiB: 8192}
	registry, err := profiles.New(nil, []model.Template{template})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := registry.Resolve(model.Request{Repo: job.Request.Repo, SHA: job.Request.SHA, Kind: model.MacApp, Profile: template.ID, Xcode: template.Xcode, TimeoutSeconds: 300, Shard: "mac-build", Release: &model.ReleaseRequest{BuildName: "0.4.0", BuildNumber: "7"}})
	if err != nil {
		t.Fatal(err)
	}
	config, err := profiles.ParseRepoConfig([]byte(`{"version":1,"work_dir":".","script":{"shards":{"mac-build":{"run":"scripts/build.sh","prebuild":false}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	job.Request, job.Profile, job.ProfileDigest = admission.Request, admission.Profile, admission.ProfileDigest
	job.ReleaseProvenance = &model.ReleaseProvenance{RepositoryID: 123, DefaultBranch: "main", HeadSHA: job.Request.SHA, ResolvedAt: job.CreatedAt.Add(-time.Second), Source: model.ProvenanceGitHubApp}
	raw, err := json.Marshal(job.Request)
	if err != nil {
		t.Fatal(err)
	}
	job.RequestDigest = hashBytes(raw)
	derived, err := profiles.Derive(job.Profile, config)
	if err != nil {
		t.Fatal(err)
	}
	result.Observation.Recipe = &model.RepoRecipe{ConfigSHA256: strings.Repeat("f", 64), Config: config, WorkDir: derived.WorkDir, Shard: derived.Shard, Prepare: derived.Prepare, Run: derived.Run}
	result.Commands[0].Executable, result.Commands[0].Args = derived.Run.Executable, derived.Run.Args
	result.Summary = nil
	logs := result.Artifacts[:2]
	result.Artifacts = append(slices.Clone(logs), evidence.Artifact{ID: "app", Name: profiles.MacAppArtifact, MediaType: "application/zip", SizeBytes: 4096, SHA256: hashBytes([]byte("app zip")), ExpiresAt: logs[0].ExpiresAt})
	expected.Profile, expected.ProfileDigest, expected.Kind, expected.RequiredTests, expected.Release = template.ID, admission.ProfileDigest, model.MacApp, nil, admission.Request.Release
	return options, job, result, expected
}

// A mac_app receipt, compact and full, binds the release, the default-branch
// provenance and the app ZIP's SHA-256.
func TestMacAppReceiptBindsTheZip(t *testing.T) {
	options, job, result, expected := macAppFixture(t)
	signer, _, p := sealFixture(t, options, job, result)
	for form, payload := range map[string]Payload{"compact": p, "full": fullPayload(t, signer, p)} {
		if err := ValidateSuccess(payload, expected); err != nil {
			t.Fatalf("%s: %v", form, err)
		}
		if payload.AppSHA256 != hashBytes([]byte("app zip")) || payload.SigningManifestSHA256 != "" || payload.ReleaseProvenance == nil || payload.ReleaseProvenance.HeadSHA != job.Request.SHA {
			t.Fatalf("%s: %+v", form, payload)
		}
		// The iOS signer must not take it for an archive.
		if err := ValidateRelease(payload); err == nil {
			t.Fatalf("%s: accepted as an iOS release", form)
		}
		if form == "full" {
			payload.AppSHA256 = strings.Repeat("a", 64)
			if err := ValidateSuccess(payload, expected); err == nil || !strings.Contains(err.Error(), "app artifact") {
				t.Fatalf("app digest of another file: %v", err)
			}
		}
		payload.AppSHA256 = ""
		if err := ValidateSuccess(payload, expected); err == nil {
			t.Fatalf("%s: accepted without an app digest", form)
		}
	}
}

func TestMacAppReceiptRefusesUnprovenApps(t *testing.T) {
	for name, mutate := range map[string]func(*model.Job, *worker.Result){
		"no provenance": func(j *model.Job, _ *worker.Result) { j.ReleaseProvenance = nil },
		"no app":        func(_ *model.Job, r *worker.Result) { r.Artifacts = r.Artifacts[:2] },
		"renamed app":   func(_ *model.Job, r *worker.Result) { r.Artifacts[2].Name = "output.tar.gz" },
		"empty app":     func(_ *model.Job, r *worker.Result) { r.Artifacts[2].SizeBytes = 0 },
		"never ran":     func(_ *model.Job, r *worker.Result) { r.Commands[0].Executable = "/usr/bin/true" },
		"other recipe": func(_ *model.Job, r *worker.Result) {
			r.Observation.Recipe.Run.Args = []string{"${CHECKOUT}/scripts/other.sh"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			options, job, result, _ := macAppFixture(t)
			mutate(&job, &result)
			archiveSealRefused(t, options, job, result)
		})
	}
}
