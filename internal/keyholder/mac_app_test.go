package keyholder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

// newMacAppFixture is newFixture for a succeeded mac_app job that exported
// its app ZIP, with a scope that authorizes it.
func newMacAppFixture(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, scopedRelease)
	app := model.Template{ID: "org-mac-app-v1", Version: 1, Kind: model.MacApp, Owners: []string{"acme"}, Xcode: template.Xcode, DeveloperDir: template.DeveloperDir}
	registry, err := profiles.New(nil, []model.Template{app})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := registry.Resolve(model.Request{Repo: repo, SHA: commit, Kind: model.MacApp, Profile: app.ID, Xcode: app.Xcode, Shard: "mac-build", Release: &model.ReleaseRequest{BuildName: "0.4.0", BuildNumber: "7"}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(admission.Request)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	f.job.Request, f.job.Profile, f.job.ProfileDigest, f.job.RequestDigest = admission.Request, admission.Profile, admission.ProfileDigest, hex.EncodeToString(sum[:])
	stdout := f.result.Artifacts[0]
	f.result.Artifacts = []evidence.Artifact{stdout, {ID: "app", Name: profiles.MacAppArtifact, MediaType: "application/zip", SizeBytes: 4096, SHA256: digestOf("app"), ExpiresAt: stdout.ExpiresAt}}
	f.resolved.ProfileID, f.resolved.ProfileVersion, f.resolved.ProfileDigest, f.resolved.Flutter = app.ID, app.Version, admission.ProfileDigest, nil
	f.scope.Repositories[repo] = ReleaseEntry{RepositoryID: repoID, ProfileID: app.ID, ProfileVersion: app.Version, ProfileDigest: admission.ProfileDigest, Xcode: app.Xcode}
	return f
}

// A mac_app receipt carries the keyholder's own provenance, like an archive's.
func TestMacAppReceiptSignedWithKeyholderProvenance(t *testing.T) {
	f := newMacAppFixture(t)
	if _, err := f.engine.Seal(context.Background(), f.request(t)); err != nil {
		t.Fatal(err)
	}
	if len(f.signer.jobs) != 1 || f.github.calls != 1 {
		t.Fatalf("signed %d, GitHub checks %d", len(f.signer.jobs), f.github.calls)
	}
	if v := f.signer.jobs[0].ReleaseProvenance; v == nil || v.RepositoryID != repoID || v.DefaultBranch != "main" || v.HeadSHA != commit {
		t.Fatalf("provenance %+v", v)
	}
}

func TestMacAppReceiptRefused(t *testing.T) {
	for name, mutate := range map[string]func(*fixture){
		"commit never on main": func(f *fixture) { f.github.head.SHA = strings.Repeat("f", 40) },
		"tree mismatch":        func(f *fixture) { f.github.trees[commit] = strings.Repeat("6", 40) },
		"not scoped":           func(f *fixture) { f.scope.Repositories = map[string]ReleaseEntry{} },
		"archive's scope":      func(f *fixture) { f.scope.Repositories[repo] = newFixture(t, scopedRelease).scope.Repositories[repo] },
		"no app":               func(f *fixture) { f.result.Artifacts = f.result.Artifacts[:1] },
	} {
		t.Run(name, func(t *testing.T) {
			f := newMacAppFixture(t)
			mutate(f)
			refused(t, f, f.request(t))
		})
	}
	t.Run("app replaced after sealing", func(t *testing.T) {
		f := newMacAppFixture(t)
		req := f.request(t)
		replace := func(artifacts []evidence.Artifact) []evidence.Artifact {
			artifacts = slices.Clone(artifacts)
			artifacts[1].SHA256 = digestOf("another app")
			return artifacts
		}
		req.Worker.Artifacts, req.Result.Artifacts = replace(req.Worker.Artifacts), replace(req.Result.Artifacts)
		refused(t, f, req)
	})
}
