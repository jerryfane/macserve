package api

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

// macAppSetup is archiveSetup with a mac_app template instead.
func macAppSetup(t *testing.T, heads GitHub, scopes ...string) (*fixture, model.Request) {
	t.Helper()
	f := setup(t)
	app := model.Template{ID: "org-mac-app-v1", Version: 1, Kind: model.MacApp, Owners: []string{"themartianapp"}, Xcode: model.Xcode{Version: "27.0", Build: "27A100"}, DeveloperDir: "/Applications/Example.app/Contents/Developer"}
	registry, err := profiles.New(nil, []model.Template{app})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.ReplacePrincipals(context.Background(), []controllerconfig.Principal{f.owner, principal(archiveToken, "releaser", "themartianapp/*", scopes...)}); err != nil {
		t.Fatal(err)
	}
	f.options.Profiles, f.options.GitHub = registry, heads
	if f.handler, err = New(f.options); err != nil {
		t.Fatal(err)
	}
	return f, model.Request{Repo: "TheMartianApp/App", SHA: strings.Repeat("c", 40), Kind: model.MacApp, Profile: app.ID, Xcode: app.Xcode, Shard: "mac-build", Release: &model.ReleaseRequest{BuildName: "0.4.0", BuildNumber: "7"}}
}

// A mac_app job is a release: it needs release:archive and the default
// branch's head, and is stored with that provenance.
func TestMacAppSubmitIsAReleaseAdmission(t *testing.T) {
	heads := &fakeHeads{head: githubapi.BranchHead{RepositoryID: 77, Branch: "main", SHA: strings.Repeat("c", 40)}}
	f, request := macAppSetup(t, heads, "jobs:submit", "jobs:read")
	if code, body := submitArchive(t, f, "app", request); code != 403 || len(heads.repos) != 0 {
		t.Fatalf("without release:archive: %d %s %v", code, body, heads.repos)
	}
	releaser, err := f.db.Authenticate(context.Background(), archiveToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Submit(context.Background(), f.db, f.options.Profiles, heads, releaser, "direct", request, testTime); !errors.Is(err, ErrForbidden) {
		t.Fatalf("direct submit without release:archive: %v", err)
	}
	f, request = macAppSetup(t, heads, "jobs:submit", "jobs:read", "release:archive")
	if code, body := submitArchive(t, f, "app", request); code != 202 {
		t.Fatalf("submit: %d %s", code, body)
	}
	job, err := f.db.Lookup(context.Background(), "releaser", "app")
	if err != nil {
		t.Fatal(err)
	}
	if v := job.ReleaseProvenance; v == nil || v.RepositoryID != 77 || v.DefaultBranch != "main" || v.HeadSHA != request.SHA {
		t.Fatalf("provenance = %+v", v)
	}
	if job.Request.Shard != "mac-build" || job.Profile.Simulator != nil {
		t.Fatalf("job %+v", job)
	}
	// A principal that lost the scope does not get its job back by a replay.
	if err := f.db.ReplacePrincipals(context.Background(), []controllerconfig.Principal{f.owner, principal(archiveToken, "releaser", "themartianapp/*", "jobs:submit", "jobs:read")}); err != nil {
		t.Fatal(err)
	}
	if code, body := submitArchive(t, f, "app", request); code != 403 {
		t.Fatalf("replay without release:archive: %d %s", code, body)
	}
	f, request = macAppSetup(t, heads, "jobs:submit", "release:archive")
	heads.head.SHA = strings.Repeat("e", 40)
	if code, body := submitArchive(t, f, "moved", request); code != 409 || !strings.Contains(body, "not_default_branch_head") {
		t.Fatalf("other commit: %d %s", code, body)
	}
	// Without a GitHub App nothing proves the commit is on the branch.
	f, request = macAppSetup(t, nil, "jobs:submit", "release:archive")
	if code, body := submitArchive(t, f, "app", request); code < 400 {
		t.Fatalf("without GitHub App: %d %s", code, body)
	}
}
