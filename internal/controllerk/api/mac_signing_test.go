package api

import (
	"context"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/model"
)

// The two signing scopes do not stand for each other: an iOS release client
// cannot have a macOS app signed, nor the reverse.
func TestSigningScopeFollowsJobKind(t *testing.T) {
	for kind, scopes := range map[model.Kind][2]string{
		model.IOSArchive: {"release:sign", "release:sign-mac"},
		model.MacApp:     {"release:sign-mac", "release:sign"},
	} {
		t.Run(string(kind), func(t *testing.T) {
			heads := &fakeHeads{head: githubapi.BranchHead{RepositoryID: 77, Branch: "main", SHA: strings.Repeat("c", 40)}}
			setup := archiveSetup
			if kind == model.MacApp {
				setup = macAppSetup
			}
			f, request := setup(t, heads, "jobs:submit", "jobs:read", "release:archive")
			calls := 0
			f.options.Sign = func(ctx context.Context, id string) (store.SigningRecord, error) {
				calls++
				record, _, err := f.db.BeginSigning(ctx, id, testTime)
				return record, err
			}
			var err error
			if f.handler, err = New(f.options); err != nil {
				t.Fatal(err)
			}
			if code, body := submitArchive(t, f, "release", request); code != 202 {
				t.Fatalf("submit: %d %s", code, body)
			}
			job, err := f.db.Lookup(context.Background(), "releaser", "release")
			if err != nil {
				t.Fatal(err)
			}
			completeJob(t, f, job, model.Succeeded)
			sign := func(scope string) (int, string) {
				if err := f.db.ReplacePrincipals(context.Background(), []controllerconfig.Principal{f.owner, principal(archiveToken, "releaser", "themartianapp/*", "jobs:read", scope)}); err != nil {
					t.Fatal(err)
				}
				w := perform(f.handler, "POST", "/v1/jobs/"+job.ID+"/sign", archiveToken, "", "")
				return w.Code, w.Body.String()
			}
			for _, wrong := range []string{scopes[1], "release:archive"} {
				if code, body := sign(wrong); code != 403 || calls != 0 {
					t.Fatalf("with %s: %d %s, %d calls", wrong, code, body, calls)
				}
			}
			if code, body := sign(scopes[0]); code != 202 || calls != 1 || !strings.Contains(body, `"status":"signing"`) {
				t.Fatalf("with %s: %d %s, %d calls", scopes[0], code, body, calls)
			}
			if w := perform(f.handler, "GET", "/v1/jobs/"+job.ID+"/signing", archiveToken, "", ""); w.Code != 200 {
				t.Fatalf("signing view: %d %s", w.Code, w.Body.String())
			}
			if w := perform(f.handler, "GET", "/v1/jobs/"+job.ID, archiveToken, "", ""); !strings.Contains(w.Body.String(), `"signing":{`) {
				t.Fatalf("job view: %s", w.Body.String())
			}
		})
	}
}
