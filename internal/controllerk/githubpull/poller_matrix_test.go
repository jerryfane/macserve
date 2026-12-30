package githubpull

import (
	"context"
	"errors"
	"log"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

// The matrix fixture is herdrup's: three UI test shards on iPhone and iPad
// and one script shard, beside the org build template.
const (
	matrixRepo   = "themartianapp/herdrup"
	matrixRepoID = int64(1318951363)
	uiTemplate   = "org-ios-sim-uitest-v1"
	scriptTmpl   = "org-ios-sim-script-v1"
	matrixConfig = `{"version":1,"work_dir":".","project":"Herdr.xcodeproj","scheme":"Herdr","xcodegen":true,"resolve_packages":true,
 "ui_test":{"shards":{
  "iphone-terminal":["HerdrUITests/TerminalControlTests","HerdrUITests/ChatViewTests"],
  "iphone-app":["HerdrFontTests/TerminalFontTests","HerdrUITests/StatusMotionTests"],
  "ipad":["HerdrUITests/TerminalResizeTests","HerdrUITests/DuoTransitionTests"]}},
 "script":{"shards":{"ipad-script":{"run":"Tools/ci/macserve-ipad-script.sh"},"duo-column":{"run":"Tools/ci/duo-column.sh"}}}}`
)

var (
	iPhone = model.Simulator{Runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-0", RuntimeBuild: "24A434", DeviceType: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"}
	iPad   = model.Simulator{Runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-0", RuntimeBuild: "24A434", DeviceType: "com.apple.CoreSimulator.SimDeviceType.iPad-Pro-13-inch-M5-12GB"}
	duo    = model.Simulator{Runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-1", RuntimeBuild: "24A94425", DeviceType: "com.apple.CoreSimulator.SimDeviceType.iPhone-Duo"}
)

// matrixTemplates adds the Studio's UI test template (iPhone, iPad, Duo) and
// script template (iPhone, Duo) to the org build templates.
func matrixTemplates() []model.Template {
	templates := orgTemplates()
	ui := templates[0]
	ui.ID, ui.Kind, ui.Simulators = uiTemplate, model.SimulatorUITest, []model.Simulator{iPhone, iPad, duo}
	script := ui
	script.ID, script.Kind, script.Simulators = scriptTmpl, model.SimulatorScript, []model.Simulator{iPhone, duo}
	return append(templates, ui, script)
}

func matrixPolicy() githubwire.Policy {
	return githubwire.Policy{RepositoryID: matrixRepoID, Repository: matrixRepo, AuthorIDs: []int64{ownerAuthor}, BaseBranches: []string{"main"}, PolicyRevision: 1,
		Profiles: []string{nativeBuild, uiTemplate, scriptTmpl},
		Matrix: []githubwire.MatrixEntry{
			{Profile: uiTemplate, Shard: "iphone-terminal", Simulator: iPhone},
			{Profile: uiTemplate, Shard: "iphone-app", Simulator: iPhone},
			{Profile: uiTemplate, Shard: "ipad", Simulator: iPad},
			{Profile: scriptTmpl, Shard: "ipad-script", Simulator: iPhone},
		}}
}

func newMatrixFixture(t *testing.T, policy githubwire.Policy) *ownerFixture {
	t.Helper()
	f, err := newOrgFixture(t, matrixTemplates(), policy)
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install(matrixRepo, matrixRepoID, martianID, "")
	return f
}

func matrixPull(number int, sha string) githubapi.PullRequest {
	return githubapi.PullRequest{Number: number, HeadSHA: sha, HeadRepositoryID: matrixRepoID, AuthorID: ownerAuthor, BaseRef: "main"}
}

// runsByCheck maps each stored run of the matrix repository at sha by its
// check name.
func (f *ownerFixture) runsByCheck(t *testing.T, sha string) map[string]store.GitHubRun {
	t.Helper()
	all, err := f.s.GitHubRuns(context.Background(), matrixRepoID)
	if err != nil {
		t.Fatal(err)
	}
	runs := make(map[string]store.GitHubRun)
	for _, run := range all {
		if run.SHA == sha {
			runs[f.p.CheckName(run)] = run
		}
	}
	return runs
}

// checksOf maps each published check of sha by name.
func (f *ownerFixture) checksOf(sha string) map[string]githubapi.Check {
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	checks := make(map[string]githubapi.Check)
	for _, check := range f.remote.checks {
		// GitHub shows the newest check run of a name (#198).
		if check.HeadSHA == sha && check.ID > checks[check.Name].ID {
			checks[check.Name] = check
		}
	}
	return checks
}

func (f *ownerFixture) setPull(repo string, update func(*githubapi.PullRequest)) {
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	update(&f.remote.pulls[repo][0])
}

// The poller accepts a repository policy matrix only of its own simulator
// test or script templates, each pinning the entry's simulator, with unique
// (profile, shard) pairs; every such template profile needs entries.
func TestMatrixPolicyValidation(t *testing.T) {
	if _, err := newOrgFixture(t, matrixTemplates(), matrixPolicy()); err != nil {
		t.Fatalf("valid matrix refused: %v", err)
	}
	for name, mutate := range map[string]func(*githubwire.Policy){
		"profile not in profiles":     func(p *githubwire.Policy) { p.Profiles = []string{nativeBuild, uiTemplate} },
		"duplicate profile and shard": func(p *githubwire.Policy) { p.Matrix[1].Shard = "iphone-terminal" },
		"invalid shard name":          func(p *githubwire.Policy) { p.Matrix[0].Shard = "iPhone" },
		"empty shard":                 func(p *githubwire.Policy) { p.Matrix[0].Shard = "" },
		"incomplete simulator":        func(p *githubwire.Policy) { p.Matrix[0].Simulator.RuntimeBuild = "" },
		"simulator not pinned":        func(p *githubwire.Policy) { p.Matrix[3].Simulator = iPad },
		"build profile entry":         func(p *githubwire.Policy) { p.Matrix[0].Profile = nativeBuild },
		"template without entries":    func(p *githubwire.Policy) { p.Matrix = p.Matrix[:3] },
		"skip drafts without a matrix": func(p *githubwire.Policy) {
			p.Profiles, p.Matrix, p.MatrixSkipDrafts = []string{nativeBuild}, nil, true
		},
	} {
		policy := matrixPolicy()
		policy.Matrix = slices.Clone(policy.Matrix)
		mutate(&policy)
		if _, err := newOrgFixture(t, matrixTemplates(), policy); err == nil || !strings.Contains(err.Error(), "matrix") {
			t.Errorf("%s: matrix accepted or wrong error: %v", name, err)
		}
	}
	owner := ownerPolicy("themartianapp", martianID)
	owner.Matrix = []githubwire.MatrixEntry{{Profile: nativeBuild, Shard: "ipad", Simulator: iPad}}
	if _, err := newOrgFixture(t, matrixTemplates(), owner); err == nil || !strings.Contains(err.Error(), "matrix") {
		t.Errorf("owner policy matrix accepted or wrong error: %v", err)
	}
	owner.Matrix, owner.MatrixSkipDrafts = nil, true
	if _, err := newOrgFixture(t, matrixTemplates(), owner); err == nil || !strings.Contains(err.Error(), "matrix") {
		t.Errorf("owner policy matrix_skip_drafts accepted or wrong error: %v", err)
	}
}

// A build-only repository policy behaves exactly as before policy matrices:
// the same run key (so an upgrade continues existing runs instead of
// re-admitting every open head), request, profile snapshot and check name.
// The golden values are those 589a4c33 (v0.1.48) produces.
func TestBuildOnlyPolicyRunUnchanged(t *testing.T) {
	const repo, id = "themartianapp/app", int64(501)
	policy := githubwire.Policy{RepositoryID: id, Repository: repo, AuthorIDs: []int64{ownerAuthor}, BaseBranches: []string{"main"}, Profiles: []string{nativeBuild}, PolicyRevision: 3}
	f, err := newOwnerFixture(t, policy)
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install(repo, id, martianID, "")
	f.pull(repo, githubapi.PullRequest{Number: 4, HeadSHA: headSHA('1'), HeadRepositoryID: id, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, id)
	if len(runs) != 1 {
		t.Fatalf("runs %+v", runs)
	}
	job := f.job(t, runs[0].JobID)
	f.remote.mu.Lock()
	check, checks := f.remote.checks[runs[0].CheckID], len(f.remote.checks)
	f.remote.mu.Unlock()
	if runs[0].Key != "204d2f3d48a2bac42f923f25126272fea730c594f1bb77bee15b99dbf2aa7889" ||
		job.RequestDigest != "725c771985c80fb954d5abec95f563ff4d37e3b422368a595676db2dd31e71b6" ||
		job.ProfileDigest != "022905d4b969de933db5959d96ea5010a71e3aab0bc801968c40da24e28984d0" ||
		checks != 1 || check.Name != "mac-evidence/"+nativeBuild || check.Status != "queued" || check.ExternalID != job.ID {
		t.Fatalf("build-only run changed: key %s request %s profile %s check %+v (%d checks)", runs[0].Key, job.RequestDigest, job.ProfileDigest, check, checks)
	}
}

// One eligible head admits the build profile and one job per matrix entry,
// of either template kind, each with the entry's shard and simulator and its
// own check; a new head supersedes every one of the old head's jobs.
func TestMatrixAdmitsEntriesAndSupersedesThemTogether(t *testing.T) {
	f := newMatrixFixture(t, matrixPolicy())
	f.pull(matrixRepo, matrixPull(1, headSHA('1')), matrixConfig)
	f.poll(t)
	want := map[string]struct {
		kind      model.Kind
		shard     string
		simulator *model.Simulator
	}{
		"mac-evidence/org-build-v1":                          {model.Build, "", nil},
		"mac-evidence/org-ios-sim-uitest-v1/iphone-terminal": {model.SimulatorUITest, "iphone-terminal", &iPhone},
		"mac-evidence/org-ios-sim-uitest-v1/iphone-app":      {model.SimulatorUITest, "iphone-app", &iPhone},
		"mac-evidence/org-ios-sim-uitest-v1/ipad":            {model.SimulatorUITest, "ipad", &iPad},
		"mac-evidence/org-ios-sim-script-v1/ipad-script":     {model.SimulatorScript, "ipad-script", &iPhone},
	}
	first := f.runsByCheck(t, headSHA('1'))
	checks := f.checksOf(headSHA('1'))
	if len(first) != len(want) || len(checks) != len(want) {
		t.Fatalf("runs %v, checks %v", first, checks)
	}
	for name, w := range want {
		run, ok := first[name]
		if !ok || run.JobID == "" || run.Blocked != "" {
			t.Fatalf("%s: run %+v", name, run)
		}
		job := f.job(t, run.JobID)
		if job.State != model.Queued || job.Request.Kind != w.kind || job.Request.Shard != w.shard || (job.Request.Simulator == nil) != (w.simulator == nil) || w.simulator != nil && *job.Request.Simulator != *w.simulator {
			t.Fatalf("%s: job request %+v", name, job.Request)
		}
		if check := checks[name]; check.ExternalID != run.JobID || check.Status != "queued" || run.CheckID != check.ID {
			t.Fatalf("%s: check %+v run %+v", name, check, run)
		}
	}
	// Polling again joins the same runs; nothing new is admitted.
	f.poll(t)
	ipad := "mac-evidence/org-ios-sim-uitest-v1/ipad"
	if again := f.runsByCheck(t, headSHA('1')); len(again) != len(want) || again[ipad].JobID != first[ipad].JobID {
		t.Fatalf("repoll changed runs: %v", again)
	}

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.HeadSHA = headSHA('2') })
	f.remote.mu.Lock()
	f.remote.files[matrixRepo+"@"+headSHA('2')] = matrixConfig
	f.remote.mu.Unlock()
	f.poll(t)
	for name, run := range first {
		job := f.job(t, run.JobID)
		if job.State != model.Cancelled || job.CancelReason == nil || job.CancelReason.Source != model.CancelGitHub {
			t.Fatalf("%s: superseded job %s state %s reason %+v", name, job.ID, job.State, job.CancelReason)
		}
	}
	if second := f.runsByCheck(t, headSHA('2')); len(second) != len(want) || len(f.active(t, matrixRepoID)) != len(want) {
		t.Fatalf("new head runs %v", second)
	}
}

// A head whose .macserve.json does not declare an entry's shard for the
// template's kind gets an action_required check for that entry and no job;
// the other entries and the build run normally. Without the file every entry
// is refused that way.
func TestMatrixMissingShardRequiresAction(t *testing.T) {
	f := newMatrixFixture(t, matrixPolicy())
	noIPad := strings.Replace(matrixConfig, `"ipad":`, `"other":`, 1)
	f.pull(matrixRepo, matrixPull(1, headSHA('1')), noIPad)
	f.pull(matrixRepo, matrixPull(2, headSHA('2')), "")
	f.poll(t)
	ipad := "mac-evidence/org-ios-sim-uitest-v1/ipad"
	runs, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
	if run := runs[ipad]; run.JobID != "" || !strings.Contains(run.Blocked, `ui_test.shards has no shard "ipad"`) {
		t.Fatalf("ipad run %+v", run)
	}
	if check := checks[ipad]; check.Status != "completed" || check.Conclusion != "action_required" {
		t.Fatalf("ipad check %+v", check)
	}
	// The script section still declares ipad-script: shards are per kind.
	for _, name := range []string{"mac-evidence/org-build-v1", "mac-evidence/org-ios-sim-uitest-v1/iphone-terminal", "mac-evidence/org-ios-sim-uitest-v1/iphone-app", "mac-evidence/org-ios-sim-script-v1/ipad-script"} {
		if run := runs[name]; run.JobID == "" || run.Blocked != "" || checks[name].Status != "queued" {
			t.Fatalf("%s: run %+v check %+v", name, run, checks[name])
		}
	}
	runs, checks = f.runsByCheck(t, headSHA('2')), f.checksOf(headSHA('2'))
	if len(runs) != 5 || runs["mac-evidence/org-build-v1"].JobID == "" {
		t.Fatalf("head without .macserve.json: %v", runs)
	}
	for _, entry := range matrixPolicy().Matrix {
		name := githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard)
		if runs[name].JobID != "" || checks[name].Conclusion != "action_required" {
			t.Fatalf("%s without .macserve.json: run %+v check %+v", name, runs[name], checks[name])
		}
	}
}

// The owner rerun starts no job of a template's run at a head whose
// .macserve.json is invalid, neither for a run that had a job before nor for
// one that skip paths skipped (#405).
func TestOwnerRerunRefusesInvalidConfig(t *testing.T) {
	policy := matrixPolicy()
	policy.MatrixSkipPaths, policy.ProfileSkipPaths = herdrupSkipPaths(), true
	f := newMatrixFixture(t, policy)
	code, docs := matrixPull(1, headSHA('1')), matrixPull(2, headSHA('2'))
	code.BaseSHA, docs.BaseSHA = headSHA('b'), headSHA('b')
	f.pull(matrixRepo, code, matrixConfig)
	f.pull(matrixRepo, docs, `{"version":2}`)
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('1')] = modified("App/Main.swift")
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('2')] = modified("README.md")
	f.poll(t)
	build := githubwire.CheckName(nativeBuild, "", "")
	if run := f.runsByCheck(t, headSHA('1'))[build]; run.JobID == "" {
		t.Fatalf("valid head: %+v", run)
	}
	if run := f.runsByCheck(t, headSHA('2'))[build]; run.JobID != "" || run.Skipped == "" {
		t.Fatalf("docs head: %+v", run)
	}
	// The job predates the refusal, as after an upgrade.
	f.remote.mu.Lock()
	f.remote.files[matrixRepo+"@"+headSHA('1')] = `{"version":2}`
	f.remote.mu.Unlock()
	f.restart(t)
	f.poll(t)
	if run := f.runsByCheck(t, headSHA('1'))[build]; run.Blocked == "" || !f.job(t, run.JobID).State.Terminal() {
		t.Fatalf("head now invalid: %+v", run)
	}
	for _, sha := range []string{headSHA('1'), headSHA('2')} {
		for _, run := range []githubwire.MatrixEntry{{Profile: nativeBuild}, {Profile: uiTemplate, Shard: "ipad"}} {
			if _, started, err := f.p.Rerun(context.Background(), matrixRepoID, matrixRepo, sha, run.Profile, run.Shard, f.options.Now()); started || !errors.Is(err, ErrIneligible) {
				t.Errorf("rerun of %s %s at %s: started %v, %v", run.Profile, run.Shard, sha, started, err)
			}
		}
	}
}

// A shard that runs from a build's products is refused for the file too, not
// for the products the refused build cannot have.
func TestOwnerRerunNamesInvalidConfigBeforeMissingProducts(t *testing.T) {
	f := newMatrixFixture(t, buildOncePolicy())
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	// The runs predate the refusal, as after an upgrade: only a run that was
	// admitted or waited once is bound to its pull request.
	f.remote.mu.Lock()
	f.remote.files[matrixRepo+"@"+sha] = `{"version":2}`
	f.remote.mu.Unlock()
	f.restart(t)
	f.poll(t)
	if run := f.runsByCheck(t, sha)["mac-evidence/"+uiTemplate+"/ipad"]; run.Blocked == "" {
		t.Fatalf("shard at a head now invalid: %+v", run)
	}
	if _, started, err := f.p.Rerun(context.Background(), matrixRepoID, matrixRepo, sha, uiTemplate, "ipad", f.options.Now()); started || !errors.Is(err, ErrIneligible) {
		t.Fatalf("rerun at an invalid head: started %v, %v", started, err)
	}
}

// Every check of a head whose .macserve.json is invalid, too large or no
// regular file says what is wrong with it, the build template's included, and
// none starts a job, a requested one neither (#160, #400, #401).
func TestMatrixInvalidConfigNamesTheError(t *testing.T) {
	policy := matrixPolicy()
	policy.ActionsBotID = ownerBot
	f := newMatrixFixture(t, policy)
	build := githubwire.CheckName(nativeBuild, "", "")
	names := []string{build}
	for _, entry := range policy.Matrix {
		names = append(names, githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard))
	}
	heads := map[string]string{headSHA('1'): "version must be 1", headSHA('2'): "too large", headSHA('3'): "must be a regular file"}
	f.pull(matrixRepo, matrixPull(1, headSHA('1')), `{"version":2}`)
	f.pull(matrixRepo, matrixPull(2, headSHA('2')), matrixConfig+strings.Repeat(" ", profiles.MaxRepoConfigBytes))
	f.pull(matrixRepo, matrixPull(3, headSHA('3')), symlinkConfig)
	f.remote.mu.Lock()
	now := f.remote.now
	f.remote.comments[matrixRepo] = append(f.remote.comments[matrixRepo], githubapi.Comment{ID: 1, Body: "/mac-evidence sha=" + headSHA('1') + " profile=" + nativeBuild + " request=actions:7:1 mode=ensure", AuthorID: ownerBot, PullRequest: 1, CreatedAt: now, UpdatedAt: now})
	f.remote.mu.Unlock()
	f.poll(t)
	f.poll(t)
	for sha, want := range heads {
		runs, checks := f.runsByCheck(t, sha), f.checksOf(sha)
		for _, name := range names {
			if check := checks[name]; runs[name].JobID != "" || check.Conclusion != "action_required" || !strings.Contains(check.Output.Summary, want) || strings.Count(check.Output.Summary, ".macserve.json") != 1 {
				t.Errorf("%s: run %+v check %+v", name, runs[name], check)
			}
		}
		if _, _, err := f.p.Rerun(context.Background(), matrixRepoID, matrixRepo, sha, nativeBuild, "", now); !errors.Is(err, ErrIneligible) {
			t.Errorf("owner rerun of %s: %v", sha, err)
		}
	}
	if runs := f.active(t, matrixRepoID); len(runs) != 0 {
		t.Fatalf("invalid heads run: %+v", runs)
	}
}

// With matrix_skip_drafts a draft head runs only the build; marking it ready
// admits its matrix, and converting it back to a draft withdraws the matrix
// jobs that are still queued, while a started one and the build stay.
func TestMatrixSkipsDraftsUntilReady(t *testing.T) {
	policy := matrixPolicy()
	policy.MatrixSkipDrafts = true
	f := newMatrixFixture(t, policy)
	pull := matrixPull(1, headSHA('1'))
	pull.Draft = true
	f.pull(matrixRepo, pull, matrixConfig)
	f.poll(t)
	runs, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
	build := "mac-evidence/org-build-v1"
	if len(runs) != 1 || runs[build].JobID == "" || len(checks) != 1 || checks[build].Status != "queued" {
		t.Fatalf("draft head: runs %v checks %v", runs, checks)
	}

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = false })
	f.poll(t)
	ready := f.runsByCheck(t, headSHA('1'))
	if len(ready) != 5 || len(f.checksOf(headSHA('1'))) != 5 || ready[build].JobID != runs[build].JobID {
		t.Fatalf("ready head: runs %v", ready)
	}

	started := f.startShard(t)
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = true })
	f.poll(t)
	f.poll(t)
	drafted, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
	withdrawn := 0
	for name, run := range ready {
		job := f.job(t, run.JobID)
		if name == build || run.JobID == started.ID {
			if job.State.Terminal() || job.CancelRequested || drafted[name].JobID != run.JobID {
				t.Fatalf("%s: back-to-draft run %+v job %s", name, drafted[name], job.State)
			}
			continue
		}
		withdrawn++
		check := checks[name]
		if job.State != model.Cancelled || job.CancelReason == nil || job.CancelReason.Source != model.CancelGitHub || drafted[name].JobID != "" {
			t.Fatalf("%s: queued job not withdrawn: run %+v job %s", name, drafted[name], job.State)
		}
		if check.ID != run.CheckID || check.Status != "queued" || check.Output.Title != "Waiting to start" {
			t.Fatalf("%s: withdrawn check %+v", name, check)
		}
	}
	if withdrawn != 3 {
		t.Fatalf("%d jobs withdrawn, want 3", withdrawn)
	}
	// The started matrix job still passes the dispatch recheck.
	if err := f.p.checkDispatch(context.Background(), f.job(t, started.ID)); err != nil {
		t.Fatalf("dispatch of a kept matrix job: %v", err)
	}

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = false })
	f.poll(t)
	again, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
	for name, run := range ready {
		if name == build || run.JobID == started.ID {
			if again[name].JobID != run.JobID {
				t.Fatalf("%s: ready again replaced job %s by %s", name, run.JobID, again[name].JobID)
			}
			continue
		}
		if again[name].JobID == "" || again[name].JobID == run.JobID || f.job(t, again[name].JobID).State != model.Queued || checks[name].ID != run.CheckID || checks[name].ExternalID != again[name].JobID {
			t.Fatalf("%s: ready again run %+v check %+v", name, again[name], checks[name])
		}
	}
}

// startShard claims queued jobs until one of a matrix entry has started.
func (f *ownerFixture) startShard(t *testing.T) model.Job {
	t.Helper()
	for {
		job, err := f.s.Claim(context.Background(), "epoch-draft", f.options.Now(), model.MaxConcurrentJobs, false, testGate)
		if err != nil {
			t.Fatal(err)
		}
		if job.Request.Shard != "" {
			return job
		}
	}
}

// A run that a ready pull request shares keeps its queued job when the other
// pull request at that head goes back to draft.
func TestBackToDraftKeepsSharedRuns(t *testing.T) {
	policy := matrixPolicy()
	policy.MatrixSkipDrafts = true
	f := newMatrixFixture(t, policy)
	f.pull(matrixRepo, matrixPull(1, headSHA('1')), matrixConfig)
	f.pull(matrixRepo, matrixPull(2, headSHA('1')), "")
	f.poll(t)
	before := f.runsByCheck(t, headSHA('1'))
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = true })
	f.poll(t)
	for name, run := range f.runsByCheck(t, headSHA('1')) {
		if run.JobID == "" || run.JobID != before[name].JobID || f.job(t, run.JobID).State != model.Queued {
			t.Fatalf("%s: shared run %+v, was %+v", name, run, before[name])
		}
	}
}

// A matrix run is rerun through the owner API by its shard; the new attempt
// keeps its check.
func TestMatrixOwnerRerunNamesShard(t *testing.T) {
	ctx := context.Background()
	f := newMatrixFixture(t, matrixPolicy())
	f.pull(matrixRepo, matrixPull(1, headSHA('1')), matrixConfig)
	f.poll(t)
	ipad := f.runsByCheck(t, headSHA('1'))["mac-evidence/org-ios-sim-uitest-v1/ipad"]
	if _, err := f.s.Cancel(ctx, ipad.JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "", f.options.Now()); err == nil {
		t.Fatal("rerun of a matrix template without its shard accepted")
	}
	run, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "ipad", f.options.Now())
	if err != nil || !started || run.Key != ipad.Key || run.Shard != "ipad" || run.JobID == ipad.JobID {
		t.Fatalf("rerun: %+v %v %v", run, started, err)
	}
	if job := f.job(t, run.JobID); job.Request.Shard != "ipad" || *job.Request.Simulator != iPad {
		t.Fatalf("rerun job request %+v", job.Request)
	}
	f.poll(t)
	if check := f.checksOf(headSHA('1'))["mac-evidence/org-ios-sim-uitest-v1/ipad"]; check.ID != ipad.CheckID || check.ExternalID != run.JobID {
		t.Fatalf("rerun check %+v (first %d)", check, ipad.CheckID)
	}
}

// /mac-evidence comments keep their grammar, which has no shard: a comment
// naming a matrix template is skipped like any ineligible request and the
// scan continues to the next comment.
func TestMatrixCommentIntakeSkipsMatrixTemplates(t *testing.T) {
	policy := matrixPolicy()
	policy.ActionsBotID = ownerBot
	f := newMatrixFixture(t, policy)
	f.pull(matrixRepo, matrixPull(1, headSHA('1')), matrixConfig)
	f.remote.mu.Lock()
	now := f.remote.now
	for id, profile := range map[int64]string{1: uiTemplate, 2: nativeBuild} {
		body := "/mac-evidence sha=" + headSHA('1') + " profile=" + profile + " request=actions:7:1 mode=ensure"
		f.remote.comments[matrixRepo] = append(f.remote.comments[matrixRepo], githubapi.Comment{ID: id, Body: body, AuthorID: ownerBot, PullRequest: 1, CreatedAt: now, UpdatedAt: now})
	}
	f.remote.mu.Unlock()
	f.poll(t)
	runs := f.runsByCheck(t, headSHA('1'))
	if _, ok := runs["mac-evidence/"+uiTemplate]; ok || len(runs) != 5 {
		t.Fatalf("runs %v", runs)
	}
	requests, err := f.s.GitHubRequests(context.Background(), runs["mac-evidence/org-build-v1"].Key, runs["mac-evidence/org-build-v1"].JobID)
	if err != nil || len(requests) != 1 || requests[0].CommentID != 2 {
		t.Fatalf("build requests %+v %v", requests, err)
	}
}

// cancelOnLog records log output and ends a Run at its first line.
type cancelOnLog struct {
	lines  strings.Builder
	cancel context.CancelFunc
}

func (w *cancelOnLog) Write(b []byte) (int, error) {
	w.lines.Write(b)
	w.cancel()
	return len(b), nil
}

// matrixChecks is the check of each of a herdrup head's runs, in admission
// order.
var matrixChecks = []string{"mac-evidence/org-build-v1", "mac-evidence/org-ios-sim-uitest-v1/iphone-terminal", "mac-evidence/org-ios-sim-uitest-v1/iphone-app", "mac-evidence/org-ios-sim-uitest-v1/ipad", "mac-evidence/org-ios-sim-script-v1/ipad-script"}

// Each matrix head runs five jobs under the repository's one principal, so
// two heads fill the store's default ten outstanding jobs and a third head's
// admissions are refused (queue full). The cycle still admits the heads
// before it and, while every refusal waits for the next cycle, Run logs each
// one with its pull request, head and check.
func TestRunLogsHeadsAFullQueueLeavesUnadmitted(t *testing.T) {
	f := newMatrixFixture(t, matrixPolicy())
	for number, c := range []byte("123") {
		f.pull(matrixRepo, matrixPull(number+1, headSHA(c)), matrixConfig)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	recorded := &cancelOnLog{cancel: cancel}
	previous := log.Writer()
	log.SetOutput(recorded)
	defer log.SetOutput(previous)
	f.p.Run(ctx)
	if !errors.Is(ctx.Err(), context.Canceled) {
		t.Fatalf("Run logged nothing for the unadmitted head: %v", ctx.Err())
	}
	got := recorded.lines.String()
	for _, sha := range []string{headSHA('1'), headSHA('2')} {
		if runs := f.runsByCheck(t, sha); len(runs) != 5 || strings.Contains(got, sha) {
			t.Fatalf("head %s: runs %v, log %q", sha, runs, got)
		}
	}
	for _, check := range matrixChecks {
		want := "GitHub poll: GitHub repository " + matrixRepo + ": pull=3 head=" + headSHA('3') + " check=" + check + ": " + store.ErrFull.Error() + "\n"
		if !strings.Contains(got, want) {
			t.Fatalf("log lacks %q: %q", want, got)
		}
	}
}

// A head admitted while the queue is full gets each run recorded waiting, a
// queued "Waiting to start" check per run and no job. A run that
// keeps waiting is not republished, and when a job ends the next poll gives
// its slot to the first waiting run in admission order, whose check becomes
// its job's.
func TestMatrixHeadWaitsForQueueSpace(t *testing.T) {
	ctx := context.Background()
	f := newMatrixFixture(t, matrixPolicy())
	for number, c := range []byte("123") {
		f.pull(matrixRepo, matrixPull(number+1, headSHA(c)), matrixConfig)
	}
	pollFull := func() {
		t.Helper()
		if err := f.p.Poll(ctx); !errors.Is(err, store.ErrFull) {
			t.Fatalf("poll: %v", err)
		}
	}
	// The publisher's budget of ten checks a cycle takes two cycles here.
	pollFull()
	pollFull()
	waiting := f.runsByCheck(t, headSHA('3'))
	checks := f.checksOf(headSHA('3'))
	if len(waiting) != 5 || len(checks) != 5 {
		t.Fatalf("waiting head: runs %v checks %v", waiting, checks)
	}
	for _, name := range matrixChecks {
		run, check := waiting[name], checks[name]
		if run.JobID != "" || run.Blocked != "" || run.Skipped != "" || check.Status != "queued" || check.Conclusion != "" || check.Output.Title != "Waiting to start" || check.ExternalID != "waiting:"+run.Key {
			t.Fatalf("%s: run %+v check %+v", name, run, check)
		}
	}
	f.remote.mu.Lock()
	published := len(f.remote.checks)
	f.remote.mu.Unlock()
	pollFull()
	f.remote.mu.Lock()
	republished := len(f.remote.checks)
	f.remote.mu.Unlock()
	if republished != published {
		t.Fatalf("waiting runs republished: %d checks, then %d", published, republished)
	}
	ended := f.runsByCheck(t, headSHA('1'))["mac-evidence/org-ios-sim-uitest-v1/ipad"]
	if _, err := f.s.Cancel(ctx, ended.JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	pollFull()
	pollFull()
	after := f.runsByCheck(t, headSHA('3'))
	checks = f.checksOf(headSHA('3'))
	for i, name := range matrixChecks {
		run, check := after[name], checks[name]
		if i == 0 {
			if run.JobID == "" || check.ID != waiting[name].CheckID || check.ExternalID != run.JobID || check.Output.Title != "Mac evidence queued" {
				t.Fatalf("first waiting run not admitted: run %+v check %+v", run, check)
			}
			continue
		}
		if run.JobID != "" || check.Output.Title != "Waiting to start" {
			t.Fatalf("%s took no free slot but: run %+v check %+v", name, run, check)
		}
	}
}

// When the pull request of a waiting head closes, its queued checks are
// completed, without passing, before the runs are retired (#137).
func TestClosedWaitingHeadCompletesItsChecks(t *testing.T) {
	ctx := context.Background()
	f := newMatrixFixture(t, matrixPolicy())
	for number, c := range []byte("123") {
		f.pull(matrixRepo, matrixPull(number+1, headSHA(c)), matrixConfig)
	}
	for range 2 {
		if err := f.p.Poll(ctx); !errors.Is(err, store.ErrFull) {
			t.Fatalf("poll: %v", err)
		}
	}
	waiting := f.checksOf(headSHA('3'))
	for _, name := range matrixChecks {
		if waiting[name].Status != "queued" {
			t.Fatalf("%s: %+v, want queued", name, waiting[name])
		}
	}
	f.remote.mu.Lock()
	f.remote.pulls[matrixRepo] = f.remote.pulls[matrixRepo][:2]
	f.remote.mu.Unlock()
	for range 3 {
		f.poll(t)
	}
	checks := f.checksOf(headSHA('3'))
	for _, name := range matrixChecks {
		if check := checks[name]; check.ID != waiting[name].ID || check.Status != "completed" || check.Conclusion != "action_required" {
			t.Fatalf("%s after the close: %+v", name, check)
		}
	}
	if runs := f.runsByCheck(t, headSHA('3')); len(runs) != 0 {
		t.Fatalf("obsolete waiting runs were kept: %+v", runs)
	}
}

// A matrix entry's job gets its template's maximum timeout, the approved
// bound, while a build keeps its default. The timeout is part of the run, so
// a matrix job admitted with another one (the template default, as before
// this rule) is superseded: cancelled by GitHub intake, and the entry admitted
// afresh with the maximum.
func TestMatrixJobsGetTheTemplateMaximumTimeout(t *testing.T) {
	ctx := context.Background()
	templates := matrixTemplates()
	for i := range templates {
		switch templates[i].ID {
		case uiTemplate:
			templates[i].DefaultTimeoutSeconds, templates[i].MaxTimeoutSeconds = 2400, 7200
		case scriptTmpl:
			templates[i].DefaultTimeoutSeconds, templates[i].MaxTimeoutSeconds = 3600, 7000
		}
	}
	policy := matrixPolicy()
	f, err := newOrgFixture(t, templates, policy)
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install(matrixRepo, matrixRepoID, martianID, "")
	pull := matrixPull(1, headSHA('1'))
	f.pull(matrixRepo, pull, matrixConfig)
	old, err := f.p.admission(policy, pull, uiTemplate, "ipad", nil)
	if err != nil {
		t.Fatal(err)
	}
	old.Run.Key, old.Admission.Request.TimeoutSeconds = strings.Repeat("e", 64), 2400
	stale, err := f.s.AdmitGitHub(ctx, old, f.options.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.poll(t)
	if job := f.job(t, stale.JobID); job.State != model.Cancelled || job.CancelReason == nil || job.CancelReason.Source != model.CancelGitHub {
		t.Fatalf("default-timeout matrix job not superseded: %s %+v", job.State, job.CancelReason)
	}
	want := map[string]int{nativeBuild + "/": 60, uiTemplate + "/iphone-terminal": 7200, uiTemplate + "/iphone-app": 7200, uiTemplate + "/ipad": 7200, scriptTmpl + "/ipad-script": 7000}
	for _, entry := range policyRuns(policy) {
		input, err := f.p.admission(policy, pull, entry.Profile, entry.Shard, nil)
		if err != nil {
			t.Fatal(err)
		}
		run, err := f.s.GitHubRun(ctx, input.Run.Key)
		if err != nil || run.JobID == "" || run.JobID == stale.JobID {
			t.Fatalf("%s/%s: run %+v %v", entry.Profile, entry.Shard, run, err)
		}
		if got := f.job(t, run.JobID).Request.TimeoutSeconds; got != want[entry.Profile+"/"+entry.Shard] {
			t.Fatalf("%s/%s: job timeout %d, want %d", entry.Profile, entry.Shard, got, want[entry.Profile+"/"+entry.Shard])
		}
	}
}

// A matrix entry's timeout_seconds replaces its template's maximum as that
// entry's job timeout and is part of its run: setting it gives that entry a
// new run key, while entries without it keep theirs. A timeout above the
// template's maximum is refused when the controller starts.
func TestMatrixEntryTimeoutSeconds(t *testing.T) {
	templates := matrixTemplates()
	for i := range templates {
		if templates[i].ID == uiTemplate {
			templates[i].DefaultTimeoutSeconds, templates[i].MaxTimeoutSeconds = 2400, 7200
		}
	}
	over := matrixPolicy()
	over.Matrix[2].TimeoutSeconds = 7201
	if _, err := newOrgFixture(t, templates, over); err == nil || !strings.Contains(err.Error(), "entry org-ios-sim-uitest-v1 shard ipad timeout_seconds 7201 exceeds template org-ios-sim-uitest-v1 max_timeout_seconds 7200") {
		t.Fatalf("entry timeout above the template maximum accepted or wrong error: %v", err)
	}
	policy := matrixPolicy()
	policy.Matrix[2].TimeoutSeconds = 1800
	f, err := newOrgFixture(t, templates, policy)
	if err != nil {
		t.Fatalf("entry timeout within the template maximum refused: %v", err)
	}
	f.remote.install(matrixRepo, matrixRepoID, martianID, "")
	pull := matrixPull(1, headSHA('1'))
	f.pull(matrixRepo, pull, matrixConfig)
	f.poll(t)
	runs := f.runsByCheck(t, headSHA('1'))
	for _, entry := range policy.Matrix {
		before, err := f.p.admission(matrixPolicy(), pull, entry.Profile, entry.Shard, nil)
		if err != nil {
			t.Fatal(err)
		}
		after, err := f.p.admission(policy, pull, entry.Profile, entry.Shard, nil)
		if err != nil {
			t.Fatal(err)
		}
		if (before.Run.Key != after.Run.Key) != (entry.TimeoutSeconds != 0) {
			t.Fatalf("%s: run key %s without an entry timeout, %s with the policy's", entry.Shard, before.Run.Key, after.Run.Key)
		}
		recipe, _ := f.p.recipe(policy, entry.Profile)
		want := recipe.MaxTimeoutSeconds
		if entry.TimeoutSeconds != 0 {
			want = entry.TimeoutSeconds
		}
		run := runs[githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard)]
		if run.Key != after.Run.Key || run.JobID == "" {
			t.Fatalf("%s: run %+v, want key %s", entry.Shard, run, after.Run.Key)
		}
		if got := f.job(t, run.JobID).Request.TimeoutSeconds; got != want {
			t.Fatalf("%s: job timeout %d, want %d", entry.Shard, got, want)
		}
	}
}
