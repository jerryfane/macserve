package githubpull

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
)

// tieredConfig adds herdrup's smoke shard to the matrix fixture's config.
var tieredConfig = strings.Replace(matrixConfig, `"ui_test":{"shards":{`, `"ui_test":{"shards":{"smoke":["HerdrUITests/SmokeTests"],`, 1)

// tieredPolicy is herdrup's tiered policy: a fast smoke shard and the four
// full shards, drafts held back, ready-to-merge as the full-tier label.
func tieredPolicy() githubwire.Policy {
	policy := matrixPolicy()
	policy.MatrixSkipDrafts, policy.MatrixFullLabel = true, "ready-to-merge"
	policy.Matrix = []githubwire.MatrixEntry{{Profile: uiTemplate, Shard: "smoke", Tier: githubwire.TierFast, Simulator: iPhone}}
	for _, entry := range matrixPolicy().Matrix {
		entry.Tier = githubwire.TierFull
		policy.Matrix = append(policy.Matrix, entry)
	}
	return policy
}

const fastSmoke = "mac-evidence/fast/smoke"

var fullChecks = []string{"mac-evidence/full/iphone-terminal", "mac-evidence/full/iphone-app", "mac-evidence/full/ipad", "mac-evidence/full/ipad-script"}

func checkNames(checks map[string]githubapi.Check) []string {
	var names []string
	for name := range checks {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func sorted(names ...string) []string {
	slices.Sort(names)
	return names
}

// A draft head of a tiered policy runs the build and the fast tier; the
// ready-to-merge label adds the full tier under its mac-evidence/full/<shard>
// names; removing the label or the draft state cancels nothing; a new push
// leaves the new head without full checks until it is labelled or ready.
func TestTiersDraftRunsFastAndLabelAddsFull(t *testing.T) {
	f := newMatrixFixture(t, tieredPolicy())
	pull := matrixPull(1, headSHA('1'))
	pull.Draft = true
	f.pull(matrixRepo, pull, tieredConfig)
	f.poll(t)
	build := "mac-evidence/org-build-v1"
	base := sorted(build, fastSmoke)
	runs, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
	if !slices.Equal(checkNames(checks), base) || runs[fastSmoke].JobID == "" || runs[build].JobID == "" {
		t.Fatalf("draft head: checks %v runs %v", checkNames(checks), runs)
	}
	if job := f.job(t, runs[fastSmoke].JobID); job.Request.Shard != "smoke" || *job.Request.Simulator != iPhone {
		t.Fatalf("smoke job request %+v", job.Request)
	}

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Labels = []string{"ui", "Ready-To-Merge"} })
	f.poll(t)
	labelled := f.runsByCheck(t, headSHA('1'))
	all := sorted(append(slices.Clone(base), fullChecks...)...)
	if !slices.Equal(checkNames(f.checksOf(headSHA('1'))), all) || labelled[fastSmoke].JobID != runs[fastSmoke].JobID {
		t.Fatalf("labelled head: checks %v", checkNames(f.checksOf(headSHA('1'))))
	}
	for _, name := range fullChecks {
		if labelled[name].JobID == "" {
			t.Fatalf("%s not admitted: %+v", name, labelled[name])
		}
	}

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Labels = nil })
	f.poll(t)
	f.poll(t)
	for _, name := range fullChecks {
		if job := f.job(t, labelled[name].JobID); job.State != model.Queued {
			t.Fatalf("%s: unlabelled job %s", name, job.State)
		}
	}
	if active := f.active(t, matrixRepoID); len(active) != 6 {
		t.Fatalf("active runs after removing the label: %v", active)
	}

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.HeadSHA = headSHA('2') })
	f.remote.mu.Lock()
	f.remote.files[matrixRepo+"@"+headSHA('2')] = tieredConfig
	f.remote.mu.Unlock()
	f.poll(t)
	if got := checkNames(f.checksOf(headSHA('2'))); !slices.Equal(got, base) {
		t.Fatalf("new draft head: checks %v", got)
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = false })
	f.poll(t)
	if got := checkNames(f.checksOf(headSHA('2'))); !slices.Equal(got, all) {
		t.Fatalf("ready head: checks %v", got)
	}
}

// A skipped entry needs no job, so a draft that only touches skipped paths gets
// every matrix check at once, and marking it ready changes none. Any other
// draft still has its full entries held back.
func TestDraftPublishesSkippedFullTier(t *testing.T) {
	base := headSHA('b')
	policy := tieredPolicy()
	policy.MatrixSkipPaths = herdrupSkipPaths()
	f := newMatrixFixture(t, policy)
	docs, code := matrixPull(1, headSHA('1')), matrixPull(2, headSHA('2'))
	for _, pull := range []*githubapi.PullRequest{&docs, &code} {
		pull.Draft, pull.BaseSHA = true, base
	}
	f.pull(matrixRepo, docs, tieredConfig)
	f.pull(matrixRepo, code, tieredConfig)
	f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('1')] = modified("README.md")
	f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('2')] = modified("App/Main.swift")
	f.poll(t)
	f.poll(t)
	draft := f.checksOf(headSHA('1'))
	for _, entry := range policy.Matrix {
		name := githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard)
		if draft[name].Conclusion != "neutral" {
			t.Errorf("docs draft: %s is %+v", name, draft[name])
		}
		if _, ok := f.checksOf(headSHA('2'))[name]; ok != (entry.Tier == "fast") {
			t.Errorf("code draft: %s published=%v", name, ok)
		}
	}
	f.remote.mu.Lock()
	for i := range f.remote.pulls[matrixRepo] {
		f.remote.pulls[matrixRepo][i].Draft = false
	}
	f.remote.mu.Unlock()
	f.poll(t)
	f.poll(t)
	ready := f.checksOf(headSHA('1'))
	for name, check := range draft {
		if ready[name].ID != check.ID || ready[name].Conclusion != check.Conclusion {
			t.Errorf("ready changed %s: %+v to %+v", name, check, ready[name])
		}
	}
}

// A draft into a refused base gets no refusal of a held-back entry, so no such
// check is left when it is retargeted (#398); a ready pull request does.
func TestDraftIntoRefusedBaseKeepsNoHeldBackRefusals(t *testing.T) {
	f := newMatrixFixture(t, tieredPolicy())
	pull := matrixPull(1, headSHA('1'))
	pull.Draft, pull.BaseRef = true, "feature"
	f.pull(matrixRepo, pull, tieredConfig)
	f.poll(t)
	build := "mac-evidence/org-build-v1"
	base := sorted(build, fastSmoke)
	checks := f.checksOf(headSHA('1'))
	if !slices.Equal(checkNames(checks), base) || checks[build].Conclusion != "action_required" || checks[fastSmoke].Conclusion != "action_required" {
		t.Fatalf("refused draft: %+v", checks)
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseRef = "main" })
	f.poll(t)
	f.poll(t)
	checks = f.checksOf(headSHA('1'))
	if runs := f.runsByCheck(t, headSHA('1')); !slices.Equal(checkNames(checks), base) || runs[build].JobID == "" || runs[fastSmoke].JobID == "" || checks[build].Conclusion != "" {
		t.Fatalf("retargeted draft: checks %+v runs %+v", checks, runs)
	}

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseRef, p.Draft = "feature", false })
	f.poll(t)
	f.poll(t)
	checks = f.checksOf(headSHA('1'))
	for _, name := range fullChecks {
		if checks[name].Conclusion != "action_required" {
			t.Errorf("ready into a refused base: %s is %+v", name, checks[name])
		}
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseRef, p.Draft = "main", true })
	f.poll(t)
	f.poll(t)
	checks = f.checksOf(headSHA('1'))
	for _, name := range fullChecks {
		if checks[name].Conclusion != "action_required" || !strings.Contains(checks[name].Output.Summary, "is a draft") {
			t.Errorf("draft again into an allowed base: %s is %+v", name, checks[name])
		}
	}
}

// A refused draft's older neutral check is replaced by the refusal although
// the policy revision, and with it the run key, changed since (#406).
func TestRefusedDraftReplacesChecksOfAnOlderPolicy(t *testing.T) {
	f := skipDraftFixture(t)
	sha, base := headSHA('1'), headSHA('b')
	pull := matrixPull(1, sha)
	pull.Draft, pull.BaseSHA = true, base
	f.pull(matrixRepo, pull, tieredConfig)
	f.remote.changed[matrixRepo+"@"+base+"..."+sha] = modified("README.md")
	f.poll(t)
	f.poll(t)
	expect := func(when, conclusion string) {
		t.Helper()
		for _, name := range fullChecks {
			if got := f.checksOf(sha)[name].Conclusion; got != conclusion {
				t.Fatalf("%s: %s is %q, want %q", when, name, got, conclusion)
			}
		}
	}
	expect("skipped", "neutral")
	f.bumpPolicy(t)
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseRef = "feature" })
	for range 3 {
		f.poll(t)
	}
	expect("refused under a new policy revision", "action_required")
}

// skipDraftFixture is a tiered matrix with skip paths and two base branches.
func skipDraftFixture(t *testing.T) *ownerFixture {
	t.Helper()
	policy := tieredPolicy()
	policy.BaseBranches = []string{"main", "release"}
	policy.MatrixSkipPaths = herdrupSkipPaths()
	return newMatrixFixture(t, policy)
}

// A draft whose base changes so that its files are no longer skipped must not
// keep passing neutral checks; once ready its full entries run.
func TestDraftSkipEndsWhenTheBaseChanges(t *testing.T) {
	f := skipDraftFixture(t)
	sha, before, after := headSHA('1'), headSHA('b'), headSHA('c')
	pull := matrixPull(1, sha)
	pull.Draft, pull.BaseSHA = true, before
	f.pull(matrixRepo, pull, tieredConfig)
	f.remote.changed[matrixRepo+"@"+before+"..."+sha] = modified("README.md")
	f.remote.changed[matrixRepo+"@"+after+"..."+sha] = modified("README.md", "App/Main.swift")
	expect := func(when, conclusion string) {
		t.Helper()
		for _, name := range fullChecks {
			if got := f.checksOf(sha)[name].Conclusion; got != conclusion {
				t.Fatalf("%s: %s is %q, want %q", when, name, got, conclusion)
			}
		}
	}
	f.poll(t)
	f.poll(t)
	expect("skipped", "neutral")
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseSHA = after })
	for range 3 {
		f.poll(t)
		expect("base changed", "action_required")
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = false })
	f.poll(t)
	f.poll(t)
	for _, name := range fullChecks {
		if run, check := f.runsByCheck(t, sha)[name], f.checksOf(sha)[name]; run.JobID == "" || check.Status != "queued" {
			t.Fatalf("ready: %s run %+v check %+v", name, run, check)
		}
	}
}

// A comparison that fails after a restart leaves a draft's neutral checks
// alone, and a draft whose base changes to one with code and back shows
// neutral checks again.
func TestDraftSkipSurvivesFailedComparisonAndReturningBase(t *testing.T) {
	f := skipDraftFixture(t)
	sha, docsBase, codeBase := headSHA('1'), headSHA('b'), headSHA('c')
	docsKey := matrixRepo + "@" + docsBase + "..." + sha
	pull := matrixPull(1, sha)
	pull.Draft, pull.BaseSHA = true, docsBase
	f.pull(matrixRepo, pull, tieredConfig)
	f.remote.changed[docsKey] = modified("README.md")
	f.remote.changed[matrixRepo+"@"+codeBase+"..."+sha] = modified("App/Main.swift")
	expect := func(when, conclusion string) {
		t.Helper()
		for _, name := range fullChecks {
			if got := f.checksOf(sha)[name].Conclusion; got != conclusion {
				t.Fatalf("%s: %s is %q, want %q", when, name, got, conclusion)
			}
		}
	}
	f.poll(t)
	f.poll(t)
	expect("skipped", "neutral")

	clear(f.p.scopes) // as after a restart
	f.remote.mu.Lock()
	delete(f.remote.changed, docsKey) // GitHub answers 502
	f.remote.mu.Unlock()
	f.poll(t)
	f.poll(t)
	expect("comparison failed", "neutral")
	f.remote.mu.Lock()
	f.remote.changed[docsKey] = modified("README.md")
	f.remote.mu.Unlock()
	f.poll(t)
	expect("comparison answered", "neutral")

	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseSHA = codeBase })
	f.poll(t)
	f.poll(t)
	expect("base with code", "action_required")
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseSHA = docsBase })
	f.poll(t)
	f.poll(t)
	expect("first base again", "neutral")
	f.remote.mu.Lock()
	checks := len(f.remote.checks)
	f.remote.mu.Unlock()
	f.advance(16 * time.Minute) // due for a full list, which repairs every check
	f.poll(t)
	f.poll(t)
	expect("repaired", "neutral")
	if got := len(f.remote.checks); got != checks {
		t.Fatalf("repair created %d checks", got-checks)
	}
}

// When the reply to creating a blocked check is lost, the run still records
// its older neutral check; skipped again, it must not update that one behind
// the newer blocked check.
func TestLostCreateReplyDoesNotReviveAnOlderCheck(t *testing.T) {
	f := skipDraftFixture(t)
	sha, docsBase, codeBase := headSHA('1'), headSHA('b'), headSHA('c')
	pull := matrixPull(1, sha)
	pull.Draft, pull.BaseSHA = true, docsBase
	f.pull(matrixRepo, pull, tieredConfig)
	f.remote.changed[matrixRepo+"@"+docsBase+"..."+sha] = modified("README.md")
	f.remote.changed[matrixRepo+"@"+codeBase+"..."+sha] = modified("App/Main.swift")
	expect := func(when, conclusion string) {
		t.Helper()
		for _, name := range fullChecks {
			if got := f.checksOf(sha)[name].Conclusion; got != conclusion {
				t.Fatalf("%s: %s is %q, want %q", when, name, got, conclusion)
			}
		}
	}
	lose := func(on bool) {
		f.remote.mu.Lock()
		f.remote.loseReply = on
		f.remote.mu.Unlock()
	}
	f.poll(t)
	f.poll(t)
	expect("skipped", "neutral")

	lose(true)
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseSHA = codeBase })
	if err := f.p.Poll(context.Background()); err == nil {
		t.Fatal("lost replies reported no error")
	}
	expect("base with code", "action_required")
	lose(false)
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseSHA = docsBase })
	for range 3 {
		f.advance(time.Minute) // past the retry delay
		f.poll(t)
	}
	expect("first base again", "neutral")
}

// Pull requests sharing a head but not a base are compared once each.
func TestSharedHeadComparesOncePerBase(t *testing.T) {
	sha := headSHA('1')
	for name, tc := range map[string]struct {
		firstDraft bool
		want       int
	}{"ready and draft": {false, 1}, "two drafts": {true, 2}} {
		t.Run(name, func(t *testing.T) {
			policy := matrixPolicy() // untiered: every entry of a draft is held back
			policy.BaseBranches = []string{"main", "release"}
			policy.MatrixSkipDrafts = true
			policy.MatrixSkipPaths = herdrupSkipPaths()
			f := newMatrixFixture(t, policy)
			first, second := matrixPull(1, sha), matrixPull(2, sha)
			first.BaseSHA, first.Draft = headSHA('b'), tc.firstDraft
			second.BaseSHA, second.BaseRef, second.Draft = headSHA('c'), "release", true
			for _, pull := range []githubapi.PullRequest{first, second} {
				f.pull(matrixRepo, pull, matrixConfig)
				f.remote.changed[matrixRepo+"@"+pull.BaseSHA+"..."+sha] = modified("README.md")
			}
			for range 4 {
				f.poll(t)
			}
			if f.remote.compares != tc.want {
				t.Fatalf("%d comparisons in four polls, want %d", f.remote.compares, tc.want)
			}
		})
	}
}

// One failed comparison does not decide a held-back draft: the next poll asks
// again, once per head.
func TestDraftRetriesAFailedComparison(t *testing.T) {
	policy := matrixPolicy() // untiered: every entry is held back
	policy.MatrixSkipDrafts = true
	policy.MatrixSkipPaths = herdrupSkipPaths()
	f := newMatrixFixture(t, policy)
	sha, base := headSHA('1'), headSHA('b')
	pull := matrixPull(1, sha)
	pull.Draft, pull.BaseSHA = true, base
	f.pull(matrixRepo, pull, matrixConfig)
	f.poll(t) // no comparison listed: GitHub answers 502
	if got := len(f.checksOf(sha)); got != 1 || f.remote.compares != 1 {
		t.Fatalf("failed comparison: %d checks, %d comparisons", got, f.remote.compares)
	}
	f.remote.mu.Lock()
	f.remote.changed[matrixRepo+"@"+base+"..."+sha] = modified("README.md")
	f.remote.mu.Unlock()
	f.poll(t)
	f.poll(t)
	neutral := 0
	for _, check := range f.checksOf(sha) {
		if check.Conclusion == "neutral" {
			neutral++
		}
	}
	if neutral != len(policy.Matrix) || f.remote.compares != 2 {
		t.Fatalf("%d neutral checks, %d comparisons", neutral, f.remote.compares)
	}
}

// Pull requests sharing a head share its runs: a docs-only draft must not skip
// what a ready pull request or a draft with code needs, in either order.
func TestDraftSkipYieldsToSiblings(t *testing.T) {
	sha, docsBase, codeBase := headSHA('1'), headSHA('b'), headSHA('c')
	for name, tc := range map[string]struct{ codeDraft, docsFirst bool }{
		"ready sibling first": {}, "ready sibling last": {docsFirst: true},
		"draft sibling first": {codeDraft: true}, "draft sibling last": {codeDraft: true, docsFirst: true},
	} {
		t.Run(name, func(t *testing.T) {
			// Build-once shards wait without a job, so a skip could take them.
			policy := buildOncePolicy()
			policy.BaseBranches = []string{"main", "release"}
			policy.MatrixSkipDrafts = true
			policy.MatrixSkipPaths = herdrupSkipPaths()
			f := newMatrixFixture(t, policy)
			code, docs := matrixPull(1, sha), matrixPull(2, sha)
			code.BaseSHA, code.Draft = codeBase, tc.codeDraft
			docs.BaseSHA, docs.BaseRef, docs.Draft = docsBase, "release", true
			f.remote.changed[matrixRepo+"@"+codeBase+"..."+sha] = modified("App/Main.swift")
			f.remote.changed[matrixRepo+"@"+docsBase+"..."+sha] = modified("README.md")
			order := []githubapi.PullRequest{code, docs}
			if tc.docsFirst {
				slices.Reverse(order)
			}
			for _, pull := range order {
				f.pull(matrixRepo, pull, matrixConfig)
			}
			for range 3 {
				f.poll(t)
				for _, name := range shardChecks {
					check, ok := f.checksOf(sha)[name]
					if ok == tc.codeDraft || ok && check.Status != "queued" {
						t.Fatalf("%s: published=%v %+v", name, ok, check)
					}
				}
			}
		})
	}
}

// An untiered policy with matrix_skip_drafts still holds its whole matrix
// back on a draft, whatever labels it has.
func TestUntieredDraftIgnoresLabels(t *testing.T) {
	policy := matrixPolicy()
	policy.MatrixSkipDrafts = true
	f := newMatrixFixture(t, policy)
	pull := matrixPull(1, headSHA('1'))
	pull.Draft, pull.Labels = true, []string{"ready-to-merge"}
	f.pull(matrixRepo, pull, matrixConfig)
	f.poll(t)
	if got := checkNames(f.checksOf(headSHA('1'))); !slices.Equal(got, []string{"mac-evidence/org-build-v1"}) {
		t.Fatalf("draft head: checks %v", got)
	}
}

// The owner rerun follows the tier triggers: a fast run of a draft head
// reruns, a full run gets no attempt until the head is labelled, and the
// reply names the tiered check.
func TestTiersOwnerRerunFollowsTriggers(t *testing.T) {
	ctx := context.Background()
	f := newMatrixFixture(t, tieredPolicy())
	pull := matrixPull(1, headSHA('1'))
	pull.Labels = []string{"ready-to-merge"}
	pull.Draft = true
	f.pull(matrixRepo, pull, tieredConfig)
	f.poll(t)
	runs := f.runsByCheck(t, headSHA('1'))
	for _, name := range []string{fastSmoke, "mac-evidence/full/ipad"} {
		if _, err := f.s.Cancel(ctx, runs[name].JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
			t.Fatal(err)
		}
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Labels = nil })
	f.poll(t)
	if _, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "ipad", f.options.Now()); !errors.Is(err, ErrIneligible) || started {
		t.Fatalf("full rerun of an unlabelled draft: %v %v", started, err)
	}
	run, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "smoke", f.options.Now())
	if err != nil || !started || f.p.CheckName(run) != fastSmoke {
		t.Fatalf("fast rerun of a draft: %+v %v %v", run, started, err)
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Labels = []string{"ready-to-merge"} })
	f.poll(t)
	run, started, err = f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "ipad", f.options.Now())
	if err != nil || !started || f.p.CheckName(run) != "mac-evidence/full/ipad" {
		t.Fatalf("full rerun of a labelled draft: %+v %v %v", run, started, err)
	}
}

// A second herdrup-like repository under the same tiered policy shape.
const (
	secondRepo   = "themartianapp/herdrup-two"
	secondRepoID = int64(1318951364)
)

// tierQueue polls the tiered policy's pull requests from..to of repo in
// turn, one poll each: pull 1 ready for review (its build, its smoke and
// its four full shards queue), every later one a draft (its build and its
// smoke). Pull n's head is headSHA('0'+n).
func (f *ownerFixture) tierQueue(t *testing.T, repo string, from, to int) {
	t.Helper()
	for n := from; n <= to; n++ {
		pull := matrixPull(n, headSHA(byte('0'+n)))
		if repo == secondRepo {
			pull.HeadRepositoryID = secondRepoID
		}
		pull.Draft = n > 1
		f.pull(repo, pull, tieredConfig)
		f.poll(t)
	}
}

// apiJob submits a private API build of the matrix repository, as a
// principal of the API would: no GitHub run.
func (f *ownerFixture) apiJob(t *testing.T) model.Job {
	t.Helper()
	admission, err := f.p.admission(tieredPolicy(), matrixPull(9, headSHA('9')), nativeBuild, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	job, _, err := f.s.Enqueue(context.Background(), "api", "api-build", admission.Admission, f.options.Now())
	if err != nil {
		t.Fatal(err)
	}
	return job
}

// claimAll claims and ends every queued job one at a time, a second apart,
// and names each in claim order: "<pull>:<check without mac-evidence/>" for
// the matrix repository's runs, "two/<pull>:<check …>" for the second
// repository's, "api" for the API job api.
func (f *ownerFixture) claimAll(t *testing.T, api string) []string {
	t.Helper()
	ctx := context.Background()
	labels := map[string]string{api: "api"}
	for prefix, id := range map[string]int64{"": matrixRepoID, "two/": secondRepoID} {
		runs, err := f.s.GitHubRuns(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, run := range runs {
			labels[run.JobID] = fmt.Sprintf("%s%c:%s", prefix, run.SHA[0], strings.TrimPrefix(f.p.CheckName(run), "mac-evidence/"))
		}
	}
	var order []string
	for {
		f.advance(time.Second)
		job, err := f.s.Claim(ctx, "worker-epoch", f.options.Now(), 1, false, testGate)
		if errors.Is(err, store.ErrNoJob) {
			return order
		}
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, labels[job.ID])
		if err = f.s.Transition(ctx, job.ID, job.LeaseToken, model.Preparing, model.Finalizing, "test execution finished", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err = f.s.Finish(ctx, job.ID, job.LeaseToken, model.Succeeded, json.RawMessage(`{"exit_code":0}`), true, "test terminal", "", 0, f.options.Now()); err != nil {
			t.Fatal(err)
		}
	}
}

// A draft push's build and fast smoke shard are claimed ahead of another
// pull request's full-tier shards queued before them (#193); each tier
// keeps submission order.
func TestTiersClaimFastAheadOfQueuedFull(t *testing.T) {
	f := newMatrixFixture(t, tieredPolicy())
	f.tierQueue(t, matrixRepo, 1, 2)
	want := []string{"1:org-build-v1", "1:fast/smoke", "2:org-build-v1", "2:fast/smoke",
		"1:full/iphone-terminal", "1:full/iphone-app", "1:full/ipad", "1:full/ipad-script"}
	if got := f.claimAll(t, ""); !slices.Equal(got, want) {
		t.Fatalf("claim order\n got %v\nwant %v", got, want)
	}
}

// Fast-tier jobs pass a waiting full-tier shard at most
// store.MaxTierPasses times; then the oldest full shard is claimed and
// the count starts afresh.
func TestTiersBoundFastPassesOfAFullShard(t *testing.T) {
	f := newMatrixFixture(t, tieredPolicy())
	f.tierQueue(t, matrixRepo, 1, 3)
	want := []string{"1:org-build-v1", "1:fast/smoke", "2:org-build-v1", "2:fast/smoke", "3:org-build-v1",
		"1:full/iphone-terminal", "3:fast/smoke", "1:full/iphone-app", "1:full/ipad", "1:full/ipad-script"}
	if got := f.claimAll(t, ""); !slices.Equal(got, want) {
		t.Fatalf("claim order\n got %v\nwant %v", got, want)
	}
}

// An API job keeps its place relative to every job: tiered jobs queued
// after it do not pass it, nor do those before it move behind it.
func TestTiersLeaveAPIJobsInPlace(t *testing.T) {
	f := newMatrixFixture(t, tieredPolicy())
	f.tierQueue(t, matrixRepo, 1, 2)
	api := f.apiJob(t)
	f.tierQueue(t, matrixRepo, 3, 3)
	want := []string{"1:org-build-v1", "1:fast/smoke", "2:org-build-v1", "2:fast/smoke",
		"1:full/iphone-terminal", "1:full/iphone-app", "1:full/ipad", "1:full/ipad-script", "api", "3:org-build-v1", "3:fast/smoke"}
	if got := f.claimAll(t, api.ID); !slices.Equal(got, want) {
		t.Fatalf("claim order\n got %v\nwant %v", got, want)
	}
}

// A repository's full-tier shard is passed at most store.MaxTierPasses
// times however another tiered repository's claims interleave: the second
// repository's full claims do not start the first one's count afresh.
func TestTiersBoundPassesPerRepository(t *testing.T) {
	second := tieredPolicy()
	second.RepositoryID, second.Repository = secondRepoID, secondRepo
	f, err := newOrgFixture(t, matrixTemplates(), tieredPolicy(), second)
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install(matrixRepo, matrixRepoID, martianID, "")
	f.remote.install(secondRepo, secondRepoID, martianID, "")
	f.tierQueue(t, matrixRepo, 1, 3)
	f.tierQueue(t, secondRepo, 1, 1)
	// Claims alternate between the repositories (the fair order). The
	// matrix repository's builds and smokes of pulls 2 and 3 pass its full
	// shards three times; then its oldest full shard goes, while the second
	// repository's own full shards are claimed in between.
	want := []string{"1:org-build-v1", "two/1:org-build-v1", "1:fast/smoke", "two/1:fast/smoke",
		"2:org-build-v1", "two/1:full/iphone-terminal", "2:fast/smoke", "two/1:full/iphone-app",
		"3:org-build-v1", "two/1:full/ipad", "1:full/iphone-terminal", "two/1:full/ipad-script",
		"3:fast/smoke", "1:full/iphone-app", "1:full/ipad", "1:full/ipad-script"}
	if got := f.claimAll(t, ""); !slices.Equal(got, want) {
		t.Fatalf("claim order\n got %v\nwant %v", got, want)
	}
}
