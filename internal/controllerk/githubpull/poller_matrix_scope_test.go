package githubpull

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
)

// herdrupSkipPaths is herdrup's Tools/ci/ci_scope.py docs rule: docs/,
// .github/ISSUE_TEMPLATE/, LICENSE and Markdown anywhere outside the
// directories the app builds from.
func herdrupSkipPaths() *githubwire.SkipPaths {
	return &githubwire.SkipPaths{
		Include: []string{"docs/**", ".github/ISSUE_TEMPLATE/**", "LICENSE", "**/*.md"},
		Exclude: []string{"App/**", "AskPush/**", "HerdrFontTests/**", "HerdrNotificationService/**", "HerdrShareExtension/**", "HerdrUITests/**", "HerdrWidgets/**", "PrivacyManifests/**", "Shared/**", "Sources/**", "Tests/**", "Vendor/**"},
	}
}

func modified(names ...string) []githubapi.ChangedFile {
	files := make([]githubapi.ChangedFile, len(names))
	for i, name := range names {
		files[i] = githubapi.ChangedFile{Filename: name, Status: "modified"}
	}
	return files
}

func renamed(from, to string) githubapi.ChangedFile {
	return githubapi.ChangedFile{Filename: to, PreviousFilename: from, Status: "renamed"}
}

func removed(name string) githubapi.ChangedFile {
	return githubapi.ChangedFile{Filename: name, Status: "removed"}
}

// matrix_skip_paths skips a head's matrix only when GitHub's comparison
// lists files that are all selected: an added, modified or removed file by
// its path, a renamed one by both its previous and its new path. Each matrix
// entry then gets a neutral check and no job, while the build still runs.
// Any doubt runs the matrix.
func TestMatrixSkipPaths(t *testing.T) {
	base := headSHA('b')
	many := make([]string, githubapi.MaxCompareFiles)
	for i := range many {
		many[i] = fmt.Sprintf("docs/page-%d.md", i)
	}
	manyRenames := make([]githubapi.ChangedFile, githubapi.MaxCompareFiles)
	for i := range manyRenames {
		manyRenames[i] = renamed(fmt.Sprintf("docs/assets/index-%d.js", i), fmt.Sprintf("docs/assets/index-%d-new.js", i))
	}
	for name, tc := range map[string]struct {
		files  []githubapi.ChangedFile // nil: the comparison fails
		base   string
		skip   bool
		globs  string
		policy func(*githubwire.Policy)
	}{
		"root README": {files: modified("README.md"), skip: true, globs: "**/*.md"},
		"docs, license, issue template and tool docs": {files: append(modified("docs/guide.md", "LICENSE", ".github/ISSUE_TEMPLATE/bug.yml", "Tools/ci/README.md"), githubapi.ChangedFile{Filename: "docs/new.png", Status: "added"}), skip: true, globs: "docs/**, LICENSE, .github/ISSUE_TEMPLATE/**, **/*.md"},
		"Markdown under App":                          {files: modified("App/Foo.md")},
		"docs and code":                               {files: modified("docs/x.md", "App/a.swift")},
		"project.yml":                                 {files: modified("project.yml")},
		"rename within docs":                          {files: []githubapi.ChangedFile{renamed("docs/assets/index-a1.js", "docs/assets/index-b2.js")}, skip: true, globs: "docs/**"},
		"rename across selected globs":                {files: []githubapi.ChangedFile{renamed("README.md", "docs/README.md")}, skip: true, globs: "**/*.md, docs/**"},
		"rename into docs from App":                   {files: []githubapi.ChangedFile{renamed("App/Notes.md", "docs/Notes.md")}},
		"rename out of docs into App":                 {files: []githubapi.ChangedFile{renamed("docs/Notes.md", "App/Notes.md")}},
		"rename without previous_filename":            {files: []githubapi.ChangedFile{{Filename: "docs/b.md", Status: "renamed"}}},
		"modified with previous_filename":             {files: []githubapi.ChangedFile{{Filename: "docs/b.md", PreviousFilename: "docs/a.md", Status: "modified"}}},
		"copy within docs":                            {files: []githubapi.ChangedFile{{Filename: "docs/b.md", PreviousFilename: "docs/a.md", Status: "copied"}}},
		"removed doc":                                 {files: []githubapi.ChangedFile{removed("docs/a.md")}, skip: true, globs: "docs/**"},
		"removed code":                                {files: []githubapi.ChangedFile{removed("App/a.swift")}},
		"code with skippable renames and removals":    {files: append(modified("App/a.swift"), renamed("docs/a.md", "docs/b.md"), removed("docs/c.md"))},
		"skippable renames, removals and edits":       {files: append(modified("LICENSE"), renamed("docs/a.md", "docs/b.md"), removed("Tools/ci/README.md"), githubapi.ChangedFile{Filename: "docs/new.png", Status: "added"}), skip: true, globs: "LICENSE, docs/**, **/*.md"},
		"unchanged file":                              {files: []githubapi.ChangedFile{{Filename: "docs/a.md", Status: "unchanged"}}},
		"unknown status":                              {files: []githubapi.ChangedFile{{Filename: "docs/a.md", Status: "moved"}}},
		"possibly truncated renames":                  {files: manyRenames},
		"mode change":                                 {files: []githubapi.ChangedFile{{Filename: "docs/a.md", Status: "changed"}}},
		"empty diff":                                  {files: []githubapi.ChangedFile{}},
		"possibly truncated":                          {files: modified(many...)},
		"comparison fails":                            {},
		"no base commit":                              {files: modified("README.md"), base: "-"},
		"no skip paths":                               {files: modified("README.md"), policy: func(p *githubwire.Policy) { p.MatrixSkipPaths = nil }},
	} {
		t.Run(name, func(t *testing.T) {
			policy := matrixPolicy()
			policy.MatrixSkipPaths = herdrupSkipPaths()
			if tc.policy != nil {
				tc.policy(&policy)
			}
			f := newMatrixFixture(t, policy)
			pull := matrixPull(1, headSHA('1'))
			pull.BaseSHA = base
			if tc.base == "-" {
				pull.BaseSHA = ""
			}
			f.pull(matrixRepo, pull, matrixConfig)
			if tc.files != nil {
				f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('1')] = tc.files
			}
			f.poll(t)
			f.poll(t)
			runs, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
			build := "mac-evidence/" + nativeBuild
			if len(runs) != 5 || len(checks) != 5 || runs[build].JobID == "" || checks[build].Status != "queued" {
				t.Fatalf("runs %v checks %v", runs, checks)
			}
			for _, entry := range policy.Matrix {
				name := githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard)
				run, check := runs[name], checks[name]
				if !tc.skip {
					if run.JobID == "" || run.Skipped != "" || check.Status != "queued" {
						t.Fatalf("%s should run: run %+v check %+v", name, run, check)
					}
					continue
				}
				want := fmt.Sprintf("all %d changed files match the policy's matrix_skip_paths (%s)", len(tc.files), tc.globs)
				if run.JobID != "" || !strings.Contains(run.Skipped, want) || check.Status != "completed" || check.Conclusion != "neutral" || check.Output.Title != "Not run: docs/version-only change" || check.Output.Summary != run.Skipped {
					t.Fatalf("%s should be skipped (%q): run %+v check %+v", name, want, run, check)
				}
			}
			f.remote.mu.Lock()
			compares := f.remote.compares
			f.remote.mu.Unlock()
			if want := map[bool]int{true: 1, false: 0}[policy.MatrixSkipPaths != nil && pull.BaseSHA != ""]; compares != want {
				t.Fatalf("%d comparisons for two polls of one head, want %d", compares, want)
			}
		})
	}
}

// The decision is per head: a later push that touches code runs the matrix,
// and the docs-only head's skipped runs retire with it.
func TestMatrixSkipPathsReevaluatesEachHead(t *testing.T) {
	policy := matrixPolicy()
	policy.MatrixSkipPaths = herdrupSkipPaths()
	f := newMatrixFixture(t, policy)
	pull := matrixPull(1, headSHA('1'))
	pull.BaseSHA = headSHA('b')
	f.pull(matrixRepo, pull, matrixConfig)
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('1')] = modified("README.md")
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('2')] = modified("README.md", "App/a.swift")
	f.poll(t)
	ipad := "mac-evidence/org-ios-sim-uitest-v1/ipad"
	if run := f.runsByCheck(t, headSHA('1'))[ipad]; run.JobID != "" || run.Skipped == "" {
		t.Fatalf("docs-only head: %+v", run)
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.HeadSHA = headSHA('2') })
	f.remote.mu.Lock()
	f.remote.files[matrixRepo+"@"+headSHA('2')] = matrixConfig
	f.remote.mu.Unlock()
	f.poll(t)
	runs := f.runsByCheck(t, headSHA('2'))
	for _, entry := range policy.Matrix {
		if run := runs[githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard)]; run.JobID == "" || run.Skipped != "" {
			t.Fatalf("code head %s: %+v", entry.Shard, run)
		}
	}
	if active := f.active(t, matrixRepoID); len(active) != 5 {
		t.Fatalf("active runs %v", active)
	}
}

// A skipped matrix run keeps its pull request, so the owner rerun API
// revalidates the open head and starts the run's first attempt, which later
// polls keep.
func TestMatrixSkippedRunOwnerRerunStartsJob(t *testing.T) {
	ctx := context.Background()
	policy := matrixPolicy()
	policy.MatrixSkipPaths = herdrupSkipPaths()
	f := newMatrixFixture(t, policy)
	pull := matrixPull(1, headSHA('1'))
	pull.BaseSHA = headSHA('b')
	f.pull(matrixRepo, pull, matrixConfig)
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('1')] = modified("README.md")
	f.poll(t)
	name := "mac-evidence/org-ios-sim-uitest-v1/ipad"
	skipped := f.runsByCheck(t, headSHA('1'))[name]
	if skipped.JobID != "" || skipped.Skipped == "" {
		t.Fatalf("skipped run %+v", skipped)
	}
	run, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "ipad", f.options.Now())
	if err != nil || !started || run.Key != skipped.Key || run.JobID == "" || run.Skipped != "" {
		t.Fatalf("rerun of a skipped run: %+v %v %v", run, started, err)
	}
	if job := f.job(t, run.JobID); job.State != model.Queued || job.Request.Shard != "ipad" || *job.Request.Simulator != iPad {
		t.Fatalf("rerun job %+v", job)
	}
	f.poll(t)
	if after := f.runsByCheck(t, headSHA('1'))[name]; after.JobID != run.JobID || after.Skipped != "" {
		t.Fatalf("poll after rerun: %+v", after)
	}
	if check := f.checksOf(headSHA('1'))[name]; check.Status != "queued" || check.ExternalID != run.JobID {
		t.Fatalf("check after rerun %+v", check)
	}
}

// A skipped run needs no shard: a docs-only head whose .macserve.json
// predates a matrix entry (#208: herdrup's policy gained settings-stack) gets
// a neutral check for it, not action_required, so it stays mergeable without
// merging main. A code head lacking the shard is still blocked.
func TestMatrixSkipPathsSkipEntryTheHeadLacks(t *testing.T) {
	policy := matrixPolicy()
	policy.MatrixSkipPaths = herdrupSkipPaths()
	f := newMatrixFixture(t, policy)
	noIPad := strings.Replace(matrixConfig, `"ipad":`, `"other":`, 1)
	docs, code := matrixPull(1, headSHA('1')), matrixPull(2, headSHA('2'))
	docs.BaseSHA, code.BaseSHA = headSHA('b'), headSHA('b')
	f.pull(matrixRepo, docs, noIPad)
	f.pull(matrixRepo, code, noIPad)
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('1')] = modified("README.md")
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('2')] = modified("App/a.swift")
	f.poll(t)
	ipad := "mac-evidence/org-ios-sim-uitest-v1/ipad"
	if run, check := f.runsByCheck(t, headSHA('1'))[ipad], f.checksOf(headSHA('1'))[ipad]; run.JobID != "" || run.Blocked != "" || run.Skipped == "" || check.Conclusion != "neutral" {
		t.Fatalf("docs-only head lacking the shard: run %+v check %+v", run, check)
	}
	if run, check := f.runsByCheck(t, headSHA('2'))[ipad], f.checksOf(headSHA('2'))[ipad]; run.JobID != "" || !strings.Contains(run.Blocked, `ui_test.shards has no shard "ipad"`) || check.Conclusion != "action_required" {
		t.Fatalf("code head lacking the shard: run %+v check %+v", run, check)
	}
}

// A matrix entry's skip_paths skips that entry alone, as matrix_skip_paths
// skips every entry: a head whose changed files it all selects (a rename by
// both its paths) gets a neutral check and no job for that entry while its
// sibling entries run. The policy's skip_paths still skip every entry. Both
// decide from one comparison per head, and a failed one runs every entry. A
// later head that touches anything else runs the entry.
func TestMatrixEntrySkipPaths(t *testing.T) {
	base := headSHA('b')
	ipad := "mac-evidence/org-ios-sim-uitest-v1/ipad"
	newPolicy := func() githubwire.Policy {
		policy := matrixPolicy()
		policy.MatrixSkipPaths = herdrupSkipPaths()
		policy.Matrix[2].SkipPaths = &githubwire.SkipPaths{Include: []string{"HerdrUITests/Chat*"}}
		return policy
	}
	for name, tc := range map[string]struct {
		files []githubapi.ChangedFile // nil: the comparison fails
		want  string                  // the ipad entry's summary, "" to run it
		all   bool                    // the policy skips every entry
	}{
		"entry paths only":           {files: append(modified("HerdrUITests/ChatViewTests.swift"), renamed("HerdrUITests/ChatA.swift", "HerdrUITests/ChatB.swift")), want: "all 2 changed files match the matrix entry's skip_paths (HerdrUITests/Chat*)"},
		"rename out of entry paths":  {files: []githubapi.ChangedFile{renamed("HerdrUITests/ChatA.swift", "HerdrUITests/TerminalA.swift")}},
		"entry paths and other code": {files: modified("HerdrUITests/ChatViewTests.swift", "App/a.swift")},
		"policy paths":               {files: modified("README.md"), want: "all 1 changed files match the policy's matrix_skip_paths (**/*.md)", all: true},
		"comparison fails":           {},
	} {
		t.Run(name, func(t *testing.T) {
			policy := newPolicy()
			f := newMatrixFixture(t, policy)
			pull := matrixPull(1, headSHA('1'))
			pull.BaseSHA = base
			f.pull(matrixRepo, pull, matrixConfig)
			if tc.files != nil {
				f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('1')] = tc.files
			}
			f.poll(t)
			f.poll(t)
			runs, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
			if build := "mac-evidence/" + nativeBuild; len(runs) != 5 || runs[build].JobID == "" || checks[build].Status != "queued" {
				t.Fatalf("runs %v checks %v", runs, checks)
			}
			for _, entry := range policy.Matrix {
				name := githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard)
				run, check := runs[name], checks[name]
				if tc.want == "" || name != ipad && !tc.all {
					if run.JobID == "" || run.Skipped != "" || check.Status != "queued" {
						t.Fatalf("%s should run: run %+v check %+v", name, run, check)
					}
					continue
				}
				if run.JobID != "" || !strings.Contains(run.Skipped, tc.want) || check.Status != "completed" || check.Conclusion != "neutral" || check.Output.Title != "Not run: docs/version-only change" || check.Output.Summary != run.Skipped {
					t.Fatalf("%s should be skipped (%q): run %+v check %+v", name, tc.want, run, check)
				}
			}
			f.remote.mu.Lock()
			compares := f.remote.compares
			f.remote.mu.Unlock()
			if compares != 1 {
				t.Fatalf("%d comparisons for two polls of one head's four entries, want 1", compares)
			}
		})
	}

	f := newMatrixFixture(t, newPolicy())
	pull := matrixPull(1, headSHA('1'))
	pull.BaseSHA = base
	f.pull(matrixRepo, pull, matrixConfig)
	f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('1')] = modified("HerdrUITests/ChatViewTests.swift")
	f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('2')] = modified("HerdrUITests/ChatViewTests.swift", "App/a.swift")
	f.poll(t)
	if run := f.runsByCheck(t, headSHA('1'))[ipad]; run.JobID != "" || run.Skipped == "" {
		t.Fatalf("entry-only head: %+v", run)
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.HeadSHA = headSHA('2') })
	f.remote.mu.Lock()
	f.remote.files[matrixRepo+"@"+headSHA('2')] = matrixConfig
	f.remote.mu.Unlock()
	f.poll(t)
	if run := f.runsByCheck(t, headSHA('2'))[ipad]; run.JobID == "" || run.Skipped != "" {
		t.Fatalf("code head: %+v", run)
	}
}

// matrix_skip_drafts also gates owner reruns: a draft pull request's matrix
// run gets no new attempt; once it is ready, the rerun starts one.
func TestMatrixOwnerRerunRespectsSkipDrafts(t *testing.T) {
	ctx := context.Background()
	policy := matrixPolicy()
	policy.MatrixSkipDrafts = true
	f := newMatrixFixture(t, policy)
	f.pull(matrixRepo, matrixPull(1, headSHA('1')), matrixConfig)
	f.poll(t)
	first := f.runsByCheck(t, headSHA('1'))["mac-evidence/org-ios-sim-uitest-v1/ipad"]
	if _, err := f.s.Cancel(ctx, first.JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = true })
	if run, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "ipad", f.options.Now()); !errors.Is(err, ErrIneligible) || started {
		t.Fatalf("draft rerun: %+v %v %v", run, started, err)
	}
	if run := f.runsByCheck(t, headSHA('1'))["mac-evidence/org-ios-sim-uitest-v1/ipad"]; run.JobID != first.JobID {
		t.Fatalf("draft rerun started %s", run.JobID)
	}
	// The build is no matrix entry: its rerun is not gated by drafts.
	build := f.runsByCheck(t, headSHA('1'))["mac-evidence/"+nativeBuild]
	if _, err := f.s.Cancel(ctx, build.JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if _, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), nativeBuild, "", f.options.Now()); err != nil || !started {
		t.Fatalf("draft build rerun: %v %v", started, err)
	}
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = false })
	run, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), uiTemplate, "ipad", f.options.Now())
	if err != nil || !started || run.JobID == first.JobID {
		t.Fatalf("ready rerun: %+v %v %v", run, started, err)
	}
}

// A periodic repair republishes a skipped result without moving its completion
// time: the check keeps saying when the result was first there.
func TestRepairKeepsJoblessCompletionTime(t *testing.T) {
	base := headSHA('b')
	policy := matrixPolicy()
	policy.MatrixSkipPaths = herdrupSkipPaths()
	f := newMatrixFixture(t, policy)
	skipped := matrixPull(1, headSHA('1'))
	skipped.BaseSHA = base
	f.pull(matrixRepo, skipped, matrixConfig)
	f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('1')] = modified("README.md")
	completed := func() map[int64]time.Time {
		f.remote.mu.Lock()
		defer f.remote.mu.Unlock()
		times := make(map[int64]time.Time)
		for id, check := range f.remote.checks {
			if check.Conclusion == "neutral" {
				if check.CompletedAt == nil {
					t.Fatalf("completed check without a time: %+v", check)
				}
				times[id] = *check.CompletedAt
			}
		}
		return times
	}
	f.poll(t)
	f.poll(t)
	first := completed()
	if want := len(policy.Matrix); len(first) != want {
		t.Fatalf("%d skipped results, want %d", len(first), want)
	}
	for range 2 {
		f.advance(16 * time.Minute) // due for a full list, which repairs every check
		f.poll(t)
		f.poll(t)
	}
	if after := completed(); !maps.EqualFunc(first, after, time.Time.Equal) {
		t.Fatalf("repair moved completion times:\nfirst %v\nafter %v", first, after)
	}
}

// #276: an Actions request comment is an explicit request for evidence, so its
// mode=ensure starts the first attempt of a build run profile_skip_paths
// skipped; the matrix stays skipped and later polls keep the attempt.
func TestRequestCommentRunsSkippedProfile(t *testing.T) {
	policy := matrixPolicy()
	policy.ActionsBotID = ownerBot
	policy.MatrixSkipPaths = herdrupSkipPaths()
	policy.ProfileSkipPaths = true
	f := newMatrixFixture(t, policy)
	pull := matrixPull(1, headSHA('1'))
	pull.BaseSHA = headSHA('b')
	f.pull(matrixRepo, pull, matrixConfig)
	f.remote.changed[matrixRepo+"@"+headSHA('b')+"..."+headSHA('1')] = modified("README.md")
	f.poll(t)
	build := "mac-evidence/" + nativeBuild
	if run := f.runsByCheck(t, headSHA('1'))[build]; run.JobID != "" || run.Skipped == "" {
		t.Fatalf("build run not skipped before the request: %+v", run)
	}
	f.remote.mu.Lock()
	now := f.remote.now
	f.remote.comments[matrixRepo] = append(f.remote.comments[matrixRepo], githubapi.Comment{ID: 1, Body: "/mac-evidence sha=" + headSHA('1') + " profile=" + nativeBuild + " request=actions:7:1 mode=ensure", AuthorID: ownerBot, PullRequest: 1, CreatedAt: now, UpdatedAt: now})
	f.remote.mu.Unlock()
	f.poll(t)
	first := f.runsByCheck(t, headSHA('1'))[build].JobID
	f.poll(t)
	for name, run := range f.runsByCheck(t, headSHA('1')) {
		if name == build {
			if check := f.checksOf(headSHA('1'))[build]; first == "" || run.JobID != first || run.Skipped != "" || check.ExternalID != first || check.Status != "queued" {
				t.Fatalf("requested build run %+v (first job %q) check %+v", run, first, check)
			}
		} else if run.JobID != "" || run.Skipped == "" {
			t.Fatalf("%s left its skip: %+v", name, run)
		}
	}
}

// profile_skip_paths opts a policy's non-matrix profile checks into the same
// matrix_skip_paths decision and neutral publication, with the same
// any-doubt-runs rules. When unset, profile checks still run.
func TestProfileSkipPaths(t *testing.T) {
	base := headSHA('b')
	many := make([]string, githubapi.MaxCompareFiles)
	for i := range many {
		many[i] = fmt.Sprintf("docs/page-%d.md", i)
	}
	for name, tc := range map[string]struct {
		optIn       bool
		files       []githubapi.ChangedFile // nil: the comparison fails
		base        string
		skipProfile bool
		skipMatrix  bool
		globs       string
	}{
		"opted in, all files match": {
			optIn: true, files: modified("README.md"),
			skipProfile: true, skipMatrix: true, globs: "**/*.md",
		},
		"opted in, one non-matching file": {
			optIn: true, files: modified("docs/x.md", "App/a.swift"),
		},
		"not opted in, all files match": {
			optIn: false, files: modified("README.md"),
			skipProfile: false, skipMatrix: true, globs: "**/*.md",
		},
		"opted in, comparison fails": {
			optIn: true,
		},
		"opted in, possibly truncated": {
			optIn: true, files: modified(many...),
		},
		"opted in, no base commit": {
			optIn: true, files: modified("README.md"), base: "-",
		},
		"opted in, empty diff": {
			optIn: true, files: []githubapi.ChangedFile{},
		},
		"opted in, rename without previous_filename": {
			optIn: true, files: []githubapi.ChangedFile{{Filename: "docs/b.md", Status: "renamed"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			policy := matrixPolicy()
			policy.MatrixSkipPaths = herdrupSkipPaths()
			policy.ProfileSkipPaths = tc.optIn
			f := newMatrixFixture(t, policy)
			pull := matrixPull(1, headSHA('1'))
			pull.BaseSHA = base
			if tc.base == "-" {
				pull.BaseSHA = ""
			}
			f.pull(matrixRepo, pull, matrixConfig)
			if tc.files != nil {
				f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('1')] = tc.files
			}
			f.poll(t)
			f.poll(t)
			runs, checks := f.runsByCheck(t, headSHA('1')), f.checksOf(headSHA('1'))
			if len(runs) != 5 || len(checks) != 5 {
				t.Fatalf("runs %v checks %v", runs, checks)
			}
			build := "mac-evidence/" + nativeBuild
			buildRun, buildCheck := runs[build], checks[build]
			if !tc.skipProfile {
				if buildRun.JobID == "" || buildRun.Skipped != "" || buildCheck.Status != "queued" {
					t.Fatalf("%s should run: run %+v check %+v", build, buildRun, buildCheck)
				}
			} else {
				want := fmt.Sprintf("all %d changed files match the policy's matrix_skip_paths (%s)", len(tc.files), tc.globs)
				if buildRun.JobID != "" || !strings.Contains(buildRun.Skipped, want) || buildCheck.Status != "completed" || buildCheck.Conclusion != "neutral" || buildCheck.Output.Title != "Not run: docs/version-only change" || buildCheck.Output.Summary != buildRun.Skipped || buildCheck.ExternalID != "skipped:"+buildRun.Key {
					t.Fatalf("%s should be skipped (%q): run %+v check %+v", build, want, buildRun, buildCheck)
				}
			}
			for _, entry := range policy.Matrix {
				checkName := githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard)
				run, check := runs[checkName], checks[checkName]
				if !tc.skipMatrix {
					if run.JobID == "" || run.Skipped != "" || check.Status != "queued" {
						t.Fatalf("%s should run: run %+v check %+v", checkName, run, check)
					}
					continue
				}
				want := fmt.Sprintf("all %d changed files match the policy's matrix_skip_paths (%s)", len(tc.files), tc.globs)
				if run.JobID != "" || !strings.Contains(run.Skipped, want) || check.Status != "completed" || check.Conclusion != "neutral" || check.Output.Title != "Not run: docs/version-only change" || check.Output.Summary != run.Skipped {
					t.Fatalf("%s should be skipped (%q): run %+v check %+v", checkName, want, run, check)
				}
			}
			f.remote.mu.Lock()
			compares := f.remote.compares
			f.remote.mu.Unlock()
			if want := map[bool]int{true: 1, false: 0}[pull.BaseSHA != ""]; compares != want {
				t.Fatalf("%d comparisons for two polls of one head, want %d", compares, want)
			}
		})
	}

	// Owner rerun on a skipped profile check starts its first attempt, and a
	// later poll keeps it.
	ctx := context.Background()
	policy := matrixPolicy()
	policy.MatrixSkipPaths = herdrupSkipPaths()
	policy.ProfileSkipPaths = true
	f := newMatrixFixture(t, policy)
	pull := matrixPull(1, headSHA('1'))
	pull.BaseSHA = base
	f.pull(matrixRepo, pull, matrixConfig)
	f.remote.changed[matrixRepo+"@"+base+"..."+headSHA('1')] = modified("README.md")
	f.poll(t)
	build := "mac-evidence/" + nativeBuild
	skipped := f.runsByCheck(t, headSHA('1'))[build]
	if skipped.JobID != "" || skipped.Skipped == "" {
		t.Fatalf("skipped profile run %+v", skipped)
	}
	run, started, err := f.p.Rerun(ctx, matrixRepoID, "", headSHA('1'), nativeBuild, "", f.options.Now())
	if err != nil || !started || run.Key != skipped.Key || run.JobID == "" || run.Skipped != "" {
		t.Fatalf("rerun of a skipped profile run: %+v %v %v", run, started, err)
	}
	f.poll(t)
	if after := f.runsByCheck(t, headSHA('1'))[build]; after.JobID != run.JobID || after.Skipped != "" {
		t.Fatalf("poll after rerun: %+v", after)
	}
	if check := f.checksOf(headSHA('1'))[build]; check.Status != "queued" || check.ExternalID != run.JobID {
		t.Fatalf("check after rerun %+v", check)
	}
}
