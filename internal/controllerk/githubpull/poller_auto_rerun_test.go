package githubpull

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/receipt"
	"github.com/jerryfane/macserve/internal/worker"
)

// #119: in pull mode (owner policies read no comments) a head whose attempt
// the service cancelled gets one new attempt on the next poll, published to
// the same check while that check is not yet completed; the owner API's
// requested rerun starts one more after a terminal attempt, bounded at two
// per hour, on a new check once the old one completed (#198).
func TestOwnerPullModeRerunsServiceCancelledHeadOnSameCheck(t *testing.T) {
	ctx := context.Background()
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, 501)
	if len(runs) != 1 || runs[0].CheckID == 0 {
		t.Fatalf("runs = %+v", runs)
	}
	first := runs[0]
	if _, err := f.s.Cancel(ctx, first.JobID, "host not ready", model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.poll(t) // publishes the cancellation, then the next poll admits the rerun
	f.poll(t)
	runs = f.active(t, 501)
	if len(runs) != 1 || runs[0].JobID == first.JobID || runs[0].CheckID != first.CheckID || runs[0].Key != first.Key {
		t.Fatalf("service-cancelled head not rerun on the same check: %+v (first %+v)", runs, first)
	}
	f.remote.mu.Lock()
	check := f.remote.checks[first.CheckID]
	checks := len(f.remote.checks)
	f.remote.mu.Unlock()
	if checks != 1 || check.Name != "mac-evidence/"+nativeBuild || check.ExternalID != runs[0].JobID || check.Status != "queued" {
		t.Fatalf("check = %+v (%d checks)", check, checks)
	}

	// Owner API rerun: refused while the attempt is active, then one new
	// attempt after a terminal one, bounded at two per hour.
	rerun := func() (store.GitHubRun, bool, error) {
		return f.p.Rerun(ctx, 0, app, headSHA('1'), nativeBuild, "", f.options.Now())
	}
	if run, started, err := rerun(); err != nil || started || run.JobID != runs[0].JobID {
		t.Fatalf("rerun of a queued attempt: %+v %v %v", run, started, err)
	}
	current, checkID := runs[0].JobID, runs[0].CheckID
	for i := range 2 {
		if _, err := f.s.Cancel(ctx, current, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		f.poll(t) // publishes the cancelled conclusion
		run, started, err := rerun()
		if err != nil || !started || run.JobID == current {
			t.Fatalf("owner rerun %d: %+v %v %v", i+1, run, started, err)
		}
		current = run.JobID
		f.poll(t)
		run = f.active(t, 501)[0]
		f.remote.mu.Lock()
		check := f.remote.checks[run.CheckID]
		f.remote.mu.Unlock()
		if run.CheckID == checkID || check.ExternalID != current || check.Status != "queued" {
			t.Fatalf("owner rerun %d not on a new check: %+v %+v (previous %d)", i+1, run, check, checkID)
		}
		checkID = run.CheckID
	}
	if _, err := f.s.Cancel(ctx, current, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rerun(); !errors.Is(err, store.ErrRerunLimit) {
		t.Fatalf("third owner rerun within the hour: %v", err)
	}
	f.remote.mu.Lock()
	f.remote.now = f.remote.now.Add(time.Hour + time.Second)
	f.remote.mu.Unlock()
	if _, started, err := f.p.Rerun(ctx, 501, "", headSHA('1'), nativeBuild, "", f.options.Now()); err != nil || !started {
		t.Fatalf("owner rerun by repository ID after the hour: %v %v", started, err)
	}
	if _, _, err := rerun(); err != nil {
		t.Fatalf("rerun of the queued attempt: %v", err)
	}
	if _, _, err := f.p.Rerun(ctx, 0, app, headSHA('2'), nativeBuild, "", f.options.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown head: %v", err)
	}
	// A head no longer open is not rerun.
	f.remote.mu.Lock()
	f.remote.pulls[app][0].State = "closed"
	f.remote.mu.Unlock()
	if _, _, err := rerun(); !errors.Is(err, ErrIneligible) {
		t.Fatalf("closed pull request: %v", err)
	}
}

// #392: a check list that does not show the run's recorded check yet does not
// make a new attempt create a second check of the same name: the recorded one
// is read by its ID and updated.
func TestRerunReusesRecordedCheckMissingFromList(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, 501)
	if len(runs) != 1 || runs[0].CheckID == 0 {
		t.Fatalf("runs = %+v", runs)
	}
	first := runs[0]
	f.remote.mu.Lock()
	f.remote.listLags = true
	f.remote.mu.Unlock()
	if _, err := f.s.Cancel(context.Background(), first.JobID, "host not ready", model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.poll(t)
	f.poll(t)
	runs = f.active(t, 501)
	if len(runs) != 1 || runs[0].JobID == first.JobID || runs[0].CheckID != first.CheckID {
		t.Fatalf("rerun not on the recorded check: %+v (first %+v)", runs, first)
	}
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	if check := f.remote.checks[first.CheckID]; len(f.remote.checks) != 1 || check.ExternalID != runs[0].JobID || check.Status != "queued" {
		t.Fatalf("check = %+v (%d checks), want the recorded one updated", check, len(f.remote.checks))
	}
}

// #237 redesign: a failed attempt with infra_retry=runner_launch_refused gets
// one automatic rerun in pull mode without any special publication state.
// Because each poll cycle runs ensure before publish, an eligible hinted
// failure moves current_job to the replacement before publish runs, so the
// check transitions running -> queued (replacement) -> final without ever
// publishing completed/failure for the first attempt. Ineligible attempts
// (automatic rerun, quota spent, draft-only, closed/superseded) publish plain
// completed/failure and are never rerun later.
func TestInfraRetryPublication(t *testing.T) {
	ctx := context.Background()
	finishWithHint := func(t *testing.T, f *ownerFixture, epoch string) {
		t.Helper()
		claimed, err := f.s.Claim(ctx, epoch, f.options.Now(), 1, false, testGate)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, f.options.Now()); err != nil {
			t.Fatal(err)
		}
	}

	newUIFixture := func(t *testing.T) (*ownerFixture, string) {
		t.Helper()
		policy := githubwire.Policy{
			RepositoryID:   matrixRepoID,
			Repository:     matrixRepo,
			AuthorIDs:      []int64{ownerAuthor},
			BaseBranches:   []string{"main"},
			PolicyRevision: 1,
			Profiles:       []string{uiTemplate},
			Matrix:         []githubwire.MatrixEntry{{Profile: uiTemplate, Shard: "iphone-terminal", Simulator: iPhone}},
		}
		f := newMatrixFixture(t, policy)
		f.pull(matrixRepo, matrixPull(1, headSHA('1')), matrixConfig)
		f.poll(t)
		checkName := shardChecks[0]
		first := f.runsByCheck(t, headSHA('1'))[checkName]
		if job := f.job(t, first.JobID); job.Request.Kind != model.SimulatorUITest {
			t.Fatalf("job kind = %q, want %q", job.Request.Kind, model.SimulatorUITest)
		}
		return f, checkName
	}

	t.Run("eligible_cycle_transitions_running_to_queued_to_final_without_red", func(t *testing.T) {
		f, checkName := newUIFixture(t)
		first := f.runsByCheck(t, headSHA('1'))[checkName]

		// Claim and move to running; publish shows in_progress.
		claimed, err := f.s.Claim(ctx, "epoch-1", f.options.Now(), 1, false, testGate)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Running, "", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		f.poll(t)
		f.remote.mu.Lock()
		runningCheck := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if runningCheck.Status != "in_progress" || runningCheck.Conclusion != "" || runningCheck.ExternalID != first.JobID {
			t.Fatalf("running check = %+v, want in_progress for %s", runningCheck, first.JobID)
		}

		// Finish with infra_retry hint, then run a normal poll cycle (ensure
		// before publish): replacement is admitted on the same check and
		// published as queued; completed/failure is never published for first.
		if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Running, model.Finalizing, "", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		f.poll(t)
		rerun := f.runsByCheck(t, headSHA('1'))[checkName]
		if rerun.JobID == first.JobID || rerun.CheckID != first.CheckID {
			t.Fatalf("expected automatic rerun on same check %d, got %+v", first.CheckID, rerun)
		}
		f.remote.mu.Lock()
		queuedCheck := f.remote.checks[rerun.CheckID]
		checkCount := len(f.remote.checks)
		f.remote.mu.Unlock()
		if checkCount != 1 || queuedCheck.Status != "queued" || queuedCheck.Conclusion != "" || queuedCheck.ExternalID != rerun.JobID {
			t.Fatalf("rerun queued check = %+v (%d checks), want 1 queued check for %s", queuedCheck, checkCount, rerun.JobID)
		}

		// The automatic replacement also fails with the hint -> ineligible for
		// another rerun; publishes plain completed/failure and stands.
		finishWithHint(t, f, "epoch-1")
		f.poll(t)
		f.remote.mu.Lock()
		rerunCheck := f.remote.checks[rerun.CheckID]
		checkCount = len(f.remote.checks)
		f.remote.mu.Unlock()
		if checkCount != 1 || rerunCheck.Status != "completed" || rerunCheck.Conclusion != "failure" {
			t.Fatalf("failed automatic rerun check = %+v (%d checks), want 1 completed/failure", rerunCheck, checkCount)
		}
		f.poll(t)
		after, err := f.s.GitHubRun(ctx, rerun.Key)
		if err != nil {
			t.Fatal(err)
		}
		if after.JobID != rerun.JobID {
			t.Fatalf("automatic attempt was rerun again: got %s, want %s", after.JobID, rerun.JobID)
		}
	})

	t.Run("publish_before_ensure_waits_for_the_rerun", func(t *testing.T) {
		f, checkName := newUIFixture(t)
		first := f.runsByCheck(t, headSHA('1'))[checkName]
		finishWithHint(t, f, "epoch-1")
		checkAfter := func(d time.Duration) githubapi.Check {
			t.Helper()
			f.advance(d)
			if err := f.p.publish(ctx); err != nil {
				t.Fatal(err)
			}
			f.remote.mu.Lock()
			defer f.remote.mu.Unlock()
			return f.remote.checks[first.CheckID]
		}
		// The job ended while a poll was under way: its red waits for the
		// poll that decides the rerun, which takes minutes on a busy host.
		if got := checkAfter(8 * time.Minute); got.Status == "completed" {
			t.Fatalf("red published before the rerun was decided: %+v", got)
		}
		// Without a rerun the failure is published after the deferral.
		if got := checkAfter(2 * time.Minute); got.Status != "completed" || got.Conclusion != "failure" {
			t.Fatalf("check after the deferral = %+v, want completed/failure", got)
		}
	})

	t.Run("superseded_run_publishes_failure", func(t *testing.T) {
		f, checkName := newUIFixture(t)
		first := f.runsByCheck(t, headSHA('1'))[checkName]
		finishWithHint(t, f, "epoch-1")
		// Mark the run superseded (no longer in github_current_runs).
		if err := f.s.MaintainGitHub(ctx, matrixRepoID, map[string]bool{}, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		check := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if check.Status != "completed" || check.Conclusion != "failure" {
			t.Fatalf("superseded check = %+v, want completed/failure", check)
		}
	})

	t.Run("hourly_bound_reached_publishes_failure", func(t *testing.T) {
		f, checkName := newUIFixture(t)
		// Spend both hourly automatic reruns via service cancellations.
		for range 2 {
			cur := f.runsByCheck(t, headSHA('1'))[checkName]
			if _, err := f.s.Cancel(ctx, cur.JobID, "host not ready", model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, f.options.Now()); err != nil {
				t.Fatal(err)
			}
			f.poll(t)
		}
		// Now do a manual owner rerun so the current attempt is NOT automatic,
		// then fail it with infra_retry while the 2/hour automatic bound is spent.
		cur := f.runsByCheck(t, headSHA('1'))[checkName]
		if _, err := f.s.Cancel(ctx, cur.JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		f.poll(t)
		run, started, err := f.p.Rerun(ctx, matrixRepoID, matrixRepo, headSHA('1'), uiTemplate, "iphone-terminal", f.options.Now())
		if err != nil || !started {
			t.Fatalf("owner rerun: %+v %v %v", run, started, err)
		}
		f.poll(t)
		reloaded, err := f.s.GitHubRun(ctx, run.Key)
		if err != nil {
			t.Fatal(err)
		}
		finishWithHint(t, f, "epoch-1")
		f.poll(t)
		f.remote.mu.Lock()
		check := f.remote.checks[reloaded.CheckID]
		f.remote.mu.Unlock()
		if check.Status != "completed" || check.Conclusion != "failure" {
			t.Fatalf("hourly-bound-reached check = %+v, want completed/failure", check)
		}
	})
}

func TestReview241PublicationBoundaries(t *testing.T) {
	ctx := context.Background()
	finishJobWithHint := func(t *testing.T, s *store.Store, jobID string, now time.Time) {
		t.Helper()
		for {
			claimed, err := s.Claim(ctx, "epoch-probe", now, 1, false, testGate)
			if err != nil {
				t.Fatalf("claim for %s: %v", jobID, err)
			}
			if err := s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", now); err != nil {
				t.Fatal(err)
			}
			if claimed.ID == jobID {
				if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, now); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", 0, now); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("draft_holds_back_rerun", func(t *testing.T) {
		f := newMatrixFixture(t, tieredPolicy())
		pull := matrixPull(1, headSHA('1'))
		pull.Draft = false
		f.pull(matrixRepo, pull, tieredConfig)
		f.poll(t)
		runs := f.runsByCheck(t, headSHA('1'))
		fullName := fullChecks[0]
		first := runs[fullName]
		if first.JobID == "" || first.CheckID == 0 {
			t.Fatalf("full shard not admitted: %+v", first)
		}

		// Convert PR to draft (holds back full tier), then fail the existing
		// UI shard with runner_launch_refused.
		f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = true })
		finishJobWithHint(t, f.s, first.JobID, f.options.Now())
		f.poll(t)

		afterDraft := f.runsByCheck(t, headSHA('1'))[fullName]
		if afterDraft.JobID != first.JobID {
			t.Fatalf("draft holdback created a replacement job: got %s, want %s", afterDraft.JobID, first.JobID)
		}
		check := f.checksOf(headSHA('1'))[fullName]
		if check.Status != "completed" || check.Conclusion != "failure" {
			t.Fatalf("draft holdback check = %+v, want completed/failure", check)
		}
		if strings.Contains(check.Output.Summary, "automatic rerun follows") {
			t.Fatalf("draft holdback published stale rerun promise: %+v", check)
		}

		// Converting back to ready must NOT rerun the declined attempt.
		f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.Draft = false })
		f.poll(t)
		afterReady := f.runsByCheck(t, headSHA('1'))[fullName]
		if afterReady.JobID != first.JobID {
			t.Fatalf("ready PR reran a declined attempt: got %s, want %s", afterReady.JobID, first.JobID)
		}
	})

	t.Run("closing_pr_publishes_failure_and_never_reruns", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		pull := githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}
		f.pull(app, pull, nativeConfig)
		f.poll(t)
		first := f.active(t, 501)[0]

		finishJobWithHint(t, f.s, first.JobID, f.options.Now())
		// Close the PR before the next poll; reconciliation declines the retry
		// and publishes plain completed/failure.
		f.remote.mu.Lock()
		f.remote.pulls[app] = nil
		f.remote.mu.Unlock()
		f.poll(t)

		f.remote.mu.Lock()
		afterClose := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if afterClose.Status != "completed" || afterClose.Conclusion != "failure" {
			t.Fatalf("closed PR check = %+v, want completed/failure", afterClose)
		}
		// Reopening the PR must not rerun the declined attempt.
		f.pull(app, pull, nativeConfig)
		f.poll(t)
		afterReopen, err := f.s.GitHubRun(ctx, first.Key)
		if err != nil {
			t.Fatal(err)
		}
		if afterReopen.JobID != first.JobID {
			t.Fatalf("reopened PR reran a declined attempt: got %s, want %s", afterReopen.JobID, first.JobID)
		}
	})

	t.Run("hourly_limit_ages_out_after_failure", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		for range 2 {
			cur := f.active(t, 501)[0]
			if _, err := f.s.Cancel(ctx, cur.JobID, "host not ready", model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, f.options.Now()); err != nil {
				t.Fatal(err)
			}
			f.poll(t)
		}
		cur := f.active(t, 501)[0]
		if _, err := f.s.Cancel(ctx, cur.JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		f.poll(t)
		run, started, err := f.p.Rerun(ctx, 501, app, headSHA('1'), nativeBuild, "", f.options.Now())
		if err != nil || !started {
			t.Fatalf("owner rerun: %+v %v %v", run, started, err)
		}
		f.poll(t)
		reloaded, err := f.s.GitHubRun(ctx, run.Key)
		if err != nil {
			t.Fatal(err)
		}
		finishJobWithHint(t, f.s, reloaded.JobID, f.options.Now())
		f.poll(t)

		f.remote.mu.Lock()
		check := f.remote.checks[reloaded.CheckID]
		f.remote.mu.Unlock()
		if check.Status != "completed" || check.Conclusion != "failure" {
			t.Fatalf("hourly-limit check = %+v, want completed/failure", check)
		}

		// Advance clock past the 1-hour rolling window; declined must be final.
		f.remote.mu.Lock()
		f.remote.now = f.remote.now.Add(time.Hour + time.Minute)
		f.remote.mu.Unlock()
		f.poll(t)

		afterAgeOut, err := f.s.GitHubRun(ctx, run.Key)
		if err != nil {
			t.Fatal(err)
		}
		if afterAgeOut.JobID != reloaded.JobID {
			t.Fatalf("hourly-limit declined attempt was rerun after window aged out: got %s, want %s", afterAgeOut.JobID, reloaded.JobID)
		}
	})
}

func TestReview241ExactHeadProbes(t *testing.T) {
	ctx := context.Background()
	finishJobWithHint := func(t *testing.T, s *store.Store, jobID string, now time.Time) {
		t.Helper()
		for {
			claimed, err := s.Claim(ctx, "epoch-probe-r2", now, 1, false, testGate)
			if err != nil {
				t.Fatalf("claim for %s: %v", jobID, err)
			}
			if err := s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", now); err != nil {
				t.Fatal(err)
			}
			if claimed.ID == jobID {
				if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, now); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", 0, now); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("draft_sibling", func(t *testing.T) {
		policy := tieredPolicy()
		policy.BaseBranches = []string{"main", "release"}
		f := newMatrixFixture(t, policy)
		readyPR := matrixPull(1, headSHA('1'))
		readyPR.Draft = false
		readyPR.BaseRef = "main"
		draftPR := matrixPull(2, headSHA('1'))
		draftPR.Draft = true
		draftPR.BaseRef = "release"
		// Put the draft PR first so the poller sees it before the ready sibling.
		f.pull(matrixRepo, draftPR, tieredConfig)
		f.pull(matrixRepo, readyPR, "")
		f.poll(t)

		runs := f.runsByCheck(t, headSHA('1'))
		fullName := fullChecks[0]
		first := runs[fullName]
		if first.JobID == "" || first.CheckID == 0 {
			t.Fatalf("full shard not admitted for ready sibling: %+v", first)
		}

		finishJobWithHint(t, f.s, first.JobID, f.options.Now())
		f.poll(t)

		after := f.runsByCheck(t, headSHA('1'))[fullName]
		if after.JobID == first.JobID {
			t.Fatalf("draft sibling vetoed automatic retry for ready PR: kept job %s", after.JobID)
		}
	})
}

func TestIndependent241RetiredPolicyDoesNotGrantSuccess(t *testing.T) {
	ctx := context.Background()
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	first := f.active(t, 501)[0]

	claimed, err := f.s.Claim(ctx, "epoch-retired-success", f.options.Now(), 1, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	started := *claimed.StartedAt
	finished := started.Add(10 * time.Second)
	var repoCfg model.RepoConfig
	if err := json.Unmarshal([]byte(nativeConfig), &repoCfg); err != nil {
		t.Fatal(err)
	}
	derived, err := profiles.Derive(claimed.Profile, repoCfg)
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	result := worker.Result{
		State:      model.Succeeded,
		ExitCode:   &zero,
		CleanupOK:  true,
		StartedAt:  started,
		FinishedAt: finished,
		Source:     worker.Source{Commit: claimed.Request.SHA, Tree: strings.Repeat("b", 40), SHA256: strings.Repeat("c", 64), SizeBytes: 1024},
		Observation: worker.Observation{
			Xcode:            claimed.Request.Xcode,
			SDKVersion:       "26.0",
			SDKBuild:         "23A100",
			SwiftVersion:     "Swift 6.2",
			OSVersion:        "26.0",
			OSBuild:          "25A100",
			Architecture:     "arm64",
			GeneratedDigests: map[string]string{},
			LockfileDigests:  map[string]string{},
			Recipe:           &model.RepoRecipe{ConfigSHA256: strings.Repeat("f", 64), Config: repoCfg, WorkDir: derived.WorkDir, Prepare: derived.Prepare, Run: derived.Run},
		},
		Commands: []worker.ExecutedCommand{{Executable: derived.Run.Executable, Args: derived.Run.Args, StartedAt: started, FinishedAt: finished.Add(-time.Second), ExitCode: 0}},
	}
	for _, name := range []string{"stdout", "stderr"} {
		result.Artifacts = append(result.Artifacts, evidence.Artifact{ID: name, Name: "evidence/" + name + ".log", MediaType: "text/plain", SizeBytes: 10, SHA256: strings.Repeat("d", 64), ExpiresAt: finished.Add(time.Hour)})
	}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	signer, err := receipt.NewSigner(receipt.Options{
		Root:       filepath.Join(t.TempDir(), "receipts"),
		KeyID:      "test-key",
		PrivateKey: key,
		Service:    receipt.ServiceIdentity{ID: "service", HostID: "host", Version: "1", BinarySHA256: strings.Repeat("e", 64)},
		Repository: func(context.Context, model.Job) (receipt.Repository, error) {
			return receipt.Repository{ID: 501, Name: app}, nil
		},
		Approval: f.p.Approval,
		Now:      func() time.Time { return finished.Add(time.Second) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Close()
	raw, err := signer.Seal(ctx, claimed, result)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"test-key": key.Public().(ed25519.PublicKey)}
	verify := func(j model.Job, repositoryID int64, raw json.RawMessage) error {
		payload, err := receipt.Verify(raw, keys)
		if err != nil {
			return err
		}
		if payload.JobID != j.ID {
			return errors.New("wrong receipt job")
		}
		return receipt.ValidateSuccess(payload, receipt.Expected{
			RepositoryID:  501,
			Repo:          j.Request.Repo,
			SHA:           j.Request.SHA,
			Profile:       j.Request.Profile,
			ProfileDigest: j.ProfileDigest,
			Kind:          j.Request.Kind,
			Xcode:         j.Request.Xcode,
			Simulator:     j.Request.Simulator,
			RequiredTests: j.Profile.RequiredTests,
		})
	}
	if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "collecting", finished); err != nil {
		t.Fatal(err)
	}
	completion := append([]byte(`{"receipt":`), raw...)
	completion = append(completion, '}')
	if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, completion, true, "finished", "", 0, finished); err != nil {
		t.Fatal(err)
	}

	// Bump policy revision before the revision-1 success is published.
	bumped := ownerPolicy("themartianapp", martianID)
	bumped.PolicyRevision = 2
	opts := f.options
	opts.Policies = []githubwire.Policy{bumped}
	opts.VerifyReceipt = verify
	f.p, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	f.poll(t)

	f.remote.mu.Lock()
	oldCheck := f.remote.checks[first.CheckID]
	f.remote.mu.Unlock()
	if oldCheck.Conclusion == "success" {
		t.Fatalf("retired revision-1 check turned green after policy bump: %+v", oldCheck)
	}
}

func TestIndependent241RetiredPolicyAfterRetryAdmission(t *testing.T) {
	ctx := context.Background()
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	pull := githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}
	f.pull(app, pull, nativeConfig)
	f.poll(t)
	first := f.active(t, 501)[0]

	claimed, err := f.s.Claim(ctx, "epoch-retired-admitted", f.options.Now(), 1, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	// Publish the original failure before admission: no rerun came in time.
	f.advance(10 * time.Minute)
	if err := f.p.publish(ctx); err != nil {
		t.Fatal(err)
	}
	// Admit the automatic retry in the store without publishing the replacement yet.
	pol := ownerPolicy("themartianapp", martianID)
	pol.RepositoryID = 501
	pol.Repository = app
	adm, err := f.p.admission(pol, pull, nativeBuild, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	replacement, err := f.s.AdmitGitHub(ctx, adm, f.options.Now())
	if err != nil {
		t.Fatal(err)
	}
	if replacement.JobID == first.JobID {
		t.Fatalf("expected automatic retry admission to replace %s, got %+v", first.JobID, replacement)
	}

	// Restart under a bumped policy revision before the replacement is published.
	bumped := ownerPolicy("themartianapp", martianID)
	bumped.PolicyRevision = 2
	opts := f.options
	opts.Policies = []githubwire.Policy{bumped}
	f.p, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	f.poll(t)

	f.remote.mu.Lock()
	oldCheck := f.remote.checks[first.CheckID]
	f.remote.mu.Unlock()
	if strings.Contains(strings.ToLower(oldCheck.Output.Summary), "deciding") {
		t.Fatalf("old check stranded with deciding text: %+v", oldCheck)
	}
	if oldCheck.Status != "completed" || oldCheck.Conclusion != "failure" {
		t.Fatalf("old check = %+v, want completed/failure", oldCheck)
	}
}

func TestIndependent241DelayedCloseAfterPrune(t *testing.T) {
	ctx := context.Background()
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	first := f.active(t, 501)[0]

	claimed, err := f.s.Claim(ctx, "epoch-delayed-prune", f.options.Now(), 1, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.advance(10 * time.Minute)
	if err := f.p.publish(ctx); err != nil {
		t.Fatal(err)
	}

	// Advance 91 days so retention prunes the finished job, then close the PR.
	f.remote.mu.Lock()
	f.remote.now = f.remote.now.Add(91 * 24 * time.Hour)
	f.remote.mu.Unlock()
	if _, err := f.s.Prune(ctx, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.remote.mu.Lock()
	f.remote.pulls[app] = nil
	f.remote.mu.Unlock()
	f.poll(t)

	f.remote.mu.Lock()
	afterClose := f.remote.checks[first.CheckID]
	f.remote.mu.Unlock()
	if afterClose.Status != "completed" || afterClose.Conclusion != "failure" {
		t.Fatalf("check after prune and close = %+v, want completed/failure", afterClose)
	}
}

// #242: a temporary producer failure must not permanently decline a UI shard's
// pending automatic retry; once an owner reruns the producer successfully, the
// eligible shard automatically reruns once (and never more than once).
func TestTransientProducerFailureDoesNotDeclineInfraRetry(t *testing.T) {
	ctx := context.Background()
	policy := buildOncePolicy()
	policy.Matrix = policy.Matrix[:1]
	f := newMatrixFixture(t, policy)
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)

	// Succeed the initial producer so the UI shard is admitted from its products.
	producer1 := f.runsByCheck(t, sha)[buildCheck]
	f.succeedProducer(t, producer1.JobID, "products-v1")
	f.poll(t)

	shardName := shardChecks[0]
	first := f.runsByCheck(t, sha)[shardName]
	if first.JobID == "" || first.CheckID == 0 {
		t.Fatalf("UI shard not admitted: %+v", first)
	}
	if job := f.job(t, first.JobID); job.Request.Kind != model.SimulatorUITest {
		t.Fatalf("shard job kind = %q, want %q", job.Request.Kind, model.SimulatorUITest)
	}

	// Claim the running UI shard so it is in flight while the producer is rerun.
	firstLease, err := f.s.Claim(ctx, "worker-epoch", f.options.Now(), 4, false, testGate)
	if err != nil || firstLease.ID != first.JobID {
		t.Fatalf("claim shard %s: got %s, err %v", first.JobID, firstLease.ID, err)
	}

	// Owner reruns the producer, and that newer producer attempt fails.
	producer2, started, err := f.p.Rerun(ctx, matrixRepoID, matrixRepo, sha, nativeBuild, "", f.options.Now())
	if err != nil || !started {
		t.Fatalf("producer rerun 1: %+v %v %v", producer2, started, err)
	}
	f.finishJob(t, producer2.JobID, model.Failed, nil)

	// While the newer producer is failed, the running UI shard finishes with a
	// valid runner_launch_refused hint.
	if err := f.s.Transition(ctx, firstLease.ID, firstLease.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, firstLease.ID, firstLease.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.advance(10 * time.Minute)
	f.poll(t)

	// The shard cannot rerun while the producer is failed, so it stays on first
	// and publishes plain completed/failure after the deferral (never stuck,
	// never wrongly green).
	duringFailure := f.runsByCheck(t, sha)[shardName]
	if duringFailure.JobID != first.JobID {
		t.Fatalf("shard reran without producer products: got %s, want %s", duringFailure.JobID, first.JobID)
	}
	failedCheck := f.checksOf(sha)[shardName]
	if failedCheck.Status != "completed" || failedCheck.Conclusion != "failure" {
		t.Fatalf("shard check during producer failure = %+v, want completed/failure", failedCheck)
	}

	// Owner reruns the producer again and it succeeds with fresh test products.
	producer3, started, err := f.p.Rerun(ctx, matrixRepoID, matrixRepo, sha, nativeBuild, "", f.options.Now())
	if err != nil || !started {
		t.Fatalf("producer rerun 2: %+v %v %v", producer3, started, err)
	}
	f.succeedProducer(t, producer3.JobID, "products-v2")
	f.poll(t)

	// Now that products returned, the shard must automatically rerun once.
	rerun := f.runsByCheck(t, sha)[shardName]
	if rerun.JobID == first.JobID {
		t.Fatalf("transient producer failure permanently declined UI shard automatic retry: still on %s", rerun.JobID)
	}

	// Fail the automatic rerun with the same hint: at most one automatic rerun
	// may happen, so it publishes completed/failure and stands.
	claimed, err := f.s.Claim(ctx, "worker-epoch", f.options.Now(), 4, false, testGate)
	if err != nil || claimed.ID != rerun.JobID {
		t.Fatalf("claim rerun %s: got %s, err %v", rerun.JobID, claimed.ID, err)
	}
	if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.poll(t)
	f.poll(t)
	afterSecondFail := f.runsByCheck(t, sha)[shardName]
	if afterSecondFail.JobID != rerun.JobID {
		t.Fatalf("automatic rerun was retried a second time: got %s, want %s", afterSecondFail.JobID, rerun.JobID)
	}
	finalCheck := f.checksOf(sha)[shardName]
	if finalCheck.Status != "completed" || finalCheck.Conclusion != "failure" {
		t.Fatalf("final check after failed rerun = %+v, want completed/failure", finalCheck)
	}
}

// #344: a pass publishes while it walks the repositories, so also before it
// has rerun an attempt the service ended in a repository late in the walk.
func TestServiceEndedAttemptLateInThePassIsNotPublishedBeforeItsRerun(t *testing.T) {
	// #348: 11 minutes is a stop longer than the publisher's wait for a rerun.
	// #351: the first pass after it cannot read the repository.
	for _, stopped := range []time.Duration{0, 11 * time.Minute} {
		for _, fails := range []bool{false, true} {
			t.Run(fmt.Sprintf("%v fails=%v", stopped, fails), func(t *testing.T) {
				serviceEndedLateInThePass(t, stopped, 2*time.Second, fails)
			})
		}
	}
	// That first pass can itself take longer than the wait: 40 lists of 16 s.
	t.Run("slow first pass", func(t *testing.T) { serviceEndedLateInThePass(t, 11*time.Minute, 16*time.Second, true) })
}

func serviceEndedLateInThePass(t *testing.T, stopped, listTook time.Duration, fails bool) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const repositories = 40
	app := ""
	for i := range repositories {
		app = "themartianapp/app-" + strconv.Itoa(i)
		f.remote.install(app, int64(1000+i), martianID, "themartianapp")
	}
	const id = int64(1000 + repositories - 1)
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('9'), HeadRepositoryID: id, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, id)
	if len(runs) != 1 || runs[0].CheckID == 0 {
		t.Fatalf("runs = %+v", runs)
	}
	first := runs[0]
	if _, err := f.s.Cancel(context.Background(), first.JobID, "controller stopped", model.CancelReason{Source: model.CancelShutdown}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.advance(stopped)
	f.remote.listTook = listTook
	if stopped > 0 {
		if f.p, err = New(f.options); err != nil {
			t.Fatal(err)
		}
	}
	if fails {
		f.remote.listFails = app
		if err := f.p.Poll(context.Background()); err == nil {
			t.Fatal("the failed list was not reported")
		}
	}
	f.poll(t)
	runs = f.active(t, id)
	if len(runs) != 1 || runs[0].JobID == first.JobID {
		t.Fatalf("automatic rerun = %+v (first %+v)", runs, first)
	}
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	// GitHub never reopens a completed check: publishing the ended attempt
	// first leaves it cancelled beside a second one.
	if check := f.remote.checks[first.CheckID]; len(f.remote.checks) != 1 || check.ExternalID != runs[0].JobID || check.Status != "queued" {
		t.Fatalf("check after rerun = %+v (%d checks)", check, len(f.remote.checks))
	}
}

// #280: when a job is cancelled mid-poll with a timeout-only admission failure
// ('lane admission: context deadline exceeded'), publish must not post a
// completed/cancelled check before the next poll creates the automatic rerun.
func TestAdmissionDeadlineCancelNeverPostsFailingCheckBeforeRerun(t *testing.T) {
	ctx := context.Background()
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('9'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, 501)
	if len(runs) != 1 || runs[0].CheckID == 0 {
		t.Fatalf("runs = %+v", runs)
	}
	first := runs[0]

	// Simulate the mid-poll window: cancellation lands after pollRepository
	// checked the PR and before publish runs.
	if _, err := f.s.Cancel(ctx, first.JobID, "worker refused admission: acl_census_unavailable", model.CancelReason{
		Source: model.CancelWorkerAdmission,
		Detail: "lane admission: context deadline exceeded",
	}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.p.publish(ctx); err != nil {
		t.Fatal(err)
	}
	f.remote.mu.Lock()
	midCheck := f.remote.checks[first.CheckID]
	midCount := len(f.remote.checks)
	f.remote.mu.Unlock()
	if midCount != 1 || midCheck.Status == "completed" || midCheck.Conclusion != "" {
		t.Fatalf("deadline-cancelled attempt posted terminal check before rerun: %+v (%d checks)", midCheck, midCount)
	}

	// Next poll admits the automatic rerun and updates the same check in place.
	f.poll(t)
	runs = f.active(t, 501)
	if len(runs) != 1 || runs[0].JobID == first.JobID || runs[0].CheckID != first.CheckID {
		t.Fatalf("automatic rerun = %+v (first %+v)", runs, first)
	}
	f.remote.mu.Lock()
	afterCheck := f.remote.checks[first.CheckID]
	afterCount := len(f.remote.checks)
	f.remote.mu.Unlock()
	if afterCount != 1 || afterCheck.ExternalID != runs[0].JobID || afterCheck.Status != "queued" || afterCheck.Conclusion != "" {
		t.Fatalf("check after rerun = %+v (%d checks)", afterCheck, afterCount)
	}
}
