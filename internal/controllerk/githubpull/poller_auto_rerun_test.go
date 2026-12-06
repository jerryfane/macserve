package githubpull

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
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

// #237 redesign: a failed attempt with infra_retry=runner_launch_refused enters
// pending until pull mode decides rerun or declined. While pending it publishes
// in_progress (never completed); decision=rerun publishes the replacement's
// queued state on the same check; decision=declined (already automatic, hourly
// bound spent, superseded, or held back) publishes plain completed/failure.
func TestInfraRetryPublication(t *testing.T) {
	ctx := context.Background()
	finishWithHint := func(t *testing.T, f *ownerFixture, epoch string) {
		t.Helper()
		claimed, err := f.s.Claim(ctx, epoch, f.options.Now(), 1, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, f.options.Now()); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("awaiting_rerun_then_automatic_attempt_stands", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		first := f.active(t, 501)[0]

		// First attempt fails with infra_retry: publishing directly before
		// ensure decides must publish in_progress (not completed/failure).
		finishWithHint(t, f, "epoch-1")
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		check := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if check.Status != "in_progress" || check.Conclusion != "" || !strings.Contains(check.Output.Summary, "deciding on one automatic rerun") {
			t.Fatalf("pending rerun check = %+v, want in_progress without conclusion and deciding summary", check)
		}

		// Next poll's ensure admits the automatic rerun on the same check; that
		// automatic rerun also fails with infra_retry -> immediately declined,
		// publishes plain completed/failure.
		f.poll(t)
		rerun := f.active(t, 501)[0]
		if rerun.JobID == first.JobID || rerun.CheckID != first.CheckID {
			t.Fatalf("expected automatic rerun on same check %d, got %+v", first.CheckID, rerun)
		}
		f.remote.mu.Lock()
		queuedCheck := f.remote.checks[rerun.CheckID]
		f.remote.mu.Unlock()
		if queuedCheck.Status != "queued" || queuedCheck.ExternalID != rerun.JobID {
			t.Fatalf("rerun queued check = %+v, want queued for %s", queuedCheck, rerun.JobID)
		}
		finishWithHint(t, f, "epoch-1")
		f.poll(t)
		f.remote.mu.Lock()
		rerunCheck := f.remote.checks[rerun.CheckID]
		f.remote.mu.Unlock()
		if rerunCheck.Status != "completed" || rerunCheck.Conclusion != "failure" {
			t.Fatalf("failed automatic rerun check = %+v, want completed/failure", rerunCheck)
		}
	})

	t.Run("superseded_run_publishes_failure", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		first := f.active(t, 501)[0]
		finishWithHint(t, f, "epoch-1")
		// Mark the run superseded (no longer in github_current_runs).
		if err := f.s.MaintainGitHub(ctx, 501, map[string]bool{}, f.options.Now()); err != nil {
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
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		// Spend both hourly automatic reruns via service cancellations.
		for range 2 {
			cur := f.active(t, 501)[0]
			if _, err := f.s.Cancel(ctx, cur.JobID, "host not ready", model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, f.options.Now()); err != nil {
				t.Fatal(err)
			}
			f.poll(t)
		}
		// Now do a manual owner rerun so the current attempt is NOT automatic,
		// then fail it with infra_retry while the 2/hour automatic bound is spent.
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
			claimed, err := s.Claim(ctx, "epoch-probe", now, 1, false)
			if err != nil {
				t.Fatalf("claim for %s: %v", jobID, err)
			}
			if err := s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", now); err != nil {
				t.Fatal(err)
			}
			if claimed.ID == jobID {
				if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, now); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", now); err != nil {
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

	t.Run("closing_after_promise", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		first := f.active(t, 501)[0]

		finishJobWithHint(t, f.s, first.JobID, f.options.Now())
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		beforeClose := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if beforeClose.Status != "in_progress" || beforeClose.Conclusion != "" {
			t.Fatalf("pending check before close = %+v, want in_progress without conclusion", beforeClose)
		}

		// Close the PR; reconciliation must decline the pending decision and
		// enqueue publication so the old check ends as plain failure.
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
		if strings.Contains(afterClose.Output.Summary, "automatic rerun follows") {
			t.Fatalf("closed PR check kept stale promise: %+v", afterClose)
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
			claimed, err := s.Claim(ctx, "epoch-probe-r2", now, 1, false)
			if err != nil {
				t.Fatalf("claim for %s: %v", jobID, err)
			}
			if err := s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", now); err != nil {
				t.Fatal(err)
			}
			if claimed.ID == jobID {
				if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, now); err != nil {
					t.Fatal(err)
				}
				return
			}
			if err := s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", now); err != nil {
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
			dec, _ := f.s.GitHubInfraRetryDecision(ctx, first.JobID)
			t.Fatalf("draft sibling vetoed automatic retry for ready PR: kept job %s (decision=%q)", after.JobID, dec)
		}
		if dec, err := f.s.GitHubInfraRetryDecision(ctx, first.JobID); err != nil || dec != store.InfraRetryDecisionRerun {
			t.Fatalf("first attempt decision = %q, %v; want %q", dec, err, store.InfraRetryDecisionRerun)
		}
	})

	t.Run("policy_revision", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		first := f.active(t, 501)[0]

		finishJobWithHint(t, f.s, first.JobID, f.options.Now())
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		beforeBump := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if beforeBump.Status != "in_progress" || beforeBump.Conclusion != "" {
			t.Fatalf("pending check before policy bump = %+v, want in_progress without conclusion", beforeBump)
		}

		// Bump policy revision so the old run is retired and a new run is admitted.
		bumped := ownerPolicy("themartianapp", martianID)
		bumped.PolicyRevision = 2
		opts := f.options
		opts.Policies = []githubwire.Policy{bumped}
		f.p, err = New(opts)
		if err != nil {
			t.Fatal(err)
		}
		f.poll(t)

		if dec, err := f.s.GitHubInfraRetryDecision(ctx, first.JobID); err != nil || dec != store.InfraRetryDecisionDeclined {
			t.Fatalf("retired attempt decision = %q, %v; want %q", dec, err, store.InfraRetryDecisionDeclined)
		}
		f.remote.mu.Lock()
		afterBump := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if afterBump.Status != "completed" || afterBump.Conclusion != "failure" {
			t.Fatalf("old check stranded after policy revision bump: %+v, want completed/failure", afterBump)
		}
	})
}

func TestReview241DelayedCloseProbe(t *testing.T) {
	ctx := context.Background()
	t.Run("closing_after_25_hours", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		first := f.active(t, 501)[0]

		claimed, err := f.s.Claim(ctx, "epoch-delayed-close", f.options.Now(), 1, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		beforeClose := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if beforeClose.Status != "in_progress" || beforeClose.Conclusion != "" {
			t.Fatalf("pending check before close = %+v, want in_progress without conclusion", beforeClose)
		}

		// Advance clock 25 hours, then close the PR. MaintainGitHub must not
		// prune the terminal publication it just enqueued.
		f.remote.mu.Lock()
		f.remote.now = f.remote.now.Add(25 * time.Hour)
		f.remote.pulls[app] = nil
		f.remote.mu.Unlock()
		f.poll(t)

		f.remote.mu.Lock()
		afterClose := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if afterClose.Status != "completed" || afterClose.Conclusion != "failure" {
			t.Fatalf("delayed close check = %+v, want completed/failure", afterClose)
		}
	})
}

// TestInfraRetryDeclineInvariant verifies that every path that transitions a
// pending infra-retry decision to declined leaves a deliverable terminal update
// in the outbox and that publishing it terminates the GitHub check.
func TestInfraRetryDeclineInvariant(t *testing.T) {
	ctx := context.Background()
	setupPending := func(t *testing.T) (*ownerFixture, store.GitHubRun) {
		t.Helper()
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f.poll(t)
		run := f.active(t, 501)[0]
		claimed, err := f.s.Claim(ctx, "epoch-inv", f.options.Now(), 1, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		// Outbox must be empty after delivering the pending in_progress state.
		if _, err := f.s.NextGitHubPublication(ctx, f.options.Now()); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("outbox not drained after pending publish: %v", err)
		}
		return f, run
	}

	assertDeliverableAndTerminal := func(t *testing.T, f *ownerFixture, run store.GitHubRun, wantConclusion string) {
		t.Helper()
		dec, err := f.s.GitHubInfraRetryDecision(ctx, run.JobID)
		if err != nil || dec != store.InfraRetryDecisionDeclined {
			t.Fatalf("decision = %q, %v; want %q", dec, err, store.InfraRetryDecisionDeclined)
		}
		// Peek outbox by leasing and releasing immediately so publish() delivers it.
		pub, err := f.s.NextGitHubPublication(ctx, f.options.Now())
		if err != nil || pub.Run.Key != run.Key {
			t.Fatalf("outbox missing deliverable update for %s: %+v %v", run.Key, pub, err)
		}
		if err := f.s.FinishGitHubPublication(ctx, pub, pub.Run.CheckID, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		check := f.remote.checks[run.CheckID]
		f.remote.mu.Unlock()
		if check.Status != "completed" || check.Conclusion != wantConclusion {
			t.Fatalf("published check = %+v, want completed/%s", check, wantConclusion)
		}
	}

	t.Run("direct_decline", func(t *testing.T) {
		f, run := setupPending(t)
		declined, err := f.s.DeclineGitHubInfraRetry(ctx, run.Key, f.options.Now())
		if err != nil || !declined {
			t.Fatalf("DeclineGitHubInfraRetry = %v, %v; want true, nil", declined, err)
		}
		assertDeliverableAndTerminal(t, f, run, "failure")
	})

	t.Run("block_run", func(t *testing.T) {
		f, run := setupPending(t)
		if err := f.s.BlockGitHub(ctx, run, "policy blocked", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		assertDeliverableAndTerminal(t, f, run, "action_required")
	})

	t.Run("maintain_obsolete_after_25h", func(t *testing.T) {
		f, run := setupPending(t)
		f.remote.mu.Lock()
		f.remote.now = f.remote.now.Add(25 * time.Hour)
		f.remote.mu.Unlock()
		if err := f.s.MaintainGitHub(ctx, 501, nil, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		assertDeliverableAndTerminal(t, f, run, "failure")
	})

	t.Run("maintain_policy_revision", func(t *testing.T) {
		f, run := setupPending(t)
		bumped := ownerPolicy("themartianapp", martianID)
		bumped.PolicyRevision = 2
		opts := f.options
		opts.Policies = []githubwire.Policy{bumped}
		var err error
		f.p, err = New(opts)
		if err != nil {
			t.Fatal(err)
		}
		f.p.discovered[501] = "themartianapp/app"
		if err := f.s.MaintainGitHub(ctx, 501, nil, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		beforeCount := len(f.remote.checks)
		f.remote.mu.Unlock()
		assertDeliverableAndTerminal(t, f, run, "failure")
		f.remote.mu.Lock()
		afterCount := len(f.remote.checks)
		f.remote.mu.Unlock()
		if afterCount != beforeCount {
			t.Fatalf("retired terminalization created a new check: count %d -> %d", beforeCount, afterCount)
		}
	})

	t.Run("quota_refusal", func(t *testing.T) {
		f2, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f2.remote.install(app, 501, martianID, "themartianapp")
		f2.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		f2.poll(t)
		for range 2 {
			cur := f2.active(t, 501)[0]
			if _, err := f2.s.Cancel(ctx, cur.JobID, "host not ready", model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, f2.options.Now()); err != nil {
				t.Fatal(err)
			}
			f2.poll(t)
		}
		cur := f2.active(t, 501)[0]
		if _, err := f2.s.Cancel(ctx, cur.JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f2.options.Now()); err != nil {
			t.Fatal(err)
		}
		f2.poll(t)
		rerun, started, err := f2.p.Rerun(ctx, 501, app, headSHA('1'), nativeBuild, "", f2.options.Now())
		if err != nil || !started {
			t.Fatalf("owner rerun: %+v %v %v", rerun, started, err)
		}
		f2.poll(t)
		reloaded, err := f2.s.GitHubRun(ctx, rerun.Key)
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := f2.s.Claim(ctx, "epoch-quota", f2.options.Now(), 1, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := f2.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f2.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f2.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, f2.options.Now()); err != nil {
			t.Fatal(err)
		}
		assertDeliverableAndTerminal(t, f2, reloaded, "failure")
	})

	t.Run("retired_never_creates_check", func(t *testing.T) {
		f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
		if err != nil {
			t.Fatal(err)
		}
		const app = "themartianapp/app"
		f.remote.install(app, 501, martianID, "themartianapp")
		f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
		// Admit via store without publishing any check to GitHub.
		pol := ownerPolicy("themartianapp", martianID)
		pol.RepositoryID = 501
		pol.Repository = app
		adm, err := f.p.admission(pol, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeBuild, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		run, err := f.s.AdmitGitHub(ctx, adm, f.options.Now())
		if err != nil {
			t.Fatal(err)
		}
		claimed, err := f.s.Claim(ctx, "epoch-retired-no-create", f.options.Now(), 1, false)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		// Bump policy revision so run is retired before any check was ever created.
		bumped := ownerPolicy("themartianapp", martianID)
		bumped.PolicyRevision = 2
		opts := f.options
		opts.Policies = []githubwire.Policy{bumped}
		f.p, err = New(opts)
		if err != nil {
			t.Fatal(err)
		}
		f.p.discovered[501] = app
		if err := f.s.MaintainGitHub(ctx, 501, nil, f.options.Now()); err != nil {
			t.Fatal(err)
		}
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		checkCount := len(f.remote.checks)
		f.remote.mu.Unlock()
		if checkCount != 0 {
			t.Fatalf("retired unpublished run %s created %d check(s), want 0", run.Key, checkCount)
		}
	})
}
