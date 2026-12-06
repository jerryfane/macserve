package githubpull

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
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

// #237 redesign: a failed attempt with infra_retry=runner_launch_refused that
// pull mode will automatically rerun must not publish conclusion=failure before
// the rerun replaces it; it publishes conclusion=cancelled with a summary
// explaining that one automatic rerun follows. When the rerun is not possible
// (already an automatic attempt, hourly bound reached, or run superseded),
// plain conclusion=failure is published.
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
		if err := f.s.FinishWithInfraRetry(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, f.options.Now()); err != nil {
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
		// ensure replaces it must NOT publish conclusion=failure.
		finishWithHint(t, f, "epoch-1")
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		check := f.remote.checks[first.CheckID]
		f.remote.mu.Unlock()
		if check.Status != "completed" || check.Conclusion != "cancelled" || !strings.Contains(check.Output.Summary, "automatic rerun follows") {
			t.Fatalf("awaiting rerun check = %+v, want completed/cancelled with rerun summary", check)
		}

		// Next poll's ensure admits the automatic rerun; that automatic rerun
		// also fails with infra_retry -> no further rerun, publishes failure.
		f.poll(t)
		rerun := f.active(t, 501)[0]
		if rerun.JobID == first.JobID {
			t.Fatalf("expected automatic rerun, still on %s", first.JobID)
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
		if err := f.p.publish(ctx); err != nil {
			t.Fatal(err)
		}
		f.remote.mu.Lock()
		check := f.remote.checks[reloaded.CheckID]
		f.remote.mu.Unlock()
		if check.Status != "completed" || check.Conclusion != "failure" {
			t.Fatalf("hourly-bound-reached check = %+v, want completed/failure", check)
		}
	})
}
