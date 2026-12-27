package store

import (
	"context"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

// cancelQueued cancels the run's queued current attempt for cause.
func cancelQueued(t *testing.T, s *Store, run GitHubRun, cause model.CancelReason, now time.Time) {
	t.Helper()
	job, err := s.Cancel(context.Background(), run.JobID, "cancelled", cause, now)
	if err != nil || job.State != model.Cancelled {
		t.Fatalf("cancel: %+v %v", job, err)
	}
}

// #119: pull mode's ensure admission starts one new attempt when the latest
// attempt was ended by the service or an operator, never when GitHub
// superseded it, its own principal cancelled it or its own budget ended it.
func TestGitHubEnsureRerunsOnlyServiceCancelledAttempts(t *testing.T) {
	for name, tc := range map[string]struct {
		cause model.CancelReason
		rerun bool
	}{
		"host readiness":       {model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, true},
		"gate error":           {model.CancelReason{Source: model.CancelGateError}, true},
		"controller shutdown":  {model.CancelReason{Source: model.CancelShutdown}, true},
		"admin pause":          {model.CancelReason{Source: model.CancelAdminPause, Principal: "owner"}, true},
		"operator cancel":      {model.CancelReason{Source: model.CancelClient, Principal: "owner"}, true},
		"worker admission":     {model.CancelReason{Source: "worker_admission", Detail: "lane admission: registered tree ACL census unavailable"}, true},
		"github supersede":     {model.CancelReason{Source: model.CancelGitHub, Detail: "superseded"}, false},
		"own principal cancel": {model.CancelReason{Source: model.CancelClient, Principal: "github:123"}, false},
		"deadline":             {model.CancelReason{Source: model.CancelDeadline}, false},
		"log limit":            {model.CancelReason{Source: model.CancelLogLimit}, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, _ := githubStore(t)
			first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
			if err != nil {
				t.Fatal(err)
			}
			cancelQueued(t, s, first, tc.cause, testNow)
			// The cancellation's own publication completes first.
			publication, err := s.NextGitHubPublication(ctx, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.FinishGitHubPublication(ctx, publication, 71, time.Time{}); err != nil {
				t.Fatal(err)
			}
			run, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if (run.JobID != first.JobID) != tc.rerun {
				t.Fatalf("rerun = %v, want %v (%+v)", run.JobID != first.JobID, tc.rerun, run)
			}
			if !tc.rerun {
				return
			}
			// One new attempt, queued, published to the same run and check.
			job := getJob(t, s, run.JobID)
			if job.State != model.Queued || run.AttemptID == first.AttemptID || run.CheckID != 71 || run.Key != first.Key {
				t.Fatalf("automatic rerun %+v job %+v", run, job)
			}
			publication, err = s.NextGitHubPublication(ctx, testNow.Add(time.Minute))
			if err != nil || publication.Run.JobID != run.JobID || publication.Run.CheckID != 71 {
				t.Fatalf("automatic rerun not published: %+v %v", publication, err)
			}
			// The old attempt keeps its own provenance.
			if old, err := s.GitHubByJob(ctx, first.JobID); err != nil || old.AttemptID != first.AttemptID {
				t.Fatalf("old attempt rewritten: %+v %v", old, err)
			}
			joined, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(2*time.Minute))
			if err != nil || joined.JobID != run.JobID {
				t.Fatalf("ensure duplicated the automatic rerun: %+v %v", joined, err)
			}
		})
	}
}

// A claimed attempt the service ended after a cancel request of its own (the
// controller's shutdown, interrupted; a worker's admission refusal,
// cancelled) is rerun; one interrupted without a cancel request (a lost
// worker) or that failed is not.
func TestGitHubEnsureRerunsShutdownInterruptedAttempt(t *testing.T) {
	for name, tc := range map[string]struct {
		end   func(t *testing.T, s *Store, job model.Job)
		rerun bool
	}{
		"shutdown": {func(t *testing.T, s *Store, job model.Job) {
			if _, err := s.Cancel(context.Background(), job.ID, "controller shutdown", model.CancelReason{Source: model.CancelShutdown}, testNow); err != nil {
				t.Fatal(err)
			}
			if err := s.Fail(context.Background(), job.ID, job.LeaseToken, model.Interrupted, false, "controller shutdown", testNow); err != nil {
				t.Fatal(err)
			}
		}, true},
		// The controller's record of a worker's refusal before the job ran
		// for a cause of the service's own (a completion with
		// protocol.AdmissionRefused), then the cancelled completion.
		"worker admission": {func(t *testing.T, s *Store, job model.Job) {
			cancelled, err := s.Cancel(context.Background(), job.ID, "worker refused admission: acl_census_unavailable", model.CancelReason{Source: "worker_admission"}, testNow)
			if err != nil {
				t.Fatal(err)
			}
			finishJob(t, s, cancelled, model.Cancelled, true, testNow)
		}, true},
		"lost worker": {func(t *testing.T, s *Store, job model.Job) {
			if err := s.Fail(context.Background(), job.ID, job.LeaseToken, model.Interrupted, false, "worker heartbeat lost", testNow); err != nil {
				t.Fatal(err)
			}
		}, false},
		"failed": {func(t *testing.T, s *Store, job model.Job) { finishJob(t, s, job, model.Failed, true, testNow) }, false},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, _ := githubStore(t)
			first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
			if err != nil {
				t.Fatal(err)
			}
			tc.end(t, s, claimJob(t, s, "epoch", testNow))
			run, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if (run.JobID != first.JobID) != tc.rerun {
				t.Fatalf("rerun = %v, want %v (job %+v)", run.JobID != first.JobID, tc.rerun, getJob(t, s, first.JobID))
			}
		})
	}
}

// Automatic reruns are bounded at two per run in any hour, independently of
// requested reruns; over the bound the cancelled attempt stays current and
// ensure does not fail. An operator's cancel of an automatic rerun keeps the
// head cancelled.
func TestGitHubAutomaticRerunBounds(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	run, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	readiness := model.CancelReason{Source: model.CancelHostReadiness}
	jobs := map[string]bool{run.JobID: true}
	for i := range 2 {
		cancelQueued(t, s, run, readiness, testNow)
		if run, err = s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Duration(i)*time.Minute)); err != nil || jobs[run.JobID] {
			t.Fatalf("automatic rerun %d: %+v %v", i+1, run, err)
		}
		jobs[run.JobID] = true
	}
	cancelQueued(t, s, run, readiness, testNow)
	third, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(30*time.Minute))
	if err != nil || third.JobID != run.JobID {
		t.Fatalf("third automatic rerun within the hour: %+v %v", third, err)
	}
	// A requested rerun has its own bound.
	requested := githubFixture()
	requested.Mode = "rerun"
	if run, err = s.AdmitGitHub(ctx, requested, testNow.Add(30*time.Minute)); err != nil || jobs[run.JobID] {
		t.Fatalf("requested rerun after the automatic bound: %+v %v", run, err)
	}
	jobs[run.JobID] = true
	cancelQueued(t, s, run, readiness, testNow.Add(30*time.Minute))
	if again, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(59*time.Minute)); err != nil || again.JobID != run.JobID {
		t.Fatalf("automatic bound reset by a requested rerun: %+v %v", again, err)
	}
	// The window reopens an hour after the first automatic rerun.
	if run, err = s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Hour+time.Second)); err != nil || jobs[run.JobID] {
		t.Fatalf("automatic rerun window never reopened: %+v %v", run, err)
	}
	// The operator cancels the automatic rerun: the head stays cancelled.
	cancelQueued(t, s, run, model.CancelReason{Source: model.CancelClient, Principal: "owner"}, testNow.Add(time.Hour+time.Second))
	if kept, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(3*time.Hour)); err != nil || kept.JobID != run.JobID {
		t.Fatalf("operator-cancelled automatic rerun was rerun: %+v %v", kept, err)
	}
	var automatic int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM github_attempts WHERE rerun=2").Scan(&automatic); err != nil || automatic != 3 {
		t.Fatalf("automatic attempts = %d %v", automatic, err)
	}
}

// #201: an attempt the worker ended as stalled gets one automatic rerun; a
// rerun that stalls again keeps the head cancelled, well within the hourly
// bound.
func TestGitHubStalledAttemptRerunsOnce(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	stalled := model.CancelReason{Source: "stalled", Detail: "stalled: no job output for 10m0s"}
	cancelQueued(t, s, first, stalled, testNow)
	rerun, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Minute))
	if err != nil || rerun.JobID == first.JobID || rerun.Key != first.Key || getJob(t, s, rerun.JobID).State != model.Queued {
		t.Fatalf("stalled attempt not rerun: %+v %v", rerun, err)
	}
	cancelQueued(t, s, rerun, stalled, testNow.Add(2*time.Minute))
	if kept, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(3*time.Minute)); err != nil || kept.JobID != rerun.JobID {
		t.Fatalf("a rerun that stalled again was rerun: %+v %v", kept, err)
	}
}

// #237 redesign: a failed attempt with infra_retry=runner_launch_refused gets
// one automatic rerun; a failed automatic rerun with the hint stands.
func githubInfraRetryDecision(ctx context.Context, s *Store, jobID string) (infraRetryDecision, error) {
	var decision string
	err := s.db.QueryRowContext(ctx, "SELECT infra_retry_decision FROM github_attempts WHERE job_id=?", jobID).Scan(&decision)
	if errors.Is(err, sql.ErrNoRows) {
		return infraRetryDecisionNone, nil
	}
	return infraRetryDecision(decision), err
}

func TestGitHubRunnerLaunchRefusedAttemptRerunsOnce(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	finishWithHint := func(epoch string, at time.Time) {
		claimed := claimJob(t, s, epoch, at)
		requireError(t, s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", at), nil)
		requireError(t, s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "command failed: exit 65", model.InfraRetryRunnerLaunchRefused, 0, at), nil)
	}
	finishWithHint("epoch-1", testNow)
	if dec, err := githubInfraRetryDecision(ctx, s, first.JobID); err != nil || dec != infraRetryDecisionPending {
		t.Fatalf("decision after hinted finish = %q, %v; want %q", dec, err, infraRetryDecisionPending)
	}
	if due, err := s.GitHubRunDue(ctx, first.Key); err != nil || !due {
		t.Fatalf("GitHubRunDue for failed-with-hint attempt = %v, %v; want true", due, err)
	}
	rerun, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Minute))
	if err != nil || rerun.JobID == first.JobID || rerun.Key != first.Key || getJob(t, s, rerun.JobID).State != model.Queued {
		t.Fatalf("runner_launch_refused attempt not rerun: %+v %v", rerun, err)
	}
	if dec, err := githubInfraRetryDecision(ctx, s, first.JobID); err != nil || dec != infraRetryDecisionRerun {
		t.Fatalf("decision after automatic rerun = %q, %v; want %q", dec, err, infraRetryDecisionRerun)
	}
	finishWithHint("epoch-1", testNow.Add(2*time.Minute))
	if dec, err := githubInfraRetryDecision(ctx, s, rerun.JobID); err != nil || dec != infraRetryDecisionDeclined {
		t.Fatalf("decision for automatic rerun with hint = %q, %v; want %q", dec, err, infraRetryDecisionDeclined)
	}
	if due, err := s.GitHubRunDue(ctx, first.Key); err != nil || due {
		t.Fatalf("GitHubRunDue for failed automatic attempt = %v, %v; want false", due, err)
	}
	if kept, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(3*time.Minute)); err != nil || kept.JobID != rerun.JobID {
		t.Fatalf("a failed automatic rerun with infra_retry was rerun again: %+v %v", kept, err)
	}
}

// Concurrent ensure admissions on a pending infra-retry attempt must admit at
// most one automatic replacement and transition the first attempt to rerun.
func TestGitHubInfraRetryConcurrentEnsureSingleReplacement(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	claimed := claimJob(t, s, "epoch-concurrent", testNow)
	requireError(t, s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testNow), nil)
	requireError(t, s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "exit 65", model.InfraRetryRunnerLaunchRefused, 0, testNow), nil)

	const workers = 6
	start := make(chan struct{})
	var wg sync.WaitGroup
	results := make([]GitHubRun, workers)
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			results[idx], errs[idx] = s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Minute))
		}(i)
	}
	close(start)
	wg.Wait()

	var replacement string
	for i := range workers {
		if errs[i] != nil {
			t.Fatalf("worker %d AdmitGitHub error: %v", i, errs[i])
		}
		if results[i].JobID == first.JobID {
			t.Fatalf("worker %d kept original failed attempt %s", i, first.JobID)
		}
		if replacement == "" {
			replacement = results[i].JobID
		} else if results[i].JobID != replacement {
			t.Fatalf("concurrent ensure created multiple replacements: %s vs %s", replacement, results[i].JobID)
		}
	}
	var totalAttempts int
	if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM github_attempts WHERE run_key=?", first.Key).Scan(&totalAttempts); err != nil || totalAttempts != 2 {
		t.Fatalf("attempt count = %d, %v; want 2", totalAttempts, err)
	}
	if dec, err := githubInfraRetryDecision(ctx, s, first.JobID); err != nil || dec != infraRetryDecisionRerun {
		t.Fatalf("first attempt decision = %q, %v; want %q", dec, err, infraRetryDecisionRerun)
	}
}

// A v9 store produced by v0.1.79's schema (no infra_retry column on jobs, no
// infra_retry_decision column on github_attempts) migrates cleanly to v10 and
// keeps ordinary ensure behavior: failed and non-service-cancelled attempts
// stand, while service-cancelled attempts still rerun.
func TestV9StoreMigrationKeepsOrdinaryEnsureBehavior(t *testing.T) {
	ctx := context.Background()
	s, path := githubStore(t)

	failedIn := githubFixture()
	failedIn.Run.Key = "run-failed"
	failedIn.Run.SHA = "1111111111111111111111111111111111111111"
	failedIn.Admission.Request.SHA = failedIn.Run.SHA
	failedRun, err := s.AdmitGitHub(ctx, failedIn, testNow)
	if err != nil {
		t.Fatal(err)
	}
	claimed := claimJob(t, s, "epoch-v9", testNow)
	requireError(t, s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testNow), nil)
	requireError(t, s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "test failure", "", 0, testNow), nil)

	serviceCancelIn := githubFixture()
	serviceCancelIn.Run.Key = "run-service-cancelled"
	serviceCancelIn.Run.SHA = "2222222222222222222222222222222222222222"
	serviceCancelIn.Admission.Request.SHA = serviceCancelIn.Run.SHA
	serviceCancelRun, err := s.AdmitGitHub(ctx, serviceCancelIn, testNow)
	if err != nil {
		t.Fatal(err)
	}
	cancelQueued(t, s, serviceCancelRun, model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"disk"}}, testNow)

	githubCancelIn := githubFixture()
	githubCancelIn.Run.Key = "run-github-cancelled"
	githubCancelIn.Run.SHA = "3333333333333333333333333333333333333333"
	githubCancelIn.Admission.Request.SHA = githubCancelIn.Run.SHA
	githubCancelRun, err := s.AdmitGitHub(ctx, githubCancelIn, testNow)
	if err != nil {
		t.Fatal(err)
	}
	cancelQueued(t, s, githubCancelRun, model.CancelReason{Source: model.CancelGitHub, Detail: "superseded"}, testNow)

	// Downgrade the DB to v0.1.79's v9 schema.
	downgrade := `
DROP TRIGGER IF EXISTS github_infra_retry_pending;
ALTER TABLE github_attempts DROP COLUMN infra_retry_decision;
` + undoInfraRetrySchema + "PRAGMA user_version=9;"
	if _, err := s.db.ExecContext(ctx, downgrade); err != nil {
		t.Fatal(err)
	}
	requireError(t, s.Close(), nil)

	s = openStore(t, path, Options{})
	requireError(t, s.InitializeGitHub(ctx), nil)

	if got, err := s.AdmitGitHub(ctx, failedIn, testNow.Add(time.Minute)); err != nil || got.JobID != failedRun.JobID {
		t.Fatalf("ensure on migrated ordinary failed attempt = %+v, %v; want kept %s", got, err, failedRun.JobID)
	}
	if got, err := s.AdmitGitHub(ctx, githubCancelIn, testNow.Add(time.Minute)); err != nil || got.JobID != githubCancelRun.JobID {
		t.Fatalf("ensure on migrated github-cancelled attempt = %+v, %v; want kept %s", got, err, githubCancelRun.JobID)
	}
	if got, err := s.AdmitGitHub(ctx, serviceCancelIn, testNow.Add(time.Minute)); err != nil || got.JobID == serviceCancelRun.JobID {
		t.Fatalf("ensure on migrated service-cancelled attempt = %+v, %v; want replacement for %s", got, err, serviceCancelRun.JobID)
	}
}

// A version 9 database migrates to 10: it gains the infra_retry column, keeps
// its existing jobs with an empty hint, and persists hints on later finishes.
func TestInfraRetryMigrationFromVersion9(t *testing.T) {
	ctx := context.Background()
	s, path := newStore(t, Options{})
	existing := enqueueJob(t, s, "owner", "existing", testNow)
	if _, err := s.db.ExecContext(ctx, undoInfraRetrySchema+"PRAGMA user_version=9;"); err != nil {
		t.Fatal(err)
	}
	requireError(t, s.Close(), nil)
	s = openStore(t, path, Options{})
	var version int
	requireError(t, s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version), nil)
	if version != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", version, SchemaVersion)
	}
	if got := getJob(t, s, existing.ID); got.InfraRetry != "" {
		t.Fatalf("migrated job infra_retry = %q, want empty", got.InfraRetry)
	}
	claimed := claimJob(t, s, "epoch-1", testNow)
	requireError(t, s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testNow), nil)
	requireError(t, s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "exit 65", model.InfraRetryRunnerLaunchRefused, 0, testNow), nil)
	if got := getJob(t, s, claimed.ID); got.State != model.Failed || got.InfraRetry != model.InfraRetryRunnerLaunchRefused {
		t.Fatalf("post-migration finish: state=%s infra_retry=%q", got.State, got.InfraRetry)
	}
}

// A publication in flight defers the automatic rerun to a later poll without
// failing ensure.
func TestGitHubAutomaticRerunWaitsForPublication(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	cancelQueued(t, s, first, model.CancelReason{Source: model.CancelShutdown}, testNow)
	publication, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil || run.JobID != first.JobID {
		t.Fatalf("automatic rerun replaced an in-flight publication: %+v %v", run, err)
	}
	if err = s.FinishGitHubPublication(ctx, publication, 5, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if run, err = s.AdmitGitHub(ctx, githubFixture(), testNow); err != nil || run.JobID == first.JobID {
		t.Fatalf("automatic rerun after publication: %+v %v", run, err)
	}
}

func TestGitHubRunsByHead(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	input := githubFixture()
	run, err := s.AdmitGitHub(ctx, input, testNow)
	if err != nil {
		t.Fatal(err)
	}
	for _, by := range []struct {
		id   int64
		name string
	}{{123, ""}, {0, input.Run.Repository}, {123, input.Run.Repository}} {
		runs, err := s.GitHubRunsByHead(ctx, by.id, by.name, input.Run.SHA, input.Run.Profile, "")
		if err != nil || len(runs) != 1 || runs[0].Key != run.Key || runs[0].JobID != run.JobID || len(runs[0].PullRequests) != 1 || runs[0].PullRequests[0] != 7 {
			t.Fatalf("by %v: %+v %v", by, runs, err)
		}
	}
	for _, by := range []struct {
		id   int64
		name string
	}{{124, ""}, {0, "other/repo"}, {123, "other/repo"}} {
		if runs, err := s.GitHubRunsByHead(ctx, by.id, by.name, input.Run.SHA, input.Run.Profile, ""); err != nil || len(runs) != 0 {
			t.Fatalf("by %v: %+v %v", by, runs, err)
		}
	}
	if _, err := s.GitHubRunsByHead(ctx, 0, "", input.Run.SHA, input.Run.Profile, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unnamed repository: %v", err)
	}
}

// #280, #344: an attempt the service ended, on an eligible run with automatic
// rerun quota left, is not published, so GitHub does not flash a failing check
// before the automatic rerun replaces it. Attempts no automatic rerun replaces,
// quota exhaustion, and ineligible runs still publish immediately, and deferred
// runs never starve other due publications.
func TestGitHubAdmissionDeadlineCancelDefersPublicationUntilRerun(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MaintainGitHub(ctx, first.RepositoryID, map[string]bool{first.Key: true}, testNow); err != nil {
		t.Fatal(err)
	}
	pub, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}

	deadlineCause := model.CancelReason{Source: model.CancelWorkerAdmission, Detail: "lane admission: context deadline exceeded"}
	cancelQueued(t, s, first, deadlineCause, testNow)

	// Eligible with rerun quota left: publication of the cancelled attempt is deferred.
	if pub, err := s.NextGitHubPublication(ctx, testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deadline-cancelled attempt published before automatic rerun: %+v %v", pub, err)
	}

	// Deferred attempt must not starve another due run in the outbox.
	otherIn := githubFixture()
	otherIn.Run.Key = "run-other"
	otherIn.Run.SHA = "2222222222222222222222222222222222222222"
	otherIn.Admission.Request.SHA = otherIn.Run.SHA
	other, err := s.AdmitGitHub(ctx, otherIn, testNow)
	if err != nil {
		t.Fatal(err)
	}
	pub, err = s.NextGitHubPublication(ctx, testNow)
	if err != nil || pub.Run.Key != other.Key {
		t.Fatalf("deferred deadline cancel starved other run: %+v %v", pub, err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 72, time.Time{}); err != nil {
		t.Fatal(err)
	}

	// Ensure admits the automatic rerun; publication immediately resumes for it on the same check.
	second, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(time.Minute))
	if err != nil || second.JobID == first.JobID || second.CheckID != 71 {
		t.Fatalf("automatic rerun = %+v %v", second, err)
	}
	pub, err = s.NextGitHubPublication(ctx, testNow.Add(time.Minute))
	if err != nil || pub.Run.JobID != second.JobID || pub.Run.CheckID != 71 {
		t.Fatalf("rerun publication = %+v %v", pub, err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}

	// Second automatic rerun uses the last hourly slot; a third deadline cancel
	// has no automatic rerun left and must publish its terminal cancellation.
	cancelQueued(t, s, second, deadlineCause, testNow.Add(2*time.Minute))
	third, err := s.AdmitGitHub(ctx, githubFixture(), testNow.Add(3*time.Minute))
	if err != nil || third.JobID == second.JobID {
		t.Fatalf("second automatic rerun = %+v %v", third, err)
	}
	pub, err = s.NextGitHubPublication(ctx, testNow.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}
	cancelQueued(t, s, third, deadlineCause, testNow.Add(4*time.Minute))
	pub, err = s.NextGitHubPublication(ctx, testNow.Add(4*time.Minute))
	if err != nil || pub.Run.JobID != third.JobID {
		t.Fatalf("quota-exhausted deadline cancel not published: %+v %v", pub, err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}

	// An ineligible run (closed/superseded) must publish its terminal cancellation.
	closedIn := githubFixture()
	closedIn.Run.Key = "run-closed"
	closedIn.Run.SHA = "3333333333333333333333333333333333333333"
	closedIn.Admission.Request.SHA = closedIn.Run.SHA
	closedRun, err := s.AdmitGitHub(ctx, closedIn, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MaintainGitHub(ctx, closedRun.RepositoryID, map[string]bool{closedRun.Key: true}, testNow); err != nil {
		t.Fatal(err)
	}
	pub, err = s.NextGitHubPublication(ctx, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 73, time.Time{}); err != nil {
		t.Fatal(err)
	}
	cancelQueued(t, s, closedRun, deadlineCause, testNow)
	if _, err := s.NextGitHubPublication(ctx, testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("eligible closedRun published prematurely: %v", err)
	}
	if err := s.MaintainGitHub(ctx, closedRun.RepositoryID, map[string]bool{}, testNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	pub, err = s.NextGitHubPublication(ctx, testNow.Add(time.Minute))
	if err != nil || pub.Run.JobID != closedRun.JobID {
		t.Fatalf("ineligible deadline cancel not published: %+v %v", pub, err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 73, time.Time{}); err != nil {
		t.Fatal(err)
	}

	for name, test := range map[string]struct {
		cause model.CancelReason
		held  bool
	}{
		"acl census unavailable": {model.CancelReason{Source: model.CancelWorkerAdmission, Detail: "lane admission: registered tree ACL census unavailable"}, true},
		"readiness":              {model.CancelReason{Source: model.CancelHostReadiness}, true},
		"shutdown":               {model.CancelReason{Source: model.CancelShutdown}, true},
		"stalled":                {model.CancelReason{Source: model.CancelStalled}, true},
		"operator":               {model.CancelReason{Source: model.CancelClient, Principal: "operator"}, true},
		"superseded":             {model.CancelReason{Source: model.CancelGitHub}, false},
	} {
		t.Run(name, func(t *testing.T) {
			posIn := githubFixture()
			posIn.Run.Key = "run-" + name
			posIn.Run.SHA = "4444444444444444444444444444444444444444"
			posIn.Admission.Request.SHA = posIn.Run.SHA
			posRun, err := s.AdmitGitHub(ctx, posIn, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.MaintainGitHub(ctx, posRun.RepositoryID, map[string]bool{posRun.Key: true}, testNow); err != nil {
				t.Fatal(err)
			}
			pub, err := s.NextGitHubPublication(ctx, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.FinishGitHubPublication(ctx, pub, 74, time.Time{}); err != nil {
				t.Fatal(err)
			}
			cancelQueued(t, s, posRun, test.cause, testNow)
			at := testNow
			if test.held {
				if pub, err := s.NextGitHubPublication(ctx, at); !errors.Is(err, ErrNotFound) {
					t.Fatalf("published before its automatic rerun: %+v %v", pub, err)
				}
				at = at.Add(automaticRerunDeferral)
			}
			pub, err = s.NextGitHubPublication(ctx, at)
			if err != nil || pub.Run.JobID != posRun.JobID {
				t.Fatalf("not published at %v: %+v %v", at.Sub(testNow), pub, err)
			}
			if err := s.FinishGitHubPublication(ctx, pub, 74, time.Time{}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// #283 review (F1): a run the poller holds back instead of rerunning (a PR
// turned draft, awaiting products) left its timeout-only admission
// cancellation unpublished for as long as it stayed eligible. The deferral
// is bounded: the cancellation publishes once automaticRerunDeferral has
// passed without a rerun.
func TestGitHubAdmissionDeadlineDeferralIsBoundedWithoutRerun(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	first, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MaintainGitHub(ctx, first.RepositoryID, map[string]bool{first.Key: true}, testNow); err != nil {
		t.Fatal(err)
	}
	pub, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.FinishGitHubPublication(ctx, pub, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}
	cancelQueued(t, s, first, model.CancelReason{Source: model.CancelWorkerAdmission, Detail: "lane admission: context deadline exceeded"}, testNow)
	almost := testNow.Add(automaticRerunDeferral - time.Second)
	if pub, err := s.NextGitHubPublication(ctx, almost); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deadline cancel published inside the deferral: %+v %v", pub, err)
	}
	pub, err = s.NextGitHubPublication(ctx, testNow.Add(automaticRerunDeferral))
	if err != nil || pub.Run.JobID != first.JobID || pub.Run.CheckID != 71 {
		t.Fatalf("held-back deadline cancel after the deferral: %+v %v", pub, err)
	}
}
