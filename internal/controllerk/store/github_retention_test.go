package store

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

func TestGitHubCurrentReconciliationRetiresHistoryWithoutLosingProvenance(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	input := githubFixture()
	input.Request = &GitHubRequest{CommentID: 1, RequestID: "actions:1:1", BodySHA256: fmt.Sprintf("%064x", 1)}
	current, err := s.AdmitGitHub(ctx, input, testNow)
	if err != nil {
		t.Fatal(err)
	}
	job := claimJob(t, s, "epoch", testNow)
	finishJob(t, s, job, model.Failed, true, testNow)
	publication, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.FinishGitHubPublication(ctx, publication, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 200; i++ {
		run := input.Run
		run.Key, run.SHA = fmt.Sprintf("%064x", i), fmt.Sprintf("%040x", i)
		if err = s.BlockGitHub(ctx, run, "fork", testNow); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.MaintainGitHub(ctx, 123, map[string]bool{current.Key: true}, testNow); err != nil {
		t.Fatal(err)
	}
	if err = s.ReconcileGitHubPublications(ctx, 123, testNow); err != nil {
		t.Fatal(err)
	}
	repair, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil || repair.Run.Key != current.Key || repair.Run.CheckID != 71 {
		t.Fatalf("current terminal check was not reconciled: %+v %v", repair, err)
	}
	if err = s.FinishGitHubPublication(ctx, repair, 72, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NextGitHubPublication(ctx, testNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("historical fork checks remained publishable: %v", err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	provenance, err := s.GitHubByJob(ctx, current.JobID)
	if err != nil || provenance.AttemptID != current.AttemptID {
		t.Fatalf("obsolete head lost retained provenance: %+v %v", provenance, err)
	}
	requests, err := s.GitHubRequests(ctx, current.Key, current.JobID)
	if err != nil || len(requests) != 1 || requests[0].RequestID != "actions:1:1" {
		t.Fatalf("obsolete head lost immutable correlation: %+v %v", requests, err)
	}
	if err = s.ReconcileGitHubPublications(ctx, 123, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NextGitHubPublication(ctx, testNow.Add(25*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("historical terminal check was dirtied again: %v", err)
	}
	prunedAt := testNow.Add(s.options.Retention + time.Hour)
	if _, err = s.Prune(ctx, prunedAt); err != nil {
		t.Fatal(err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, prunedAt); err != nil {
		t.Fatal(err)
	}
	runs, err := s.GitHubRuns(ctx, 123)
	if err != nil || len(runs) != 0 {
		t.Fatalf("unreferenced history was retained forever: %+v %v", runs, err)
	}
}

func TestGitHubRetirementPreservesActiveJobsAndPublisherLease(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	input := githubFixture()
	run, err := s.AdmitGitHub(ctx, input, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	active, err := s.GitHubActiveRuns(ctx, 123)
	if err != nil || len(active) != 1 || active[0].JobID != run.JobID {
		t.Fatalf("retirement discarded active work: %+v %v", active, err)
	}
	publication, err := s.NextGitHubPublication(ctx, testNow.Add(25*time.Hour))
	if err != nil || publication.Run.JobID != run.JobID {
		t.Fatalf("retirement discarded active outbox: %+v %v", publication, err)
	}
	if _, err = s.Cancel(ctx, run.JobID, "obsolete", model.CancelReason{Source: model.CancelClient, Principal: "owner"}, testNow); err != nil {
		t.Fatal(err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishGitHubPublication(ctx, publication, 71, time.Time{}); err != nil {
		t.Fatalf("retirement broke live publisher fence: %v", err)
	}
	newer, err := s.NextGitHubPublication(ctx, testNow.Add(25*time.Hour))
	if err != nil || newer.Generation <= publication.Generation {
		t.Fatalf("terminal update lost behind live publication: %+v %v", newer, err)
	}
	if err = s.FinishGitHubPublication(ctx, newer, 71, testNow.Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow.Add(25*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.NextGitHubPublication(ctx, testNow.Add(48*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("obsolete failed publication retried forever: %v", err)
	}
}

// An obsolete run blocked after its queued check was published, but before
// the block was, keeps that publication until it was tried (#137).
func TestGitHubRetirementPublishesABlockOverAQueuedCheck(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	run := githubFixture().Run
	run.Shard = "ipad"
	if err := s.AwaitGitHub(ctx, run, "producer", 1, testNow); err != nil {
		t.Fatal(err)
	}
	publication, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.FinishGitHubPublication(ctx, publication, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err = s.BlockGitHub(ctx, run, "refused", testNow); err != nil {
		t.Fatal(err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow); err != nil {
		t.Fatal(err)
	}
	publication, err = s.NextGitHubPublication(ctx, testNow)
	if err != nil || publication.Run.CheckID != 71 || publication.Run.Blocked != "refused" {
		t.Fatalf("block of a queued check was not published: %+v %v", publication, err)
	}
	if err = s.FinishGitHubPublication(ctx, publication, 71, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow); err != nil {
		t.Fatal(err)
	}
	if runs, err := s.GitHubRuns(ctx, 123); err != nil || len(runs) != 0 {
		t.Fatalf("obsolete run survived its last publication: %+v %v", runs, err)
	}
}

// So does an obsolete run skipped over its queued check, but only until one
// try: the publisher retries a skipped run's failures. Its repository stays
// tracked until it is retired, so a departed one is maintained again.
func TestGitHubRetirementTriesASkipOverAQueuedCheckOnce(t *testing.T) {
	for name, retryAt := range map[string]time.Time{"published": {}, "failed": testNow.Add(time.Minute)} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, _ := githubStore(t)
			run := githubFixture().Run
			run.Shard = "ipad"
			if err := s.AwaitGitHub(ctx, run, "producer", 1, testNow); err != nil {
				t.Fatal(err)
			}
			publication, err := s.NextGitHubPublication(ctx, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.FinishGitHubPublication(ctx, publication, 71, time.Time{}); err != nil {
				t.Fatal(err)
			}
			if err = s.SkipGitHub(ctx, run, 1, "not needed", testNow); err != nil {
				t.Fatal(err)
			}
			if err = s.MaintainGitHub(ctx, 123, nil, testNow); err != nil {
				t.Fatal(err)
			}
			publication, err = s.NextGitHubPublication(ctx, testNow)
			if err != nil || publication.Run.CheckID != 71 || publication.Run.Skipped != "not needed" {
				t.Fatalf("skip of a queued check was not published: %+v %v", publication, err)
			}
			if tracked, err := s.GitHubTrackedRepositories(ctx); err != nil || len(tracked[123]) != 1 {
				t.Fatalf("repository of an unretired run is not tracked: %v %v", tracked, err)
			}
			if err = s.FinishGitHubPublication(ctx, publication, 71, retryAt); err != nil {
				t.Fatal(err)
			}
			if err = s.MaintainGitHub(ctx, 123, nil, testNow); err != nil {
				t.Fatal(err)
			}
			if runs, err := s.GitHubRuns(ctx, 123); err != nil || len(runs) != 0 {
				t.Fatalf("obsolete run survived its last publication: %+v %v", runs, err)
			}
			if tracked, err := s.GitHubTrackedRepositories(ctx); err != nil || len(tracked) != 0 {
				t.Fatalf("tracked after retirement: %v %v", tracked, err)
			}
		})
	}
}

// A failed try of older content does not count as the try of the last one,
// also when it fails after the run was superseded.
func TestGitHubRetirementIgnoresFailuresOfOlderContent(t *testing.T) {
	ctx := context.Background()
	later := testNow.Add(time.Minute)
	for name, tc := range map[string]struct {
		end  func(*Store, GitHubRun) error
		want GitHubRun
	}{
		"blocked": {func(s *Store, r GitHubRun) error { return s.BlockGitHub(ctx, r, "refused", testNow) }, GitHubRun{Blocked: "refused"}},
		"skipped": {func(s *Store, r GitHubRun) error { return s.SkipGitHub(ctx, r, 1, "not needed", testNow) }, GitHubRun{Skipped: "not needed"}},
		"waiting": {func(*Store, GitHubRun) error { return nil }, GitHubRun{Blocked: supersededRun}},
		"superseded during a try": {func(s *Store, _ GitHubRun) error {
			publication, err := s.NextGitHubPublication(ctx, later)
			if err != nil {
				return err
			}
			if err = s.MaintainGitHub(ctx, 123, nil, later); err != nil {
				return err
			}
			return s.FinishGitHubPublication(ctx, publication, 71, later)
		}, GitHubRun{Blocked: supersededRun}},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := githubStore(t)
			run := githubFixture().Run
			run.Shard = "ipad"
			if err := s.AwaitGitHub(ctx, run, "producer", 1, testNow); err != nil {
				t.Fatal(err)
			}
			publication, err := s.NextGitHubPublication(ctx, testNow)
			if err != nil {
				t.Fatal(err)
			}
			if err = s.FinishGitHubPublication(ctx, publication, 71, later); err != nil {
				t.Fatal(err)
			}
			if err = tc.end(s, run); err != nil {
				t.Fatal(err)
			}
			if err = s.MaintainGitHub(ctx, 123, nil, later); err != nil {
				t.Fatal(err)
			}
			publication, err = s.NextGitHubPublication(ctx, later)
			if err != nil || publication.Run.CheckID != 71 || publication.Run.Blocked != tc.want.Blocked || publication.Run.Skipped != tc.want.Skipped {
				t.Fatalf("last content was not tried: %+v %v", publication, err)
			}
		})
	}
}

func TestGitHubBlockedRetirementWaitsForPublisherLease(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	run := githubFixture().Run
	if err := s.BlockGitHub(ctx, run, "fork", testNow); err != nil {
		t.Fatal(err)
	}
	publication, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow); err != nil {
		t.Fatal(err)
	}
	if err = s.FinishGitHubPublication(ctx, publication, 71, time.Time{}); err != nil {
		t.Fatalf("retirement invalidated live blocked publisher: %v", err)
	}
	if err = s.MaintainGitHub(ctx, 123, nil, testNow); err != nil {
		t.Fatal(err)
	}
	runs, err := s.GitHubRuns(ctx, 123)
	if err != nil || len(runs) != 0 {
		t.Fatalf("obsolete blocked metadata survived publication: %+v %v", runs, err)
	}
}

func TestGitHubCurrentForksAreNotPeriodicallyRepublished(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	heads := make(map[string]bool)
	for i := 1; i <= 300; i++ {
		run := githubFixture().Run
		run.Key, run.SHA = fmt.Sprintf("%064x", i), fmt.Sprintf("%040x", i)
		heads[run.Key] = false
		if err := s.BlockGitHub(ctx, run, "fork", testNow); err != nil {
			t.Fatal(err)
		}
		publication, err := s.NextGitHubPublication(ctx, testNow)
		if err != nil || publication.Run.Key != run.Key {
			t.Fatalf("missing initial policy rejection: %+v %v", publication, err)
		}
		if err = s.FinishGitHubPublication(ctx, publication, int64(i), time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.MaintainGitHub(ctx, 123, heads, testNow); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := s.ReconcileGitHubPublications(ctx, 123, testNow); err != nil {
			t.Fatal(err)
		}
		if _, err := s.NextGitHubPublication(ctx, testNow.Add(time.Hour)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("full reconciliation republished open forks: %v", err)
		}
	}
}

func TestGitHubJobPublicationsPrecedeForkChurnWithoutBypassingRetry(t *testing.T) {
	ctx := context.Background()
	s, _ := githubStore(t)
	run, err := s.AdmitGitHub(ctx, githubFixture(), testNow)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 20; i++ {
		blocked := githubFixture().Run
		blocked.Key, blocked.SHA = fmt.Sprintf("%064x", i), fmt.Sprintf("%040x", i)
		if err = s.BlockGitHub(ctx, blocked, "fork", testNow); err != nil {
			t.Fatal(err)
		}
	}
	first, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil || first.Run.JobID != run.JobID {
		t.Fatalf("fork churn starved admitted evidence: %+v %v", first, err)
	}
	second, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil || second.Run.JobID != "" {
		t.Fatalf("priority bypassed live publication lease: %+v %v", second, err)
	}
	retry := testNow.Add(time.Hour)
	if err = s.FinishGitHubPublication(ctx, first, 0, retry); err != nil {
		t.Fatal(err)
	}
	third, err := s.NextGitHubPublication(ctx, retry.Add(-time.Second))
	if err != nil || third.Run.JobID != "" {
		t.Fatalf("priority bypassed durable retry deadline: %+v %v", third, err)
	}
	due, err := s.NextGitHubPublication(ctx, retry)
	if err != nil || due.Run.JobID != run.JobID {
		t.Fatalf("due admitted evidence remained behind fork churn: %+v %v", due, err)
	}
}

// HealGitHubPublications marks at most limit runs a pass, only runs of a pull
// request with a current eligible head or an unfinished job, no check and no
// pending publication that publishable accepts: never a blocked run, a run
// with a check, a pending or retrying one, a finished run of a head no longer
// current, or a refused run, which does not count against the limit.
func TestGitHubHealIsBoundedToRunsWithoutChecks(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{PerPrincipalLimit: 20})
	if err := s.InitializeGitHub(ctx); err != nil {
		t.Fatal(err)
	}
	var runs []GitHubRun
	for i := 1; i <= 15; i++ {
		input := githubFixture()
		input.Run.Key = fmt.Sprintf("%064x", i)
		run, err := s.AdmitGitHub(ctx, input, testNow)
		if err != nil {
			t.Fatal(err)
		}
		runs = append(runs, run)
	}
	blocked := githubFixture().Run
	blocked.Key = fmt.Sprintf("%064x", 99)
	if err := s.BlockGitHub(ctx, blocked, "fork", testNow); err != nil {
		t.Fatal(err)
	}
	// Every publication ends without a check, except run 1's.
	for {
		publication, err := s.NextGitHubPublication(ctx, testNow)
		if errors.Is(err, ErrNotFound) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		check := int64(0)
		if publication.Run.Key == runs[0].Key {
			check = 1
		}
		if err = s.FinishGitHubPublication(ctx, publication, check, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	// Run 2 ended and its head is no longer current; run 3 is current.
	if _, err := s.Cancel(ctx, runs[1].JobID, "superseded", model.CancelReason{Source: model.CancelGitHub}, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Cancel(ctx, runs[2].JobID, "superseded", model.CancelReason{Source: model.CancelGitHub}, testNow); err != nil {
		t.Fatal(err)
	}
	if err := s.MaintainGitHub(ctx, 123, map[string]bool{runs[2].Key: true}, testNow); err != nil {
		t.Fatal(err)
	}
	for _, run := range runs[1:3] {
		publication, err := s.NextGitHubPublication(ctx, testNow)
		if err != nil {
			t.Fatalf("cancel of %s not published: %v", run.Key, err)
		}
		if err = s.FinishGitHubPublication(ctx, publication, 0, time.Time{}); err != nil {
			t.Fatal(err)
		}
	}
	// Run 4's publication retries.
	if _, err := s.Cancel(ctx, runs[3].JobID, "superseded", model.CancelReason{Source: model.CancelGitHub}, testNow); err != nil {
		t.Fatal(err)
	}
	publication, err := s.NextGitHubPublication(ctx, testNow)
	if err != nil || publication.Run.Key != runs[3].Key {
		t.Fatalf("cancel of run 4 not published: %+v %v", publication, err)
	}
	if err = s.FinishGitHubPublication(ctx, publication, 0, testNow.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Run 5 is one the publisher refuses.
	publishable := func(run GitHubRun) bool { return run.Key != runs[4].Key }
	first, err := s.HealGitHubPublications(ctx, 10, publishable)
	if err != nil || len(first) != 10 {
		t.Fatalf("first pass healed %d: %v", len(first), err)
	}
	second, err := s.HealGitHubPublications(ctx, 10, publishable)
	if err != nil {
		t.Fatal(err)
	}
	healed := map[string]bool{}
	for _, key := range append(first, second...) {
		healed[key] = true
	}
	want := map[string]bool{runs[2].Key: true}
	for _, run := range runs[5:] {
		want[run.Key] = true
	}
	if len(healed) != len(want) || len(first)+len(second) != len(want) {
		t.Fatalf("healed %v, want %v", healed, want)
	}
	for key := range want {
		if !healed[key] {
			t.Fatalf("healed %v, want %v", healed, want)
		}
	}
	if third, err := s.HealGitHubPublications(ctx, 10, publishable); err != nil || len(third) != 0 {
		t.Fatalf("pending runs healed again: %v %v", third, err)
	}
}
