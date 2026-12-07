package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/worker"
	"golang.org/x/sys/unix"
)

// Regression for Studio 2026-12-07 (v0.1.82): inspect() wrapped the whole pass
// in an 8 s timeout even when bg == nil (synchronous Inspect / Check used by
// qualification snapshot/carry and CLI), so a job-home census taking longer
// than 8 s failed closed while qualification held a 9-minute context.
func TestInspectSynchronousCensusBudget(t *testing.T) {
	noopMid := func(obs *Observation) error {
		obs.BaselineValid = true
		return nil
	}
	noopRecheck := func(context.Context) (syncReadiness, error) {
		return syncReadiness{consoleAdmissible: true, consoleOwner: 501}, nil
	}

	t.Run("synchronous path gives census syncCensusBudget under caller ctx", func(t *testing.T) {
		callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
		defer cancel()

		var baseRemaining, censusRemaining time.Duration
		var baseCalls, midCalls, recheckCalls int
		var postLive bool
		o := Observation{ConsoleAdmissible: true}
		phase := inspectPhase{
			consoleOwner: 501,
			baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("baseline context has no deadline")
				}
				baseRemaining = time.Until(d)
				baseCalls++
				return "boot-1", nil, nil
			},
			mid: func(obs *Observation) error {
				midCalls++
				return noopMid(obs)
			},
			census: func(ctx context.Context, _ []string, _ string, _ uint32) (int64, int64, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("census context has no deadline")
				}
				censusRemaining = time.Until(d)
				return 4096, 0, nil
			},
			recheck: func(ctx context.Context) (syncReadiness, error) {
				recheckCalls++
				return noopRecheck(ctx)
			},
			postCensus: func(ctx context.Context) (CoexistenceState, error) {
				postLive = ctx.Err() == nil
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err != nil {
			t.Fatalf("synchronous inspect failed: %v", err)
		}
		if baseRemaining <= inspectProbeBudget-time.Second || baseRemaining > inspectProbeBudget {
			t.Fatalf("baseline remaining = %v, want (~%v)", baseRemaining, inspectProbeBudget)
		}
		if censusRemaining <= inspectProbeBudget || censusRemaining > syncCensusBudget || censusRemaining < syncCensusBudget-time.Second {
			t.Fatalf("synchronous census remaining = %v, want > %v and ~%v", censusRemaining, inspectProbeBudget, syncCensusBudget)
		}
		if baseCalls != 1 || midCalls != 1 || recheckCalls != 1 {
			t.Fatalf("baseCalls=%d midCalls=%d recheckCalls=%d, want 1, 1, 1", baseCalls, midCalls, recheckCalls)
		}
		if !postLive {
			t.Fatal("post-census context expired")
		}
		if o.AccountedBytes != 4096 {
			t.Fatalf("AccountedBytes = %d, want 4096", o.AccountedBytes)
		}
	})

	t.Run("synchronous census stays bounded by shorter caller ctx", func(t *testing.T) {
		callerBudget := 30 * time.Second
		callerCtx, cancel := context.WithTimeout(context.Background(), callerBudget)
		defer cancel()

		var censusRemaining time.Duration
		o := Observation{ConsoleAdmissible: true}
		phase := inspectPhase{
			consoleOwner: 501,
			baseline:     func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:          noopMid,
			census: func(ctx context.Context, _ []string, _ string, _ uint32) (int64, int64, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("census context has no deadline")
				}
				censusRemaining = time.Until(d)
				return 1024, 0, nil
			},
			recheck:    noopRecheck,
			postCensus: func(context.Context) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err != nil {
			t.Fatalf("synchronous inspect failed: %v", err)
		}
		if censusRemaining <= 0 || censusRemaining > callerBudget {
			t.Fatalf("synchronous census remaining = %v, want <= caller budget %v", censusRemaining, callerBudget)
		}
	})

	t.Run("synchronous census outlasting probe budget succeeds and leaves post-census ctx live", func(t *testing.T) {
		base := censusFixtureDir(t)
		root := "/Users/macservejob"
		if err := os.MkdirAll(filepath.Join(base, root), 0700); err != nil {
			t.Fatal(err)
		}
		censusFixtureFile(t, filepath.Join(base, root, "sim.dat"), 8192)

		probeBudget := 10 * time.Millisecond
		inCensus := make(chan struct{})
		releaseCensus := make(chan struct{})
		go func() {
			<-inCensus
			timer := time.NewTimer(2 * probeBudget)
			defer timer.Stop()
			<-timer.C
			close(releaseCensus)
		}()

		callerCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		var postLive bool
		var censusElapsed time.Duration
		o := Observation{ConsoleAdmissible: true}
		phase := inspectPhase{
			probeBudget:  probeBudget,
			censusBudget: 5 * time.Second,
			consoleOwner: 501,
			baseline:     func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:          noopMid,
			census: func(ctx context.Context, roots []string, _ string, _ uint32) (int64, int64, error) {
				started := time.Now()
				blocked := false
				slowStatat := func(fd int, name string, st *unix.Stat_t, flags int) error {
					if name == "sim.dat" && !blocked {
						blocked = true
						close(inCensus)
						select {
						case <-ctx.Done():
							return ctx.Err()
						case <-releaseCensus:
						}
					}
					return unix.Fstatat(fd, name, st, flags)
				}
				n, prod, err := census{base: base, statat: slowStatat}.account(ctx, roots)
				censusElapsed = time.Since(started)
				return n, prod, err
			},
			recheck: noopRecheck,
			postCensus: func(ctx context.Context) (CoexistenceState, error) {
				postLive = ctx.Err() == nil
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{root}, root, 6202, "", "", nil, nil); err != nil {
			t.Fatalf("synchronous census outlasting probe budget failed: %v", err)
		}
		if censusElapsed < probeBudget {
			t.Fatalf("censusElapsed = %v, want >= probeBudget %v", censusElapsed, probeBudget)
		}
		if !postLive {
			t.Fatal("post-census context expired after synchronous census")
		}
		if o.AccountedBytes <= 0 {
			t.Fatalf("AccountedBytes = %d, want > 0", o.AccountedBytes)
		}
	})

	t.Run("synchronous census exceeding its own budget fails with diagnosable deadline error", func(t *testing.T) {
		base := censusFixtureDir(t)
		root := "/Users/macservejob"
		if err := os.MkdirAll(filepath.Join(base, root), 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"a", "b", "c"} {
			censusFixtureFile(t, filepath.Join(base, root, name), 4096)
		}

		callerCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		o := Observation{ConsoleAdmissible: true}
		phase := inspectPhase{
			probeBudget:  10 * time.Millisecond,
			censusBudget: 20 * time.Millisecond,
			consoleOwner: 501,
			baseline:     func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:          noopMid,
			census: func(ctx context.Context, roots []string, _ string, _ uint32) (int64, int64, error) {
				slowStatat := func(fd int, name string, st *unix.Stat_t, flags int) error {
					if name == "b" {
						<-ctx.Done()
					}
					return unix.Fstatat(fd, name, st, flags)
				}
				return census{base: base, statat: slowStatat}.account(ctx, roots)
			},
			recheck:    noopRecheck,
			postCensus: func(context.Context) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		_, err := phase.run(callerCtx, nil, &o, []string{root}, root, 6202, "", "", nil, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		msg := err.Error()
		for _, want := range []string{"mutable census " + root, "context deadline exceeded after ", "entries walked)"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("deadline error %q missing %q", msg, want)
			}
		}
	})

	t.Run("daemon path uses Run probe deadline and skips synchronous post-census recheck", func(t *testing.T) {
		bgCtx, bgCancel := context.WithCancel(context.Background())
		defer bgCancel()
		bg := newBackground(bgCtx)
		bg.baseline.run = func(context.Context, guiBaselineKey) (string, []worker.ProcessIdentity, error) {
			return "boot-1", nil, nil
		}
		bg.census.run = func(context.Context, []string, string, uint32) (int64, int64, error) {
			return 2048, 0, nil
		}

		// Run() owns the single inspectProbeBudget deadline for daemon probes.
		probeCtx, cancel := context.WithTimeout(context.Background(), inspectProbeBudget)
		defer cancel()
		wantDeadline, _ := probeCtx.Deadline()

		var postDeadline time.Time
		var midCalls, recheckCalls int
		var o Observation
		phase := inspectPhase{
			mid: func(obs *Observation) error {
				midCalls++
				return noopMid(obs)
			},
			recheck: func(ctx context.Context) (syncReadiness, error) {
				recheckCalls++
				return noopRecheck(ctx)
			},
			postCensus: func(ctx context.Context) (CoexistenceState, error) {
				var ok bool
				postDeadline, ok = ctx.Deadline()
				if !ok {
					t.Fatal("daemon post-census context has no deadline")
				}
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(probeCtx, bg, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err != nil {
			t.Fatalf("daemon inspect failed: %v", err)
		}
		if !postDeadline.Equal(wantDeadline) {
			t.Fatalf("daemon post-census deadline = %v, want caller deadline %v", postDeadline, wantDeadline)
		}
		if midCalls != 1 || recheckCalls != 0 {
			t.Fatalf("daemon midCalls=%d recheckCalls=%d, want 1 and 0", midCalls, recheckCalls)
		}
		if o.AccountedBytes != 2048 {
			t.Fatalf("AccountedBytes = %d, want 2048", o.AccountedBytes)
		}
	})

	t.Run("daemon path reports identity failure even when GUI-baseline tracker would time out", func(t *testing.T) {
		bgCtx, bgCancel := context.WithCancel(context.Background())
		defer bgCancel()
		bg := newBackground(bgCtx)
		trackerCalled := false
		bg.baseline.run = func(ctx context.Context, _ guiBaselineKey) (string, []worker.ProcessIdentity, error) {
			trackerCalled = true
			<-ctx.Done()
			return "", nil, ctx.Err()
		}
		bg.census.run = func(context.Context, []string, string, uint32) (int64, int64, error) {
			return 2048, 0, nil
		}

		probeCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()

		identityErr := errors.New("job account must not belong to staff, admin or root groups")
		var o Observation
		phase := inspectPhase{
			identity: func() error { return identityErr },
			mid:      noopMid,
			postCensus: func(context.Context) (CoexistenceState, error) {
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(probeCtx, bg, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil)
		if !errors.Is(err, identityErr) {
			t.Fatalf("err = %v, want identityErr %v", err, identityErr)
		}
		if withoutEvidence(err) {
			t.Fatalf("identity failure %v must be a finding, not withoutEvidence", err)
		}
		if trackerCalled {
			t.Fatal("GUI-baseline tracker was consulted despite failed identity check")
		}
	})

	t.Run("missing recheck callback on synchronous path fails closed", func(t *testing.T) {
		var o Observation
		phase := inspectPhase{
			baseline:   func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:        noopMid,
			census:     func(context.Context, []string, string, uint32) (int64, int64, error) { return 0, 0, nil },
			postCensus: func(context.Context) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		if _, err := phase.run(context.Background(), nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err == nil {
			t.Fatal("expected error when recheck callback is nil on synchronous path")
		}
	})
}

func TestInspectSynchronousRechecksPreCensusFacts(t *testing.T) {
	verifiedAt := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	type liveState struct {
		exited            []worker.ProcessIdentity
		identityErr       error
		consoleAdmissible bool
		consoleOwner      uint32
		persistence       worker.PersistenceAttestationMetadata
	}

	baseState := func() liveState {
		return liveState{
			consoleAdmissible: true,
			consoleOwner:      501,
			persistence:       worker.PersistenceAttestationMetadata{Valid: true, LastVerified: verifiedAt},
		}
	}

	runWithMutation := func(t *testing.T, mutate func(*liveState)) (Observation, int, error) {
		t.Helper()
		state := baseState()
		o := Observation{ConsoleAdmissible: state.consoleAdmissible}
		baseCalls := 0
		phase := inspectPhase{
			consoleOwner: state.consoleOwner,
			identity: func() error {
				return state.identityErr
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) {
				baseCalls++
				exited := append([]worker.ProcessIdentity(nil), state.exited...)
				return "boot-1", exited, nil
			},
			mid: func(obs *Observation) error {
				obs.BaselineValid = true
				obs.Persistence = state.persistence
				return nil
			},
			census: func(context.Context, []string, string, uint32) (int64, int64, error) {
				if mutate != nil {
					mutate(&state)
				}
				return 1024, 0, nil
			},
			recheck: func(context.Context) (syncReadiness, error) {
				if state.identityErr != nil {
					return syncReadiness{}, state.identityErr
				}
				return syncReadiness{
					consoleAdmissible: state.consoleAdmissible,
					consoleOwner:      state.consoleOwner,
					persistence:       state.persistence,
				}, nil
			},
			postCensus: func(context.Context) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		_, err := phase.run(context.Background(), nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil)
		return o, baseCalls, err
	}

	t.Run("unchanged facts succeed", func(t *testing.T) {
		o, baseCalls, err := runWithMutation(t, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if baseCalls != 1 {
			t.Fatalf("baseCalls = %d, want 1", baseCalls)
		}
		if !o.ConsoleAdmissible || !o.Persistence.Valid || o.AccountedBytes != 1024 {
			t.Fatalf("unexpected observation: %+v", o)
		}
	})

	t.Run("extra self-exited baseline PID during census is accepted", func(t *testing.T) {
		o, baseCalls, err := runWithMutation(t, func(s *liveState) {
			s.exited = []worker.ProcessIdentity{{PID: 42, Start: "100"}}
		})
		if err != nil {
			t.Fatalf("expected extra exited baseline PID to be accepted, got: %v", err)
		}
		if baseCalls != 1 {
			t.Fatalf("baseCalls = %d, want 1 (baseline must not be re-run after census)", baseCalls)
		}
		if !o.BaselineValid || o.AccountedBytes != 1024 {
			t.Fatalf("unexpected observation: %+v", o)
		}
	})

	t.Run("periodic persistence refresh advancing LastVerified is accepted", func(t *testing.T) {
		refreshedAt := verifiedAt.Add(2 * time.Minute)
		o, _, err := runWithMutation(t, func(s *liveState) {
			s.persistence.LastVerified = refreshedAt
		})
		if err != nil {
			t.Fatalf("expected LastVerified refresh to be accepted, got: %v", err)
		}
		if !o.Persistence.Valid || !o.Persistence.LastVerified.Equal(refreshedAt) {
			t.Fatalf("Persistence = %+v, want Valid=true LastVerified=%v", o.Persistence, refreshedAt)
		}
	})

	t.Run("caller ctx canceled during post-census recheck returns error", func(t *testing.T) {
		callerCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		o := Observation{ConsoleAdmissible: true}
		postCalled := false
		phase := inspectPhase{
			consoleOwner: 501,
			baseline:     func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid: func(obs *Observation) error {
				obs.BaselineValid = true
				obs.Persistence = worker.PersistenceAttestationMetadata{Valid: true, LastVerified: verifiedAt}
				return nil
			},
			census: func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
			recheck: func(context.Context) (syncReadiness, error) {
				// Simulate cancellation arriving while native samplers run without ctx.
				cancel()
				return syncReadiness{
					consoleAdmissible: true,
					consoleOwner:      501,
					persistence:       worker.PersistenceAttestationMetadata{Valid: true, LastVerified: verifiedAt},
				}, nil
			},
			postCensus: func(context.Context) (CoexistenceState, error) {
				// Coexistence can return nil on a canceled ctx when PF is optional.
				postCalled = true
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if postCalled {
			t.Fatal("postCensus called after caller ctx was canceled during recheck")
		}
	})

	cases := []struct {
		name    string
		mutate  func(*liveState)
		wantErr string
	}{
		{
			name:    "console admissibility loss during census fails closed",
			mutate:  func(s *liveState) { s.consoleAdmissible = false; s.consoleOwner = 6202 },
			wantErr: "console ownership changed during the census",
		},
		{
			name:    "console owner switch during census fails closed",
			mutate:  func(s *liveState) { s.consoleOwner = 0 },
			wantErr: "console ownership changed during the census",
		},
		{
			name: "persistence revocation during census fails closed",
			mutate: func(s *liveState) {
				s.persistence = worker.PersistenceAttestationMetadata{
					Valid:        false,
					NeedsReview:  true,
					LastVerified: verifiedAt,
					RevokedAt:    verifiedAt.Add(time.Minute),
					Reason:       "unexpected persistence item",
				}
			},
			wantErr: "persistence attestation changed during the census",
		},
		{
			name: "persistence NeedsReview flip during census fails closed",
			mutate: func(s *liveState) {
				s.persistence.NeedsReview = true
			},
			wantErr: "persistence attestation changed during the census",
		},
		{
			name:    "identity check error after census fails closed",
			mutate:  func(s *liveState) { s.identityErr = errors.New("broker identity mismatch") },
			wantErr: "readiness after the census: broker identity mismatch",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := runWithMutation(t, tc.mutate)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestMutableAccountingDeadlineErrorIncludesDurationAndEntries(t *testing.T) {
	base := censusFixtureDir(t)
	root := "/Users/macservejob"
	if err := os.MkdirAll(filepath.Join(base, root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sub/one", "sub/two"} {
		censusFixtureFile(t, filepath.Join(base, root, name), 4096)
	}

	clock := &fakeClock{now: time.Date(2026, 12, 7, 9, 44, 0, 0, time.UTC)}
	dctx := &fakeDeadlineContext{Context: context.Background()}
	statat := func(fd int, name string, st *unix.Stat_t, flags int) error {
		if name == "sub" {
			clock.advance(8 * time.Second)
			dctx.expired = true
		}
		return unix.Fstatat(fd, name, st, flags)
	}
	n, _, err := census{base: base, statat: statat, now: clock.Now}.account(dctx, []string{root})
	if n != -1 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("bytes=%d err=%v, want -1 and context.DeadlineExceeded", n, err)
	}
	want := "mutable census " + root + ": context deadline exceeded after 8s (2 entries walked)"
	if err.Error() != want {
		t.Fatalf("err = %q, want %q", err.Error(), want)
	}
}

type fakeDeadlineContext struct {
	context.Context
	expired bool
}

func (c *fakeDeadlineContext) Err() error {
	if c.expired {
		return context.DeadlineExceeded
	}
	return nil
}
