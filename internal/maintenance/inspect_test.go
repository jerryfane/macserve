package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/worker"
	"golang.org/x/sys/unix"
)

// Regression for Studio 2026-12-07 (v0.1.82): inspect() wrapped the whole pass
// in an 8 s timeout even when bg == nil (synchronous Inspect / Check used by
// qualification snapshot/carry and CLI), so a job-home census taking longer
// than 8 s failed closed while qualification held a 9-minute context. Running
// the census first and then sampling every readiness fact under a fresh 8 s
// window avoids both census starvation and stale pre-census facts.
func TestInspectSynchronousCensusBudget(t *testing.T) {
	noopIdentity := func() error { return nil }
	noopConsole := func() bool { return true }
	noopMid := func(obs *Observation) error {
		obs.BaselineValid = true
		return nil
	}

	t.Run("synchronous path runs census first under syncCensusBudget then readiness under fresh inspectProbeBudget", func(t *testing.T) {
		callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
		defer cancel()

		var order []string
		var censusRemaining, baseRemaining, postRemaining time.Duration
		var baseDeadline, postDeadline time.Time
		var o Observation
		phase := inspectPhase{
			identity: func() error {
				order = append(order, "identity")
				return nil
			},
			console: func() bool {
				order = append(order, "console")
				return true
			},
			census: func(ctx context.Context, _ []string, _ string, _ uint32) (int64, int64, error) {
				order = append(order, "census")
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("census context has no deadline")
				}
				censusRemaining = time.Until(d)
				return 4096, 0, nil
			},
			baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
				order = append(order, "baseline")
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("baseline context has no deadline")
				}
				baseDeadline = d
				baseRemaining = time.Until(d)
				return "boot-1", nil, nil
			},
			mid: func(obs *Observation) error {
				order = append(order, "mid")
				return noopMid(obs)
			},
			postCensus: func(ctx context.Context) (CoexistenceState, error) {
				order = append(order, "postCensus")
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("post-census context has no deadline")
				}
				postDeadline = d
				postRemaining = time.Until(d)
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err != nil {
			t.Fatalf("synchronous inspect failed: %v", err)
		}
		wantOrder := []string{"identity", "census", "identity", "console", "baseline", "mid", "postCensus"}
		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("order = %v, want %v", order, wantOrder)
		}
		if censusRemaining <= inspectProbeBudget || censusRemaining > syncCensusBudget || censusRemaining < syncCensusBudget-time.Second {
			t.Fatalf("synchronous census remaining = %v, want > %v and ~%v", censusRemaining, inspectProbeBudget, syncCensusBudget)
		}
		if baseRemaining <= inspectProbeBudget-time.Second || baseRemaining > inspectProbeBudget {
			t.Fatalf("baseline remaining = %v, want (~%v)", baseRemaining, inspectProbeBudget)
		}
		if postRemaining <= inspectProbeBudget-time.Second || postRemaining > inspectProbeBudget {
			t.Fatalf("post-census remaining = %v, want (~%v)", postRemaining, inspectProbeBudget)
		}
		if !baseDeadline.Equal(postDeadline) {
			t.Fatalf("baseline deadline %v != post-census deadline %v", baseDeadline, postDeadline)
		}
		if !o.IdentityValid || !o.ConsoleAdmissible || !o.BaselineValid || o.AccountedBytes != 4096 {
			t.Fatalf("unexpected observation: %+v", o)
		}
	})

	t.Run("synchronous census stays bounded by shorter caller ctx", func(t *testing.T) {
		callerBudget := 30 * time.Second
		callerCtx, cancel := context.WithTimeout(context.Background(), callerBudget)
		defer cancel()

		var censusRemaining time.Duration
		var o Observation
		phase := inspectPhase{
			identity: noopIdentity,
			console:  noopConsole,
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:      noopMid,
			census: func(ctx context.Context, _ []string, _ string, _ uint32) (int64, int64, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("census context has no deadline")
				}
				censusRemaining = time.Until(d)
				return 1024, 0, nil
			},
			postCensus: func(context.Context) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err != nil {
			t.Fatalf("synchronous inspect failed: %v", err)
		}
		if censusRemaining <= 0 || censusRemaining > callerBudget {
			t.Fatalf("synchronous census remaining = %v, want <= caller budget %v", censusRemaining, callerBudget)
		}
	})

	t.Run("synchronous census outlasting probe budget gets fresh readiness budget afterward", func(t *testing.T) {
		base := censusFixtureDir(t)
		root := "/Users/macservejob"
		if err := os.MkdirAll(filepath.Join(base, root), 0700); err != nil {
			t.Fatal(err)
		}
		censusFixtureFile(t, filepath.Join(base, root, "sim.dat"), 8192)

		probeBudget := 20 * time.Millisecond
		callerCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		var censusElapsed time.Duration
		var censusEnd, readinessDeadline time.Time
		var baseLive, postLive bool
		var o Observation
		phase := inspectPhase{
			probeBudget:  probeBudget,
			censusBudget: 5 * time.Second,
			identity:     noopIdentity,
			console:      noopConsole,
			census: func(ctx context.Context, roots []string, _ string, _ uint32) (int64, int64, error) {
				started := time.Now()
				blocked := false
				slowStatat := func(fd int, name string, st *unix.Stat_t, flags int) error {
					if name == "sim.dat" && !blocked {
						blocked = true
						timer := time.NewTimer(2 * probeBudget)
						defer timer.Stop()
						select {
						case <-ctx.Done():
							return ctx.Err()
						case <-timer.C:
						}
					}
					return unix.Fstatat(fd, name, st, flags)
				}
				n, prod, err := census{base: base, statat: slowStatat}.account(ctx, roots)
				censusEnd = time.Now()
				censusElapsed = censusEnd.Sub(started)
				return n, prod, err
			},
			baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
				baseLive = ctx.Err() == nil
				readinessDeadline, _ = ctx.Deadline()
				return "boot-1", nil, nil
			},
			mid: noopMid,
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
		if !baseLive || !postLive {
			t.Fatalf("readiness context expired after slow census: baseLive=%v postLive=%v", baseLive, postLive)
		}
		if !readinessDeadline.After(censusEnd) {
			t.Fatalf("readiness deadline %v not after censusEnd %v", readinessDeadline, censusEnd)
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

		readinessCalled := false
		var o Observation
		phase := inspectPhase{
			probeBudget:  10 * time.Millisecond,
			censusBudget: 20 * time.Millisecond,
			identity:     noopIdentity,
			console: func() bool {
				readinessCalled = true
				return true
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) {
				readinessCalled = true
				return "boot-1", nil, nil
			},
			mid: func(obs *Observation) error {
				readinessCalled = true
				return noopMid(obs)
			},
			census: func(ctx context.Context, roots []string, _ string, _ uint32) (int64, int64, error) {
				slowStatat := func(fd int, name string, st *unix.Stat_t, flags int) error {
					if name == "b" {
						<-ctx.Done()
					}
					return unix.Fstatat(fd, name, st, flags)
				}
				return census{base: base, statat: slowStatat}.account(ctx, roots)
			},
			postCensus: func(context.Context) (CoexistenceState, error) {
				readinessCalled = true
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(callerCtx, nil, &o, []string{root}, root, 6202, "", "", nil, nil)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
		if readinessCalled {
			t.Fatal("readiness pass ran after census timed out")
		}
		msg := err.Error()
		for _, want := range []string{"mutable census " + root, "context deadline exceeded after ", "entries walked)"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("deadline error %q missing %q", msg, want)
			}
		}
	})

	t.Run("daemon path uses Run probe deadline and preserves main ordering", func(t *testing.T) {
		bgCtx, bgCancel := context.WithCancel(context.Background())
		defer bgCancel()
		bg := newBackground(bgCtx)
		var order []string
		bg.baseline.run = func(context.Context, guiBaselineKey) (string, []worker.ProcessIdentity, error) {
			order = append(order, "tracker-baseline")
			return "boot-1", nil, nil
		}
		bg.census.run = func(context.Context, []string, string, uint32) (int64, int64, error) {
			order = append(order, "tracker-census")
			return 2048, 0, nil
		}

		// Run() owns the single inspectProbeBudget deadline for daemon probes.
		probeCtx, cancel := context.WithTimeout(context.Background(), inspectProbeBudget)
		defer cancel()
		wantDeadline, _ := probeCtx.Deadline()

		var postDeadline time.Time
		var o Observation
		phase := inspectPhase{
			identity: func() error {
				order = append(order, "identity")
				return nil
			},
			console: func() bool {
				order = append(order, "console")
				return true
			},
			mid: func(obs *Observation) error {
				order = append(order, "mid")
				return noopMid(obs)
			},
			postCensus: func(ctx context.Context) (CoexistenceState, error) {
				order = append(order, "postCensus")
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
		wantOrder := []string{"identity", "console", "tracker-baseline", "mid", "tracker-census", "postCensus"}
		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("daemon order = %v, want %v", order, wantOrder)
		}
		if !postDeadline.Equal(wantDeadline) {
			t.Fatalf("daemon post-census deadline = %v, want caller deadline %v", postDeadline, wantDeadline)
		}
		if !o.IdentityValid || !o.ConsoleAdmissible || o.AccountedBytes != 2048 {
			t.Fatalf("unexpected daemon observation: %+v", o)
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
			console:  noopConsole,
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
		if o.IdentityValid {
			t.Fatal("IdentityValid set despite failed identity check")
		}
	})

	t.Run("missing required callbacks fail closed without setting IdentityValid", func(t *testing.T) {
		var o Observation
		phase := inspectPhase{
			console:    noopConsole,
			baseline:   func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:        noopMid,
			census:     func(context.Context, []string, string, uint32) (int64, int64, error) { return 0, 0, nil },
			postCensus: func(context.Context) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		if _, err := phase.run(context.Background(), nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err == nil {
			t.Fatal("expected error when identity callback is nil")
		}
		if o.IdentityValid {
			t.Fatal("IdentityValid must not be set when identity callback did not run")
		}
	})
}

func TestInspectSynchronousPostCensusReadiness(t *testing.T) {
	verifiedAt := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	const ownerUID uint32 = 501

	type liveState struct {
		exited       []worker.ProcessIdentity
		baselineErr  error
		identityErr  error
		consoleOwner uint32
		persistence  worker.PersistenceAttestationMetadata
	}

	baseState := func() liveState {
		return liveState{
			consoleOwner: ownerUID,
			persistence:  worker.PersistenceAttestationMetadata{Valid: true, LastVerified: verifiedAt},
		}
	}

	runWithMutation := func(t *testing.T, mutate func(*liveState)) (Observation, error) {
		t.Helper()
		state := baseState()
		var o Observation
		phase := inspectPhase{
			identity: func() error {
				return state.identityErr
			},
			console: func() bool {
				return hostguard.ConsoleAdmissible(state.consoleOwner, ownerUID) == nil
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) {
				if state.baselineErr != nil {
					return "", nil, state.baselineErr
				}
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
			postCensus: func(context.Context) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		_, err := phase.run(context.Background(), nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil)
		return o, err
	}

	t.Run("unchanged facts succeed", func(t *testing.T) {
		o, err := runWithMutation(t, nil)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !o.IdentityValid || !o.ConsoleAdmissible || !o.BaselineValid || !o.Persistence.Valid || o.AccountedBytes != 1024 {
			t.Fatalf("unexpected observation: %+v", o)
		}
	})

	t.Run("console switch between owner and login window during census succeeds", func(t *testing.T) {
		o, err := runWithMutation(t, func(s *liveState) {
			s.consoleOwner = 0 // login window is admissible per hostguard.ConsoleAdmissible
		})
		if err != nil {
			t.Fatalf("expected 501->0 console switch to succeed, got: %v", err)
		}
		if !o.ConsoleAdmissible {
			t.Fatalf("ConsoleAdmissible = false, want true for login window (UID 0)")
		}
	})

	t.Run("console flip to inadmissible during census reports ConsoleAdmissible=false", func(t *testing.T) {
		o, err := runWithMutation(t, func(s *liveState) {
			s.consoleOwner = 6202 // foreground job account is inadmissible
		})
		if err != nil {
			t.Fatalf("unexpected error (console admissibility is recorded, not refused): %v", err)
		}
		if o.ConsoleAdmissible {
			t.Fatal("ConsoleAdmissible = true, want false after post-census flip to job account")
		}
	})

	t.Run("extra self-exited baseline PID during census is accepted with fresh exited list", func(t *testing.T) {
		wantExited := []worker.ProcessIdentity{{PID: 42, Start: "100"}}
		o, err := runWithMutation(t, func(s *liveState) {
			s.exited = wantExited
		})
		if err != nil {
			t.Fatalf("expected extra exited baseline PID to be accepted, got: %v", err)
		}
		if !o.BaselineValid || !reflect.DeepEqual(o.BaselineExited, wantExited) {
			t.Fatalf("BaselineValid=%v BaselineExited=%+v, want true and %+v", o.BaselineValid, o.BaselineExited, wantExited)
		}
	})

	t.Run("periodic persistence refresh advancing LastVerified during census is accepted", func(t *testing.T) {
		refreshedAt := verifiedAt.Add(2 * time.Minute)
		o, err := runWithMutation(t, func(s *liveState) {
			s.persistence.LastVerified = refreshedAt
		})
		if err != nil {
			t.Fatalf("expected LastVerified refresh to be accepted, got: %v", err)
		}
		if !o.Persistence.Valid || !o.Persistence.LastVerified.Equal(refreshedAt) {
			t.Fatalf("Persistence = %+v, want Valid=true LastVerified=%v", o.Persistence, refreshedAt)
		}
	})

	t.Run("GUI baseline becoming invalid during census fails with BaselineValid=false", func(t *testing.T) {
		baseErr := errors.New("job launchd domain environment drift")
		o, err := runWithMutation(t, func(s *liveState) {
			s.baselineErr = baseErr
		})
		if !errors.Is(err, baseErr) {
			t.Fatalf("err = %v, want %v", err, baseErr)
		}
		if o.BaselineValid {
			t.Fatal("BaselineValid = true, want false when post-census baseline fails")
		}
	})

	t.Run("persistence revocation during census reports revoked post-census state", func(t *testing.T) {
		revokedAt := verifiedAt.Add(time.Minute)
		o, err := runWithMutation(t, func(s *liveState) {
			s.persistence = worker.PersistenceAttestationMetadata{
				Valid:        false,
				NeedsReview:  true,
				LastVerified: verifiedAt,
				RevokedAt:    revokedAt,
				Reason:       "unexpected persistence item",
			}
		})
		if err != nil {
			t.Fatalf("unexpected error (persistence status is recorded in Observation): %v", err)
		}
		if o.Persistence.Valid || !o.Persistence.NeedsReview || !o.Persistence.RevokedAt.Equal(revokedAt) {
			t.Fatalf("Persistence = %+v, want post-census revoked state", o.Persistence)
		}
	})

	t.Run("persistence NeedsReview flip during census reports post-census state", func(t *testing.T) {
		o, err := runWithMutation(t, func(s *liveState) {
			s.persistence.NeedsReview = true
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !o.Persistence.NeedsReview {
			t.Fatalf("Persistence.NeedsReview = false, want true")
		}
	})

	t.Run("broker identity failure developing during census fails closed", func(t *testing.T) {
		idErr := errors.New("broker identity mismatch")
		o, err := runWithMutation(t, func(s *liveState) {
			s.identityErr = idErr
		})
		if !errors.Is(err, idErr) {
			t.Fatalf("err = %v, want %v", err, idErr)
		}
		if o.IdentityValid {
			t.Fatal("IdentityValid = true, want false when post-census identity fails")
		}
	})

	t.Run("caller ctx canceled during readiness mid returns error without calling postCensus", func(t *testing.T) {
		callerCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var o Observation
		postCalled := false
		phase := inspectPhase{
			identity: func() error { return nil },
			console:  func() bool { return true },
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid: func(obs *Observation) error {
				obs.BaselineValid = true
				// Simulate cancellation arriving while native samplers run without ctx.
				cancel()
				return nil
			},
			census: func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
			postCensus: func(context.Context) (CoexistenceState, error) {
				postCalled = true
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if postCalled {
			t.Fatal("postCensus called after caller ctx was canceled during readiness mid")
		}
	})

	t.Run("caller ctx canceled during postCensus returns error even when postCensus returns nil", func(t *testing.T) {
		callerCtx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var o Observation
		phase := inspectPhase{
			identity: func() error { return nil },
			console:  func() bool { return true },
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid: func(obs *Observation) error {
				obs.BaselineValid = true
				return nil
			},
			census: func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
			postCensus: func(context.Context) (CoexistenceState, error) {
				// Coexistence can return nil on a canceled ctx when PF is optional.
				cancel()
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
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
