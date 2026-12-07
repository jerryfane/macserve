package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/pfctl"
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
	noopProtected := func() (protectedInputs, error) {
		return protectedInputs{baseline: []byte("baseline-bytes"), persistence: []byte("persistence-bytes")}, nil
	}
	noopMid := func(_ context.Context, obs *Observation) error {
		obs.BaselineValid = true
		return nil
	}

	t.Run("synchronous path runs census first under syncCensusBudget then readiness with per-stage budgets", func(t *testing.T) {
		callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
		defer cancel()
		callerDeadline, _ := callerCtx.Deadline()

		wantInputs := protectedInputs{baseline: []byte("post-census-baseline"), persistence: []byte("post-census-persistence")}
		var order []string
		var censusRemaining, baseRemaining time.Duration
		var midDeadline, postDeadline time.Time
		var gotInputs protectedInputs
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
			readProtected: func() (protectedInputs, error) {
				order = append(order, "readProtected")
				return wantInputs, nil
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
				baseRemaining = time.Until(d)
				return "boot-1", nil, nil
			},
			mid: func(ctx context.Context, obs *Observation) error {
				order = append(order, "mid")
				var ok bool
				midDeadline, ok = ctx.Deadline()
				if !ok {
					t.Fatal("mid context has no deadline")
				}
				return noopMid(ctx, obs)
			},
			postCensus: func(ctx context.Context, inputs protectedInputs) (CoexistenceState, error) {
				order = append(order, "postCensus")
				gotInputs = inputs
				var ok bool
				postDeadline, ok = ctx.Deadline()
				if !ok {
					t.Fatal("post-census context has no deadline")
				}
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", ""); err != nil {
			t.Fatalf("synchronous inspect failed: %v", err)
		}
		wantOrder := []string{"identity", "census", "identity", "console", "readProtected", "baseline", "mid", "postCensus"}
		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("order = %v, want %v", order, wantOrder)
		}
		if censusRemaining <= inspectProbeBudget || censusRemaining > syncCensusBudget || censusRemaining < syncCensusBudget-time.Second {
			t.Fatalf("synchronous census remaining = %v, want > %v and ~%v", censusRemaining, inspectProbeBudget, syncCensusBudget)
		}
		if baseRemaining <= inspectProbeBudget-time.Second || baseRemaining > inspectProbeBudget {
			t.Fatalf("baseline remaining = %v, want (~%v)", baseRemaining, inspectProbeBudget)
		}
		if !midDeadline.Equal(callerDeadline) {
			t.Fatalf("mid deadline %v != caller deadline %v", midDeadline, callerDeadline)
		}
		if !postDeadline.Equal(callerDeadline) {
			t.Fatalf("post-census deadline %v != caller deadline %v", postDeadline, callerDeadline)
		}
		if !reflect.DeepEqual(gotInputs, wantInputs) {
			t.Fatalf("postCensus inputs = %+v, want %+v", gotInputs, wantInputs)
		}
		if o.BaselineSHA256 != digest(wantInputs.baseline) {
			t.Fatalf("BaselineSHA256 = %q, want %q", o.BaselineSHA256, digest(wantInputs.baseline))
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
			identity:      noopIdentity,
			console:       noopConsole,
			readProtected: noopProtected,
			baseline:      func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:           noopMid,
			census: func(ctx context.Context, _ []string, _ string, _ uint32) (int64, int64, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("census context has no deadline")
				}
				censusRemaining = time.Until(d)
				return 1024, 0, nil
			},
			postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", ""); err != nil {
			t.Fatalf("synchronous inspect failed: %v", err)
		}
		if censusRemaining <= 0 || censusRemaining > callerBudget {
			t.Fatalf("synchronous census remaining = %v, want <= caller budget %v", censusRemaining, callerBudget)
		}
	})

	t.Run("synchronous census outlasting probe budget gets fresh readiness budgets afterward", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
			defer cancel()
			callerDeadline, _ := callerCtx.Deadline()

			var censusEnd, baseDeadline, postDeadline time.Time
			var baseLive, postLive bool
			var o Observation
			phase := inspectPhase{
				identity:      noopIdentity,
				console:       noopConsole,
				readProtected: noopProtected,
				census: func(ctx context.Context, _ []string, _ string, _ uint32) (int64, int64, error) {
					timer := time.NewTimer(inspectProbeBudget + 4*time.Second)
					defer timer.Stop()
					select {
					case <-ctx.Done():
						return 0, 0, ctx.Err()
					case <-timer.C:
					}
					censusEnd = time.Now()
					return 8192, 0, nil
				},
				baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
					baseLive = ctx.Err() == nil
					baseDeadline, _ = ctx.Deadline()
					return "boot-1", nil, nil
				},
				mid: noopMid,
				postCensus: func(ctx context.Context, _ protectedInputs) (CoexistenceState, error) {
					postLive = ctx.Err() == nil
					postDeadline, _ = ctx.Deadline()
					return CoexistenceState{}, nil
				},
			}
			if _, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", ""); err != nil {
				t.Fatalf("synchronous census outlasting probe budget failed: %v", err)
			}
			if !baseLive || !postLive {
				t.Fatalf("readiness context expired after slow census: baseLive=%v postLive=%v", baseLive, postLive)
			}
			if got := baseDeadline.Sub(censusEnd); got != inspectProbeBudget {
				t.Fatalf("baseline deadline after censusEnd = %v, want %v", got, inspectProbeBudget)
			}
			if !postDeadline.Equal(callerDeadline) {
				t.Fatalf("post-census deadline = %v, want caller deadline %v", postDeadline, callerDeadline)
			}
			if o.AccountedBytes != 8192 {
				t.Fatalf("AccountedBytes = %d, want 8192", o.AccountedBytes)
			}
		})
	})

	t.Run("synchronous real-directory census walks fixture with generous readiness slack", func(t *testing.T) {
		base := censusFixtureDir(t)
		root := "/Users/macservejob"
		if err := os.MkdirAll(filepath.Join(base, root), 0700); err != nil {
			t.Fatal(err)
		}
		censusFixtureFile(t, filepath.Join(base, root, "sim.dat"), 8192)

		callerCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		var baseLive, postLive bool
		var o Observation
		phase := inspectPhase{
			identity:      noopIdentity,
			console:       noopConsole,
			readProtected: noopProtected,
			census: func(ctx context.Context, roots []string, _ string, _ uint32) (int64, int64, error) {
				return census{base: base, statat: unix.Fstatat}.account(ctx, roots)
			},
			baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
				baseLive = ctx.Err() == nil
				return "boot-1", nil, nil
			},
			mid: noopMid,
			postCensus: func(ctx context.Context, _ protectedInputs) (CoexistenceState, error) {
				postLive = ctx.Err() == nil
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{root}, root, 6202, "", ""); err != nil {
			t.Fatalf("real-directory synchronous inspect failed: %v", err)
		}
		if !baseLive || !postLive {
			t.Fatalf("readiness context expired: baseLive=%v postLive=%v", baseLive, postLive)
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
			readProtected: func() (protectedInputs, error) {
				readinessCalled = true
				return noopProtected()
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) {
				readinessCalled = true
				return "boot-1", nil, nil
			},
			mid: func(ctx context.Context, obs *Observation) error {
				readinessCalled = true
				return noopMid(ctx, obs)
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
			postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) {
				readinessCalled = true
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(callerCtx, nil, &o, []string{root}, root, 6202, "", "")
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
		wantInputs := protectedInputs{baseline: []byte("daemon-baseline"), persistence: []byte("daemon-persistence")}
		var order []string
		var trackerKey guiBaselineKey
		bg.baseline.run = func(_ context.Context, key guiBaselineKey) (string, []worker.ProcessIdentity, error) {
			order = append(order, "tracker-baseline")
			trackerKey = key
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
		var gotInputs protectedInputs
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
			readProtected: func() (protectedInputs, error) {
				order = append(order, "readProtected")
				return wantInputs, nil
			},
			mid: func(ctx context.Context, obs *Observation) error {
				order = append(order, "mid")
				return noopMid(ctx, obs)
			},
			postCensus: func(ctx context.Context, inputs protectedInputs) (CoexistenceState, error) {
				order = append(order, "postCensus")
				gotInputs = inputs
				var ok bool
				postDeadline, ok = ctx.Deadline()
				if !ok {
					t.Fatal("daemon post-census context has no deadline")
				}
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(probeCtx, bg, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", ""); err != nil {
			t.Fatalf("daemon inspect failed: %v", err)
		}
		wantOrder := []string{"identity", "console", "readProtected", "tracker-baseline", "mid", "tracker-census", "postCensus"}
		if !reflect.DeepEqual(order, wantOrder) {
			t.Fatalf("daemon order = %v, want %v", order, wantOrder)
		}
		if !postDeadline.Equal(wantDeadline) {
			t.Fatalf("daemon post-census deadline = %v, want caller deadline %v", postDeadline, wantDeadline)
		}
		if !reflect.DeepEqual(gotInputs, wantInputs) {
			t.Fatalf("daemon postCensus inputs = %+v, want %+v", gotInputs, wantInputs)
		}
		if trackerKey.baselineSHA256 != digest(wantInputs.baseline) || trackerKey.persistenceSHA256 != digest(wantInputs.persistence) {
			t.Fatalf("daemon tracker key = %+v, want baseline=%q persistence=%q", trackerKey, digest(wantInputs.baseline), digest(wantInputs.persistence))
		}
		if !o.IdentityValid || !o.ConsoleAdmissible || o.BaselineSHA256 != digest(wantInputs.baseline) || o.AccountedBytes != 2048 {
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
			identity:      func() error { return identityErr },
			console:       noopConsole,
			readProtected: noopProtected,
			mid:           noopMid,
			postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) {
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(probeCtx, bg, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "")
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
			console:       noopConsole,
			readProtected: noopProtected,
			baseline:      func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid:           noopMid,
			census:        func(context.Context, []string, string, uint32) (int64, int64, error) { return 0, 0, nil },
			postCensus:    func(context.Context, protectedInputs) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		if _, err := phase.run(context.Background(), nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", ""); err == nil {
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
			readProtected: func() (protectedInputs, error) {
				return protectedInputs{baseline: []byte("b"), persistence: []byte("p")}, nil
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) {
				if state.baselineErr != nil {
					return "", nil, state.baselineErr
				}
				exited := append([]worker.ProcessIdentity(nil), state.exited...)
				return "boot-1", exited, nil
			},
			mid: func(_ context.Context, obs *Observation) error {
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
			postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
		_, err := phase.run(context.Background(), nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "")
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
			readProtected: func() (protectedInputs, error) {
				return protectedInputs{baseline: []byte("b"), persistence: []byte("p")}, nil
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid: func(_ context.Context, obs *Observation) error {
				obs.BaselineValid = true
				// Simulate cancellation arriving while native samplers run without ctx.
				cancel()
				return nil
			},
			census: func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
			postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) {
				postCalled = true
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "")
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
			readProtected: func() (protectedInputs, error) {
				return protectedInputs{baseline: []byte("b"), persistence: []byte("p")}, nil
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid: func(_ context.Context, obs *Observation) error {
				obs.BaselineValid = true
				return nil
			},
			census: func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
			postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) {
				// Coexistence can return nil on a canceled ctx when PF is optional.
				cancel()
				return CoexistenceState{}, nil
			},
		}
		_, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "")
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

func TestInspectSynchronousReadinessPerStageBudgets(t *testing.T) {
	sleepCtx := func(ctx context.Context, d time.Duration) error {
		timer := time.NewTimer(d)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		}
	}

	noopProtected := func() (protectedInputs, error) {
		return protectedInputs{baseline: []byte("b"), persistence: []byte("p")}, nil
	}

	t.Run("3s baseline + 3.5s status + 1s service + slow PF succeeds with PF unavailable", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, f := coexistenceInputs()
			callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
			defer cancel()

			var o Observation
			phase := inspectPhase{
				identity:      func() error { return nil },
				console:       func() bool { return true },
				readProtected: noopProtected,
				census:        func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
				baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
					if err := sleepCtx(ctx, 3*time.Second); err != nil {
						return "", nil, err
					}
					return "boot-1", nil, nil
				},
				mid: func(ctx context.Context, obs *Observation) error {
					obs.BaselineValid = true
					statusCtx, statusCancel := context.WithTimeout(ctx, 5*time.Second)
					defer statusCancel()
					return sleepCtx(statusCtx, 3500*time.Millisecond)
				},
				postCensus: func(ctx context.Context, _ protectedInputs) (CoexistenceState, error) {
					launchctl := func(cmdCtx context.Context, args ...string) (pfctl.Output, error) {
						if err := sleepCtx(cmdCtx, time.Second); err != nil {
							return pfctl.Output{}, err
						}
						return f.command(cmdCtx, args...)
					}
					pf := func(cmdCtx context.Context, args ...string) (pfctl.Output, error) {
						<-cmdCtx.Done()
						return pfctl.Output{}, cmdCtx.Err()
					}
					return observeCoexistenceWithCommands(ctx, c, pf, launchctl)
				},
			}
			state, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "")
			if err != nil {
				t.Fatalf("expected per-stage budgets to succeed, got: %v", err)
			}
			if len(state.Services) != 1 || state.Services[0].PID != 123 || state.MainRulesStatus != "unavailable" {
				t.Fatalf("unexpected coexistence state: %+v", state)
			}
		})
	})

	t.Run("3s baseline + 4s status + 1.5s healthy service read succeeds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, f := coexistenceInputs()
			callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
			defer cancel()

			var o Observation
			phase := inspectPhase{
				identity:      func() error { return nil },
				console:       func() bool { return true },
				readProtected: noopProtected,
				census:        func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
				baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
					if err := sleepCtx(ctx, 3*time.Second); err != nil {
						return "", nil, err
					}
					return "boot-1", nil, nil
				},
				mid: func(ctx context.Context, obs *Observation) error {
					obs.BaselineValid = true
					statusCtx, statusCancel := context.WithTimeout(ctx, 5*time.Second)
					defer statusCancel()
					return sleepCtx(statusCtx, 4*time.Second)
				},
				postCensus: func(ctx context.Context, _ protectedInputs) (CoexistenceState, error) {
					launchctl := func(cmdCtx context.Context, args ...string) (pfctl.Output, error) {
						if err := sleepCtx(cmdCtx, 1500*time.Millisecond); err != nil {
							return pfctl.Output{}, err
						}
						return f.command(cmdCtx, args...)
					}
					return observeCoexistenceWithCommands(ctx, c, f.command, launchctl)
				},
			}
			state, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "")
			if err != nil {
				t.Fatalf("expected per-stage budgets to succeed, got: %v", err)
			}
			if len(state.Services) != 1 || state.Services[0].PID != 123 || state.MainRulesStatus != "available" {
				t.Fatalf("unexpected coexistence state: %+v", state)
			}
		})
	})

	t.Run("3s baseline + 3.5s status + 1s service + 900ms PF within 2s succeeds", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			c, f := coexistenceInputs()
			callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
			defer cancel()

			var o Observation
			phase := inspectPhase{
				identity:      func() error { return nil },
				console:       func() bool { return true },
				readProtected: noopProtected,
				census:        func(context.Context, []string, string, uint32) (int64, int64, error) { return 1024, 0, nil },
				baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
					if err := sleepCtx(ctx, 3*time.Second); err != nil {
						return "", nil, err
					}
					return "boot-1", nil, nil
				},
				mid: func(ctx context.Context, obs *Observation) error {
					obs.BaselineValid = true
					statusCtx, statusCancel := context.WithTimeout(ctx, 5*time.Second)
					defer statusCancel()
					return sleepCtx(statusCtx, 3500*time.Millisecond)
				},
				postCensus: func(ctx context.Context, _ protectedInputs) (CoexistenceState, error) {
					launchctl := func(cmdCtx context.Context, args ...string) (pfctl.Output, error) {
						if err := sleepCtx(cmdCtx, time.Second); err != nil {
							return pfctl.Output{}, err
						}
						return f.command(cmdCtx, args...)
					}
					pfCalls := 0
					pf := func(cmdCtx context.Context, args ...string) (pfctl.Output, error) {
						pfCalls++
						if pfCalls == 1 {
							if err := sleepCtx(cmdCtx, 900*time.Millisecond); err != nil {
								return pfctl.Output{}, err
							}
						}
						return f.command(cmdCtx, args...)
					}
					return observeCoexistenceWithCommands(ctx, c, pf, launchctl)
				},
			}
			state, err := phase.run(callerCtx, nil, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "")
			if err != nil {
				t.Fatalf("expected per-stage budgets to succeed, got: %v", err)
			}
			if len(state.Services) != 1 || state.Services[0].PID != 123 || state.MainRulesStatus != "available" {
				t.Fatalf("unexpected coexistence state: %+v", state)
			}
		})
	})
}
