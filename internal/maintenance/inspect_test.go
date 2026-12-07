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
	t.Run("synchronous path gives census syncCensusBudget under caller ctx", func(t *testing.T) {
		callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
		defer cancel()

		var baseRemaining, censusRemaining time.Duration
		var postLive bool
		var o Observation
		phase := inspectPhase{
			baseline: func(ctx context.Context) (string, []worker.ProcessIdentity, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("baseline context has no deadline")
				}
				baseRemaining = time.Until(d)
				return "boot-1", nil, nil
			},
			census: func(ctx context.Context, _ []string, _ string, _ uint32) (int64, int64, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("census context has no deadline")
				}
				censusRemaining = time.Until(d)
				return 4096, 0, nil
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
		var o Observation
		phase := inspectPhase{
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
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

	t.Run("synchronous census outlasting probe budget succeeds and leaves post-census ctx live", func(t *testing.T) {
		root := censusFixtureDir(t)
		censusFixtureFile(t, filepath.Join(root, "sim.dat"), 8192)

		delayed := false
		slowStatat := func(fd int, name string, st *unix.Stat_t, flags int) error {
			if name == "sim.dat" && !delayed {
				delayed = true
				time.Sleep(40 * time.Millisecond)
			}
			return unix.Fstatat(fd, name, st, flags)
		}

		callerCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		var postLive bool
		var o Observation
		phase := inspectPhase{
			probeBudget:  15 * time.Millisecond,
			censusBudget: 250 * time.Millisecond,
			baseline:     func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			census: func(ctx context.Context, roots []string, _ string, _ uint32) (int64, int64, error) {
				return census{base: "/", statat: slowStatat}.account(ctx, roots)
			},
			postCensus: func(ctx context.Context) (CoexistenceState, error) {
				postLive = ctx.Err() == nil
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(callerCtx, nil, &o, []string{root}, root, 6202, "", "", nil, nil); err != nil {
			t.Fatalf("synchronous census outlasting probe budget failed: %v", err)
		}
		if !postLive {
			t.Fatal("post-census context expired after synchronous census")
		}
		if o.AccountedBytes <= 0 {
			t.Fatalf("AccountedBytes = %d, want > 0", o.AccountedBytes)
		}
	})

	t.Run("synchronous census exceeding its own budget fails with diagnosable deadline error", func(t *testing.T) {
		root := censusFixtureDir(t)
		for _, name := range []string{"a", "b", "c"} {
			censusFixtureFile(t, filepath.Join(root, name), 4096)
		}

		callerCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		var o Observation
		phase := inspectPhase{
			probeBudget:  10 * time.Millisecond,
			censusBudget: 20 * time.Millisecond,
			baseline:     func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			census: func(ctx context.Context, roots []string, _ string, _ uint32) (int64, int64, error) {
				slowStatat := func(fd int, name string, st *unix.Stat_t, flags int) error {
					if name == "b" {
						<-ctx.Done()
					}
					return unix.Fstatat(fd, name, st, flags)
				}
				return census{base: "/", statat: slowStatat}.account(ctx, roots)
			},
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

	t.Run("daemon path keeps 8s probe budget", func(t *testing.T) {
		bgCtx, bgCancel := context.WithCancel(context.Background())
		defer bgCancel()
		bg := newBackground(bgCtx)
		bg.baseline.run = func(context.Context, guiBaselineKey) (string, []worker.ProcessIdentity, error) {
			return "boot-1", nil, nil
		}
		bg.census.run = func(context.Context, []string, string, uint32) (int64, int64, error) {
			return 2048, 0, nil
		}

		callerCtx, cancel := context.WithTimeout(context.Background(), worker.PersistenceOperationTimeout)
		defer cancel()

		var postRemaining time.Duration
		var o Observation
		phase := inspectPhase{
			postCensus: func(ctx context.Context) (CoexistenceState, error) {
				d, ok := ctx.Deadline()
				if !ok {
					t.Fatal("daemon post-census context has no deadline")
				}
				postRemaining = time.Until(d)
				return CoexistenceState{}, nil
			},
		}
		if _, err := phase.run(callerCtx, bg, &o, []string{"/Users/macservejob"}, "/Users/macservejob", 6202, "", "", nil, nil); err != nil {
			t.Fatalf("daemon inspect failed: %v", err)
		}
		if postRemaining <= inspectProbeBudget-time.Second || postRemaining > inspectProbeBudget {
			t.Fatalf("daemon probe remaining = %v, want (~%v)", postRemaining, inspectProbeBudget)
		}
		if o.AccountedBytes != 2048 {
			t.Fatalf("AccountedBytes = %d, want 2048", o.AccountedBytes)
		}
	})
}

func TestMutableAccountingDeadlineErrorIncludesDurationAndEntries(t *testing.T) {
	root := censusFixtureDir(t)
	if err := os.Mkdir(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sub/one", "sub/two"} {
		censusFixtureFile(t, filepath.Join(root, name), 4096)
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
	n, _, err := census{base: "/", statat: statat, now: clock.Now}.account(dctx, []string{root})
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
