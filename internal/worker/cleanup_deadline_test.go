package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

func createFakeResultBundle(args []string) error {
	for _, arg := range args {
		if strings.HasSuffix(arg, "results.xcresult") {
			if err := os.MkdirAll(arg, 0700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(arg, "Info.plist"), []byte("fixture result bundle"), 0600); err != nil {
				return err
			}
		}
	}
	return nil
}

type admissionObservingBarrier struct {
	*barrierFake
	admitCtxErr atomic.Pointer[error]
}

func (f *admissionObservingBarrier) Admission(ctx context.Context) error {
	err := ctx.Err()
	f.admitCtxErr.Store(&err)
	return f.barrierFake.Admission(ctx)
}

// TestFinalBarrierDeadlineRetrySucceeds exercises the 2026-12-02 incident path
// (#233): an exit-0 job whose final accountQuiesce barrier exhausts its context
// deadline once, then succeeds on the single fresh-30s retry. Post-barrier
// inspection and workspace cleanup must also receive a non-expired context.
func TestFinalBarrierDeadlineRetrySucceeds(t *testing.T) {
	var retryRemaining atomic.Int64
	runner := &admissionObservingBarrier{
		barrierFake: newBarrierFake(func(ctx context.Context, call int32) error {
			if call == finalBarrier {
				<-ctx.Done()
				return errors.Join(ErrCleanup, ctx.Err())
			}
			if call == finalBarrier+1 {
				if deadline, ok := ctx.Deadline(); ok {
					retryRemaining.Store(int64(time.Until(deadline)))
				}
				if ctx.Err() != nil {
					return errors.Join(ErrCleanup, ctx.Err())
				}
			}
			return nil
		}),
	}
	engine := laneEngine(t, runner, 2)
	engine.finalVerificationOverride = 25 * time.Millisecond
	// Keep production 30s retry budget to verify the retry gets ~30s.
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-retry-ok", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err != nil {
		t.Fatalf("Execute failed after retryable final barrier deadline: %v (result=%+v)", err, result)
	}
	if result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != IdleClean {
		t.Fatalf("got state=%s cleanup_ok=%v idle=%s, want succeeded / cleanup_ok=true / idle=clean", result.State, result.CleanupOK, result.Concurrency.IdleVerdict)
	}
	if got := runner.calls.Load(); got != finalBarrier+1 {
		t.Fatalf("barrier calls = %d, want %d (initial + 1 retry)", got, finalBarrier+1)
	}
	if left := time.Duration(retryRemaining.Load()); left < 20*time.Second || left > finalBarrierRetryTimeout {
		t.Fatalf("retry context remaining = %v, want (20s, %v]", left, finalBarrierRetryTimeout)
	}
	if p := runner.admitCtxErr.Load(); p == nil || *p != nil {
		t.Fatalf("post-barrier admission saw ctx.Err()=%v, want nil (fresh non-expired context)", p)
	}
	if _, err := engine.workspaces.Lstat("job-retry-ok"); !os.IsNotExist(err) {
		t.Fatalf("workspace should be removed after clean retry: %v", err)
	}
	if err := engine.LaneReady(context.Background()); err != nil {
		t.Fatalf("clean retry should not drain/quarantine engine: %v", err)
	}
}

// TestFinalBarrierDeadlineTwiceDefers verifies that when both attempts of the
// final barrier exhaust their real deadlines and earlier stages were clean,
// Execute defers to the idle hold (IdleDeferred, workspace/manifest held,
// cleanup_ok=true) without changing the job verdict.
func TestFinalBarrierDeadlineTwiceDefers(t *testing.T) {
	var allow atomic.Bool
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if !allow.Load() && call >= finalBarrier {
			<-ctx.Done()
			return errors.Join(ErrCleanup, ctx.Err())
		}
		return nil
	})
	engine := laneEngine(t, runner, 2)
	engine.finalVerificationOverride = 25 * time.Millisecond
	engine.finalBarrierRetryOverride = 25 * time.Millisecond
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-retry-defer", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err != nil {
		t.Fatalf("Execute returned err=%v, want nil on deferred final barrier", err)
	}
	if result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != IdleDeferred {
		t.Fatalf("got state=%s cleanup_ok=%v idle=%s, want succeeded / cleanup_ok=true / idle=deferred", result.State, result.CleanupOK, result.Concurrency.IdleVerdict)
	}
	if got := runner.calls.Load(); got != finalBarrier+1 {
		t.Fatalf("barrier calls = %d, want %d (initial + 1 retry before defer)", got, finalBarrier+1)
	}
	if _, err := engine.workspaces.Lstat("job-retry-defer"); err != nil {
		t.Fatalf("workspace must stay held for idle Recover: %v", err)
	}
	if _, err := engine.root.Lstat("manifests/job-retry-defer.json"); err != nil {
		t.Fatalf("manifest must stay held for idle Recover: %v", err)
	}
	if err := engine.LaneReady(context.Background()); !errors.Is(err, ErrDrain) {
		t.Fatalf("LaneReady = %v, want ErrDrain while held", err)
	}
	allow.Store(true)
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("idle Recover failed: %v", err)
	}
	if _, err := engine.workspaces.Lstat("job-retry-defer"); !os.IsNotExist(err) {
		t.Fatalf("workspace should be removed by idle Recover: %v", err)
	}
}

// TestFinalBarrierCommandCleanupRefusalStaysFenced verifies r2 P1 #1: an
// earlier command cleanup refusal (ErrCleanup in runErr) plus a final barrier
// deadline must neither retry nor defer, keeping cleanup_ok=false (fenced).
func TestFinalBarrierCommandCleanupRefusalStaysFenced(t *testing.T) {
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if call >= finalBarrier {
			<-ctx.Done()
			return errors.Join(ErrCleanup, ctx.Err())
		}
		return nil
	})
	baseHook := runner.laneFake.fakeRunner.hook
	runner.laneFake.fakeRunner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if c.Executable == "/usr/bin/xcodebuild" && len(c.Args) > 0 && c.Args[0] == "test" {
			_, _, _ = baseHook(ctx, c, out, stderr)
			if err := createFakeResultBundle(c.Args); err != nil {
				return true, ProcessResult{}, err
			}
			return true, ProcessResult{ExitCode: 0, CleanupOK: false, PeakMemoryMiB: 123}, errors.Join(ErrCleanup, errors.New("protected cleanup: signal refused"))
		}
		return baseHook(ctx, c, out, stderr)
	}
	engine := laneEngine(t, runner, 2)
	engine.finalVerificationOverride = 25 * time.Millisecond
	engine.finalBarrierRetryOverride = 25 * time.Millisecond
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-cmd-refusal", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err == nil || result.CleanupOK {
		t.Fatalf("earlier command cleanup refusal must stay fenced: err=%v result=%+v", err, result)
	}
	if got := runner.calls.Load(); got != finalBarrier {
		t.Fatalf("barrier calls = %d, want %d (no retry when earlier cleanup already failed)", got, finalBarrier)
	}
}

// TestFinalBarrierExit65StaysFailed verifies r2 P1 #2 and r1 P1 #3: an ordinary
// exit-65 build/test failure plus final barrier deadlines retries once, defers
// to the idle hold with cleanup_ok=true, and keeps result.State == model.Failed
// (never model.TimedOut).
func TestFinalBarrierExit65StaysFailed(t *testing.T) {
	var allow atomic.Bool
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if !allow.Load() && call >= finalBarrier {
			<-ctx.Done()
			return errors.Join(ErrCleanup, ctx.Err())
		}
		return nil
	})
	baseHook := runner.laneFake.fakeRunner.hook
	runner.laneFake.fakeRunner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if c.Executable == "/usr/bin/xcodebuild" && len(c.Args) > 0 && c.Args[0] == "test" {
			_, _, _ = baseHook(ctx, c, out, stderr)
			if err := createFakeResultBundle(c.Args); err != nil {
				return true, ProcessResult{}, err
			}
			return true, ProcessResult{ExitCode: 65, CleanupOK: true, PeakMemoryMiB: 123}, errors.New("exit status 65")
		}
		return baseHook(ctx, c, out, stderr)
	}
	engine := laneEngine(t, runner, 2)
	engine.finalVerificationOverride = 25 * time.Millisecond
	engine.finalBarrierRetryOverride = 25 * time.Millisecond
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-exit65", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err == nil {
		t.Fatalf("exit-65 job must still return an error")
	}
	if result.State != model.Failed {
		t.Fatalf("result.State = %s, want %s (must not become timed_out)", result.State, model.Failed)
	}
	if !result.CleanupOK || result.Concurrency.IdleVerdict != IdleDeferred {
		t.Fatalf("got cleanup_ok=%v idle=%s, want true / deferred", result.CleanupOK, result.Concurrency.IdleVerdict)
	}
	if got := runner.calls.Load(); got != finalBarrier+1 {
		t.Fatalf("barrier calls = %d, want %d", got, finalBarrier+1)
	}
	allow.Store(true)
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("Recover failed: %v", err)
	}
}

// TestWriterBarrierRealDeadlineStaysFenced verifies r2 P1 #3: the initial
// stopWriters barrier is untouched base behaviour — consuming its real deadline
// stays fenced (cleanup_ok=false) without retrying or running evidence on an
// expired context.
func TestWriterBarrierRealDeadlineStaysFenced(t *testing.T) {
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if call == 1 {
			<-ctx.Done()
			return errors.Join(ErrCleanup, ctx.Err())
		}
		return nil
	})
	engine := laneEngine(t, runner, 2)
	engine.options.CleanupTimeout = 40 * time.Millisecond
	engine.finalVerificationOverride = 25 * time.Millisecond
	engine.finalBarrierRetryOverride = 25 * time.Millisecond
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-writer-deadline", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err == nil || result.CleanupOK {
		t.Fatalf("writer barrier real deadline must stay fenced: err=%v result=%+v", err, result)
	}
	if !errors.Is(err, ErrRecovery) {
		t.Fatalf("expected ErrRecovery from stopWriters failure, got: %v", err)
	}
}

// TestFinalBarrierMixedDeadlineAndExitStatusStaysFenced verifies r2 P2 #1: a
// final barrier error joining context.DeadlineExceeded with a nonzero
// *exec.ExitError is rejected by the strict predicate (no retry, no deferral,
// cleanup_ok=false).
func TestFinalBarrierMixedDeadlineAndExitStatusStaysFenced(t *testing.T) {
	exitErr := exec.Command("/bin/sh", "-c", "exit 1").Run()
	if exitErr == nil {
		t.Fatal("expected nonzero exit error from /bin/sh -c 'exit 1'")
	}
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if call >= finalBarrier {
			<-ctx.Done()
			return errors.Join(ErrCleanup, ctx.Err(), exitErr)
		}
		return nil
	})
	engine := laneEngine(t, runner, 2)
	engine.finalVerificationOverride = 25 * time.Millisecond
	engine.finalBarrierRetryOverride = 25 * time.Millisecond
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-mixed-exit", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err == nil || result.CleanupOK {
		t.Fatalf("mixed deadline + exit-status error must stay fenced: err=%v result=%+v", err, result)
	}
	if got := runner.calls.Load(); got != finalBarrier {
		t.Fatalf("barrier calls = %d, want %d (must not retry mixed error)", got, finalBarrier)
	}
}

// TestFinalBarrierSelfSIGTERMWithHeldPipeStaysFenced verifies r2 P2 #2: a
// command that terminates itself with SIGTERM while a child holds stdout open
// across inspectCommand's deadline preserves its *exec.ExitError and stays
// fenced (no retry, no deferral, cleanup_ok=false).
func TestFinalBarrierSelfSIGTERMWithHeldPipeStaysFenced(t *testing.T) {
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if call >= finalBarrier {
			_, _, cmdErr := inspectCommand(ctx, nil, "/bin/sh", "-c", "(sleep 5) & kill -TERM $$")
			<-ctx.Done()
			return errors.Join(ErrCleanup, cmdErr, ctx.Err())
		}
		return nil
	})
	engine := laneEngine(t, runner, 2)
	engine.finalVerificationOverride = 120 * time.Millisecond
	engine.finalBarrierRetryOverride = 25 * time.Millisecond
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-self-sigterm", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err == nil || result.CleanupOK {
		t.Fatalf("self-SIGTERM with held pipe must stay fenced: err=%v result=%+v", err, result)
	}
	if got := runner.calls.Load(); got != finalBarrier {
		t.Fatalf("barrier calls = %d, want %d (must not retry self-SIGTERM error)", got, finalBarrier)
	}
}

func TestFinalBarrierDeadlineOnlyPredicate(t *testing.T) {
	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	liveCtx := context.Background()
	canceledCtx, cancelCanceled := context.WithCancel(context.Background())
	cancelCanceled()

	exitErr := exec.Command("/bin/sh", "-c", "exit 1").Run()
	if exitErr == nil {
		t.Fatal("expected *exec.ExitError")
	}

	cases := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"nil error", expiredCtx, nil, false},
		{"nil ctx", nil, errors.Join(ErrCleanup, context.DeadlineExceeded), false},
		{"live ctx with deadline error", liveCtx, errors.Join(ErrCleanup, context.DeadlineExceeded), false},
		{"canceled ctx with deadline error", canceledCtx, errors.Join(ErrCleanup, context.DeadlineExceeded), false},
		{"pure deadline", expiredCtx, context.DeadlineExceeded, true},
		{"cleanup + deadline", expiredCtx, errors.Join(ErrCleanup, context.DeadlineExceeded), true},
		{"wrapped deadline", expiredCtx, fmt.Errorf("barrier: %w", context.DeadlineExceeded), true},
		{"cleanup only without deadline", expiredCtx, ErrCleanup, false},
		{"contamination + deadline", expiredCtx, errors.Join(ErrCleanup, ErrContamination, context.DeadlineExceeded), false},
		{"drain + deadline", expiredCtx, errors.Join(ErrCleanup, ErrDrain, context.DeadlineExceeded), false},
		{"recovery + deadline", expiredCtx, errors.Join(ErrCleanup, ErrRecovery, context.DeadlineExceeded), false},
		{"signal errno + deadline", expiredCtx, errors.Join(ErrCleanup, syscall.EPERM, context.DeadlineExceeded), false},
		{"exit status + deadline", expiredCtx, errors.Join(ErrCleanup, exitErr, context.DeadlineExceeded), false},
		{"identity/unknown leaf + deadline", expiredCtx, errors.Join(ErrCleanup, errors.New("job process identity unavailable"), context.DeadlineExceeded), false},
		{"waitdelay + deadline", expiredCtx, errors.Join(ErrCleanup, exec.ErrWaitDelay, context.DeadlineExceeded), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := finalBarrierDeadlineOnly(tc.ctx, tc.err); got != tc.want {
				t.Fatalf("finalBarrierDeadlineOnly(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
