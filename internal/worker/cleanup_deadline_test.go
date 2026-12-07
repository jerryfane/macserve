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

	"github.com/jerryfane/macserve/internal/launchctlprint"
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

// TestWriterBarrierRealDeadlineStaysFenced verifies r2 P1 #3 and r3 P3 #1: the
// initial stopWriters barrier is untouched base behaviour — consuming its real
// deadline stays fenced (cleanup_ok=false) with exactly one writer attempt
// followed by one final barrier (no writer retry and no evidence barrier).
func TestWriterBarrierRealDeadlineStaysFenced(t *testing.T) {
	var writerCalls atomic.Int32
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if call == 1 {
			writerCalls.Add(1)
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
	if got := writerCalls.Load(); got != 1 {
		t.Fatalf("writer barrier calls = %d, want 1 (no writer retry)", got)
	}
	if got := runner.calls.Load(); got != 2 {
		t.Fatalf("total barrier calls = %d, want 2 (1 writer + 1 final barrier; no writer retry or evidence barrier)", got)
	}
}

// TestFinalBarrierMixedDeadlineAndExitStatusMatchesBase verifies that a final
// barrier error joining context.DeadlineExceeded with a nonzero *exec.ExitError
// is rejected by finalBarrierDeadlineOnly (no retry) and falls through to
// origin/main's inspectionCut idle-hold deferral (never stricter than main).
func TestFinalBarrierMixedDeadlineAndExitStatusMatchesBase(t *testing.T) {
	exitErr := exec.Command("/bin/sh", "-c", "exit 1").Run()
	if exitErr == nil {
		t.Fatal("expected nonzero exit error from /bin/sh -c 'exit 1'")
	}
	var allow atomic.Bool
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if !allow.Load() && call >= finalBarrier {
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
	if err != nil || result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != IdleDeferred {
		t.Fatalf("mixed deadline + exit-status error should match main deferral: err=%v result=%+v", err, result)
	}
	if got := runner.calls.Load(); got != finalBarrier {
		t.Fatalf("barrier calls = %d, want %d (must not retry mixed error)", got, finalBarrier)
	}
	allow.Store(true)
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("idle Recover failed: %v", err)
	}
}

// TestFinalBarrierSelfSIGTERMWithHeldPipeMatchesBase verifies that a command
// terminating itself with SIGTERM while a child holds stdout open across
// inspectCommand's deadline is rejected by finalBarrierDeadlineOnly (no retry)
// and falls through to origin/main's inspectionCut idle-hold deferral.
func TestFinalBarrierSelfSIGTERMWithHeldPipeMatchesBase(t *testing.T) {
	var allow atomic.Bool
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if !allow.Load() && call >= finalBarrier {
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
	if err != nil || result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != IdleDeferred {
		t.Fatalf("self-SIGTERM with held pipe should match main deferral: err=%v result=%+v", err, result)
	}
	if got := runner.calls.Load(); got != finalBarrier {
		t.Fatalf("barrier calls = %d, want %d (must not retry self-SIGTERM error)", got, finalBarrier)
	}
	allow.Store(true)
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("idle Recover failed: %v", err)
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

type timeoutLaunchdAgents struct {
	*fakeAgents
	allow   *atomic.Bool
	timeout time.Duration
}

func (a timeoutLaunchdAgents) domain(ctx context.Context, target string) (launchctlprint.Domain, error) {
	if a.allow.Load() {
		return launchctlprint.Domain{Target: target, Environment: map[string]string{}}, nil
	}
	cmdCtx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	out, _, err := inspectCommand(cmdCtx, nil, "/bin/sh", "-c", "sleep 5")
	if err != nil {
		return launchctlprint.Domain{}, err
	}
	return launchctlprint.ParseDomain(out)
}

// TestFinalBarrierLaunchdProbeTimeoutMatchesBase verifies r3 P1 #1: when the
// final barrier runs production quiesce/census/launchdEnvironment/inspectCommand
// and launchctl's own shorter command deadline fires while finalCtx is still
// live, Execute must match origin/main (Succeeded, cleanup_ok=true, idle hold)
// without fencing or retrying.
func TestFinalBarrierLaunchdProbeTimeoutMatchesBase(t *testing.T) {
	var allow atomic.Bool
	scope := &processScope{
		uid:   6202,
		grace: 20 * time.Millisecond,
		baseline: GUIBaseline{
			Launchd: &LaunchdEnvironment{GUI: map[string]string{}, User: map[string]string{}},
		},
		sample: func(context.Context) ([]processSample, error) { return nil, nil },
		agents: timeoutLaunchdAgents{
			fakeAgents: newFakeAgents(),
			allow:      &allow,
			timeout:    40 * time.Millisecond,
		},
	}
	runner := newBarrierFake(func(ctx context.Context, call int32) error {
		if call >= finalBarrier {
			return scope.quiesce(ctx)
		}
		return nil
	})
	engine := laneEngine(t, runner, 2)
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-launchd-timeout", model.UnitTest), source, bytes.NewReader(data), nil, nil)
	if err != nil {
		t.Fatalf("launchd probe timeout should defer like main, got err=%v result=%+v", err, result)
	}
	if result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != IdleDeferred {
		t.Fatalf("got state=%s cleanup_ok=%v idle=%s, want succeeded / cleanup_ok=true / idle=deferred", result.State, result.CleanupOK, result.Concurrency.IdleVerdict)
	}
	if len(result.Artifacts) != 6 {
		t.Fatalf("expected 6 collected artifacts, got %d", len(result.Artifacts))
	}
	if got := runner.calls.Load(); got != finalBarrier {
		t.Fatalf("barrier calls = %d, want %d (no retry when finalBarrierDeadlineOnly is false)", got, finalBarrier)
	}
	if err := engine.LaneReady(context.Background()); !errors.Is(err, ErrDrain) {
		t.Fatalf("LaneReady = %v, want ErrDrain while held", err)
	}
	allow.Store(true)
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("idle Recover failed: %v", err)
	}
}

// TestFinalBarrierRetrySkipsWhenJobDeadlineTooClose verifies r3 P1 #2: when
// the remaining job/lease deadline cannot cover the retry budget plus the
// fresh verification window (production: 104s left vs 30s retry + 90s
// verification; scaled 1:100 here for Execute to 1040ms vs 300ms + 900ms),
// Execute skips the retry and returns main's idle-hold outcome (Succeeded,
// cleanup_ok=true, IdleDeferred) instead of crossing the job deadline and
// flipping to TimedOut. With ample time remaining, the retry runs and the job
// stays Succeeded with IdleClean.
func TestFinalBarrierRetrySkipsWhenJobDeadlineTooClose(t *testing.T) {
	t.Run("production_budgets_104s_vs_ample", func(t *testing.T) {
		tightCtx, cancelTight := context.WithTimeout(context.Background(), 104*time.Second)
		defer cancelTight()
		if canRetryFinalBarrier(tightCtx, finalBarrierRetryTimeout, finalVerificationWindow) {
			t.Fatalf("canRetryFinalBarrier(104s left, retry=%v, verify=%v) = true, want false", finalBarrierRetryTimeout, finalVerificationWindow)
		}
		ampleCtx, cancelAmple := context.WithTimeout(context.Background(), 150*time.Second)
		defer cancelAmple()
		if !canRetryFinalBarrier(ampleCtx, finalBarrierRetryTimeout, finalVerificationWindow) {
			t.Fatalf("canRetryFinalBarrier(150s left, retry=%v, verify=%v) = false, want true", finalBarrierRetryTimeout, finalVerificationWindow)
		}
	})

	t.Run("insufficient_lease_skips_retry_never_timed_out", func(t *testing.T) {
		var allow atomic.Bool
		var deadlineNano atomic.Int64
		runner := newBarrierFake(func(ctx context.Context, call int32) error {
			if !allow.Load() && call == finalBarrier-1 {
				// Align so ~1040ms of the job lease remains when the final
				// barrier starts (1:100 scale of 104s remaining lease).
				if wait := time.Until(time.Unix(0, deadlineNano.Load())) - 1040*time.Millisecond; wait > 0 {
					time.Sleep(wait)
				}
				return nil
			}
			if !allow.Load() && call == finalBarrier {
				<-ctx.Done()
				return errors.Join(ErrCleanup, ctx.Err())
			}
			if !allow.Load() && call == finalBarrier+1 {
				// Simulate a retry that succeeds within its own 300ms budget
				// but crosses the remaining ~140ms of the 1040ms lease.
				time.Sleep(200 * time.Millisecond)
				return nil
			}
			return nil
		})
		engine := laneEngine(t, runner, 2)
		engine.finalVerificationOverride = 900 * time.Millisecond
		engine.finalBarrierRetryOverride = 300 * time.Millisecond
		source, data := sourceFixture(t)
		job := fixtureLaneJob(t, "job-tight-lease", model.UnitTest)
		d := time.Now().Add(2 * time.Second)
		deadlineNano.Store(d.UnixNano())
		job.Deadline = &d
		result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
		if err != nil {
			t.Fatalf("tight lease should defer like main, got err=%v result=%+v", err, result)
		}
		if result.State != model.Succeeded {
			t.Fatalf("result.State = %s, want %s (retry must never flip verdict to TimedOut)", result.State, model.Succeeded)
		}
		if !result.CleanupOK || result.Concurrency.IdleVerdict != IdleDeferred {
			t.Fatalf("got cleanup_ok=%v idle=%s, want true / deferred", result.CleanupOK, result.Concurrency.IdleVerdict)
		}
		if got := runner.calls.Load(); got != finalBarrier {
			t.Fatalf("barrier calls = %d, want %d (must skip retry when lease too tight)", got, finalBarrier)
		}
		allow.Store(true)
		if err := engine.Recover(context.Background()); err != nil {
			t.Fatalf("idle Recover failed: %v", err)
		}
	})

	t.Run("ample_lease_retries_and_stays_succeeded", func(t *testing.T) {
		runner := newBarrierFake(func(ctx context.Context, call int32) error {
			if call == finalBarrier {
				<-ctx.Done()
				return errors.Join(ErrCleanup, ctx.Err())
			}
			if call == finalBarrier+1 {
				time.Sleep(50 * time.Millisecond)
				return nil
			}
			return nil
		})
		engine := laneEngine(t, runner, 2)
		engine.finalVerificationOverride = 900 * time.Millisecond
		engine.finalBarrierRetryOverride = 300 * time.Millisecond
		source, data := sourceFixture(t)
		job := fixtureLaneJob(t, "job-ample-lease", model.UnitTest)
		d := time.Now().Add(5 * time.Second)
		job.Deadline = &d
		result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
		if err != nil {
			t.Fatalf("ample lease retry should succeed, got err=%v result=%+v", err, result)
		}
		if result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != IdleClean {
			t.Fatalf("got state=%s cleanup_ok=%v idle=%s, want succeeded / cleanup_ok=true / idle=clean", result.State, result.CleanupOK, result.Concurrency.IdleVerdict)
		}
		if got := runner.calls.Load(); got != finalBarrier+1 {
			t.Fatalf("barrier calls = %d, want %d (initial + 1 retry)", got, finalBarrier+1)
		}
	})
}
