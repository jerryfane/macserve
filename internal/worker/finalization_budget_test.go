package worker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

// A command that ended by itself, whose process cleanup then ran out of time,
// is a failed job, not one that reached its deadline (#233).
func TestCommandCleanupDeadlineIsNotTheJobDeadline(t *testing.T) {
	runner := &fakeRunner{hook: func(_ context.Context, command Command, _, _ io.Writer) (bool, ProcessResult, error) {
		if len(command.Args) > 0 && command.Args[0] == "build" {
			return true, ProcessResult{ExitCode: 65, CleanupOK: true}, errors.Join(ErrCleanup, context.DeadlineExceeded)
		}
		return false, ProcessResult{}, nil
	}}
	engine := engineFixture(t, runner)
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureJob(t, model.Build), source, bytes.NewReader(data), nil, nil)
	if !errors.Is(err, context.DeadlineExceeded) || result.State != model.Failed || result.ExitCode == nil || *result.ExitCode != 65 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
}

// The preparation budget times a job out only when it stopped the preparation
// (#386), not when it expired during the last workspace scan of one that
// succeeded (#385).
func TestPreparationBudgetTimesOutOnlyAStoppedPreparation(t *testing.T) {
	for name, tc := range map[string]struct {
		stopped bool
		exit    int
		want    model.State
	}{
		"stopped":                  {stopped: true, want: model.TimedOut},
		"expired late, run passes": {want: model.Succeeded},
		"expired late, run fails":  {exit: 65, want: model.Failed},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var slowScan atomic.Bool
				ran := false
				runner := &fakeRunner{hook: func(ctx context.Context, command Command, _, _ io.Writer) (bool, ProcessResult, error) {
					switch {
					case command.Executable == "/usr/bin/true" && tc.stopped:
						<-ctx.Done()
						return true, ProcessResult{ExitCode: -1, CleanupOK: true}, ctx.Err()
					case command.Executable == "/usr/bin/true":
						slowScan.Store(true)
						return true, ProcessResult{CleanupOK: true}, nil
					case len(command.Args) > 0 && command.Args[0] == "build":
						ran = true
						return true, ProcessResult{ExitCode: tc.exit, CleanupOK: true}, nil
					}
					return false, ProcessResult{}, nil
				}}
				engine := engineFixture(t, runner)
				engine.onWorkspaceSample = func(int64) {
					if slowScan.CompareAndSwap(true, false) {
						time.Sleep(prepareBudget(model.Build, false) + time.Second)
					}
				}
				job := fixtureJob(t, model.Build)
				job.Profile.Prepare = []model.Command{{Executable: "/usr/bin/true"}}
				resignJob(t, &job)
				start := time.Now()
				source, data := sourceFixture(t)
				result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
				if spent := time.Since(start); spent < prepareBudget(model.Build, false) || spent >= time.Duration(job.Request.TimeoutSeconds)*time.Second {
					t.Fatalf("took %v: the preparation budget did not expire, or the job deadline did", spent)
				}
				if result.State != tc.want || ran == tc.stopped {
					t.Fatalf("state %s, want %s; ran=%v err=%v", result.State, tc.want, ran, err)
				}
			})
		})
	}
}

// The writer barriers before the evidence steps and the evidence steps share
// one cleanup budget; only the final barrier, the verification and the
// workspace cleanup get their own finalVerificationWindow after it (#150). The
// budget running out fails the job; only its own deadline times it out (#233).
func TestFinalizationSharesOneBudgetAcrossWriterBarriers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var ran atomic.Bool
		runner := &fakeRunner{hook: func(_ context.Context, command Command, _, _ io.Writer) (bool, ProcessResult, error) {
			if len(command.Args) > 0 && command.Args[0] == "build" {
				ran.Store(true)
			}
			return false, ProcessResult{}, nil
		}, quiesce: func(ctx context.Context) error {
			if !ran.Load() {
				return nil
			}
			timer := time.NewTimer(20 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				return ctx.Err()
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		engine := engineFixture(t, runner)
		engine.options.CleanupTimeout = 30 * time.Millisecond
		job := fixtureJob(t, model.Build)
		source, data := sourceFixture(t)
		result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
		if !ran.Load() || !errors.Is(err, context.DeadlineExceeded) || result.State != model.Failed {
			t.Fatalf("separate stages extended finalization budget: result=%+v err=%v ran=%v", result, err, ran.Load())
		}
		if !result.CleanupOK {
			t.Fatalf("final barrier had no window of its own: result=%+v err=%v", result, err)
		}
	})
}
