package controller

import (
	"context"
	"errors"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/protocol"
)

func TestDispatchRefusalDoesNotPrepareSourceOrLeaveCleanupDebt(t *testing.T) {
	for _, name := range []string{"ineligible", "deadline", "superseded"} {
		t.Run(name, func(t *testing.T) {
			f := newRuntime(t)
			f.source.started = make(chan struct{})
			f.controller.options.BeforeDispatch = func(context.Context, model.Job) error {
				switch name {
				case "deadline":
					return context.DeadlineExceeded
				case "superseded":
					return DispatchCancel{Cause: model.CancelReason{Source: model.CancelGitHub, Detail: "GitHub head is superseded"}}
				}
				return errors.New("permanent policy rejection")
			}
			job := f.enqueue(t, "rejected", model.Build)
			ctx := context.Background()
			if err := f.controller.register(ctx, protocol.Registration{Epoch: "epoch-a", Quiescent: true}); err != nil {
				t.Fatal(err)
			}
			if lease, err := f.controller.next(ctx, "epoch-a", nil); err != nil || lease != nil {
				t.Fatalf("unexpected rejected lease: %+v %v", lease, err)
			}
			f.controller.prep.Wait()
			select {
			case <-f.source.started:
				t.Fatal("source prepared before successful authorization")
			default:
			}
			finished, err := f.db.Get(ctx, job.ID)
			want := model.Cancelled
			if name == "deadline" {
				want = model.TimedOut
			}
			if err != nil || finished.State != want || !finished.CleanupOK {
				t.Fatalf("wrong dispatch refusal outcome: %+v %v", finished, err)
			}
			// Only a supersession names its cause; it is GitHub's, as the
			// poller's own supersession of a queued job is (#223).
			if name == "superseded" {
				if finished.CancelReason == nil || finished.CancelReason.Source != model.CancelGitHub || finished.CancelReason.At.IsZero() {
					t.Fatalf("superseded dispatch has no GitHub cancel reason: %+v", finished.CancelReason)
				}
			} else if finished.CancelReason != nil {
				t.Fatalf("refusal recorded a cancel reason: %+v", finished.CancelReason)
			}
			pending, err := f.db.PendingSourceCleanup(ctx)
			if err != nil || len(pending) != 0 {
				t.Fatalf("authorization refusal created source debt: %v %v", pending, err)
			}
			// A rejected job must not quarantine otherwise healthy admission.
			f.controller.options.BeforeDispatch = nil
			f.enqueue(t, "next", model.Build)
			if _, err = f.controller.next(ctx, "epoch-a", nil); err != nil {
				t.Fatal(err)
			}
			f.controller.prep.Wait()
			lease, err := f.controller.next(ctx, "epoch-a", nil)
			if err != nil || lease == nil {
				t.Fatalf("refusal wedged later eligible work: %+v %v", lease, err)
			}
		})
	}
}
