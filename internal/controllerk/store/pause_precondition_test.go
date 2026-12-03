package store

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
)

func serviceState(t *testing.T, s *Store) model.ServiceState {
	t.Helper()
	state, err := s.ServiceState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return state
}

// requirePrecondition: err is the refusal of an if_generation precondition,
// reporting current as the state it saw.
func requirePrecondition(t *testing.T, err error, expected int64, current model.ServiceState) {
	t.Helper()
	var refused *PausePreconditionError
	if !errors.As(err, &refused) || refused.Expected != expected || refused.Current != current {
		t.Fatalf("error = %#v; want a precondition refusal of %d at %+v", err, expected, current)
	}
}

func TestPauseIfGenerationMatchPausesAndResumes(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	read := serviceState(t, s).Generation
	paused, err := s.Pause(ctx, "holder one", "drain", "admin", &read, testNow)
	if err != nil || !paused.Paused || paused.PauseReason != "holder one" || paused.Generation != read+1 {
		t.Fatalf("pause at matching generation: %+v %v", paused, err)
	}
	read = paused.Generation
	resumed, err := s.Resume(ctx, &read)
	if err != nil || resumed.Paused || resumed.Generation != read+1 {
		t.Fatalf("resume at matching generation: %+v %v", resumed, err)
	}
	// A matching resume of a service already running stays a no-op.
	read = resumed.Generation
	again, err := s.Resume(ctx, &read)
	if err != nil || again != resumed {
		t.Fatalf("resume while running: %+v %v", again, err)
	}
}

// The two races of the v0.1.78 package review: a stale release must not clear
// another holder's pause, and a stale acquire must not replace it.
func TestPauseIfGenerationMismatchChangesNothing(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	enqueueJob(t, s, "principal", "one", testNow)
	active := claimJob(t, s, "epoch", testNow)
	ours, err := s.Pause(ctx, "ours", "drain", "admin", nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := s.Pause(ctx, "theirs", "drain", "other", nil, testNow)
	if err != nil {
		t.Fatal(err)
	}
	stale := ours.Generation
	_, err = s.Resume(ctx, &stale)
	requirePrecondition(t, err, stale, theirs)
	_, err = s.Pause(ctx, "replacement", "cancel_active", "admin", &stale, testNow)
	requirePrecondition(t, err, stale, theirs)
	if got := serviceState(t, s); got != theirs {
		t.Fatalf("refused writes changed the state: %+v, want %+v", got, theirs)
	}
	if got := getJob(t, s, active.ID); got.CancelRequested || got.State != active.State {
		t.Fatalf("refused cancel_active pause cancelled a job: %+v", got)
	}
	negative := int64(-1)
	_, err = s.Pause(ctx, "negative", "drain", "admin", &negative, testNow)
	requireError(t, err, ErrInvalid)
	_, err = s.Resume(ctx, &negative)
	requireError(t, err, ErrInvalid)
	if got := serviceState(t, s); got != theirs {
		t.Fatalf("invalid writes changed the state: %+v, want %+v", got, theirs)
	}
}

// Holders that read the same generation race; exactly one write lands.
func TestPauseIfGenerationConcurrentOneWinner(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	const holders = 12
	race := func(write func(i int, read int64) (model.ServiceState, error)) (int, model.ServiceState) {
		t.Helper()
		read := serviceState(t, s).Generation
		var wg sync.WaitGroup
		var mu sync.Mutex
		winner, wins := -1, 0
		start := make(chan struct{})
		for i := range holders {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := write(i, read)
				var refused *PausePreconditionError
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					winner, wins = i, wins+1
				case !errors.As(err, &refused):
					t.Errorf("holder %d: %v", i, err)
				}
			}()
		}
		close(start)
		wg.Wait()
		if wins != 1 {
			t.Fatalf("%d holders won at generation %d, want exactly one", wins, read)
		}
		state := serviceState(t, s)
		if state.Generation != read+1 {
			t.Fatalf("generation %d after one write from %d", state.Generation, read)
		}
		return winner, state
	}
	winner, state := race(func(i int, read int64) (model.ServiceState, error) {
		return s.Pause(ctx, fmt.Sprintf("holder %d", i), "drain", "admin", &read, testNow)
	})
	if !state.Paused || state.PauseReason != fmt.Sprintf("holder %d", winner) {
		t.Fatalf("pause of winner %d not kept: %+v", winner, state)
	}
	_, state = race(func(_ int, read int64) (model.ServiceState, error) {
		return s.Resume(ctx, &read)
	})
	if state.Paused {
		t.Fatalf("resume winner did not resume: %+v", state)
	}
}
