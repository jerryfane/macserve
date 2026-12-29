package workerclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/protocol"
	"github.com/jerryfane/macserve/internal/worker"
)

// holdWorld is a fake controller and engine sharing one event log. The
// engine runs each job until its gate closes; job "j_held" ends beside the
// other with unattributed residue (idle verdict deferred); job "j_refused"
// is refused at once, before it runs, by an admission ACL census cut short
// (cleanup_ok, idle verdict not_required: nothing of it ran and the engine
// does not drain, #148). Recover records whether a job still executed.
type holdWorld struct {
	t                  *testing.T
	mu                 sync.Mutex
	queue              []string
	deadlines          map[string]time.Time
	events             []string
	epochs             []string
	complete           map[string]worker.Result
	refused            map[string]protocol.AdmissionRefusal
	stalled            map[string]bool
	infraRetry         map[string]model.InfraRetry
	peakWorkspaceBytes map[string]int64
	gates              map[string]chan struct{}
	started            chan string
	live               int
	// recoverErr is the verdict of the first Recover after a hold.
	recoverErr error
	held       bool
	// failHeld is how many held-stage requests fail (503) before one is
	// recorded. window is the controller's finalizing window: a completion
	// not recorded as held by then is refused (410), the lease ended.
	failHeld   int
	window     time.Duration
	finalizing map[string]time.Time
	heldAcked  map[string]bool
	// retire are jobs whose completion the controller answers as having
	// retired the epoch (protocol.CompletionReply, #214).
	retire map[string]bool
	// loseReply is a retire job whose answer is lost: the completion sent
	// again finds its lease gone (410).
	loseReply string
	// recoverGate, when set, holds the first Recover after a completion
	// answered as retiring the epoch until it is closed.
	recoverGate chan struct{}
	gateArmed   bool
	// fence, when set, holds the first idle poll as outstanding across
	// fence.job's completion and then refuses it as gone.
	fence *pollFence
	// lanes is the client's lane count (two when zero).
	lanes int
}

// pollFence is a work request outstanding when the controller retired the
// epoch (#214): the first poll with nothing queued waits until job's
// completion, which itself waits for that poll, was recorded, and is then
// refused as gone (410).
type pollFence struct {
	job                string
	arrived, delivered chan struct{}
	polled             sync.Once
}

// fenced serves the requests pollFence orders; it reports whether it
// answered r.
func (w *holdWorld) fenced(rw http.ResponseWriter, r *http.Request, path, id string) bool {
	f := w.fence
	switch {
	case path == "/next":
		w.mu.Lock()
		idle := len(w.queue) == 0
		w.mu.Unlock()
		hold := false
		if idle {
			f.polled.Do(func() { hold = true })
		}
		if !hold {
			return false
		}
		w.event("outstanding poll")
		close(f.arrived)
		select {
		case <-f.delivered:
		case <-r.Context().Done():
		}
		w.event("poll gone")
		rw.WriteHeader(http.StatusGone)
		return true
	case id == f.job && strings.HasSuffix(path, "/complete"):
		select {
		case <-f.arrived:
		case <-r.Context().Done():
			return false
		}
		w.serve(rw, r, path, id)
		close(f.delivered)
		return true
	}
	return false
}

func newHoldWorld(t *testing.T, queue ...string) *holdWorld {
	w := &holdWorld{t: t, queue: queue, deadlines: map[string]time.Time{}, complete: map[string]worker.Result{}, refused: map[string]protocol.AdmissionRefusal{}, stalled: map[string]bool{}, infraRetry: map[string]model.InfraRetry{}, peakWorkspaceBytes: map[string]int64{}, gates: map[string]chan struct{}{}, started: make(chan string, 8), finalizing: map[string]time.Time{}, heldAcked: map[string]bool{}, retire: map[string]bool{}}
	for _, id := range queue {
		w.gates[id] = make(chan struct{})
	}
	return w
}

func (w *holdWorld) event(e string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, e)
}

func (w *holdWorld) snapshot() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.events)
}

// wait waits until the event log contains e.
func (w *holdWorld) wait(ctx context.Context, e string) {
	w.t.Helper()
	for !slices.Contains(w.snapshot(), e) {
		select {
		case <-ctx.Done():
			w.t.Fatalf("no %q: %v", e, w.snapshot())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (w *holdWorld) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, protocol.Prefix)
	id := strings.Split(strings.TrimPrefix(path, "/jobs/"), "/")[0]
	if w.fence != nil && w.fenced(rw, r, path, id) {
		return
	}
	w.serve(rw, r, path, id)
}

func (w *holdWorld) serve(rw http.ResponseWriter, r *http.Request, path, id string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	switch {
	case path == "/register":
		var reg protocol.Registration
		json.NewDecoder(r.Body).Decode(&reg)
		w.epochs = append(w.epochs, reg.Epoch)
		w.events = append(w.events, fmt.Sprintf("register %d", len(slices.Compact(slices.Clone(w.epochs)))))
		rw.WriteHeader(http.StatusNoContent)
	case path == "/next":
		if len(w.queue) == 0 {
			rw.WriteHeader(http.StatusNoContent)
			return
		}
		id := w.queue[0]
		w.queue = w.queue[1:]
		w.events = append(w.events, "lease "+id)
		deadline, ok := w.deadlines[id]
		if !ok {
			deadline = time.Now().Add(time.Minute)
		}
		json.NewEncoder(rw).Encode(protocol.Lease{Job: admittedJob(w.t, id, r.Header.Get(protocol.EpochHeader), &deadline, fixtureRequest), Token: "lease-" + id})
	case strings.HasSuffix(path, "/source"):
		rw.Write([]byte("source"))
	case strings.HasSuffix(path, "/stage"):
		var stage protocol.Stage
		json.NewDecoder(r.Body).Decode(&stage)
		if stage.State == model.Finalizing && w.finalizing[id].IsZero() {
			w.finalizing[id] = time.Now()
		}
		if stage.Held {
			if w.failHeld > 0 {
				w.failHeld--
				w.events = append(w.events, "held refused "+id)
				rw.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.heldAcked[id] = true
			w.events = append(w.events, "held "+id)
		}
		rw.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(path, "/complete") && w.window != 0 && !w.heldAcked[id] && time.Since(w.finalizing[id]) > w.window:
		w.events = append(w.events, "gone "+id)
		rw.WriteHeader(http.StatusGone)
	case strings.HasSuffix(path, "/complete") && id == w.loseReply && w.refused[id] != "":
		w.events = append(w.events, "gone "+id)
		rw.WriteHeader(http.StatusGone)
	case strings.HasSuffix(path, "/complete"):
		var completion protocol.Completion
		json.NewDecoder(r.Body).Decode(&completion)
		w.complete[id] = completion.Result
		w.refused[id] = completion.AdmissionRefused
		w.stalled[id] = completion.Stalled
		w.infraRetry[id] = completion.InfraRetry
		w.peakWorkspaceBytes[id] = completion.PeakWorkspaceBytes
		w.events = append(w.events, "complete "+id)
		if w.retire[id] {
			w.gateArmed = w.recoverGate != nil
			if id == w.loseReply {
				panic(http.ErrAbortHandler) // the connection is lost
			}
			// protocol.CompletionReply, on the wire.
			rw.Write([]byte(`{"epoch_retired":true}`))
			return
		}
		rw.WriteHeader(http.StatusNoContent)
	case strings.HasSuffix(path, "/heartbeat"):
		json.NewEncoder(rw).Encode(protocol.Heartbeat{Deadline: time.Now().Add(time.Minute)})
	default:
		rw.WriteHeader(http.StatusNoContent)
	}
}

func (w *holdWorld) executor() *fakeExecutor {
	return &fakeExecutor{
		recover: func(ctx context.Context) error {
			w.mu.Lock()
			defer w.mu.Unlock()
			if w.live != 0 {
				w.t.Error("Recover while a job executes")
			}
			if w.gateArmed {
				w.gateArmed = false
				w.events = append(w.events, "recover gated")
				w.mu.Unlock()
				select {
				case <-w.recoverGate:
				case <-ctx.Done():
				}
				w.mu.Lock()
				w.events = append(w.events, "recovered")
			}
			if !w.held {
				return nil
			}
			w.events = append(w.events, "recover")
			err := w.recoverErr
			w.recoverErr = nil
			return err
		},
		execute: func(ctx context.Context, job model.Job, _ worker.Source, r io.Reader, sink worker.Sink) (worker.Result, error) {
			io.ReadAll(r)
			if job.ID == "j_refused" || job.ID == "j_relaunch" || job.ID == "j_draining" {
				err := fmt.Errorf("lane admission: %w", worker.ErrACLCensusUnavailable)
				if job.ID == "j_relaunch" {
					err = fmt.Errorf("lane admission: %w: %w", worker.ErrDrain, worker.ErrRelaunchRefusal)
				}
				if job.ID == "j_draining" {
					err = fmt.Errorf("%w: job j_other cleanup unverified: %w", worker.ErrDrain, worker.ErrDrainRefusal)
				}
				return worker.Result{State: model.Failed, Reason: err.Error(), CleanupOK: true, StartedAt: time.Now(), FinishedAt: time.Now(), Concurrency: &worker.Concurrency{Lane: 2, MaxLanes: 2, Attribution: worker.AttributionLineage, IdleVerdict: worker.IdleNotRequired}}, err
			}
			if job.ID == "j_stalled" {
				err := fmt.Errorf("%w: no job output for 10m0s", worker.ErrStalled)
				return worker.Result{State: model.Cancelled, Reason: err.Error(), CleanupOK: true, StartedAt: time.Now(), FinishedAt: time.Now(), Concurrency: &worker.Concurrency{Lane: 2, MaxLanes: 2, Attribution: worker.AttributionLineage, IdleVerdict: worker.IdleNotRequired}}, err
			}
			if job.ID == "j_runner_launch" {
				code := 65
				err := errors.New("command failed: exit 65 signal ")
				return worker.Result{State: model.Failed, Reason: err.Error(), ExitCode: &code, CleanupOK: true, InfraRetry: model.InfraRetryRunnerLaunchRefused, StartedAt: time.Now(), FinishedAt: time.Now(), Concurrency: &worker.Concurrency{Lane: 2, MaxLanes: 2, Attribution: worker.AttributionLineage, IdleVerdict: worker.IdleNotRequired}}, err
			}
			if job.ID == "j_peak_ws" {
				return worker.Result{State: model.Succeeded, CleanupOK: true, PeakWorkspaceBytes: 77 << 20, StartedAt: time.Now(), FinishedAt: time.Now(), Concurrency: &worker.Concurrency{Lane: 2, MaxLanes: 2, Attribution: worker.AttributionLineage, IdleVerdict: worker.IdleNotRequired}}, nil
			}
			w.mu.Lock()
			w.live++
			gate := w.gates[job.ID]
			w.mu.Unlock()
			w.started <- job.ID
			select {
			case <-gate:
			case <-ctx.Done():
			}
			// Fails once the lease's context has ended (shutdown).
			_ = sink.Stage(model.Finalizing)
			result := worker.Result{State: model.Succeeded, CleanupOK: true, StartedAt: time.Now(), FinishedAt: time.Now(), Concurrency: &worker.Concurrency{Lane: 1, MaxLanes: 2, Attribution: worker.AttributionLineage, IdleVerdict: worker.IdleNotRequired}}
			w.mu.Lock()
			w.live--
			if job.ID == "j_held" {
				result.Concurrency.IdleVerdict, result.Concurrency.UnattributedResidue = worker.IdleDeferred, 1
				w.held = true
			}
			w.mu.Unlock()
			return result, ctx.Err()
		},
	}
}

// run starts a two-lane client against w.
func (w *holdWorld) run(ctx context.Context) (<-chan error, *Client) {
	w.t.Helper()
	cfg, _ := unixController(w.t, w)
	cfg.MaxConcurrentJobs = max(w.lanes, 2)
	client, err := NewWithChecks(cfg, w.executor(), testChecks)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { client.Close() })
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()
	return done, client
}

func before(events []string, a, b string) bool {
	i, j := slices.Index(events, a), slices.Index(events, b)
	return i >= 0 && j >= 0 && i < j
}

// A job that ends beside another with unattributed residue left is held:
// its completion waits, and no lease is asked for, until the other lane has
// ended and the idle Recover gives the verdict. Clean: the job completes with
// its result (idle verdict clean). Not clean: its cleanup is unverified, it
// fails and the epoch is replaced. The job's deadline passes during the hold
// without changing its result (Studio v0.1.47, 2026-11-12: a passing
// unit_test failed for residue beside the other lane).
func TestHeldCompletionWaitsForIdleCheck(t *testing.T) {
	for name, recoverErr := range map[string]error{"clean": nil, "contaminated": worker.ErrContamination} {
		t.Run(name, func(t *testing.T) {
			w := newHoldWorld(t, "j_held", "j_sib", "j_later")
			w.recoverErr = recoverErr
			w.deadlines["j_held"] = time.Now().Add(2 * time.Second)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			done, _ := w.run(ctx)
			<-w.started
			<-w.started
			close(w.gates["j_held"])
			w.wait(ctx, "held j_held")
			// Polls pass, and the held job's deadline, while the sibling runs.
			time.Sleep(3 * time.Second)
			if events := w.snapshot(); slices.Contains(events, "complete j_held") || slices.Contains(events, "lease j_later") || slices.Contains(events, "recover") {
				t.Fatalf("held completion did not wait for the sibling: %v", events)
			}
			close(w.gates["j_sib"])
			w.wait(ctx, "complete j_held")
			w.wait(ctx, "lease j_later")
			close(w.gates["j_later"])
			w.wait(ctx, "complete j_later")
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			events := w.snapshot()
			if !before(events, "complete j_sib", "recover") || !before(events, "recover", "complete j_held") || !before(events, "complete j_held", "lease j_later") {
				t.Fatalf("hold order: %v", events)
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			result := w.complete["j_held"]
			if recoverErr == nil && (result.State != model.Succeeded || !result.CleanupOK || result.Reason != "" || result.Concurrency.IdleVerdict != worker.IdleClean || result.Concurrency.UnattributedResidue != 1) {
				t.Fatalf("held completion after a clean idle check: %+v", result)
			}
			if recoverErr != nil && (result.State != model.Failed || result.CleanupOK || !strings.Contains(result.Reason, "idle check") || result.Concurrency.IdleVerdict != worker.IdleDeferred || len(slices.Compact(slices.Clone(w.epochs))) < 2) {
				t.Fatalf("held completion after a failed idle check: %+v epochs %v", result, w.epochs)
			}
		})
	}
}

// A worker stopping while a completion is held still gives it the idle
// verdict, once the other lane has ended, and delivers it.
func TestHeldCompletionSettlesAtShutdown(t *testing.T) {
	w := newHoldWorld(t, "j_held", "j_sib")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runCtx, stop := context.WithCancel(ctx)
	done, _ := w.run(runCtx)
	<-w.started
	<-w.started
	close(w.gates["j_held"])
	w.wait(ctx, "held j_held")
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatalf("Run did not return: %v", w.snapshot())
	}
	events := w.snapshot()
	if !before(events, "complete j_sib", "recover") || !before(events, "recover", "complete j_held") {
		t.Fatalf("shutdown hold order: %v", events)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if result := w.complete["j_held"]; result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != worker.IdleClean {
		t.Fatalf("held completion at shutdown: %+v", result)
	}
	if errors.Is(context.Cause(runCtx), context.DeadlineExceeded) {
		t.Fatal("test deadline")
	}
}

// The held stage is what lets a held lease outlast the controller's
// finalizing window; a first request that fails is resent until the
// controller records it, so a sibling running longer than that window does
// not cost the held job its result.
func TestHeldStageRetriedUntilRecorded(t *testing.T) {
	w := newHoldWorld(t, "j_held", "j_sib")
	w.failHeld, w.window = 1, 1500*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, _ := w.run(ctx)
	<-w.started
	<-w.started
	close(w.gates["j_held"])
	w.wait(ctx, "held refused j_held")
	// The sibling outlasts the finalizing window.
	time.Sleep(3 * time.Second)
	close(w.gates["j_sib"])
	w.wait(ctx, "complete j_sib")
	for !slices.Contains(w.snapshot(), "complete j_held") && !slices.Contains(w.snapshot(), "gone j_held") {
		select {
		case <-ctx.Done():
			t.Fatalf("held completion never delivered: %v", w.snapshot())
		case <-time.After(20 * time.Millisecond):
		}
	}
	cancel()
	<-done
	events := w.snapshot()
	if !before(events, "held refused j_held", "held j_held") || !slices.Contains(events, "complete j_held") {
		t.Fatalf("held stage not resent until recorded: %v", events)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if result := w.complete["j_held"]; result.State != model.Succeeded || !result.CleanupOK || result.Concurrency.IdleVerdict != worker.IdleClean {
		t.Fatalf("held completion: %+v", result)
	}
}

// A job the engine refused before it ran for a cause of the service's own
// is reported at once as that service-caused refusal (admission_refused),
// beside a running sibling: it is not held for an idle check, and the
// sibling's completion carries no refusal. An ACL census cut short (#148);
// an unverifiable relaunch at lane admission, which the controller returns
// to the queue instead of failing the job (#206); a job refused before it
// started because the worker drains, which the controller returns to the
// queue untouched and whose epoch it fences (#214): answered as retiring the
// epoch, the worker registers a new epoch only after its idle Recover. The
// other refusals keep the epoch.
func TestCensusAdmissionRefusalReportedAtOnce(t *testing.T) {
	for job, want := range map[string]protocol.AdmissionRefusal{"j_refused": protocol.AdmissionACLCensusUnavailable, "j_relaunch": protocol.AdmissionRelaunchUnverified, "j_draining": protocol.AdmissionWorkerDraining} {
		t.Run(job, func(t *testing.T) {
			w := newHoldWorld(t, "j_sib", job)
			draining := want == protocol.AdmissionWorkerDraining
			if draining {
				w.retire[job] = true
				w.recoverGate = make(chan struct{})
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			done, _ := w.run(ctx)
			<-w.started
			w.wait(ctx, "complete "+job)
			if events := w.snapshot(); slices.Contains(events, "held "+job) || slices.Contains(events, "complete j_sib") {
				t.Fatalf("refusal waited for the sibling: %v", events)
			}
			close(w.gates["j_sib"])
			w.wait(ctx, "complete j_sib")
			epochs := 1
			if draining {
				epochs = 2
				// No new epoch registers before the idle Recover passes.
				w.wait(ctx, "recover gated")
				if events := w.snapshot(); slices.Contains(events, "register 2") {
					t.Fatalf("new epoch registered before recovery: %v", events)
				}
				close(w.recoverGate)
				w.wait(ctx, "register 2")
				if events := w.snapshot(); !before(events, "recovered", "register 2") {
					t.Fatalf("new epoch registered before recovery: %v", events)
				}
			}
			cancel()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			result, refused := w.complete[job], w.refused[job]
			if result.State != model.Failed || !result.CleanupOK || result.Concurrency.IdleVerdict != worker.IdleNotRequired || refused != want {
				t.Fatalf("refusal: %+v refused %q", result, refused)
			}
			if w.refused["j_sib"] != "" {
				t.Fatalf("sibling reported as refused: %q", w.refused["j_sib"])
			}
			if got := len(slices.Compact(slices.Clone(w.epochs))); got != epochs {
				t.Fatalf("epochs %v, want %d", w.epochs, epochs)
			}
		})
	}
}

// #214 review: a drain refusal the controller did not requeue (a cancel it
// recorded first, or a job already running) is answered 204 and leaves the
// epoch valid: the worker keeps its epoch, and the job queued next is
// leased under it, rather than rotating on the refusal it sent.
func TestDrainRefusalJudgedOtherwiseKeepsEpoch(t *testing.T) {
	w := newHoldWorld(t, "j_sib", "j_draining", "j_later")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, _ := w.run(ctx)
	<-w.started
	w.wait(ctx, "complete j_draining")
	close(w.gates["j_sib"])
	w.wait(ctx, "complete j_sib")
	w.wait(ctx, "lease j_later")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.refused["j_draining"] != protocol.AdmissionWorkerDraining {
		t.Fatalf("refusal not reported: %q", w.refused["j_draining"])
	}
	if got := len(slices.Compact(slices.Clone(w.epochs))); got != 1 {
		t.Fatalf("epoch replaced although the controller kept it: %v", w.epochs)
	}
}

// #479: the controller requeued the refused job and retired the epoch, but
// its answer was lost. The refusal sent again finds the lease gone: the
// worker recovers and registers a new epoch as if it had read the answer.
func TestLostDrainRefusalReplyStillRecovers(t *testing.T) {
	w := newHoldWorld(t, "j_draining")
	w.retire["j_draining"] = true
	w.loseReply = "j_draining"
	w.recoverGate = make(chan struct{})
	close(w.recoverGate)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done, _ := w.run(ctx)
	w.wait(ctx, "register 2")
	if events := w.snapshot(); !before(events, "gone j_draining", "recovered") || !before(events, "recovered", "register 2") {
		t.Fatalf("order: %v", events)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// #214 review: a work request outstanding when the controller retired the
// epoch for a drain refusal is refused as gone (410) before the client has
// collected the refusing lane's end. The client does not exit: it asks for
// nothing more, lets the running lane finish, and registers a new epoch
// only after its idle Recover passes.
func TestFencedOutstandingPollRecoversAfterLanes(t *testing.T) {
	w := newHoldWorld(t, "j_sib", "j_draining")
	w.lanes = 3
	w.retire["j_draining"] = true
	w.recoverGate = make(chan struct{})
	w.fence = &pollFence{job: "j_draining", arrived: make(chan struct{}), delivered: make(chan struct{})}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, _ := w.run(ctx)
	// waitRunning waits for e while Run has not returned.
	waitRunning := func(e string) {
		t.Helper()
		for !slices.Contains(w.snapshot(), e) {
			select {
			case err := <-done:
				t.Fatalf("Run returned before %q: %v (events %v)", e, err, w.snapshot())
			case <-ctx.Done():
				t.Fatalf("no %q: %v", e, w.snapshot())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	<-w.started
	waitRunning("poll gone")
	close(w.gates["j_sib"])
	waitRunning("complete j_sib")
	waitRunning("recover gated")
	if events := w.snapshot(); slices.Contains(events, "register 2") {
		t.Fatalf("new epoch registered before recovery: %v", events)
	}
	close(w.recoverGate)
	waitRunning("register 2")
	if events := w.snapshot(); !before(events, "complete j_draining", "poll gone") || !before(events, "recovered", "register 2") {
		t.Fatalf("order: %v", events)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// #201: a job the engine ended as stalled is reported as stalled, so the
// controller records the service's cancel; a sibling's completion is not.
func TestStalledJobReportedAsStalled(t *testing.T) {
	w := newHoldWorld(t, "j_sib", "j_stalled")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, _ := w.run(ctx)
	<-w.started
	w.wait(ctx, "complete j_stalled")
	close(w.gates["j_sib"])
	w.wait(ctx, "complete j_sib")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if result := w.complete["j_stalled"]; !w.stalled["j_stalled"] || result.State != model.Cancelled || !result.CleanupOK {
		t.Fatalf("stalled completion: %+v stalled %v", result, w.stalled["j_stalled"])
	}
	if w.stalled["j_sib"] {
		t.Fatal("sibling reported as stalled")
	}
}

// #237 redesign: a failed job with an infrastructure retry hint is reported
// with State=failed and InfraRetry=runner_launch_refused; a sibling's
// completion carries no hint.
func TestRunnerLaunchRefusedJobReported(t *testing.T) {
	w := newHoldWorld(t, "j_sib", "j_runner_launch")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, _ := w.run(ctx)
	<-w.started
	w.wait(ctx, "complete j_runner_launch")
	close(w.gates["j_sib"])
	w.wait(ctx, "complete j_sib")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if result := w.complete["j_runner_launch"]; w.infraRetry["j_runner_launch"] != model.InfraRetryRunnerLaunchRefused || result.State != model.Failed || !result.CleanupOK {
		t.Fatalf("runner_launch_refused completion: %+v hint %q", result, w.infraRetry["j_runner_launch"])
	}
	if w.infraRetry["j_sib"] != "" {
		t.Fatalf("sibling reported infra_retry %q", w.infraRetry["j_sib"])
	}
}

func TestPeakWorkspaceBytesReported(t *testing.T) {
	w := newHoldWorld(t, "j_sib", "j_peak_ws")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done, _ := w.run(ctx)
	<-w.started
	w.wait(ctx, "complete j_peak_ws")
	close(w.gates["j_sib"])
	w.wait(ctx, "complete j_sib")
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if got := w.peakWorkspaceBytes["j_peak_ws"]; got != 77<<20 {
		t.Fatalf("peak_workspace_bytes = %d, want %d", got, 77<<20)
	}
	if got := w.peakWorkspaceBytes["j_sib"]; got != 0 {
		t.Fatalf("sibling reported peak_workspace_bytes = %d, want 0", got)
	}
}
