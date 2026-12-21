package controller

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/buildseal"
	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/protocol"
	"github.com/jerryfane/macserve/internal/source"
	"github.com/jerryfane/macserve/internal/worker"
)

func lifecycleRequest(t *testing.T, c *Controller, lease protocol.Lease, route string, value any) int {
	t.Helper()
	// The worker reports a result with its build seal; these tests exercise
	// the controller's completion, so the seal is empty.
	if result, ok := value.(worker.Result); ok && route == "/complete" {
		value = protocol.Completion{Result: result}
	}
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, protocol.Prefix+"/jobs/"+lease.Job.ID+route, bytes.NewReader(data))
	r = r.WithContext(context.WithValue(r.Context(), peerKey{}, true))
	r.Header.Set(protocol.EpochHeader, lease.Job.WorkerEpoch)
	r.Header.Set(protocol.LeaseHeader, lease.Token)
	w := httptest.NewRecorder()
	c.handler().ServeHTTP(w, r)
	return w.Code
}

func TestCleanupAndDeliveryRetainTerminalEvidence(t *testing.T) {
	for _, cause := range []string{"cancel", "deadline", "finalizing"} {
		t.Run(cause, func(t *testing.T) {
			f := newRuntime(t)
			c := f.controller
			c.options.HeartbeatTimeout = 100 * time.Millisecond
			c.options.CleanupTimeout = 2 * time.Second
			c.options.DeliveryTimeout = 2 * time.Second
			lease := f.lease(t, model.Build)
			start := time.Second
			want := model.Cancelled
			if cause == "deadline" {
				start = lease.Job.Deadline.Sub(f.now)
				want = model.TimedOut
			}
			f.offset.Store(int64(start))
			switch cause {
			case "cancel":
				if _, err := f.db.Cancel(context.Background(), lease.Job.ID, "operator", model.CancelReason{Source: model.CancelClient, Principal: "owner"}, c.options.Now()); err != nil {
					t.Fatal(err)
				}
			case "finalizing":
				want = model.Succeeded
				if status := lifecycleRequest(t, c, lease, "/stage", protocol.Stage{State: model.Finalizing}); status != http.StatusNoContent {
					t.Fatalf("finalizing stage: %d", status)
				}
			}
			c.checkActive(context.Background())
			// No heartbeats during two seconds of cleanup and most of delivery.
			// This is far beyond the ordinary lost-worker threshold.
			f.offset.Store(int64(start + 3900*time.Millisecond))
			c.checkActive(context.Background())
			job, err := f.db.Get(context.Background(), lease.Job.ID)
			if err != nil || job.State.Terminal() {
				t.Fatalf("live cleanup/delivery fenced: %+v %v", job, err)
			}
			result := f.result(t, lease)
			result.FinishedAt = c.options.Now()
			proof := f.artifact(t, lease.Job, "cleanup.log", []byte("bounded cleanup proof"))
			result.Artifacts = append(result.Artifacts, proof)
			if err := c.complete(context.Background(), lease.Job, result, buildseal.Envelope{}, "", 0); err != nil {
				t.Fatal(err)
			}
			job, err = f.db.Get(context.Background(), lease.Job.ID)
			if err != nil || job.State != want || !job.CleanupOK {
				t.Fatalf("terminal state: %+v %v", job, err)
			}
			var saved Completion
			if err := json.Unmarshal(job.Result, &saved); err != nil {
				t.Fatal(err)
			}
			if saved.Result.State != want || saved.Result.Artifacts[len(saved.Result.Artifacts)-1].SHA256 != proof.SHA256 {
				t.Fatalf("terminal evidence was discarded: %+v", saved)
			}
			file, _, err := c.Artifact(context.Background(), job.ID, proof.ID)
			if err != nil {
				t.Fatal(err)
			}
			data, err := io.ReadAll(file)
			file.Close()
			if err != nil || string(data) != "bounded cleanup proof" {
				t.Fatalf("cleanup artifact: %q %v", data, err)
			}
			service, err := f.db.ServiceState(context.Background())
			if err != nil || service.Quarantined {
				t.Fatalf("completed cleanup quarantined: %+v %v", service, err)
			}
		})
	}
}

// A completion the worker reports as its refusal of the job before it ran
// for a cause of the service's own (admission_refused, Studio 2026-11-13: an
// ACL census cut short on a loaded host) ends cancelled with cancel source
// worker_admission, which pull mode reruns (#119), and keeps the epoch. The
// same failure unflagged, a flagged one without cleanup_ok, and an unknown
// refusal are judged as before or refused.
func TestWorkerAdmissionRefusalEndsCancelledByService(t *testing.T) {
	const reason = "lane admission: registered tree ACL census unavailable"
	for name, tc := range map[string]struct {
		refusal string
		cleanup bool
		status  int
		state   model.State
	}{
		"refused":             {"acl_census_unavailable", true, http.StatusNoContent, model.Cancelled},
		"relaunch unverified": {"relaunch_unverified", true, http.StatusNoContent, model.Cancelled},
		"unflagged":           {"", true, http.StatusNoContent, model.Failed},
		"cleanup failed":      {"acl_census_unavailable", false, http.StatusNoContent, model.Failed},
		"unknown refusal":     {"disk_full", true, http.StatusBadRequest, ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRuntime(t)
			c := f.controller
			lease := f.lease(t, model.Build)
			result := f.result(t, lease)
			result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Failed, reason, tc.cleanup, nil
			completion := map[string]any{"result": result, "seal": buildseal.Envelope{}}
			if tc.refusal != "" {
				completion["admission_refused"] = tc.refusal
			}
			if status := lifecycleRequest(t, c, lease, "/complete", completion); status != tc.status {
				t.Fatalf("completion status %d, want %d", status, tc.status)
			}
			job, err := f.db.Get(context.Background(), lease.Job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.state == "" {
				if job.State.Terminal() || job.CancelRequested {
					t.Fatalf("refused completion changed the job: %+v", job)
				}
				return
			}
			if job.State != tc.state || job.CleanupOK != tc.cleanup {
				t.Fatalf("job %+v, want state %s", job, tc.state)
			}
			serviceCancelled := job.CancelReason != nil && job.CancelReason.Source == "worker_admission" && job.CancelReason.Detail == reason
			if serviceCancelled != (tc.state == model.Cancelled) {
				t.Fatalf("cancel reason %+v for state %s", job.CancelReason, job.State)
			}
			c.mu.Lock()
			fenced := c.epoch == ""
			c.mu.Unlock()
			if fenced == tc.cleanup {
				t.Fatalf("epoch fenced %v with cleanup_ok %v", fenced, tc.cleanup)
			}
		})
	}
}

// #214: a job the worker refused before it started because the worker
// drains (another job's cleanup unverified) returns to the queue untouched:
// queued with its lease, epoch, lane and deadline cleared, not cancelled,
// and its source removed; its epoch is fenced (durably too), so only the
// epoch the worker registers after its idle check claims again. A replay of
// the completion is refused as gone. A job whose own cleanup failed (fenced
// as before), one the worker reported running, and one whose cancellation
// was requested are judged as before.
func TestWorkerDrainRefusalReturnsJobToQueue(t *testing.T) {
	const reason = "worker draining: job-account cleanup must be verified when no job runs: job j_other cleanup unverified: job never started"
	for name, tc := range map[string]struct {
		cleanup bool
		running bool
		cancel  bool
		state   model.State
		fenced  bool
	}{
		"refused":         {cleanup: true, state: model.Queued, fenced: true},
		"cleanup failed":  {cleanup: false, state: model.Failed, fenced: true},
		"already running": {cleanup: true, running: true, state: model.Failed},
		"cancelled":       {cleanup: true, cancel: true, state: model.Cancelled},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRuntime(t)
			c := f.controller
			ctx := context.Background()
			lease := f.lease(t, model.Build)
			c.mu.Lock()
			epoch := c.epoch
			c.mu.Unlock()
			if tc.running {
				if code := lifecycleRequest(t, c, lease, "/stage", protocol.Stage{State: model.Running}); code != http.StatusNoContent {
					t.Fatalf("running stage status %d", code)
				}
			}
			if tc.cancel {
				if _, err := f.db.Cancel(ctx, lease.Job.ID, "operator", model.CancelReason{Source: model.CancelClient, Principal: "owner"}, c.options.Now()); err != nil {
					t.Fatal(err)
				}
			}
			result := f.result(t, lease)
			result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Failed, reason, tc.cleanup, nil
			completion, err := json.Marshal(map[string]any{"result": result, "seal": buildseal.Envelope{}, "admission_refused": "worker_draining"})
			if err != nil {
				t.Fatal(err)
			}
			// Only a requeue retires the epoch, and the worker rotates only on
			// this answer; a refusal judged otherwise is a plain 204 (#214
			// review: a cancel recorded first leaves the epoch valid).
			want := answer{code: http.StatusNoContent}
			if tc.state == model.Queued {
				want = retiredAnswer
			}
			if got := completeWith(c, lease, bytes.NewReader(completion)); got != want {
				t.Fatalf("completion answer %+v, want %+v", got, want)
			}
			job, err := f.db.Get(ctx, lease.Job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if job.State != tc.state {
				t.Fatalf("job %+v, want state %s", job, tc.state)
			}
			c.mu.Lock()
			fenced, active := c.epoch != epoch, len(c.active)
			c.mu.Unlock()
			if fenced != tc.fenced {
				t.Fatalf("epoch fenced %v, want %v", fenced, tc.fenced)
			}
			if active != 0 {
				t.Fatalf("%d executions still active", active)
			}
			if tc.state != model.Queued {
				return
			}
			if job.LeaseToken != "" || job.WorkerEpoch != "" || job.Lane != 0 || job.Deadline != nil || job.StartedAt != nil || job.CancelRequested || job.CancelReason != nil || len(job.Result) != 0 {
				t.Fatalf("requeued job kept its run: %+v", job)
			}
			if durable, err := f.db.EpochFenced(ctx, epoch); err != nil || !durable {
				t.Fatalf("refusing epoch not fenced in the store: %v %v", durable, err)
			}
			if _, err := os.Stat(filepath.Join(f.source.directory, lease.Job.ID+".tar")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("source export was not removed: %v", err)
			}
			if got := completeWith(c, lease, bytes.NewReader(completion)); got.code != http.StatusGone {
				t.Fatalf("replayed completion %+v, want 410", got)
			}
			replayed, err := f.db.Get(ctx, lease.Job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if replayed.State != model.Queued || replayed.LeaseToken != "" || replayed.CancelRequested || len(replayed.Result) != 0 {
				t.Fatalf("replay changed the job: %+v", replayed)
			}
		})
	}
}

// #201: a completion the worker reports as its own end of a stalled job
// ends cancelled with cancel source stalled, which pull mode reruns once,
// and keeps the reason distinct from an operator's cancel. With its cleanup
// unconfirmed it fails and fences the epoch, as any such completion does.
func TestStalledCompletionEndsCancelledByService(t *testing.T) {
	const reason = "stalled: no job output for 10m0s"
	for name, cleanup := range map[string]bool{"confirmed": true, "unconfirmed": false} {
		t.Run(name, func(t *testing.T) {
			f := newRuntime(t)
			lease := f.lease(t, model.Build)
			result := f.result(t, lease)
			result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Cancelled, reason, cleanup, nil
			if !cleanup {
				result.State = model.Failed
			}
			// The worker reports finalizing before its completion.
			for _, state := range []model.State{model.Running, model.Finalizing} {
				if code := lifecycleRequest(t, f.controller, lease, "/stage", protocol.Stage{State: state}); code != http.StatusNoContent {
					t.Fatalf("stage %s: %d", state, code)
				}
			}
			completion := map[string]any{"result": result, "seal": buildseal.Envelope{}, "stalled": true}
			if status := lifecycleRequest(t, f.controller, lease, "/complete", completion); status != http.StatusNoContent {
				t.Fatalf("completion status %d", status)
			}
			job, err := f.db.Get(context.Background(), lease.Job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if job.CancelReason == nil || job.CancelReason.Source != "stalled" || job.CancelReason.Detail != reason {
				t.Fatalf("cancel reason %+v", job.CancelReason)
			}
			want, wantReason := model.Cancelled, reason
			if !cleanup {
				want = model.Failed
			}
			if job.State != want || job.CleanupOK != cleanup || cleanup && job.Reason != wantReason {
				t.Fatalf("job %s %q cleanup_ok %v, want %s", job.State, job.Reason, job.CleanupOK, want)
			}
		})
	}
}

// #237 redesign: a failed completion carrying infra_retry=runner_launch_refused
// stays failed with its original reason and no cancellation record, persisting
// the retry hint in the same lease-bound completion transaction. With cleanup
// unconfirmed it stays failed without recording the hint.
func TestRunnerLaunchRefusedCompletionEndsFailedWithInfraRetry(t *testing.T) {
	const reason = "command failed: exit 65 signal "
	for name, cleanup := range map[string]bool{"confirmed": true, "unconfirmed": false} {
		t.Run(name, func(t *testing.T) {
			f := newRuntime(t)
			lease := f.lease(t, model.SimulatorUITest)
			result := f.result(t, lease)
			code := 65
			result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Failed, reason, cleanup, &code
			for _, state := range []model.State{model.Running, model.Finalizing} {
				if code := lifecycleRequest(t, f.controller, lease, "/stage", protocol.Stage{State: state}); code != http.StatusNoContent {
					t.Fatalf("stage %s: %d", state, code)
				}
			}
			completion := map[string]any{"result": result, "seal": buildseal.Envelope{}, "infra_retry": model.InfraRetryRunnerLaunchRefused}
			if status := lifecycleRequest(t, f.controller, lease, "/complete", completion); status != http.StatusNoContent {
				t.Fatalf("completion status %d", status)
			}
			job, err := f.db.Get(context.Background(), lease.Job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if job.CancelRequested || job.CancelReason != nil {
				t.Fatalf("unexpected cancellation on failed completion: cancel_requested=%v cancel_reason=%+v", job.CancelRequested, job.CancelReason)
			}
			wantHint := model.InfraRetryRunnerLaunchRefused
			if !cleanup {
				wantHint = ""
			}
			if job.State != model.Failed || job.CleanupOK != cleanup || (cleanup && job.Reason != reason) || job.InfraRetry != wantHint {
				t.Fatalf("job state=%s reason=%q cleanup_ok=%v infra_retry=%q, want failed %q %v %q", job.State, job.Reason, job.CleanupOK, job.InfraRetry, reason, cleanup, wantHint)
			}
		})
	}
}

func TestStalledTakesPrecedenceOverInfraRetry(t *testing.T) {
	f := newRuntime(t)
	lease := f.lease(t, model.SimulatorUITest)
	result := f.result(t, lease)
	code := 65
	result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Cancelled, "stalled after 15m0s without output", true, &code
	for _, state := range []model.State{model.Running, model.Finalizing} {
		if status := lifecycleRequest(t, f.controller, lease, "/stage", protocol.Stage{State: state}); status != http.StatusNoContent {
			t.Fatalf("stage %s: %d", state, status)
		}
	}
	completion := map[string]any{
		"result":      result,
		"seal":        buildseal.Envelope{},
		"stalled":     true,
		"infra_retry": model.InfraRetryRunnerLaunchRefused,
	}
	if status := lifecycleRequest(t, f.controller, lease, "/complete", completion); status != http.StatusNoContent {
		t.Fatalf("completion status %d", status)
	}
	job, err := f.db.Get(context.Background(), lease.Job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if job.CancelReason == nil || job.CancelReason.Source != model.CancelStalled {
		t.Fatalf("cancel reason %+v, want source %s", job.CancelReason, model.CancelStalled)
	}
	if job.State != model.Cancelled || job.Reason != result.Reason || job.InfraRetry != "" {
		t.Fatalf("job %s %q infra_retry=%q, want cancelled %q with empty hint", job.State, job.Reason, job.InfraRetry, result.Reason)
	}
}

// Ported review-239 probe: a rejected completion (HTTP 400) never mutates the
// job's cancel state or persists infra_retry before validation succeeds.
func TestReview239RejectedCompletionDoesNotRecordWorkerStop(t *testing.T) {
	for name, mutate := range map[string]func(*worker.Result, map[string]any){
		"invalid_state": func(r *worker.Result, body map[string]any) {
			r.State = model.State("invalid")
			body["result"] = *r
			body["infra_retry"] = model.InfraRetryRunnerLaunchRefused
		},
		"invalid_infra_retry": func(r *worker.Result, body map[string]any) {
			r.State = model.Failed
			body["result"] = *r
			body["infra_retry"] = "bogus_hint"
		},
		"stalled_with_succeeded_and_infra_retry": func(r *worker.Result, body map[string]any) {
			r.State = model.Succeeded
			body["result"] = *r
			body["stalled"] = true
			body["infra_retry"] = model.InfraRetryRunnerLaunchRefused
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRuntime(t)
			lease := f.lease(t, model.SimulatorUITest)
			result := f.result(t, lease)
			code := 65
			result.Reason, result.CleanupOK, result.ExitCode = "bad completion", true, &code
			for _, state := range []model.State{model.Running, model.Finalizing} {
				if status := lifecycleRequest(t, f.controller, lease, "/stage", protocol.Stage{State: state}); status != http.StatusNoContent {
					t.Fatalf("stage %s: %d", state, status)
				}
			}
			body := map[string]any{"seal": buildseal.Envelope{}}
			mutate(&result, body)
			if status := lifecycleRequest(t, f.controller, lease, "/complete", body); status != http.StatusBadRequest {
				t.Fatalf("completion status %d, want 400", status)
			}
			job, err := f.db.Get(context.Background(), lease.Job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if job.State != model.Finalizing || job.CancelRequested || job.CancelReason != nil || job.InfraRetry != "" {
				t.Fatalf("rejected completion mutated job: state=%s cancel_requested=%v cancel_reason=%+v infra_retry=%q", job.State, job.CancelRequested, job.CancelReason, job.InfraRetry)
			}
		})
	}
}

// Ported review-241 probe: completion intake must bind runner_launch_refused
// only to a simulator_ui_test job whose worker-reported state is failed.
func TestReview241RetryHintIntakeProbe(t *testing.T) {
	t.Run("non_ui_failed_build", func(t *testing.T) {
		f := newRuntime(t)
		lease := f.lease(t, model.Build)
		result := f.result(t, lease)
		code := 65
		result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Failed, "build failed", true, &code
		for _, state := range []model.State{model.Running, model.Finalizing} {
			if status := lifecycleRequest(t, f.controller, lease, "/stage", protocol.Stage{State: state}); status != http.StatusNoContent {
				t.Fatalf("stage %s: %d", state, status)
			}
		}
		completion := map[string]any{"result": result, "seal": buildseal.Envelope{}, "infra_retry": model.InfraRetryRunnerLaunchRefused}
		if status := lifecycleRequest(t, f.controller, lease, "/complete", completion); status != http.StatusBadRequest {
			t.Fatalf("non-UI failed completion with infra_retry status = %d, want 400", status)
		}
		job, err := f.db.Get(context.Background(), lease.Job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.InfraRetry != "" {
			t.Fatalf("non-UI job persisted infra_retry=%q, want empty", job.InfraRetry)
		}
	})

	t.Run("ui_reported_success_downgraded_to_failed", func(t *testing.T) {
		f := newRuntime(t)
		lease := f.lease(t, model.SimulatorUITest)
		result := f.result(t, lease)
		// Worker reports Succeeded with bad exit code so controller downgrades it to Failed.
		code := 1
		result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Succeeded, "", true, &code
		for _, state := range []model.State{model.Running, model.Finalizing} {
			if status := lifecycleRequest(t, f.controller, lease, "/stage", protocol.Stage{State: state}); status != http.StatusNoContent {
				t.Fatalf("stage %s: %d", state, status)
			}
		}
		completion := map[string]any{"result": result, "seal": buildseal.Envelope{}, "infra_retry": model.InfraRetryRunnerLaunchRefused}
		if status := lifecycleRequest(t, f.controller, lease, "/complete", completion); status != http.StatusBadRequest {
			t.Fatalf("reported-success completion with infra_retry status = %d, want 400", status)
		}
		job, err := f.db.Get(context.Background(), lease.Job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.InfraRetry != "" {
			t.Fatalf("reported-success job persisted infra_retry=%q, want empty", job.InfraRetry)
		}
	})

	// #243: a failed build completion carrying both a valid admission refusal
	// and the UI-only retry hint must be rejected with 400 before any lease
	// mutation (preparing -> cancelling, source worker_admission).
	t.Run("build_admission_refusal_with_ui_retry_hint_does_not_mutate_lease", func(t *testing.T) {
		f := newRuntime(t)
		lease := f.lease(t, model.Build)
		result := f.result(t, lease)
		code := 65
		result.State, result.Reason, result.CleanupOK, result.ExitCode = model.Failed, "acl census unavailable", true, &code
		completion := map[string]any{
			"result":            result,
			"seal":              buildseal.Envelope{},
			"admission_refused": protocol.AdmissionACLCensusUnavailable,
			"infra_retry":       model.InfraRetryRunnerLaunchRefused,
		}
		if status := lifecycleRequest(t, f.controller, lease, "/complete", completion); status != http.StatusBadRequest {
			t.Fatalf("completion status = %d, want 400", status)
		}
		job, err := f.db.Get(context.Background(), lease.Job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.State != model.Preparing || job.CancelRequested || job.CancelReason != nil || job.InfraRetry != "" {
			t.Fatalf("rejected completion mutated lease: state=%s cancel_requested=%v cancel_reason=%+v infra_retry=%q", job.State, job.CancelRequested, job.CancelReason, job.InfraRetry)
		}
	})
}

func TestFinalizingHeartbeatsCannotExtendBound(t *testing.T) {
	f := newRuntime(t)
	c := f.controller
	c.options.CleanupTimeout = time.Second
	c.options.DeliveryTimeout = time.Second
	c.options.HeartbeatTimeout = 100 * time.Millisecond
	lease := f.lease(t, model.Build)
	for _, elapsed := range []time.Duration{0, time.Second, 2101 * time.Millisecond} {
		f.offset.Store(int64(elapsed))
		if status := lifecycleRequest(t, c, lease, "/stage", protocol.Stage{State: model.Finalizing}); status != http.StatusNoContent {
			t.Fatalf("stage status %d", status)
		}
		if status := lifecycleRequest(t, c, lease, "/heartbeat", struct{}{}); status != http.StatusOK {
			t.Fatalf("heartbeat status %d", status)
		}
		c.checkActive(context.Background())
	}
	job, err := f.db.Get(context.Background(), lease.Job.ID)
	service, stateErr := f.db.ServiceState(context.Background())
	if err != nil || stateErr != nil || job.State != model.Interrupted || !service.Quarantined {
		t.Fatalf("finalization extended forever: %+v %+v %v %v", job, service, err, stateErr)
	}
}

// An ios_archive job's worker seals and exports its archive in its own
// window after the job has stopped, so its finalizing lease outlives the
// cleanup and delivery bound by worker.ArchiveEvidenceTimeout, and no more.
func TestArchiveFinalizingIncludesArchiveEvidenceWindow(t *testing.T) {
	f := newRuntime(t)
	c := f.controller
	c.options.CleanupTimeout = time.Second
	c.options.DeliveryTimeout = time.Second
	c.options.HeartbeatTimeout = 100 * time.Millisecond
	template := model.Template{ID: "org-archive-v1", Version: 1, Kind: model.IOSArchive, Owners: []string{"example-org"}, Xcode: model.Xcode{Version: "27.0", Build: "27A100"}, DeveloperDir: "/Applications/ExampleToolchain.app/Contents/Developer", MemoryLimitMiB: 512}
	registry, err := profiles.New(nil, []model.Template{template})
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 40)
	admission, err := registry.Resolve(model.Request{Repo: "example-org/example-app", SHA: sha, Kind: model.IOSArchive, Profile: template.ID, Xcode: template.Xcode, Release: &model.ReleaseRequest{BuildName: "1.0", BuildNumber: "1"}})
	if err != nil {
		t.Fatal(err)
	}
	admission.ReleaseProvenance = &model.ReleaseProvenance{RepositoryID: 1, DefaultBranch: "main", HeadSHA: sha, ResolvedAt: f.now.UTC(), Source: model.ProvenanceGitHubApp}
	if _, _, err := f.db.Enqueue(context.Background(), "owner", "archive", admission, f.now); err != nil {
		t.Fatal(err)
	}
	lease := f.dispatch(t)
	bound := 2100*time.Millisecond + worker.ArchiveEvidenceTimeout
	for _, elapsed := range []time.Duration{0, bound, bound + time.Millisecond} {
		f.offset.Store(int64(elapsed))
		if elapsed == 0 {
			if status := lifecycleRequest(t, c, lease, "/stage", protocol.Stage{State: model.Finalizing}); status != http.StatusNoContent {
				t.Fatalf("stage status %d", status)
			}
		}
		c.checkActive(context.Background())
		job, err := f.db.Get(context.Background(), lease.Job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if interrupted := job.State == model.Interrupted; interrupted != (elapsed > bound) {
			t.Fatalf("after %s: %s", elapsed, job.State)
		}
	}
}

func TestSourceTransferHasIndependentBoundedWriteBudget(t *testing.T) {
	for _, expires := range []bool{false, true} {
		t.Run(fmt.Sprintf("expires=%t", expires), func(t *testing.T) {
			f := newRuntime(t)
			c := f.controller
			c.options.BrokerUID = uint32(os.Geteuid())
			c.requestTimeout = 20 * time.Millisecond
			lease := f.lease(t, model.Build)
			data := bytes.Repeat([]byte("source transfer bytes\n"), 1<<19)
			if err := os.WriteFile(c.active[0].source.Path, data, 0600); err != nil {
				t.Fatal(err)
			}
			c.options.SourceTimeout = 3 * time.Second
			c.options.HeartbeatTimeout = 10 * time.Millisecond
			if expires {
				c.options.SourceTimeout = 30 * time.Millisecond
			}
			runUnix(t, c)
			conn, err := net.Dial("unix", c.options.Socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(conn, "GET %s/jobs/%s/source HTTP/1.1\r\nHost: controller\r\n%s: %s\r\n%s: %s\r\nConnection: close\r\n\r\n", protocol.Prefix, lease.Job.ID, protocol.EpochHeader, lease.Job.WorkerEpoch, protocol.LeaseHeader, lease.Token); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			response, err := http.ReadResponse(reader, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				t.Fatalf("source status %d", response.StatusCode)
			}
			// Larger than the socket send buffer: the server must still be writing
			// after the ordinary RPC deadline, without any minute-long sleep.
			time.Sleep(100 * time.Millisecond)
			received, readErr := io.ReadAll(response.Body)
			if expires {
				if readErr == nil || len(received) == len(data) {
					t.Fatalf("source budget did not bound stalled transfer: bytes=%d err=%v", len(received), readErr)
				}
			} else if readErr != nil || sha256.Sum256(received) != sha256.Sum256(data) {
				t.Fatalf("ordinary RPC deadline truncated source: bytes=%d err=%v", len(received), readErr)
			}
		})
	}
}

type retrySource struct {
	*fakeSource
	fail         atomic.Bool
	calls        atomic.Int64
	prepareFails bool
}

func (s *retrySource) Prepare(ctx context.Context, job model.Job) (source.Descriptor, error) {
	descriptor, err := s.fakeSource.Prepare(ctx, job)
	if err == nil && s.prepareFails {
		err = errors.New("source verification failed")
	}
	return descriptor, err
}

func (s *retrySource) Remove(id string) error {
	s.calls.Add(1)
	if s.fail.Load() {
		return errors.New("protected cleanup refused")
	}
	return s.fakeSource.Remove(id)
}

func TestSourceCleanupDebtSurvivesRegistrationAndRestart(t *testing.T) {
	f := newRuntime(t)
	c := f.controller
	provider := &retrySource{fakeSource: f.source}
	provider.fail.Store(true)
	c.options.Source = provider
	lease := f.lease(t, model.Build)
	service, err := f.db.ServiceState(context.Background())
	if err != nil || service.Quarantined {
		t.Fatalf("active source intent blocked its own lease: %+v %v", service, err)
	}
	result := f.result(t, lease)
	if err := c.complete(context.Background(), lease.Job, result, buildseal.Envelope{}, "", 0); err != nil {
		t.Fatal(err)
	}
	completed, err := f.db.Get(context.Background(), lease.Job.ID)
	if err != nil || completed.State != model.Succeeded || !completed.CleanupOK {
		t.Fatalf("controller debt rewrote worker evidence: %+v %v", completed, err)
	}
	if err := c.register(context.Background(), protocol.Registration{Epoch: "epoch-b", Quiescent: true}); err != nil {
		t.Fatal(err)
	}
	service, err = f.db.ServiceState(context.Background())
	if err != nil || !service.Quarantined {
		t.Fatalf("registration cleared source debt: %+v %v", service, err)
	}
	f.enqueue(t, "waiting", model.Build)
	if _, err := f.db.Claim(context.Background(), "epoch-b", f.now, 1, false, testGate); !errors.Is(err, store.ErrNoJob) {
		t.Fatalf("source debt allowed direct claim: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := New(c.options)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if provider.calls.Load() != 2 {
		t.Fatalf("restart did not retry terminal source export: %d", provider.calls.Load())
	}
	service, err = f.db.ServiceState(context.Background())
	if err != nil || !service.Quarantined {
		t.Fatalf("restart lost source debt: %+v %v", service, err)
	}
	provider.fail.Store(false)
	if err := reopened.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	service, err = f.db.ServiceState(context.Background())
	if err != nil || service.Quarantined {
		t.Fatalf("successful retry retained controller quarantine: %+v %v", service, err)
	}
	if _, err := os.Stat(filepath.Join(f.source.directory, lease.Job.ID+".tar")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("source export was not removed: %v", err)
	}
	after, err := f.db.Get(context.Background(), lease.Job.ID)
	if err != nil || !bytes.Equal(after.Result, completed.Result) || after.State != completed.State || after.CleanupOK != completed.CleanupOK {
		t.Fatalf("cleanup retry rewrote terminal evidence: %+v %v", after, err)
	}
}

func TestPreparationCleanupFailureRetiresEpochWithoutWorkerDebt(t *testing.T) {
	f := newRuntime(t)
	provider := &retrySource{fakeSource: f.source, prepareFails: true}
	provider.fail.Store(true)
	c := f.controller
	c.options.Source = provider
	job := f.enqueue(t, "preparation", model.Build)
	if err := c.register(context.Background(), protocol.Registration{Epoch: "epoch-a", Quiescent: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.next(context.Background(), "epoch-a", nil); err != nil {
		t.Fatal(err)
	}
	c.prep.Wait()
	if _, err := c.next(context.Background(), "epoch-a", nil); !errors.Is(err, store.ErrLease) {
		t.Fatalf("uncertain preparation epoch kept polling: %v", err)
	}
	if err := c.register(context.Background(), protocol.Registration{Epoch: "epoch-a", Quiescent: true}); !errors.Is(err, store.ErrLease) {
		t.Fatalf("uncertain preparation epoch re-registered: %v", err)
	}
	provider.fail.Store(false)
	if err := c.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	service, err := f.db.ServiceState(context.Background())
	if err != nil || service.Quarantined {
		t.Fatalf("controller cleanup left spurious worker debt: %+v %v", service, err)
	}
	persisted, err := f.db.Get(context.Background(), job.ID)
	if err != nil || persisted.State != model.Failed || persisted.CleanupOK {
		t.Fatalf("cleanup retry rewrote preparation history: %+v %v", persisted, err)
	}
}

func TestSourceRecoveryCannotClearWorkerUncertainty(t *testing.T) {
	f := newRuntime(t)
	provider := &retrySource{fakeSource: f.source}
	provider.fail.Store(true)
	f.controller.options.Source = provider
	lease := f.lease(t, model.Build)
	result := f.result(t, lease)
	result.CleanupOK = false
	if err := f.controller.complete(context.Background(), lease.Job, result, buildseal.Envelope{}, "", 0); err != nil {
		t.Fatal(err)
	}
	provider.fail.Store(false)
	if err := f.controller.sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	service, err := f.db.ServiceState(context.Background())
	if err != nil || !service.Quarantined {
		t.Fatalf("source retry acknowledged worker processes: %+v %v", service, err)
	}
	if err := f.controller.register(context.Background(), protocol.Registration{Epoch: "epoch-b", Quiescent: true}); err != nil {
		t.Fatal(err)
	}
	service, err = f.db.ServiceState(context.Background())
	if err != nil || service.Quarantined {
		t.Fatalf("independent worker recovery failed: %+v %v", service, err)
	}
}

func TestRetentionReclaimsUnderDiskPressureButHonorsOwnerPause(t *testing.T) {
	for _, pause := range []string{"none", "service", "marker", "unknown"} {
		t.Run(pause, func(t *testing.T) {
			f := newRuntime(t)
			lease := f.lease(t, model.Build)
			result := f.result(t, lease)
			if err := f.controller.complete(context.Background(), lease.Job, result, buildseal.Envelope{}, "", 0); err != nil {
				t.Fatal(err)
			}
			f.offset.Store(int64(8 * 24 * time.Hour))
			blockers := []string{"disk_emergency"}
			switch pause {
			case "service":
				if _, err := f.db.Pause(context.Background(), "owner benchmark", "drain", "admin", nil, f.controller.options.Now()); err != nil {
					t.Fatal(err)
				}
			case "marker":
				blockers = append(blockers, "owner_pause")
			case "unknown":
				blockers = append(blockers, "isolation_unavailable")
			}
			f.controller.options.Gate = func(context.Context) (health.GateState, error) {
				return health.GateState{Blockers: blockers, CancelActive: true}, nil
			}
			if err := f.controller.sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			_, err := os.Stat(filepath.Join(f.controller.options.Root, "artifacts", lease.Job.ID, result.Artifacts[0].ID))
			if pause == "none" && !errors.Is(err, os.ErrNotExist) || pause != "none" && err != nil {
				t.Fatalf("retention under %s: %v", pause, err)
			}
		})
	}
}

func TestPeakWorkspaceBytesCompletionRoundTripAndValidation(t *testing.T) {
	f := newRuntime(t)
	lease := f.lease(t, model.Build)
	result := f.result(t, lease)
	for _, state := range []model.State{model.Running, model.Finalizing} {
		if status := lifecycleRequest(t, f.controller, lease, "/stage", protocol.Stage{State: state}); status != http.StatusNoContent {
			t.Fatalf("stage %s: %d", state, status)
		}
	}
	// Negative peak_workspace_bytes must be rejected with HTTP 400.
	bad := map[string]any{"result": result, "seal": buildseal.Envelope{}, "peak_workspace_bytes": -1}
	if status := lifecycleRequest(t, f.controller, lease, "/complete", bad); status != http.StatusBadRequest {
		t.Fatalf("negative peak_workspace_bytes status = %d, want 400", status)
	}
	job, err := f.db.Get(context.Background(), lease.Job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if job.State != model.Finalizing || job.PeakWorkspaceBytes != 0 {
		t.Fatalf("rejected completion mutated job: state=%s peak=%d", job.State, job.PeakWorkspaceBytes)
	}
	const wantPeak int64 = 42 << 20
	good := protocol.Completion{Result: result, Seal: buildseal.Envelope{}, PeakWorkspaceBytes: wantPeak}
	if status := lifecycleRequest(t, f.controller, lease, "/complete", good); status != http.StatusNoContent {
		t.Fatalf("valid completion status = %d, want 204", status)
	}
	job, err = f.db.Get(context.Background(), lease.Job.ID)
	if err != nil {
		t.Fatal(err)
	}
	if job.State != model.Succeeded || job.PeakWorkspaceBytes != wantPeak {
		t.Fatalf("completed job state=%s peak_workspace_bytes=%d, want succeeded %d", job.State, job.PeakWorkspaceBytes, wantPeak)
	}
}
