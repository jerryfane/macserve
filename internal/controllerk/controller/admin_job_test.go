package controller

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/buildseal"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/protocol"
	"github.com/jerryfane/macserve/internal/worker"
)

func (f *runtimeFixture) sendHeartbeat(t *testing.T, lease protocol.Lease) protocol.Heartbeat {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, protocol.Prefix+"/jobs/"+lease.Job.ID+"/heartbeat", strings.NewReader(`{}`))
	req.SetPathValue("job", lease.Job.ID)
	req.Header.Set(protocol.EpochHeader, lease.Job.WorkerEpoch)
	req.Header.Set(protocol.LeaseHeader, lease.Token)
	rec := httptest.NewRecorder()
	f.controller.heartbeat(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("heartbeat status %d: %s", rec.Code, rec.Body.String())
	}
	var pulse protocol.Heartbeat
	if err := json.Unmarshal(rec.Body.Bytes(), &pulse); err != nil {
		t.Fatal(err)
	}
	return pulse
}

func (f *runtimeFixture) leaseWithTimeout(t *testing.T, kind model.Kind, timeoutSeconds int, buildForTesting bool) protocol.Lease {
	t.Helper()
	ctx := context.Background()
	xcode := model.Xcode{Version: "27.0", Build: "27A100"}
	var sim *model.Simulator
	if kind.UsesSimulator() {
		sim = &model.Simulator{Runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-0", RuntimeBuild: "24A100", DeviceType: "com.apple.CoreSimulator.SimDeviceType.iPhone-18"}
	}
	profile := model.Profile{
		ID:                    "prof-" + string(kind),
		Version:               1,
		Repo:                  "example-org/example-app",
		Kind:                  kind,
		Xcode:                 xcode,
		DeveloperDir:          "/Applications/Xcode.app/Contents/Developer",
		Simulator:             sim,
		WorkDir:               ".",
		Run:                   model.Command{Executable: "/usr/bin/true"},
		DefaultTimeoutSeconds: timeoutSeconds,
		MaxTimeoutSeconds:     max(timeoutSeconds, 3600),
		MemoryLimitMiB:        8192,
		BuildForTesting:       buildForTesting,
	}
	if buildForTesting {
		profile.WorkDir = ""
		profile.Run = model.Command{}
		profile.Template = &model.Template{
			ID:                    profile.ID,
			Version:               1,
			Kind:                  model.Build,
			Owners:                []string{"example-org"},
			Xcode:                 xcode,
			DeveloperDir:          profile.DeveloperDir,
			DefaultTimeoutSeconds: timeoutSeconds,
			MaxTimeoutSeconds:     profile.MaxTimeoutSeconds,
			MemoryLimitMiB:        8192,
		}
	}
	digest, err := profile.SnapshotDigest()
	if err != nil {
		t.Fatal(err)
	}
	req := model.Request{
		Repo:            profile.Repo,
		SHA:             strings.Repeat("a", 40),
		Kind:            kind,
		Profile:         profile.ID,
		Xcode:           xcode,
		Simulator:       sim,
		BuildForTesting: buildForTesting,
		TimeoutSeconds:  timeoutSeconds,
	}
	if _, _, err := f.db.Enqueue(ctx, "coordinator", "key-"+t.Name()+"-"+string(kind), model.Admission{Request: req, Profile: profile, ProfileDigest: digest}, f.controller.options.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.controller.register(ctx, protocol.Registration{Epoch: "epoch-1", Quiescent: true}); err != nil {
		t.Fatal(err)
	}
	var lease *protocol.Lease
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var err error
		lease, err = f.controller.next(ctx, "epoch-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if lease != nil {
			break
		}
	}
	if lease == nil {
		t.Fatal("lease was not delivered")
	}
	return *lease
}

func TestAdminJobPauseEligibility(t *testing.T) {
	ctx := context.Background()

	// Simulator job: pause refused (422), qos accepted.
	t.Run("simulator_job", func(t *testing.T) {
		f := newRuntime(t)
		lease := f.leaseWithTimeout(t, model.SimulatorUITest, 1800, false)
		if _, err := f.controller.PauseJob(ctx, lease.Job.ID); !errors.Is(err, ErrJobPauseUnsupported) {
			t.Fatalf("pause simulator job: got %v, want ErrJobPauseUnsupported", err)
		}
		status, err := f.controller.SetJobQoS(ctx, lease.Job.ID, protocol.QoSBackground)
		if err != nil || status.Mode != protocol.QoSBackground {
			t.Fatalf("qos simulator job: %+v %v", status, err)
		}
		pulse := f.sendHeartbeat(t, lease)
		if pulse.QoS != protocol.QoSBackground || pulse.Paused {
			t.Fatalf("heartbeat after qos: %+v", pulse)
		}
	})

	// BuildForTesting job: pause refused (422).
	t.Run("build_for_testing", func(t *testing.T) {
		f := newRuntime(t)
		lease := f.leaseWithTimeout(t, model.Build, 1800, true)
		if _, err := f.controller.PauseJob(ctx, lease.Job.ID); !errors.Is(err, ErrJobPauseUnsupported) {
			t.Fatalf("pause build_for_testing: got %v, want ErrJobPauseUnsupported", err)
		}
	})

	// Plain build with < 10 min remaining: pause refused (409).
	t.Run("less_than_10m_remaining", func(t *testing.T) {
		f := newRuntime(t)
		lease := f.leaseWithTimeout(t, model.Build, 540, false) // 9 min
		if _, err := f.controller.PauseJob(ctx, lease.Job.ID); !errors.Is(err, ErrJobPauseDeadline) {
			t.Fatalf("pause <10m: got %v, want ErrJobPauseDeadline", err)
		}
	})

	// Queued (not running) job: qos and pause refused with ErrJobNotRunning.
	t.Run("not_running", func(t *testing.T) {
		f := newRuntime(t)
		xcode := model.Xcode{Version: "27.0", Build: "27A100"}
		profile := model.Profile{ID: "build-v1", Version: 1, Repo: "example-org/example-app", Kind: model.Build, Xcode: xcode, DeveloperDir: "/Applications/Xcode.app/Contents/Developer", WorkDir: ".", Run: model.Command{Executable: "/usr/bin/true"}, DefaultTimeoutSeconds: 1800, MaxTimeoutSeconds: 3600, MemoryLimitMiB: 8192}
		digest, _ := profile.SnapshotDigest()
		job, _, err := f.db.Enqueue(ctx, "coordinator", "queued-key", model.Admission{
			Request:       model.Request{Repo: profile.Repo, SHA: strings.Repeat("a", 40), Kind: model.Build, Profile: profile.ID, Xcode: xcode, TimeoutSeconds: 1800},
			Profile:       profile,
			ProfileDigest: digest,
		}, f.controller.options.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.controller.SetJobQoS(ctx, job.ID, protocol.QoSBackground); !errors.Is(err, ErrJobNotRunning) {
			t.Fatalf("qos queued: got %v, want ErrJobNotRunning", err)
		}
		if _, err := f.controller.PauseJob(ctx, job.ID); !errors.Is(err, ErrJobNotRunning) {
			t.Fatalf("pause queued: got %v, want ErrJobNotRunning", err)
		}
	})
}

func TestAdminJobPauseFreezeExtendOnceAndReceipt(t *testing.T) {
	ctx := context.Background()
	f := newRuntime(t)
	var sealedJob model.Job
	f.controller.options.Seal = func(_ context.Context, job model.Job, _ worker.Result, _ Sealing) (json.RawMessage, error) {
		sealedJob = job
		return json.RawMessage(`{"ok":true}`), nil
	}
	// 15 minute deadline so pausing is eligible (>= 10 min).
	lease := f.leaseWithTimeout(t, model.Build, 900, false)
	origDeadline := *lease.Job.Deadline

	// Pause at t+1m.
	f.offset.Store(int64(time.Minute))
	pStatus, err := f.controller.PauseJob(ctx, lease.Job.ID)
	if err != nil || !pStatus.Paused {
		t.Fatalf("pause: %+v %v", pStatus, err)
	}

	// Advance clock to t+20m (past the original 15m deadline!).
	// Heartbeat must report Paused=true, Cancel=false; monitor must NOT cancel.
	f.offset.Store(int64(20 * time.Minute))
	pulse := f.sendHeartbeat(t, lease)
	if !pulse.Paused || pulse.Cancel {
		t.Fatalf("heartbeat while paused past original deadline: %+v", pulse)
	}
	f.controller.checkActive(ctx)
	job, err := f.db.Get(ctx, lease.Job.ID)
	if err != nil || job.CancelRequested {
		t.Fatalf("monitor cancelled paused job: cancel=%t err=%v", job.CancelRequested, err)
	}

	// Resume at t+20m (19m paused): deadline extends by exactly 19m.
	rStatus, err := f.controller.ResumeJob(ctx, lease.Job.ID)
	if err != nil || rStatus.Paused {
		t.Fatalf("resume: %+v %v", rStatus, err)
	}
	wantDeadline := origDeadline.Add(19 * time.Minute)
	if rStatus.Deadline == nil || !rStatus.Deadline.Equal(wantDeadline) {
		t.Fatalf("resumed deadline %v, want %v", rStatus.Deadline, wantDeadline)
	}
	// Calling ResumeJob a second time must NOT extend again.
	rStatus2, err := f.controller.ResumeJob(ctx, lease.Job.ID)
	if err != nil || rStatus2.Deadline == nil || !rStatus2.Deadline.Equal(wantDeadline) {
		t.Fatalf("second resume changed deadline: %+v %v", rStatus2, err)
	}
	// Store row and heartbeat both carry the extended deadline.
	job, err = f.db.Get(ctx, lease.Job.ID)
	if err != nil || job.Deadline == nil || !job.Deadline.Equal(wantDeadline) {
		t.Fatalf("store deadline %v, want %v", job.Deadline, wantDeadline)
	}
	pulse = f.sendHeartbeat(t, lease)
	if pulse.Paused || pulse.Cancel || !pulse.Deadline.Equal(wantDeadline) {
		t.Fatalf("heartbeat after resume: %+v, want deadline %v", pulse, wantDeadline)
	}

	// Complete the job and verify PausedIntervals is passed to Seal and stored in Completion.
	zero := 0
	started := *lease.Job.StartedAt
	res := worker.Result{
		State:      model.Succeeded,
		ExitCode:   &zero,
		CleanupOK:  true,
		StartedAt:  started,
		FinishedAt: f.controller.options.Now(),
		Source:     lease.Source,
	}
	if err := f.controller.complete(ctx, job, res, buildseal.Envelope{}, "", 0); err != nil {
		t.Fatalf("complete: %v", err)
	}
	if len(sealedJob.PausedIntervals) != 1 || sealedJob.PausedIntervals[0].ResumedAt.Sub(sealedJob.PausedIntervals[0].PausedAt) != 19*time.Minute {
		t.Fatalf("sealed paused intervals: %+v", sealedJob.PausedIntervals)
	}
	finished, err := f.db.Get(ctx, lease.Job.ID)
	if err != nil {
		t.Fatal(err)
	}
	var comp Completion
	if err := json.Unmarshal(finished.Result, &comp); err != nil {
		t.Fatal(err)
	}
	if len(comp.PausedIntervals) != 1 {
		t.Fatalf("completion paused intervals: %+v", comp.PausedIntervals)
	}
}

func TestAdminJobAutoResumeAndAutoRevertAt30Min(t *testing.T) {
	ctx := context.Background()
	f := newRuntime(t)
	lease := f.leaseWithTimeout(t, model.Build, 1200, false) // 20 min
	origDeadline := *lease.Job.Deadline

	if _, err := f.controller.SetJobQoS(ctx, lease.Job.ID, protocol.QoSBackground); err != nil {
		t.Fatal(err)
	}
	if _, err := f.controller.PauseJob(ctx, lease.Job.ID); err != nil {
		t.Fatal(err)
	}
	// At 29m59s: still paused and still background QoS.
	f.offset.Store(int64(29*time.Minute + 59*time.Second))
	pulse := f.sendHeartbeat(t, lease)
	if !pulse.Paused || pulse.QoS != protocol.QoSBackground || pulse.Cancel {
		t.Fatalf("at 29m59s: %+v", pulse)
	}
	// At 30m: monitor auto-resumes (extending deadline by 30m) and auto-reverts QoS.
	f.offset.Store(int64(30 * time.Minute))
	f.controller.checkActive(ctx)
	pulse = f.sendHeartbeat(t, lease)
	if pulse.Paused || pulse.QoS != "" || pulse.Cancel {
		t.Fatalf("at 30m after monitor: %+v", pulse)
	}
	wantDeadline := origDeadline.Add(30 * time.Minute)
	if !pulse.Deadline.Equal(wantDeadline) {
		t.Fatalf("auto-resumed deadline %v, want %v", pulse.Deadline, wantDeadline)
	}
}

func TestAdminJobCancelWhilePausedClearsPauseOnHeartbeat(t *testing.T) {
	ctx := context.Background()
	f := newRuntime(t)
	lease := f.leaseWithTimeout(t, model.Build, 1200, false)
	if _, err := f.controller.PauseJob(ctx, lease.Job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Cancel(ctx, lease.Job.ID, "operator cancel", model.CancelReason{Source: model.CancelClient, Principal: "coordinator"}, f.controller.options.Now()); err != nil {
		t.Fatal(err)
	}
	pulse := f.sendHeartbeat(t, lease)
	if !pulse.Cancel || pulse.Paused || pulse.QoS != "" {
		t.Fatalf("heartbeat after cancel while paused: %+v, want Cancel=true Paused=false QoS=\"\"", pulse)
	}
}
