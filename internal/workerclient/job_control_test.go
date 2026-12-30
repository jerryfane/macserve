package workerclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/protocol"
	"github.com/jerryfane/macserve/internal/worker"
)

type controlExecutor struct {
	fakeExecutor
	mu       sync.Mutex
	controls []controlEvent
}

type controlEvent struct {
	jobID    string
	deadline time.Time
	paused   bool
	qos      string
}

func (e *controlExecutor) ApplyJobControl(_ context.Context, jobID string, deadline time.Time, paused bool, qos string) {
	e.mu.Lock()
	e.controls = append(e.controls, controlEvent{jobID: jobID, deadline: deadline, paused: paused, qos: qos})
	e.mu.Unlock()
}

type handlerTransport struct {
	handler http.Handler
}

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.handler.ServeHTTP(rec, r)
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

func testClientWithHandler(t *testing.T, handler http.Handler, exec Executor) *Client {
	t.Helper()
	dir := t.TempDir()
	rootDir := filepath.Join(dir, "worker")
	if err := os.Mkdir(rootDir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Socket:                filepath.Join(dir, "controller.sock"),
		Root:                  rootDir,
		ExportRoot:            filepath.Join(dir, "exports"),
		WorkspaceRoot:         filepath.Join(dir, "workspaces"),
		HelperPath:            filepath.Join(dir, "macserve"),
		BaselinePath:          filepath.Join(rootDir, "gui-baseline.json"),
		PersistencePath:       filepath.Join(rootDir, "reviewed-persistence.json"),
		PollSeconds:           1,
		HeartbeatSeconds:      1,
		RequestTimeoutSeconds: 2,
	}
	withLeaseAuthority(t, &cfg, dir)
	return &Client{
		config:  cfg,
		engine:  exec,
		http:    &http.Client{Transport: handlerTransport{handler: handler}},
		root:    root,
		epoch:   "epoch-1",
		sealKey: priv,
		checks:  testChecks,
	}
}

func TestWorkerClientMovableDeadline(t *testing.T) {
	synctest.Test(t, testMovableDeadline)
}

func testMovableDeadline(t *testing.T) {
	ctx, md := newMovableDeadline(context.Background(), time.Now().Add(80*time.Millisecond))
	defer md.Stop()

	time.Sleep(20 * time.Millisecond)
	md.Update(time.Time{}, true)
	time.Sleep(140 * time.Millisecond)
	if err := ctx.Err(); err != nil {
		t.Fatalf("paused movableDeadline expired early: %v", err)
	}
	md.Update(time.Now().Add(120*time.Millisecond), false)
	time.Sleep(40 * time.Millisecond)
	if err := ctx.Err(); err != nil {
		t.Fatalf("resumed movableDeadline expired before extended deadline: %v", err)
	}
	select {
	case <-ctx.Done():
		if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			t.Fatalf("cause = %v, want DeadlineExceeded", context.Cause(ctx))
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("extended movableDeadline did not expire")
	}
}

func TestWorkerClientHeartbeatPauseResumeAndCancel(t *testing.T) {
	var beats atomic.Int32
	origDeadline := time.Now().Add(1500 * time.Millisecond)
	extendedDeadline := time.Now().Add(10 * time.Second)
	resumedCh := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("POST "+protocol.Prefix+"/jobs/job-ctl/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		n := beats.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(protocol.Heartbeat{Deadline: origDeadline, Paused: true, QoS: protocol.QoSBackground})
		case 2:
			_ = json.NewEncoder(w).Encode(protocol.Heartbeat{Deadline: origDeadline, Paused: true, QoS: protocol.QoSBackground})
		default:
			_ = json.NewEncoder(w).Encode(protocol.Heartbeat{Deadline: extendedDeadline, Paused: false})
			select {
			case <-resumedCh:
			default:
				close(resumedCh)
			}
		}
	})
	mux.HandleFunc("GET "+protocol.Prefix+"/jobs/job-ctl/source", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("source"))
	})
	mux.HandleFunc("POST "+protocol.Prefix+"/jobs/job-ctl/complete", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	exec := &controlExecutor{}
	exec.execute = func(ctx context.Context, job model.Job, src worker.Source, _ io.Reader, _ worker.Sink) (worker.Result, error) {
		select {
		case <-resumedCh:
		case <-ctx.Done():
			return worker.Result{State: model.TimedOut, CleanupOK: true, Source: src, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}, ctx.Err()
		case <-time.After(6 * time.Second):
			return worker.Result{State: model.Failed, CleanupOK: true, Source: src, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}, errors.New("timed out waiting for resume")
		}
		zero := 0
		return worker.Result{State: model.Succeeded, ExitCode: &zero, CleanupOK: true, Source: src, StartedAt: time.Now().UTC(), FinishedAt: time.Now().UTC()}, nil
	}

	client := testClientWithHandler(t, mux, exec)
	registry, err := profiles.New([]model.Profile{fixtureProfile}, fixtureTemplates)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := registry.Resolve(fixtureRequest)
	if err != nil {
		t.Fatal(err)
	}
	rawReq, err := json.Marshal(admitted.Request)
	if err != nil {
		t.Fatal(err)
	}
	lease := protocol.Lease{
		Token: "lease-1",
		Job: model.Job{
			ID:            "job-ctl",
			State:         model.Preparing,
			WorkerEpoch:   "epoch-1",
			Deadline:      &origDeadline,
			Request:       admitted.Request,
			Profile:       admitted.Profile,
			ProfileDigest: admitted.ProfileDigest,
			RequestDigest: sha256Hex(rawReq),
		},
		Source: worker.Source{Commit: admitted.Request.SHA, Tree: strings.Repeat("b", 40), SHA256: strings.Repeat("c", 64), SizeBytes: 6},
	}

	keep, err := client.execute(context.Background(), lease)
	if err != nil || !keep {
		t.Fatalf("execute across pause/resume past original deadline: keep=%t err=%v", keep, err)
	}

	exec.mu.Lock()
	controls := append([]controlEvent(nil), exec.controls...)
	exec.mu.Unlock()
	if len(controls) < 3 || !controls[0].paused || controls[0].qos != protocol.QoSBackground || controls[len(controls)-1].paused {
		t.Fatalf("unexpected control events: %+v", controls)
	}
}
