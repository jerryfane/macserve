package workerclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/protocol"
	"github.com/jerryfane/macserve/internal/worker"
)

type fakeExecutor struct {
	execute func(context.Context, model.Job, worker.Source, io.Reader, worker.Sink) (worker.Result, error)
	// products and productsErr record what the engine read of a
	// consumer's test products.
	products    []byte
	productsErr error
	artifacts   map[string]string
	removeMu    sync.Mutex // guards removed: lanes deliver at the same time
	removed     []string
	removeErr   error
	recoverErr  error
	recover     func(context.Context) error
	laneReady   func(context.Context) error
}

func (e *fakeExecutor) LaneReady(ctx context.Context) error {
	if e.laneReady != nil {
		return e.laneReady(ctx)
	}
	return nil
}

func (e *fakeExecutor) Recover(ctx context.Context) error {
	if e.recover != nil {
		return e.recover(ctx)
	}
	return e.recoverErr
}
func (e *fakeExecutor) Execute(ctx context.Context, job model.Job, source worker.Source, r, products io.Reader, sink worker.Sink) (worker.Result, error) {
	if products != nil {
		e.products, e.productsErr = io.ReadAll(products)
	}
	return e.execute(ctx, job, source, r, sink)
}
func (e *fakeExecutor) ArtifactPath(job, id string) (string, error) {
	path, ok := e.artifacts[id]
	if !ok {
		return "", os.ErrNotExist
	}
	return path, nil
}
func (e *fakeExecutor) RemoveExport(id string) error {
	e.removeMu.Lock()
	defer e.removeMu.Unlock()
	e.removed = append(e.removed, id)
	return e.removeErr
}
func (e *fakeExecutor) RemoveAllExports() error {
	e.removeMu.Lock()
	defer e.removeMu.Unlock()
	e.removed = append(e.removed, "orphans")
	return nil
}
func (e *fakeExecutor) VerifiedTree(string) string { return "" }

func unixController(t *testing.T, handler http.Handler) (Config, func()) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("worker transport requires a non-root peer")
	}
	dir, err := os.MkdirTemp("", "ms-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "controller.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	root := filepath.Join(dir, "worker")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Socket: socket, ControllerUID: uint32(os.Geteuid()), OwnerUID: uint32(os.Geteuid()) + 20000, JobUID: uint32(os.Geteuid()) + 10000, JobGID: 502, Root: root, ExportRoot: filepath.Join(dir, "exports"), WorkspaceRoot: filepath.Join(dir, "workspaces"), HelperPath: filepath.Join(dir, "macserve"), BaselinePath: filepath.Join(root, "gui-baseline.json"), PersistencePath: filepath.Join(root, "reviewed-persistence.json"), PollSeconds: 1, HeartbeatSeconds: 1, RequestTimeoutSeconds: 2}
	withLeaseAuthority(t, &cfg, dir)
	return cfg, func() { server.Close() }
}

func TestWrongControllerPeerCannotRegister(t *testing.T) {
	var mu sync.Mutex
	requests := 0
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	cfg.ControllerUID++
	client, err := NewWithChecks(cfg, &fakeExecutor{}, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := client.json(ctx, http.MethodPost, "/register", client.epoch, "", protocol.Registration{}, nil); err == nil {
		t.Fatal("wrong UID accepted")
	}
	mu.Lock()
	defer mu.Unlock()
	if requests != 0 {
		t.Fatal("unauthenticated peer received protocol request")
	}
}

func TestHeartbeatCancellationCompletesWithoutAnotherExecution(t *testing.T) {
	var result worker.Result
	var mu sync.Mutex
	completed := make(chan struct{})
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case protocol.Prefix + "/jobs/j_test/source":
			w.Write([]byte("source"))
		case protocol.Prefix + "/jobs/j_test/heartbeat":
			json.NewEncoder(w).Encode(protocol.Heartbeat{Cancel: true, Deadline: time.Now().Add(time.Minute)})
		case protocol.Prefix + "/jobs/j_test/complete":
			var got protocol.Completion
			if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			mu.Lock()
			result = got.Result
			mu.Unlock()
			close(completed)
			w.WriteHeader(204)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	cancelObserved := false
	engine := &fakeExecutor{execute: func(ctx context.Context, _ model.Job, _ worker.Source, r io.Reader, _ worker.Sink) (worker.Result, error) {
		if _, err := io.ReadAll(r); err != nil {
			t.Error(err)
		}
		<-ctx.Done()
		cancelObserved = true
		return worker.Result{State: model.Cancelled, CleanupOK: true}, ctx.Err()
	}}
	client, err := NewWithChecks(cfg, engine, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(10 * time.Second)
	lease := protocol.Lease{Job: admittedJob(t, "j_test", client.epoch, &deadline, fixtureRequest), Token: "lease"}
	if _, err := client.execute(context.Background(), lease); err != nil {
		t.Fatal(err)
	}
	select {
	case <-completed:
	default:
		t.Fatal("cancelled result was not delivered")
	}
	mu.Lock()
	defer mu.Unlock()
	if !cancelObserved || result.State != model.Cancelled || !result.CleanupOK {
		t.Fatalf("cancel outcome: %+v", result)
	}
	if len(engine.removed) != 1 || engine.removed[0] != "j_test" {
		t.Fatal("acknowledged export was not cleaned")
	}
}

// #210: a completion the controller did not take at once is sent again by the
// same worker, which keeps its epoch and runs the job once. An artifact is
// sent again whole, and not once the controller acknowledged it.
func TestFailedCompletionDeliveryIsSentAgain(t *testing.T) {
	content := []byte("evidence")
	digest := sha256.Sum256(content)
	id := hex.EncodeToString(digest[:])
	var mu sync.Mutex
	completions := 0
	var uploads []string
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case protocol.Prefix + "/jobs/j_again/source":
			w.Write([]byte("source"))
		case protocol.Prefix + "/jobs/j_again/artifacts/" + id:
			data, _ := io.ReadAll(r.Body)
			mu.Lock()
			uploads = append(uploads, string(data))
			n := len(uploads)
			mu.Unlock()
			if n == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		case protocol.Prefix + "/jobs/j_again/complete":
			mu.Lock()
			completions++
			n := completions
			mu.Unlock()
			switch n {
			case 1:
				panic(http.ErrAbortHandler) // the connection is lost
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
			case 3:
				w.WriteHeader(http.StatusConflict)
			default:
				w.WriteHeader(http.StatusNoContent)
			}
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	path := filepath.Join(cfg.Root, "artifact")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	executions := 0
	engine := &fakeExecutor{artifacts: map[string]string{id: path}, execute: func(context.Context, model.Job, worker.Source, io.Reader, worker.Sink) (worker.Result, error) {
		executions++
		return worker.Result{State: model.Succeeded, CleanupOK: true, Artifacts: []evidence.Artifact{{ID: id, Name: "evidence.txt", SHA256: id, SizeBytes: int64(len(content)), ExpiresAt: time.Now().Add(time.Hour)}}}, nil
	}}
	client, err := NewWithChecks(cfg, engine, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(time.Minute)
	lease := protocol.Lease{Job: admittedJob(t, "j_again", client.epoch, &deadline, fixtureRequest), Token: "lease"}
	keepEpoch, err := client.execute(context.Background(), lease)
	if err != nil || !keepEpoch {
		t.Fatalf("completion not delivered: keepEpoch=%v err=%v", keepEpoch, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if completions != 4 || executions != 1 {
		t.Fatalf("completions=%d executions=%d, want 4 and 1", completions, executions)
	}
	if want := []string{string(content), string(content)}; !slices.Equal(uploads, want) {
		t.Fatalf("uploads=%q, want %q", uploads, want)
	}
	if pendings, err := client.loadPendings(); err != nil || len(pendings) != 0 || len(engine.removed) != 1 {
		t.Fatalf("delivered completion kept: %v %v removed=%v", pendings, err, engine.removed)
	}
}

// #482: an artifact that became shorter after an upload the controller did not
// take ends the delivery at once; the completion stays saved.
func TestShortenedArtifactEndsDeliveryAtOnce(t *testing.T) {
	content := bytes.Repeat([]byte("e"), 1000)
	id := strings.Repeat("a", 64)
	var path string
	var uploads, completions atomic.Int32
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case protocol.Prefix + "/jobs/j_short/source":
			w.Write([]byte("source"))
		case protocol.Prefix + "/jobs/j_short/artifacts/" + id:
			io.Copy(io.Discard, r.Body)
			if uploads.Add(1) == 1 {
				if err := os.Truncate(path, 10); err != nil {
					t.Error(err)
				}
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case protocol.Prefix + "/jobs/j_short/complete":
			completions.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	path = filepath.Join(cfg.Root, "artifact")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	engine := &fakeExecutor{artifacts: map[string]string{id: path}, execute: func(context.Context, model.Job, worker.Source, io.Reader, worker.Sink) (worker.Result, error) {
		return worker.Result{State: model.Succeeded, CleanupOK: true, Artifacts: []evidence.Artifact{{ID: id, Name: "evidence.txt", SHA256: id, SizeBytes: int64(len(content)), ExpiresAt: time.Now().Add(time.Hour)}}}, nil
	}}
	client, err := NewWithChecks(cfg, engine, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	deadline := time.Now().Add(time.Minute)
	lease := protocol.Lease{Job: admittedJob(t, "j_short", client.epoch, &deadline, fixtureRequest), Token: "lease"}
	done := make(chan error, 1)
	go func() {
		_, err := client.execute(context.Background(), lease)
		done <- err
	}()
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("the shortened artifact is still sent again after %d uploads", uploads.Load())
	}
	if !errors.Is(err, errArtifactFile) || completions.Load() != 0 {
		t.Fatalf("err=%v completions=%d, want an artifact file error and 0", err, completions.Load())
	}
	if pendings, err := client.loadPendings(); err != nil || len(pendings) != 1 {
		t.Fatalf("undelivered completion not kept: %v %v", pendings, err)
	}
}

type failingFile struct{ err error }

func (f failingFile) ReadAt([]byte, int64) (int, error) { return 0, f.err }

// #482: a disk error while the artifact is read is final too, although its
// errno looks like a network error to errors.As.
func TestArtifactReadErrorIsFinal(t *testing.T) {
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	client, err := NewWithChecks(cfg, &fakeExecutor{}, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	saved := pending{Lease: protocol.Lease{Job: model.Job{ID: "j_disk"}, Token: "lease"}, Epoch: "epoch"}
	artifact := evidence.Artifact{ID: strings.Repeat("a", 64), SizeBytes: 10}
	err = client.upload(context.Background(), saved, artifact, failingFile{&os.PathError{Op: "read", Path: "artifact", Err: syscall.EIO}})
	if !errors.Is(err, syscall.EIO) || transient(err) {
		t.Fatalf("err=%v transient=%v, want the final disk error", err, transient(err))
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A reply the controller sent keeps its meaning when the file failed too: 410
// says that the lease is gone, and the completion is then acknowledged.
func TestControllerReplyOutranksArtifactReadError(t *testing.T) {
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	client, err := NewWithChecks(cfg, &fakeExecutor{}, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.http = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if _, err := io.ReadAll(r.Body); !errors.Is(err, syscall.EIO) {
			t.Errorf("body read = %v, want the disk error", err)
		}
		return &http.Response{StatusCode: http.StatusGone, Body: http.NoBody, Request: r}, nil
	})}
	saved := pending{Lease: protocol.Lease{Job: model.Job{ID: "j_gone"}, Token: "lease"}, Epoch: "epoch"}
	artifact := evidence.Artifact{ID: strings.Repeat("a", 64), SizeBytes: 10}
	err = client.upload(context.Background(), saved, artifact, failingFile{&os.PathError{Op: "read", Path: "artifact", Err: syscall.EIO}})
	var status *HTTPError
	if !errors.As(err, &status) || status.Status != http.StatusGone {
		t.Fatalf("err=%v, want the 410 answer", err)
	}
}

// #478: a local file failure is no failed delivery: it ends the delivery at
// once, and an accepted completion is not sent again.
func TestLocalFailureEndsDeliveryAtOnce(t *testing.T) {
	id := strings.Repeat("a", 64)
	for name, c := range map[string]struct {
		artifacts   []evidence.Artifact
		removeErr   error
		completions int
	}{
		"missing artifact": {artifacts: []evidence.Artifact{{ID: id, Name: "evidence.txt", SHA256: id, SizeBytes: 1, ExpiresAt: time.Now().Add(time.Hour)}}},
		"export removal":   {removeErr: &os.PathError{Op: "unlinkat", Path: "j_local", Err: syscall.EIO}, completions: 1},
	} {
		t.Run(name, func(t *testing.T) {
			var completions atomic.Int32
			cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case protocol.Prefix + "/jobs/j_local/source":
					w.Write([]byte("source"))
					return
				case protocol.Prefix + "/jobs/j_local/complete":
					completions.Add(1)
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			engine := &fakeExecutor{artifacts: map[string]string{id: filepath.Join(cfg.Root, "missing")}, removeErr: c.removeErr, execute: func(context.Context, model.Job, worker.Source, io.Reader, worker.Sink) (worker.Result, error) {
				return worker.Result{State: model.Succeeded, CleanupOK: true, Artifacts: c.artifacts}, nil
			}}
			client, err := NewWithChecks(cfg, engine, testChecks)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			deadline := time.Now().Add(time.Minute)
			lease := protocol.Lease{Job: admittedJob(t, "j_local", client.epoch, &deadline, fixtureRequest), Token: "lease"}
			done := make(chan error, 1)
			go func() {
				_, err := client.execute(context.Background(), lease)
				done <- err
			}()
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatalf("the delivery is still tried again after %d completions", completions.Load())
			}
			var local *os.PathError
			if !errors.As(err, &local) || int(completions.Load()) != c.completions {
				t.Fatalf("err=%v completions=%d, want a file error and %d", err, completions.Load(), c.completions)
			}
		})
	}
}

func TestCompletionRetryDoesNotRerunJob(t *testing.T) {
	content := []byte("actual evidence bytes\n")
	digest := sha256.Sum256(content)
	id := hex.EncodeToString(digest[:])
	var mu sync.Mutex
	uploads, completions := 0, 0
	var transferred []byte
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case protocol.Prefix + "/jobs/j_retry/source":
			w.Write([]byte("source"))
		case protocol.Prefix + "/jobs/j_retry/artifacts/" + id:
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
			}
			mu.Lock()
			uploads++
			transferred = data
			mu.Unlock()
			w.WriteHeader(204)
		case protocol.Prefix + "/jobs/j_retry/complete":
			mu.Lock()
			completions++
			n := completions
			mu.Unlock()
			if n == 1 {
				w.WriteHeader(400) // final: only the next worker sends it again
			} else {
				w.WriteHeader(204)
			}
		default:
			w.WriteHeader(404)
		}
	}))
	path := filepath.Join(cfg.Root, "artifact")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	executions := 0
	engine := &fakeExecutor{artifacts: map[string]string{id: path}, execute: func(context.Context, model.Job, worker.Source, io.Reader, worker.Sink) (worker.Result, error) {
		executions++
		return worker.Result{State: model.Succeeded, CleanupOK: true, Artifacts: []evidence.Artifact{{ID: id, Name: "evidence.txt", SHA256: id, SizeBytes: int64(len(content)), ExpiresAt: time.Now().Add(time.Hour)}}}, nil
	}}
	client, err := NewWithChecks(cfg, engine, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Minute)
	lease := protocol.Lease{Job: admittedJob(t, "j_retry", client.epoch, &deadline, fixtureRequest), Token: "lease"}
	if _, err := client.execute(context.Background(), lease); err == nil {
		t.Fatal("failed completion acknowledged")
	}
	client.Close()
	if len(engine.removed) != 0 {
		t.Fatal("unacknowledged export removed")
	}
	client, err = NewWithChecks(cfg, engine, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	pendings, err := client.loadPendings()
	if err != nil || len(pendings) != 1 {
		t.Fatalf("completion was not durable: %v", err)
	}
	saved := pendings[0]
	if saved.Epoch != lease.Job.WorkerEpoch {
		t.Fatal("recovery lost execution epoch")
	}
	if err := client.deliver(context.Background(), saved); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cfg.Root, pendingName("j_retry"))); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("acknowledged completion retained: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if executions != 1 || uploads != 2 || completions != 2 || !bytes.Equal(transferred, content) {
		t.Fatalf("bad replay: executes=%d uploads=%d completions=%d bytes=%q", executions, uploads, completions, transferred)
	}
}

func TestRecoveryFailureRetriesWithoutRegistrationUntilCancellation(t *testing.T) {
	cfg, _ := unixController(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("registered before recovery succeeded")
		w.WriteHeader(204)
	}))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	attempts := 0
	client, err := NewWithChecks(cfg, &fakeExecutor{recover: func(context.Context) error {
		attempts++
		if attempts == 2 {
			cancel()
			return context.Canceled
		}
		return errors.New("temporary census command failure")
	}}, testChecks)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if err := client.Run(ctx); err != nil {
		t.Fatalf("cancellation did not exit cleanly: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("recovery did not retry: attempts=%d", attempts)
	}
}

func TestWorkerConfigRejectsUntrustedFieldsAndPaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "worker.json")
	for _, body := range []string{
		`{"socket":"relative","controller_uid":123,"root":"/example/worker","export_root":"/example/export"}`,
		`{"socket":"/example/socket","controller_uid":0,"root":"/example/worker","export_root":"/example/export"}`,
		`{"socket":"/example/socket","controller_uid":123,"root":"/example/worker","export_root":"/example/export","token":"forbidden"}`,
		`{"socket":"/example/socket","controller_uid":123,"root":"/example/worker","export_root":"/example/export"} {}`,
	} {
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(path); err == nil {
			t.Fatalf("accepted invalid config %s", body)
		}
	}
}
