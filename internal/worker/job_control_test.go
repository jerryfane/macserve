//go:build darwin || linux

package worker

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

func TestAllowedJobSignalAndQoSIdentity(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL, syscall.SIGSTOP, syscall.SIGCONT} {
		if !allowedJobSignal(sig) {
			t.Fatalf("allowedJobSignal(%v) = false, want true", sig)
		}
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGHUP, syscall.SIGUSR1, 0} {
		if allowedJobSignal(sig) {
			t.Fatalf("allowedJobSignal(%v) = true, want false", sig)
		}
	}

	samples := []processSample{
		{pid: 100, uid: 502, start: "t1"},
		{pid: 101, uid: 502, start: "t2", zombie: true},
		{pid: 102, uid: 503, start: "t3"},
	}
	var calls []int
	apply := func(pid int, _ bool) error {
		calls = append(calls, pid)
		return nil
	}
	if err := qosIdentity(samples, 100, "t1", 502, "background", apply); err != nil || !slices.Equal(calls, []int{100}) {
		t.Fatalf("matching qosIdentity: err=%v calls=%v", err, calls)
	}
	// Zombie is ignored without calling apply.
	if err := qosIdentity(samples, 101, "t2", 502, "background", apply); err != nil || len(calls) != 1 {
		t.Fatalf("zombie qosIdentity: err=%v calls=%v", err, calls)
	}
	// Wrong start or wrong UID is refused.
	if err := qosIdentity(samples, 100, "wrong", 502, "background", apply); err == nil {
		t.Fatal("expected error for mismatched start")
	}
	if err := qosIdentity(samples, 102, "t3", 502, "background", apply); err == nil {
		t.Fatal("expected error for mismatched uid")
	}
	// Missing PID is a clean no-op.
	if err := qosIdentity(samples, 999, "t9", 502, "normal", apply); err != nil || len(calls) != 1 {
		t.Fatalf("missing pid: err=%v calls=%v", err, calls)
	}
}

// A child forked while its parent is in background QoS inherits it, so the
// return to normal must reach children no background pass ever saw.
func TestApplyJobQoSNormalRestoresInheritedBackground(t *testing.T) {
	r := newProcessRunner()
	r.uid = 502
	samples := []processSample{
		{pid: 200, parent: syscall.Getpid(), uid: 502, start: "s200"},
		{pid: 201, parent: 200, uid: 502, start: "s201"},
	}
	r.inspect = func(context.Context) ([]processSample, error) { return samples, nil }
	r.lanes = newLaneTracker(syscall.Getpid(), 502, "", nil)
	r.lanes.begin("job-qos", time.Now())
	r.lanes.addRoot("job-qos", 200)

	background := map[int]bool{}
	calls := 0
	fork := func(pid, parent int) {
		samples = append(samples, processSample{pid: pid, parent: parent, uid: 502, start: "s" + strconv.Itoa(pid)})
		background[pid] = background[parent]
	}
	var onNormal func(pid int) error
	r.qosProcess = func(_ context.Context, p processSample, mode string) error {
		calls++
		if mode == "normal" && onNormal != nil {
			if err := onNormal(p.pid); err != nil {
				return err
			}
		}
		background[p.pid] = mode == "background"
		return nil
	}
	apply := func(mode string, want int) error {
		t.Helper()
		calls = 0
		err := r.ApplyJobQoS(context.Background(), "job-qos", mode)
		if calls != want {
			t.Fatalf("%s set %d processes, want %d", mode, calls, want)
		}
		return err
	}
	for _, step := range []struct {
		mode string
		want int
	}{{"", 0}, {"background", 2}, {"background", 0}} {
		if err := apply(step.mode, step.want); err != nil {
			t.Fatal(err)
		}
	}
	fork(202, 201) // after the last background pass

	// A failed restore is retried on the next heartbeat.
	onNormal = func(pid int) error {
		if pid == 202 {
			return errors.New("busy")
		}
		return nil
	}
	if err := apply("", 3); err == nil {
		t.Fatal("failed restore reported no error")
	}
	// A new background request covers the processes already restored.
	if err := apply("background", 3); err != nil {
		t.Fatal(err)
	}
	for pid, bg := range background {
		if !bg {
			t.Errorf("process %d stayed at normal QoS", pid)
		}
	}
	if err := apply("", 3); err == nil {
		t.Fatal("failed restore reported no error")
	}
	// Each pass restores a process that has just forked another.
	onNormal = func(pid int) error {
		if pid < 205 {
			fork(pid+1, pid)
		}
		return nil
	}
	for range 4 { // 202 to 205
		if err := apply("", 1); err != nil {
			t.Fatal(err)
		}
	}
	for pid, bg := range background {
		if bg {
			t.Errorf("process %d stayed in background QoS", pid)
		}
	}
	if err := apply("", 0); err != nil || len(r.qosApplied) != 0 {
		t.Fatalf("finished restore: err=%v, still tracked: %v", err, r.qosApplied)
	}
}

func TestCleanupStoppedGroupSIGCONTBeforeSIGTERM(t *testing.T) {
	r := newProcessRunner()
	r.command = func(c Command) *exec.Cmd { return exec.Command(c.Executable, c.Args...) }
	r.termGrace = 400 * time.Millisecond
	r.killGrace = 400 * time.Millisecond
	r.drainTimeout = 500 * time.Millisecond

	// Child prints its PID, traps SIGTERM to print "caught-term" and exit 42,
	// then sleeps. We SIGSTOP it from the test, then cancel the context so
	// cleanupGroup runs on a stopped child.
	script := `trap 'echo caught-term; exit 42' TERM; echo "pid=$$"; while true; do sleep 0.05; done`
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var out bytes.Buffer
	ready := make(chan int, 1)
	writer := &funcWriter{fn: func(p []byte) (int, error) {
		mu.Lock()
		out.Write(p)
		s := out.String()
		mu.Unlock()
		if strings.Contains(s, "pid=") {
			select {
			case ready <- 1:
			default:
			}
		}
		return len(p), nil
	}}

	type runOut struct {
		res ProcessResult
		err error
	}
	done := make(chan runOut, 1)
	go func() {
		res, err := r.Run(ctx, Command{Executable: "/bin/bash", Args: []string{"-c", script}, Dir: t.TempDir()}, writer, &bytes.Buffer{})
		done <- runOut{res, err}
	}()

	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("child did not start")
	}

	// Parse child PID and SIGSTOP it.
	mu.Lock()
	line := out.String()
	mu.Unlock()
	var childPID int
	for _, field := range strings.Fields(line) {
		if pidStr, ok := strings.CutPrefix(field, "pid="); ok {
			for _, ch := range pidStr {
				if ch >= '0' && ch <= '9' {
					childPID = childPID*10 + int(ch-'0')
				}
			}
		}
	}
	if childPID <= 1 {
		t.Fatalf("failed to parse child PID from %q", line)
	}
	if err := syscall.Kill(-childPID, syscall.SIGSTOP); err != nil {
		t.Fatalf("SIGSTOP child group %d: %v", childPID, err)
	}
	time.Sleep(50 * time.Millisecond)

	// Cancel context: cleanupGroup must SIGCONT before SIGTERM so the child
	// runs its TERM trap and exits 42 instead of getting SIGKILLed.
	cancel()
	got := <-done
	if !got.res.CleanupOK {
		t.Fatalf("cleanup not ok: res=%+v err=%v", got.res, got.err)
	}
	mu.Lock()
	finalOut := out.String()
	mu.Unlock()
	if got.res.ExitCode != 42 || got.res.Signal != "" || !strings.Contains(finalOut, "caught-term") {
		t.Fatalf("stopped child was not resumed before SIGTERM: exit=%d signal=%q out=%q err=%v", got.res.ExitCode, got.res.Signal, finalOut, got.err)
	}
}

type funcWriter struct {
	fn func([]byte) (int, error)
}

func (w *funcWriter) Write(p []byte) (int, error) { return w.fn(p) }

func TestProtectedCleanupAndQuiesceJobSIGCONTBeforeSIGTERM(t *testing.T) {
	// signalMembers must send SIGCONT before SIGTERM.
	r := newProcessRunner()
	var mseq []syscall.Signal
	r.signalProcess = func(_ context.Context, _ processSample, sig syscall.Signal) error {
		mseq = append(mseq, sig)
		return nil
	}
	err := r.signalMembers(
		[]processSample{{pid: 66, start: "s66", uid: 502}},
		func(processSample) bool { return false },
		time.Now().Add(time.Second),
		time.Second,
		map[processInstance]bool{},
		map[processInstance]bool{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(mseq, []syscall.Signal{syscall.SIGCONT, syscall.SIGTERM}) {
		t.Fatalf("signalMembers signals = %v, want [SIGCONT SIGTERM]", mseq)
	}

	// QuiesceJob on a paused job must SIGCONT before SIGTERM.
	q := newProcessRunner()
	q.uid = 502
	alive := true
	var qseq []syscall.Signal
	q.scope = &processScope{
		uid:      502,
		interval: 5 * time.Millisecond,
		grace:    200 * time.Millisecond,
		sample: func(context.Context) ([]processSample, error) {
			if !alive {
				return nil, nil
			}
			return []processSample{{pid: 77, parent: syscall.Getpid(), uid: 502, start: "s77"}}, nil
		},
		signal: func(_ context.Context, _ processSample, sig syscall.Signal) error {
			qseq = append(qseq, sig)
			if sig == syscall.SIGTERM {
				alive = false
			}
			return nil
		},
	}
	q.signalProcess = q.scope.signal
	q.lanes = newLaneTracker(syscall.Getpid(), 502, "", nil)
	q.lanes.begin("job-paused", time.Now())
	q.lanes.addRoot("job-paused", 77)
	if err := q.SetJobPaused(context.Background(), "job-paused", true); err != nil {
		t.Fatal(err)
	}
	if err := q.QuiesceJob(context.Background(), "job-paused"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(qseq, []syscall.Signal{syscall.SIGSTOP, syscall.SIGCONT, syscall.SIGTERM}) {
		t.Fatalf("QuiesceJob signals = %v, want [SIGSTOP SIGCONT SIGTERM]", qseq)
	}
}

func TestStallClockFrozenWhilePaused(t *testing.T) {
	r := newProcessRunner()
	r.command = func(c Command) *exec.Cmd { return exec.Command(c.Executable, c.Args...) }
	r.pollInterval = 15 * time.Millisecond
	r.termGrace = 100 * time.Millisecond
	r.drainTimeout = 200 * time.Millisecond

	jobID := "job-stall-freeze"
	r.pausedJobs = map[string]bool{jobID: true}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// The command is silent until the release file exists. It is paused for
	// longer than StallTimeout, then resumed and released well within it.
	dir := t.TempDir()
	cmd := Command{
		JobID:        jobID,
		Executable:   "/bin/bash",
		Args:         []string{"-c", "until [ -e release ]; do sleep 0.02; done; echo done"},
		Dir:          dir,
		StallTimeout: 2 * time.Second,
	}
	released := make(chan error, 1)
	go func() {
		time.Sleep(2500 * time.Millisecond)
		r.controlMu.Lock()
		r.pausedJobs[jobID] = false
		r.controlMu.Unlock()
		// Let the watchdog look at the resumed command before it ends.
		time.Sleep(200 * time.Millisecond)
		released <- os.WriteFile(filepath.Join(dir, "release"), nil, 0o600)
	}()

	var out bytes.Buffer
	res, err := r.Run(ctx, cmd, &out, &bytes.Buffer{})
	if releaseErr := <-released; releaseErr != nil {
		t.Fatal(releaseErr)
	}
	if err != nil || !res.CleanupOK || !strings.Contains(out.String(), "done") {
		t.Fatalf("paused command should not stall: res=%+v err=%v out=%q", res, err, out.String())
	}
}

func TestMovableDeadlineFreezesAndExtends(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, md := newMovableDeadline(context.Background(), time.Now().Add(80*time.Millisecond))
		defer md.Stop()

		// Pause before initial deadline.
		time.Sleep(20 * time.Millisecond)
		md.Update(time.Time{}, true)

		// Wait well past the original 80ms deadline; context must stay alive.
		time.Sleep(140 * time.Millisecond)
		if err := ctx.Err(); err != nil {
			t.Fatalf("paused movableDeadline expired early: %v", err)
		}

		// Resume with a new extended deadline 120ms from now.
		md.Update(time.Now().Add(120*time.Millisecond), false)
		time.Sleep(40 * time.Millisecond)
		if err := ctx.Err(); err != nil {
			t.Fatalf("resumed movableDeadline expired before extended deadline: %v", err)
		}

		// Wait for the extended deadline to fire.
		select {
		case <-ctx.Done():
			if !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
				t.Fatalf("cause = %v, want DeadlineExceeded", context.Cause(ctx))
			}
		case <-time.After(500 * time.Millisecond):
			t.Fatal("extended movableDeadline did not expire")
		}
	})
}
