package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"golang.org/x/sys/unix"
)

// v0.1.15 tool evidence (entmoot, Mac Studio): 5 s into `xcodebuild build`
// derived-data/CompilationCache.noindex/generic/v1.1 held data.v1, index.v1
// and actions.v1 at 24, 12 and 1 GiB logical, about 1 MiB allocated each.
// The budget summed logical sizes, 37 GiB > 30 GiB, and stopped the build.
func TestWorkspaceBudgetChargesSparseFilesAllocatedBytes(t *testing.T) {
	dir := t.TempDir()
	cache := filepath.Join(dir, "derived-data/CompilationCache.noindex/generic/v1.1")
	if err := os.MkdirAll(cache, 0700); err != nil {
		t.Fatal(err)
	}
	var allocated int64
	for _, f := range []struct {
		name string
		size int64
	}{{"data.v1", 24 << 30}, {"index.v1", 12 << 30}, {"actions.v1", 1 << 30}} {
		path := filepath.Join(cache, f.name)
		if err := os.WriteFile(path, bytes.Repeat([]byte{0xa5}, 64<<10), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(path, f.size); err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Lstat(path, &st); err != nil {
			t.Fatal(err)
		}
		if st.Blocks*512 >= 1<<30 {
			t.Skipf("filesystem does not keep sparse files: %d bytes allocated", st.Blocks*512)
		}
		allocated += st.Blocks * 512
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if total, err := workspaceBudget(root, 30<<30, nil); err != nil || total != allocated {
		t.Fatalf("sparse compilation cache exceeded the 30 GiB budget: total=%d want=%d err=%v", total, allocated, err)
	}
	if _, err := workspaceBudget(root, allocated-1, nil); err == nil {
		t.Fatal("allocated bytes of the sparse files were not charged")
	}
}

// A mount point inside the workspace is never descended by the budget or the
// lockfile walk; both refuse it (errWorkspaceMount).
func TestWorkspaceWalksRefuseMountPoint(t *testing.T) {
	dir := t.TempDir()
	mountPoint := filepath.Join(dir, "checkout/ios/mounted")
	if err := os.MkdirAll(mountPoint, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mountPoint, "Package.resolved"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var mounted unix.Stat_t
	if err := unix.Lstat(mountPoint, &mounted); err != nil {
		t.Fatal(err)
	}
	statat := func(fd int, name string, st *unix.Stat_t, flags int) error {
		var parent unix.Stat_t
		if err := unix.Fstat(fd, &parent); err != nil {
			return err
		}
		if parent.Dev == mounted.Dev && parent.Ino == mounted.Ino {
			t.Errorf("walk descended into the mount point: stat %q", name)
		}
		if err := unix.Fstatat(fd, name, st, flags); err != nil {
			return err
		}
		if st.Dev == mounted.Dev && st.Ino == mounted.Ino {
			st.Dev++
		}
		return nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := workspaceBudgetWith(root, 1<<40, statat, nil); !errors.Is(err, errWorkspaceMount) || !strings.Contains(err.Error(), `"checkout/ios/mounted"`) {
		t.Fatalf("budget walk = %v, want mount refusal", err)
	}
	digests, err := lockfilesWith(context.Background(), root, uint32(os.Geteuid()), false, statat)
	if !errors.Is(err, errWorkspaceMount) || len(digests) != 0 {
		t.Fatalf("lockfile walk = %v %v, want mount refusal", digests, err)
	}
}

// #309: a job whose tests passed failed with a bare "no such file or
// directory". A lockfile that vanishes between its stat and its open is
// gone, not an error, unless the job tracks it; that refusal names it.
func TestCheckLockfilesWhileOneVanishes(t *testing.T) {
	const name = "checkout/build/Package.resolved"
	for _, tracked := range []bool{false, true} {
		t.Run(map[bool]string{false: "untracked", true: "tracked"}[tracked], func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, []byte("{}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			x := &execution{engine: &Engine{options: Options{JobUID: uint32(os.Geteuid())}}, job: parallelUITestJob(t, ""), root: root, result: &Result{}}
			x.result.Observation.LockfileDigests = map[string]string{}
			if tracked {
				x.result.Observation.LockfileDigests["build/Package.resolved"] = "digest"
			}
			saved := lstatAt
			t.Cleanup(func() { lstatAt = saved })
			lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
				err := saved(fd, name, st, flags)
				if name == "Package.resolved" {
					if err := os.Remove(file); err != nil {
						t.Error(err)
					}
				}
				return err
			}
			err = x.checkLockfiles(context.Background())
			if !tracked && err != nil {
				t.Fatalf("vanished lockfile: %v", err)
			}
			if tracked && (err == nil || err.Error() != "tracked dependency lockfile mutated: build/Package.resolved") {
				t.Fatalf("vanished tracked lockfile: %v", err)
			}
		})
	}
}

// #309: a system service still deleting job files after the quiesce made the
// evidence pass fail a job whose tests all passed. The evidence and cleanup
// passes skip an entry that vanishes at any step; prepare still refuses it,
// and any other error is refused by every pass. Each refusal names the entry.
func TestWalkWorkspaceVanishedEntry(t *testing.T) {
	const evidence, cleanup, prepare = "evidence", "cleanup", "prepare"
	for _, tc := range []struct {
		pass, step string
		want       error
	}{
		{evidence, "stat", nil},
		{evidence, "open", nil},
		{evidence, "list", nil},
		{evidence, "denied", unix.EACCES},
		{cleanup, "stat", nil},
		{cleanup, "open", nil},
		{cleanup, "list", nil},
		{cleanup, "denied", unix.EACCES},
		{prepare, "stat", unix.ENOENT},
		{prepare, "open", unix.ENOENT},
	} {
		t.Run(tc.pass+"/"+tc.step, func(t *testing.T) {
			dir := t.TempDir()
			build := filepath.Join(dir, "checkout/build")
			if err := os.MkdirAll(build, 0700); err != nil {
				t.Fatal(err)
			}
			var target unix.Stat_t
			if err := unix.Lstat(build, &target); err != nil {
				t.Fatal(err)
			}
			remove := func() {
				if err := os.Remove(build); err != nil {
					t.Error(err)
				}
			}
			savedStat, savedFstat := lstatAt, fstatFD
			t.Cleanup(func() { lstatAt, fstatFD = savedStat, savedFstat })
			lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
				if name == "build" {
					switch tc.step {
					case "denied":
						return unix.EACCES
					case "stat":
						remove()
					case "open":
						defer remove()
					}
				}
				return savedStat(fd, name, st, flags)
			}
			fstatFD = func(fd int, st *unix.Stat_t) error {
				err := savedFstat(fd, st)
				if tc.step == "list" && st.Dev == target.Dev && st.Ino == target.Ino {
					remove()
				}
				return err
			}
			directory, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer directory.Close()
			err = walkWorkspace(context.Background(), directory, uint32(os.Geteuid()), tc.pass == prepare, uint32(os.Getegid()), tc.pass == cleanup, nil)
			if !errors.Is(err, tc.want) || err != nil && !strings.Contains(err.Error(), `"checkout/build"`) {
				t.Fatalf("walk = %v, want %v", err, tc.want)
			}
			if tc.step != "denied" {
				requireEntry(t, build, false)
			}
		})
	}
}

// #309, end to end: a file deleted under the evidence pass does not fail a
// passed job, unless it is a required artifact, which its collection misses.
func TestJobWhileWorkspaceFileVanishes(t *testing.T) {
	for _, required := range []bool{false, true} {
		t.Run(map[bool]string{false: "cache file", true: "required artifact"}[required], func(t *testing.T) {
			const name = "vanishing.txt"
			runner := &fakeRunner{hook: func(_ context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
				if len(c.Args) > 0 && c.Args[0] == "build" {
					if err := os.WriteFile(filepath.Join(c.Dir, name), []byte("output"), 0600); err != nil {
						t.Error(err)
					}
				}
				return false, ProcessResult{}, nil
			}}
			engine := engineFixture(t, runner)
			source, data := sourceFixture(t)
			job := fixtureJob(t, model.Build)
			job.Profile.Artifacts = []model.ArtifactRule{{Path: "checkout/" + name, Required: required}}
			resignJob(t, &job)
			saved := lstatAt
			t.Cleanup(func() { lstatAt = saved })
			// The name stays listed and its stat finds nothing, whichever
			// walk comes first; the required one is then really gone.
			lstatAt = func(fd int, entry string, st *unix.Stat_t, flags int) error {
				if entry != name {
					return saved(fd, entry, st, flags)
				}
				if required {
					if err := unix.Unlinkat(fd, entry, 0); err != nil && !errors.Is(err, unix.ENOENT) {
						t.Error(err)
					}
				}
				return unix.ENOENT
			}
			result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
			if !result.CleanupOK {
				t.Fatalf("cleanup: %+v %v", result, err)
			}
			if !required && (err != nil || result.State != model.Succeeded) {
				t.Fatalf("vanished cache file: %+v %v", result, err)
			}
			if required && (result.State != model.Failed || !strings.Contains(result.Reason, `required pattern "checkout/vanishing.txt" did not match`)) {
				t.Fatalf("vanished required artifact: %+v %v", result, err)
			}
		})
	}
}

// v0.1.15 tool evidence, Mac Studio 16:34:42: quiesce's SIGKILL round killed
// fskit_agent, a tolerated launch. launchd tore its pid domain down with a
// SIGTERM and a 5 s cleanup delay, and the DeviceFS extension instance it had
// started 0.3 s earlier stayed. With no live owner that instance is residual,
// first listed 1.3 s into the quiesce, after the fixed 2-grace deadline, so
// quiesce reported contamination without ever signalling it. Each residual
// instance now has two graces from its own first snapshot, SIGKILL when
// first seen past the first grace.
func TestQuiesceKillsResidualFirstSeenLate(t *testing.T) {
	s, agents, rows := devtoolWorld(t)
	s.grace = 50 * time.Millisecond
	orphan := 900
	facts := agents.procs[deviceFSPID]
	facts.start = "70:0"
	agents.procs[orphan] = facts
	live := slices.Clone(rows)
	begun := time.Now()
	calls := 0
	s.sample = func(context.Context) ([]processSample, error) {
		if calls++; calls == 2 {
			time.Sleep(time.Until(begun.Add(3 * s.grace)))
			live = append(live, sample(orphan, "70:0"))
		}
		return slices.Clone(live), nil
	}
	var signals []syscall.Signal
	s.signal = func(_ context.Context, p processSample, sig syscall.Signal) error {
		if p.pid == orphan {
			signals = append(signals, sig)
			if sig == syscall.SIGKILL {
				live = slices.DeleteFunc(live, func(row processSample) bool { return row.pid == orphan })
			}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.quiesce(ctx); err != nil {
		t.Fatalf("late orphan of a killed owner failed cleanup: %v", err)
	}
	if !slices.Equal(signals, []syscall.Signal{syscall.SIGKILL}) {
		t.Fatalf("orphan signals %v, want one SIGKILL at first sight", signals)
	}
}

// A job that keeps starting residual processes is contamination once the
// quiesce reaches quiesceSettleGraces, however recent each instance is.
func TestQuiesceBoundsProcessesThatKeepAppearing(t *testing.T) {
	s, agents, rows := devtoolWorld(t)
	s.grace = 20 * time.Millisecond
	next := 900
	spawn := func() processSample {
		next++
		p := sample(next, "80:"+strconv.Itoa(next))
		agents.procs[p.pid] = agentProcess{start: p.start, uid: testJobUID, ppid: 1, executable: "/bin/sleep", platform: true}
		return p
	}
	live := append(slices.Clone(rows), spawn())
	s.sample = func(context.Context) ([]processSample, error) { return slices.Clone(live), nil }
	s.signal = func(_ context.Context, p processSample, sig syscall.Signal) error {
		if p.pid > 900 {
			live = append(slices.DeleteFunc(live, func(row processSample) bool { return row.pid == p.pid }), spawn())
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started := time.Now()
	err := s.quiesce(ctx)
	if !errors.Is(err, ErrContamination) || !strings.Contains(err.Error(), "keep appearing") {
		t.Fatalf("respawning job processes: %v", err)
	}
	if elapsed := time.Since(started); elapsed < quiesceSettleGraces*s.grace || elapsed > time.Second {
		t.Fatalf("bound reached after %v", elapsed)
	}
}

func TestWorkspaceScanPause(t *testing.T) {
	for _, c := range []struct{ took, want time.Duration }{
		{0, 5 * time.Second},
		{100 * time.Millisecond, 5 * time.Second},
		{time.Second, 19 * time.Second},
		{time.Minute, 30 * time.Second},
	} {
		if got := workspaceScanPause(5*time.Second, c.took); got != c.want {
			t.Errorf("pause after a %v scan = %v, want %v", c.took, got, c.want)
		}
	}
}

// The monitor of a running job rests in proportion to what its last scan
// cost (#272).
func TestWorkspaceMonitorRestsAfterASlowScan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const cost = time.Second
		var running atomic.Bool
		type scan struct{ begun, ended time.Time }
		scans := make(chan scan)
		runner := &fakeRunner{}
		runner.hook = func(ctx context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
			if c.Executable != "/usr/bin/xcodebuild" || !slices.Contains(c.Args, "build") {
				return false, ProcessResult{}, nil
			}
			running.Store(true)
			defer running.Store(false)
			var seen [2]scan
			for i := range seen {
				select {
				case seen[i] = <-scans:
				case <-ctx.Done():
					return true, ProcessResult{CleanupOK: true, ExitCode: -1}, ctx.Err()
				}
			}
			if rest := seen[1].begun.Sub(seen[0].ended); rest != 19*cost {
				t.Errorf("monitor rested %v after a scan of %v", rest, cost)
			}
			return true, ProcessResult{CleanupOK: true, PeakMemoryMiB: 123}, nil
		}
		engine := engineFixture(t, runner)
		engine.onWorkspaceSample = func(int64) {
			begun := time.Now()
			if !running.Load() {
				return
			}
			time.Sleep(cost)
			select {
			case scans <- scan{begun, time.Now()}:
			case <-time.After(time.Second):
			}
		}
		job := fixtureJob(t, model.Build)
		source, data := sourceFixture(t)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
		defer cancel()
		if result, err := engine.Execute(ctx, job, source, bytes.NewReader(data), nil, nil); err != nil || result.State != model.Succeeded {
			t.Fatalf("Execute = %+v, %v; want succeeded", result, err)
		}
	})
}

// A job whose workspace grows during execution and shrinks before it finishes
// must report the peak sample (not the last sample) on Result.PeakWorkspaceBytes,
// while omitting it from Result JSON so build seals and receipts stay unchanged.
func TestExecuteReportsPeakWorkspaceBytesMaxNotLast(t *testing.T) {
	var spikeCharged atomic.Int64
	var lastSample atomic.Int64
	sampled := make(chan struct{})
	var sampleOnce sync.Once
	var spikeRan atomic.Bool

	runner := &fakeRunner{}
	runner.hook = func(ctx context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
		if c.Executable != "/usr/bin/xcodebuild" || !slices.Contains(c.Args, "build") {
			return false, ProcessResult{}, nil
		}
		spikeRan.Store(true)
		// c.Dir is <workspace>/checkout; write a 2 MiB file in derived-data,
		// wait for the monitor to sample it, then remove it before returning.
		workspace := filepath.Dir(c.Dir)
		spikePath := filepath.Join(workspace, "derived-data", "spike.bin")
		if err := os.WriteFile(spikePath, bytes.Repeat([]byte{0xa5}, 2<<20), 0600); err != nil {
			return true, ProcessResult{CleanupOK: true, ExitCode: 1}, err
		}
		var st unix.Stat_t
		if err := unix.Lstat(spikePath, &st); err != nil {
			return true, ProcessResult{CleanupOK: true, ExitCode: 1}, err
		}
		charged, err := chargedBytes(&st)
		if err != nil {
			return true, ProcessResult{CleanupOK: true, ExitCode: 1}, err
		}
		spikeCharged.Store(charged)
		select {
		case <-sampled:
		case <-ctx.Done():
			return true, ProcessResult{CleanupOK: true, ExitCode: -1}, ctx.Err()
		}
		if err := os.Remove(spikePath); err != nil {
			return true, ProcessResult{CleanupOK: true, ExitCode: 1}, err
		}
		return true, ProcessResult{CleanupOK: true, PeakMemoryMiB: 123}, nil
	}

	engine := engineFixture(t, runner)
	engine.workspaceMonitorInterval = 5 * time.Millisecond
	engine.onWorkspaceSample = func(total int64) {
		lastSample.Store(total)
		if want := spikeCharged.Load(); want > 0 && total >= want {
			sampleOnce.Do(func() { close(sampled) })
		}
	}

	job := fixtureJob(t, model.Build)
	source, data := sourceFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := engine.Execute(ctx, job, source, bytes.NewReader(data), nil, nil)
	if err != nil || result.State != model.Succeeded {
		t.Fatalf("Execute = %+v, %v; want succeeded", result, err)
	}
	if !spikeRan.Load() {
		t.Fatal("build command hook did not run")
	}
	wantMin := spikeCharged.Load()
	if wantMin <= 0 {
		t.Fatalf("spikeCharged = %d, want > 0", wantMin)
	}
	if got := lastSample.Load(); got >= wantMin {
		t.Fatalf("last sample = %d, expected workspace to shrink below spike %d before final check", got, wantMin)
	}
	if result.PeakWorkspaceBytes < wantMin {
		t.Fatalf("PeakWorkspaceBytes = %d, want >= %d (last sample was %d)", result.PeakWorkspaceBytes, wantMin, lastSample.Load())
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if _, ok := fields["peak_workspace_bytes"]; ok {
		t.Fatalf("Result JSON must omit peak_workspace_bytes: %s", encoded)
	}
	if _, ok := fields["PeakWorkspaceBytes"]; ok {
		t.Fatalf("Result JSON must omit PeakWorkspaceBytes: %s", encoded)
	}
}
