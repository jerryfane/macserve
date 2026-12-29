package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func tempDirFixture(t *testing.T) (base, raw, realDir string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	raw = "/var/folders/ab/cdef0123456789/T/"
	realDir = filepath.Join(base, "private", "var", "folders", "ab", "cdef0123456789", "T")
	if err := os.MkdirAll(realDir, 0700); err != nil {
		t.Fatal(err)
	}
	return base, raw, realDir
}

// tempDirCacheFixture is a cache whose getconf prints raw, below base.
func tempDirCacheFixture(base, raw string) *jobTempDirCache {
	return &jobTempDirCache{base: base, resolve: func(context.Context, uint32, uint32) (string, error) { return raw, nil }}
}

func sweepDeletingDirs(ctx context.Context, base, rawTempDir string, owner uint32, now time.Time) error {
	dir, baseStat, _, err := tempDirCacheFixture(base, rawTempDir).open(ctx, owner, 0)
	if err != nil {
		return err
	}
	defer dir.Close()
	return sweepLeftovers(ctx, dir, baseStat, owner, now, sweepRules{tree: isDeletingDeviceDirName})
}

func TestCleanupSweepsStaleDeletingDirs(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base, raw, tempDir := tempDirFixture(t)

	// Stale Deleting-<uuid> (>1h): nested dir, file, and internal symlink.
	staleName := "Deleting-11111111-2222-3333-4444-555555555555"
	staleDir := filepath.Join(tempDir, staleName)
	nested := filepath.Join(staleDir, "data", "nested")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "payload"), []byte("simulator data"), 0600); err != nil {
		t.Fatal(err)
	}
	outsideTarget := filepath.Join(base, "outside-file")
	if err := os.WriteFile(outsideTarget, []byte("keep-me"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideTarget, filepath.Join(staleDir, "data", "link")); err != nil {
		t.Fatal(err)
	}
	staleTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(staleDir, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	// Fresh Deleting-<uuid> (<1h): must be kept.
	freshName := "Deleting-aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	freshDir := filepath.Join(tempDir, freshName)
	if err := os.MkdirAll(freshDir, 0700); err != nil {
		t.Fatal(err)
	}
	freshFile := filepath.Join(freshDir, "active")
	if err := os.WriteFile(freshFile, []byte("in-flight"), 0600); err != nil {
		t.Fatal(err)
	}
	freshTime := now.Add(-30 * time.Minute)
	if err := os.Chtimes(freshDir, freshTime, freshTime); err != nil {
		t.Fatal(err)
	}

	// Non-matching names with old mtime: must be kept.
	nonMatching := []string{"Deleting-not-a-uuid", "Deleting-", "unrelated-dir"}
	for _, name := range nonMatching {
		p := filepath.Join(tempDir, name)
		if err := os.MkdirAll(p, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "keep"), []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, staleTime, staleTime); err != nil {
			t.Fatal(err)
		}
	}

	// Symlink named Deleting-<uuid>: must NOT be followed; target untouched.
	symTargetDir := filepath.Join(base, "symlink-target")
	if err := os.MkdirAll(symTargetDir, 0700); err != nil {
		t.Fatal(err)
	}
	symTargetSentinel := filepath.Join(symTargetDir, "sentinel")
	if err := os.WriteFile(symTargetSentinel, []byte("untouched"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(symTargetDir, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}
	symName := "Deleting-99999999-8888-7777-6666-555555555555"
	if err := os.Symlink(symTargetDir, filepath.Join(tempDir, symName)); err != nil {
		t.Fatal(err)
	}

	engine := engineFixture(t, &fakeRunner{})
	engine.options.Now = func() time.Time { return now }
	engine.tempDirCache = tempDirCacheFixture(base, raw)
	var logs []string
	engine.sweepLog = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-sweep"}); err != nil {
		t.Fatalf("cleanup failed: %v", err)
	}

	// Stale Deleting-<uuid> removed; internal symlink target untouched.
	if _, err := os.Lstat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("stale %s still exists: err=%v", staleName, err)
	}
	if data, err := os.ReadFile(outsideTarget); err != nil || string(data) != "keep-me" {
		t.Fatalf("internal symlink target altered: data=%q err=%v", data, err)
	}

	// Fresh Deleting-<uuid> kept.
	if data, err := os.ReadFile(freshFile); err != nil || string(data) != "in-flight" {
		t.Fatalf("fresh %s removed or altered: data=%q err=%v", freshName, data, err)
	}

	// Non-matching names kept.
	for _, name := range nonMatching {
		if _, err := os.Stat(filepath.Join(tempDir, name, "keep")); err != nil {
			t.Fatalf("non-matching entry %s removed: %v", name, err)
		}
	}

	// Symlink named Deleting-<uuid> not followed; target untouched.
	if data, err := os.ReadFile(symTargetSentinel); err != nil || string(data) != "untouched" {
		t.Fatalf("symlink target was touched: data=%q err=%v", data, err)
	}
	if len(logs) == 0 || !strings.Contains(strings.Join(logs, "\n"), symName) {
		t.Fatalf("expected non-fatal log for symlink %s, got %v", symName, logs)
	}
}

// refusingAdmission is a worker on which no job can run.
type refusingAdmission struct{ *fakeRunner }

func (refusingAdmission) Admission(context.Context) error { return errors.New("admission refused") }

func idleSweepFixture(t *testing.T, runner Runner, now *time.Time) (*Engine, string, *[]string) {
	t.Helper()
	base, raw, tempDir := tempDirFixture(t)
	engine := engineFixture(t, runner)
	engine.options.Now = func() time.Time { return *now }
	engine.tempDirCache = tempDirCacheFixture(base, raw)
	logs := &[]string{}
	engine.sweepLog = func(format string, args ...any) { *logs = append(*logs, fmt.Sprintf(format, args...)) }
	return engine, tempDir, logs
}

func agedDir(t *testing.T, path string, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(path, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func agedPipe(t *testing.T, path string, mtime time.Time) {
	t.Helper()
	if err := unix.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func requireEntry(t *testing.T, path string, want bool) {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if got := err == nil; got != want {
		t.Fatalf("%s exists = %v, want %v", filepath.Base(path), got, want)
	}
}

// #312: leftovers beyond the census bound keep health from becoming ready, so
// no job runs and no post-job sweep happens. The idle worker sweeps itself.
func TestRecoverSweepsStaleDeletingDirsWithoutAJob(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	engine, tempDir, _ := idleSweepFixture(t, refusingAdmission{&fakeRunner{}}, &now)
	first := filepath.Join(tempDir, "Deleting-11111111-2222-3333-4444-555555555555")
	second := filepath.Join(tempDir, "Deleting-22222222-2222-3333-4444-555555555555")
	agedDir(t, first, now.Add(-2*time.Hour))
	agedDir(t, second, now.Add(-55*time.Minute))
	recoverRefused := func() {
		t.Helper()
		if err := engine.Recover(context.Background()); err == nil || !strings.Contains(err.Error(), "admission refused") {
			t.Fatalf("Recover = %v, want the admission refusal", err)
		}
	}

	recoverRefused()
	requireEntry(t, first, false)
	requireEntry(t, second, true)

	// second passes the age limit before the next idle sweep is due.
	now = now.Add(6 * time.Minute)
	recoverRefused()
	requireEntry(t, second, true)
	now = now.Add(idleSweepInterval)
	recoverRefused()
	requireEntry(t, second, false)
}

func TestRecoverContinuesAnIdleSweepCutShort(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	engine, tempDir, _ := idleSweepFixture(t, &fakeRunner{}, &now)
	var stale []string
	for i := range 3 {
		dir := filepath.Join(tempDir, fmt.Sprintf("Deleting-%08d-2222-3333-4444-555555555555", i))
		agedDir(t, dir, now.Add(-2*time.Hour))
		stale = append(stale, dir)
	}
	saved := lstatAt
	t.Cleanup(func() { lstatAt = saved })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if isDeletingDeviceDirName(name) {
			cancel()
		}
		return saved(fd, name, st, flags)
	}
	_ = engine.Recover(ctx)
	for _, dir := range stale {
		requireEntry(t, dir, true)
	}
	lstatAt = saved
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, dir := range stale {
		requireEntry(t, dir, false)
	}
}

// cutMidTree makes Recover's sweep end inside the stale tree dir, after one of
// its two subdirectories is gone and the other partly removed; atCut runs then.
func cutMidTree(t *testing.T, engine *Engine, dir string, mtime time.Time, atCut func()) {
	t.Helper()
	for _, name := range []string{"a/n0", "a/n1", "b/n0", "b/n1"} {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chtimes(dir, mtime, mtime); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	saved := lstatAt
	defer func() { lstatAt = saved }()
	files := 0
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if name == "n0" || name == "n1" {
			if files++; files == 3 {
				atCut()
				cancel()
			}
		}
		return saved(fd, name, st, flags)
	}
	_ = engine.Recover(ctx)
	if files != 3 {
		t.Fatalf("sweep saw %d files, want a cut at the third", files)
	}
}

func TestRecoverContinuesATreeCutShort(t *testing.T) {
	// The kernel stamps the removals, so the engine's clock must be real.
	now := time.Now()
	engine, tempDir, _ := idleSweepFixture(t, &fakeRunner{}, &now)
	dir := filepath.Join(tempDir, "Deleting-11111111-2222-3333-4444-555555555555")
	cutMidTree(t, engine, dir, now.Add(-2*time.Hour), func() {})
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 1 {
		t.Fatalf("after the cut: %v %v, want one subdirectory", left, err)
	}
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, dir, false)
}

// The old mtime goes back to the directory the sweep opened, never to a fresh
// one that took its name meanwhile.
func TestRecoverKeepsAFreshDirThatReplacedACutTree(t *testing.T) {
	now := time.Now()
	engine, tempDir, _ := idleSweepFixture(t, &fakeRunner{}, &now)
	dir := filepath.Join(tempDir, "Deleting-11111111-2222-3333-4444-555555555555")
	cutMidTree(t, engine, dir, now.Add(-2*time.Hour), func() {
		if err := os.Rename(dir, filepath.Join(tempDir, "moved")); err != nil {
			t.Error(err)
		}
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Error(err)
		}
	})
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, dir, true)
}

func TestRecoverDoesNotSweepBeforeRecoveryIsProven(t *testing.T) {
	for name, record := range map[string]struct{ path, data string }{
		"quarantined":          {quarantineRecord, `{"quarantined":true}`},
		"unresolved simulator": {"manifests/job-left.json", `{"job_id":"job-left","developer_dir":"/Developer","device_udid":"11111111-2222-3333-4444-555555555555"}`},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
			runner := &fakeRunner{hook: func(_ context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
				return slices.Contains(c.Args, "simctl"), ProcessResult{ExitCode: 1, CleanupOK: true}, errors.New("simulator service unavailable")
			}}
			engine, tempDir, _ := idleSweepFixture(t, runner, &now)
			stale := filepath.Join(tempDir, "Deleting-11111111-2222-3333-4444-555555555555")
			agedDir(t, stale, now.Add(-2*time.Hour))
			if err := engine.root.WriteFile(record.path, []byte(record.data), 0600); err != nil {
				t.Fatal(err)
			}
			if err := engine.Recover(context.Background()); err == nil {
				t.Fatal("Recover succeeded before the record was resolved")
			}
			requireEntry(t, stale, true)

			// Once resolved, the same Recover sweeps.
			for _, path := range []string{record.path, quarantineRecord} {
				if err := engine.root.Remove(path); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
			}
			if err := engine.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			requireEntry(t, stale, false)
		})
	}
}

// Refused entries stay, so an idle host logs them again at every sweep.
func TestRecoverLogsFirstRefusalsAndCount(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	engine, tempDir, logs := idleSweepFixture(t, &fakeRunner{}, &now)
	for i := range 50 {
		if err := os.WriteFile(filepath.Join(tempDir, fmt.Sprintf("ib%d-IBTOOLD-ERROR.AAAAAAAAAA", i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*logs) != 1 {
		t.Fatalf("logs = %v", *logs)
	}
	if got := strings.Count((*logs)[0], "refusing unexpected file type"); got != contaminationEntries || !strings.Contains((*logs)[0], "+42 more") {
		t.Fatalf("log names %d refusals, want %d and a count of the rest: %s", got, contaminationEntries, (*logs)[0])
	}
}

func TestRecoverSweepsStaleIBToolLeftovers(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour)
	engine, tempDir, logs := idleSweepFixture(t, &fakeRunner{}, &now)
	path := func(name string) string { return filepath.Join(tempDir, name) }

	pipe, emptyDir := path("ib8x0RAg-IBTOOLD-ERROR.YtaokqCVPW"), path("ibEmpty1-IBTOOLD-ERROR.AAAAAAAAAA")
	agedPipe(t, pipe, old)
	if err := os.Mkdir(emptyDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(emptyDir, old, old); err != nil {
		t.Fatal(err)
	}

	kept := []string{path("ibFresh1-IBTOOLD-ERROR.AAAAAAAAAA"), path("ibFull01-IBTOOLD-ERROR.AAAAAAAAAA"), path("ibFile01-IBTOOLD-ERROR.AAAAAAAAAA"), path("ibLink01-IBTOOLD-ERROR.AAAAAAAAAA")}
	agedPipe(t, kept[0], now.Add(-30*time.Minute))
	agedDir(t, kept[1], old)
	if err := os.WriteFile(kept[2], nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(kept[2], old, old); err != nil {
		t.Fatal(err)
	}
	target := path("other-pipe")
	agedPipe(t, target, old)
	if err := os.Symlink(target, kept[3]); err != nil {
		t.Fatal(err)
	}
	kept = append(kept, target)
	for _, name := range []string{"-IBTOOLD-ERROR.AAAAAAAAAA", "ib8x0RAg-IBTOOLD-ERROR", "ib8x0RAg-IBTOOLD-ERROR.", "ib8x0RAg-IBTOOLD-ERROR.AAAA.txt", "ib8x0RAg-ibtoold-error.AAAAAAAAAA"} {
		agedPipe(t, path(name), old)
		kept = append(kept, path(name))
	}

	// The post-job sweep can run beside another job, whose ibtoold may hold
	// a pipe older than the age limit.
	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-beside"}); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, pipe, true)

	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, pipe, false)
	requireEntry(t, emptyDir, false)
	for _, p := range kept {
		requireEntry(t, p, true)
	}
	joined := strings.Join(*logs, "\n")
	for _, refused := range kept[1:4] {
		if !strings.Contains(joined, filepath.Base(refused)) {
			t.Errorf("refusal of %s not logged: %v", filepath.Base(refused), *logs)
		}
	}
}

func TestRecoverKeepsForeignIBToolPipes(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	for name, change := range map[string]func(*unix.Stat_t){
		"owner":  func(st *unix.Stat_t) { st.Uid++ },
		"device": func(st *unix.Stat_t) { st.Dev++ },
	} {
		t.Run(name, func(t *testing.T) {
			engine, tempDir, logs := idleSweepFixture(t, &fakeRunner{}, &now)
			pipe := filepath.Join(tempDir, "ib8x0RAg-IBTOOLD-ERROR.YtaokqCVPW")
			agedPipe(t, pipe, now.Add(-2*time.Hour))
			saved := lstatAt
			t.Cleanup(func() { lstatAt = saved })
			lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
				err := saved(fd, name, st, flags)
				if err == nil && name == filepath.Base(pipe) {
					change(st)
				}
				return err
			}
			if err := engine.Recover(context.Background()); err != nil {
				t.Fatal(err)
			}
			requireEntry(t, pipe, true)
			if len(*logs) != 1 || !strings.Contains((*logs)[0], "foreign ownership or filesystem") {
				t.Fatalf("logs = %v", *logs)
			}
		})
	}
}

// sharedSweepFixture is an idleSweepFixture that also sweeps the returned
// directory as sharedTempDir.
func sharedSweepFixture(t *testing.T, now *time.Time) (*Engine, string, *[]string) {
	t.Helper()
	engine, _, logs := idleSweepFixture(t, &fakeRunner{}, now)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	engine.sharedTempDir = dir
	return engine, dir, logs
}

// A simulator directory that holds another account's file stays, with the
// file, and is logged: the worker is root and could remove both.
func TestRecoverKeepsForeignEntriesInsideSimulatorLeftovers(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	engine, shared, logs := sharedSweepFixture(t, &now)
	dir := filepath.Join(shared, "com.apple.launchd.uDKKWYh0Eu")
	agedDir(t, dir, now.Add(-2*time.Hour))
	foreign := filepath.Join(dir, "data", "foreign")
	if err := os.WriteFile(foreign, nil, 0600); err != nil {
		t.Fatal(err)
	}
	saved := lstatAt
	t.Cleanup(func() { lstatAt = saved })
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		err := saved(fd, name, st, flags)
		if err == nil && name == "foreign" {
			st.Uid++
		}
		return err
	}
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, foreign, true)
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "foreign ownership") {
		t.Fatalf("logs = %v", *logs)
	}
}

// #273: every simulator boot leaves directories in /private/var/tmp.
func TestRecoverSweepsSimulatorLeftoversInSharedTempDir(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	old := now.Add(-2 * time.Hour)
	engine, shared, logs := sharedSweepFixture(t, &now)
	path := func(name string) string { return filepath.Join(shared, name) }

	device := path("com.apple.CoreSimulator.SimDevice.11111111-2222-3333-4444-555555555555")
	launchd := path("com.apple.launchd.uDKKWYh0Eu")
	foreign := path("com.apple.launchd.AAAAAAAAAA")
	fresh := path("com.apple.launchd.BBBBBBBBBB")
	link := path("com.apple.launchd.CCCCCCCCCC")
	target := path("target")
	kept := []string{foreign, fresh, link, target}
	for _, name := range []string{"com.apple.launchd.short", "com.apple.launchd.uDKKWYh0Eu.x", "com.apple.CoreSimulator.SimDevice.other", "com.apple.BrowserEngineKit.AAAAAAAAAA", "Deleting-11111111-2222-3333-4444-555555555555"} {
		kept = append(kept, path(name))
	}
	for _, dir := range append([]string{device, launchd}, kept...) {
		switch dir {
		case fresh:
			agedDir(t, dir, now.Add(-30*time.Minute))
		case link:
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
		default:
			agedDir(t, dir, old)
		}
	}
	saved := lstatAt
	t.Cleanup(func() { lstatAt = saved })
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		err := saved(fd, name, st, flags)
		if err == nil && name == filepath.Base(foreign) {
			st.Uid++
		}
		return err
	}

	// The post-job sweep can run beside another job, whose simulator may
	// have been booted for longer than the age limit.
	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-beside"}); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, device, true)
	requireEntry(t, launchd, true)

	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, device, false)
	requireEntry(t, launchd, false)
	for _, p := range kept {
		requireEntry(t, p, true)
	}
	// Only the job account's own odd entry is worth a log line.
	if len(*logs) != 1 || !strings.Contains((*logs)[0], filepath.Base(link)) || strings.Contains((*logs)[0], filepath.Base(foreign)) {
		t.Fatalf("logs = %v", *logs)
	}
}

// A backlog larger than one sweep's time is continued at the next Recover.
func TestRecoverContinuesASharedTempDirSweepCutShort(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	engine, shared, _ := sharedSweepFixture(t, &now)
	dir := filepath.Join(shared, "com.apple.launchd.uDKKWYh0Eu")
	agedDir(t, dir, now.Add(-2*time.Hour))
	saved := lstatAt
	t.Cleanup(func() { lstatAt = saved })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if name == filepath.Base(dir) {
			cancel()
		}
		return saved(fd, name, st, flags)
	}
	_ = engine.Recover(ctx)
	requireEntry(t, dir, true)
	lstatAt = saved
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	requireEntry(t, dir, false)
}

func TestCleanupSweepFailureIsNonFatal(t *testing.T) {
	engine := engineFixture(t, &fakeRunner{})
	engine.tempDirCache = &jobTempDirCache{
		resolve: func(context.Context, uint32, uint32) (string, error) {
			return "", errors.New("getconf unavailable")
		},
	}
	var logs []string
	engine.sweepLog = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}
	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-nonfatal"}); err != nil {
		t.Fatalf("cleanup failed on sweep error: %v", err)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "getconf unavailable") {
		t.Fatalf("expected sweep failure logged, got %v", logs)
	}
}

func TestCleanupDoesNotSweepWithUnresolvedSimulator(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base, raw, tempDir := tempDirFixture(t)
	staleDir := filepath.Join(tempDir, "Deleting-11111111-2222-3333-4444-555555555555")
	if err := os.MkdirAll(staleDir, 0700); err != nil {
		t.Fatal(err)
	}
	staleTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(staleDir, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	engine := engineFixture(t, &fakeRunner{})
	engine.options.Now = func() time.Time { return now }
	engine.tempDirCache = tempDirCacheFixture(base, raw)

	err := engine.cleanup(context.Background(), &manifest{
		JobID:      "job-unresolved",
		DeviceUDID: "11111111-2222-3333-4444-555555555555",
	})
	if !errors.Is(err, ErrRecovery) {
		t.Fatalf("cleanup = %v, want ErrRecovery", err)
	}
	if _, err := os.Stat(staleDir); err != nil {
		t.Fatalf("stale dir was swept despite unresolved simulator: %v", err)
	}
	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-unresolved"}); err != nil {
		t.Fatalf("cleanup after simulator resolved failed: %v", err)
	}
	if _, err := os.Lstat(staleDir); !os.IsNotExist(err) {
		t.Fatalf("stale dir was not swept once simulator was resolved: err=%v", err)
	}
}

// A directory put in a stale tree's place after the sweep judged it is
// another directory: it is refused and nothing in it is removed.
func TestSweepDeletingDirsRefusesReplacedDirectory(t *testing.T) {
	const stale = "Deleting-11111111-2222-3333-4444-555555555555"
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, swapped := range []string{stale, "nested"} {
		t.Run(swapped, func(t *testing.T) {
			base, raw, realDir := tempDirFixture(t)
			tree := filepath.Join(realDir, stale)
			if err := os.MkdirAll(filepath.Join(tree, "nested"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(tree, now.Add(-2*time.Hour), now.Add(-2*time.Hour)); err != nil {
				t.Fatal(err)
			}
			target := tree
			if swapped != stale {
				target = filepath.Join(tree, swapped)
			}
			keep := filepath.Join(target, "keep")
			saved := lstatAt
			t.Cleanup(func() { lstatAt = saved })
			lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
				err := saved(fd, name, st, flags)
				if name == swapped {
					if err := errors.Join(os.Rename(target, filepath.Join(base, "aside")), os.Mkdir(target, 0700), os.WriteFile(keep, nil, 0600)); err != nil {
						t.Error(err)
					}
				}
				return err
			}
			err := sweepDeletingDirs(context.Background(), base, raw, uint32(os.Geteuid()), now)
			if err == nil || !strings.Contains(err.Error(), "directory replaced before opening") {
				t.Errorf("sweep of a replaced directory: %v", err)
			}
			requireEntry(t, keep, true)
		})
	}
}

func TestJobTempDirValidation(t *testing.T) {
	base, raw, realDir := tempDirFixture(t)
	uid := uint32(os.Geteuid())
	resolve := func(raw string, owner uint32) (string, error) {
		return tempDirCacheFixture(base, raw).resolvePath(context.Background(), owner, 0)
	}

	got, err := resolve(raw+"\n", uid)
	if err != nil || got != "/private/var/folders/ab/cdef0123456789/T" {
		t.Fatalf("valid temp dir = (%q, %v)", got, err)
	}
	if _, err := resolve(raw, uid+1); err == nil {
		t.Fatal("accepted wrong owner")
	}
	if _, err := resolve("/tmp/ab/T/", uid); err == nil {
		t.Fatal("accepted path outside /var/folders")
	}
	if _, err := resolve("/var/folders/ab/cdef0123456789/X/", uid); err == nil {
		t.Fatal("accepted non-/T leaf")
	}
	// Replace T with a symlink.
	linkTarget := filepath.Join(base, "real-target")
	if err := os.MkdirAll(linkTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(realDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(linkTarget, realDir); err != nil {
		t.Fatal(err)
	}
	if _, err := resolve(raw, uid); err == nil {
		t.Fatal("followed symlink at leaf")
	}
}

func TestSweepDeletingDirsRefusesForeignOwnerAndDevice(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base, raw, tempDir := tempDirFixture(t)
	staleName := "Deleting-12345678-1234-1234-1234-1234567890ab"
	staleDir := filepath.Join(tempDir, staleName)
	if err := os.MkdirAll(staleDir, 0700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(staleDir, "keep")
	if err := os.WriteFile(sentinel, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	staleTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(staleDir, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	// Wrong owner on temp dir refuses everything.
	if err := sweepDeletingDirs(context.Background(), base, raw, uint32(os.Geteuid())+1, now); err == nil {
		t.Fatal("expected error for foreign owner on temp dir")
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("entry removed despite foreign temp dir owner: %v", err)
	}

	var staleStat unix.Stat_t
	if err := unix.Lstat(staleDir, &staleStat); err != nil {
		t.Fatal(err)
	}
	saved := lstatAt
	t.Cleanup(func() { lstatAt = saved })

	// Direct child owned by a foreign uid is refused and untouched.
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if err := saved(fd, name, st, flags); err != nil {
			return err
		}
		if st.Dev == staleStat.Dev && st.Ino == staleStat.Ino {
			st.Uid++
		}
		return nil
	}
	if err := sweepDeletingDirs(context.Background(), base, raw, uint32(os.Geteuid()), now); err == nil {
		t.Fatal("expected error for foreign owner on Deleting-* dir")
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("foreign-owned Deleting-* dir removed: %v", err)
	}

	// Direct child on another device is refused and untouched.
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if err := saved(fd, name, st, flags); err != nil {
			return err
		}
		if st.Dev == staleStat.Dev && st.Ino == staleStat.Ino {
			st.Dev++
		}
		return nil
	}
	if err := sweepDeletingDirs(context.Background(), base, raw, uint32(os.Geteuid()), now); err == nil {
		t.Fatal("expected error for other device on Deleting-* dir")
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("other-device Deleting-* dir removed: %v", err)
	}
}

// useJobTempDirCache points the shared job temporary directory cache at base
// and resolve, with no entries, and restores its configuration after the test.
func useJobTempDirCache(t *testing.T, base string, resolve func(context.Context, uint32, uint32) (string, error)) {
	t.Helper()
	c := &defaultJobTempDirCache
	set := func(b string, r func(context.Context, uint32, uint32) (string, error)) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.base, c.resolve, c.entries = b, r, nil
	}
	savedBase, savedResolve := c.base, c.resolve
	t.Cleanup(func() { set(savedBase, savedResolve) })
	set(base, resolve)
}

func TestJobTempDirCachesAndReResolvesOnValidationFailure(t *testing.T) {
	base, raw, realDir := tempDirFixture(t)
	uid := uint32(os.Geteuid())
	gid := uint32(os.Getegid())

	raw2 := "/var/folders/cd/fedcba98765432/T/"
	realDir2 := filepath.Join(base, "private", "var", "folders", "cd", "fedcba98765432", "T")
	if err := os.MkdirAll(realDir2, 0700); err != nil {
		t.Fatal(err)
	}

	calls := 0
	currentRaw := raw
	useJobTempDirCache(t, base, func(context.Context, uint32, uint32) (string, error) {
		calls++
		return currentRaw, nil
	})

	got1, err := JobTempDir(context.Background(), uid, gid)
	if err != nil || got1 != "/private/var/folders/ab/cdef0123456789/T" {
		t.Fatalf("first JobTempDir = (%q, %v)", got1, err)
	}
	got2, err := JobTempDir(context.Background(), uid, gid)
	if err != nil || got2 != got1 {
		t.Fatalf("second JobTempDir = (%q, %v), want %q", got2, err, got1)
	}
	if calls != 1 {
		t.Fatalf("getconf runner invoked %d times across 2 probes, want 1", calls)
	}

	// Replace cached directory with a symlink: validation must fail and trigger re-resolution.
	symTarget := filepath.Join(base, "probe-symlink-target")
	if err := os.MkdirAll(symTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(realDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(symTarget, realDir); err != nil {
		t.Fatal(err)
	}

	// While getconf still returns the compromised path, JobTempDir must fail closed.
	if _, err := JobTempDir(context.Background(), uid, gid); err == nil {
		t.Fatal("JobTempDir accepted symlinked cached path")
	}
	if calls != 2 {
		t.Fatalf("getconf runner invoked %d times after symlink validation failure, want 2", calls)
	}

	// Once getconf returns a valid path, JobTempDir succeeds and caches it.
	currentRaw = raw2
	got3, err := JobTempDir(context.Background(), uid, gid)
	if err != nil || got3 != "/private/var/folders/cd/fedcba98765432/T" {
		t.Fatalf("re-resolved JobTempDir = (%q, %v)", got3, err)
	}
	got4, err := JobTempDir(context.Background(), uid, gid)
	if err != nil || got4 != got3 {
		t.Fatalf("cached re-resolved JobTempDir = (%q, %v), want %q", got4, err, got3)
	}
	if calls != 3 {
		t.Fatalf("getconf runner invoked %d times after re-caching, want 3", calls)
	}
}

func TestSweepDeletingDirsCachesTempDirAndReResolvesOnValidationFailure(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base, raw, realDir := tempDirFixture(t)

	// Second valid temp dir to return after the first fails validation.
	raw2 := "/var/folders/xy/9876543210fedc/T/"
	realDir2 := filepath.Join(base, "private", "var", "folders", "xy", "9876543210fedc", "T")
	if err := os.MkdirAll(realDir2, 0700); err != nil {
		t.Fatal(err)
	}

	calls := 0
	currentRaw := raw
	engine := engineFixture(t, &fakeRunner{})
	engine.options.Now = func() time.Time { return now }
	engine.tempDirCache = &jobTempDirCache{
		base: base,
		resolve: func(context.Context, uint32, uint32) (string, error) {
			calls++
			return currentRaw, nil
		},
	}

	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-cache-1"}); err != nil {
		t.Fatalf("first cleanup failed: %v", err)
	}
	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-cache-2"}); err != nil {
		t.Fatalf("second cleanup failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("jobTempDir invoked %d times across 2 sweeps, want 1", calls)
	}

	// Replace cached temp dir with a symlink so validation fails and forces re-resolution.
	symTarget := filepath.Join(base, "symlink-target")
	if err := os.MkdirAll(symTarget, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(realDir); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(symTarget, realDir); err != nil {
		t.Fatal(err)
	}
	currentRaw = raw2

	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-cache-3"}); err != nil {
		t.Fatalf("third cleanup failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("jobTempDir invoked %d times after validation failure, want 2", calls)
	}
	if err := engine.cleanup(context.Background(), &manifest{JobID: "job-cache-4"}); err != nil {
		t.Fatalf("fourth cleanup failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("jobTempDir invoked %d times after re-caching, want 2", calls)
	}
}

func TestSweepAndJobTempDirShareOneCache(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base, raw, tempDir := tempDirFixture(t)
	uid := uint32(os.Geteuid())
	gid := uint32(os.Getegid())

	staleDir := filepath.Join(tempDir, "Deleting-11111111-2222-3333-4444-555555555555")
	agedDir(t, staleDir, now.Add(-2*time.Hour))

	calls := 0
	useJobTempDirCache(t, base, func(context.Context, uint32, uint32) (string, error) {
		calls++
		return raw, nil
	})

	rootsBase := t.TempDir()
	rootDir := filepath.Join(rootsBase, "worker")
	exportDir := filepath.Join(rootsBase, "exports")
	wsDir := filepath.Join(rootsBase, "workspaces")
	for _, d := range []string{rootDir, exportDir, wsDir} {
		if err := os.Mkdir(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	engine, err := New(Options{
		Root:          rootDir,
		ExportRoot:    exportDir,
		WorkspaceRoot: wsDir,
		Runner:        &nativeRunner{},
		JobUID:        uid,
		JobGID:        gid,
		JobUser:       "jobuser",
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Error(err)
		}
	})
	var logs []string
	engine.sweepLog = func(format string, args ...any) {
		logs = append(logs, fmt.Sprintf(format, args...))
	}

	if _, err := JobTempDir(context.Background(), uid, gid); err != nil {
		t.Fatalf("JobTempDir: %v", err)
	}
	if calls != 1 {
		t.Fatalf("resolve called %d times after JobTempDir, want 1", calls)
	}

	if !engine.sweepStaleDeletingDirs(context.Background(), false) {
		t.Fatal("sweepStaleDeletingDirs did not finish")
	}
	if len(logs) != 0 {
		t.Fatalf("unexpected sweep logs: %v", logs)
	}
	if calls != 1 {
		t.Fatalf("resolve called %d times after sweep, want 1 (shared cache)", calls)
	}
	requireEntry(t, staleDir, false)
}

func TestSweepDeletingDirsStopsAtDeadlineMidTree(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base, raw, tempDir := tempDirFixture(t)

	staleDir := filepath.Join(tempDir, "Deleting-11111111-2222-3333-4444-555555555555")
	if err := os.MkdirAll(staleDir, 0700); err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		p := filepath.Join(staleDir, fmt.Sprintf("file-%02d", i))
		if err := os.WriteFile(p, []byte("data"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	staleTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(staleDir, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	saved := lstatAt
	t.Cleanup(func() { lstatAt = saved })
	nestedStats := 0
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if err := saved(fd, name, st, flags); err != nil {
			return err
		}
		if strings.HasPrefix(name, "file-") {
			nestedStats++
			if nestedStats == 2 {
				cancel()
			}
		}
		return nil
	}

	err := sweepDeletingDirs(ctx, base, raw, uint32(os.Geteuid()), now)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("sweepDeletingDirs err = %v, want context.Canceled", err)
	}
	remaining, err := os.ReadDir(staleDir)
	if err != nil {
		t.Fatalf("staleDir should still exist with remaining entries: %v", err)
	}
	if len(remaining) == 0 {
		t.Fatal("expected remaining entries after deadline cancellation, got 0")
	}
}

func TestSweepDeletingDirsRefusesNestedDifferentDevice(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	base, raw, tempDir := tempDirFixture(t)

	staleDir := filepath.Join(tempDir, "Deleting-22222222-3333-4444-5555-666666666666")
	mountedDir := filepath.Join(staleDir, "nested", "mountpoint")
	if err := os.MkdirAll(mountedDir, 0700); err != nil {
		t.Fatal(err)
	}
	mountedPayload := filepath.Join(mountedDir, "do-not-delete")
	if err := os.WriteFile(mountedPayload, []byte("precious"), 0600); err != nil {
		t.Fatal(err)
	}
	siblingFile := filepath.Join(staleDir, "removable")
	if err := os.WriteFile(siblingFile, []byte("trash"), 0600); err != nil {
		t.Fatal(err)
	}
	staleTime := now.Add(-2 * time.Hour)
	if err := os.Chtimes(staleDir, staleTime, staleTime); err != nil {
		t.Fatal(err)
	}

	var mountedStat unix.Stat_t
	if err := unix.Lstat(mountedDir, &mountedStat); err != nil {
		t.Fatal(err)
	}
	saved := lstatAt
	t.Cleanup(func() { lstatAt = saved })
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if err := saved(fd, name, st, flags); err != nil {
			return err
		}
		if st.Dev == mountedStat.Dev && st.Ino == mountedStat.Ino {
			st.Dev++
		}
		return nil
	}

	err := sweepDeletingDirs(context.Background(), base, raw, uint32(os.Geteuid()), now)
	if err == nil {
		t.Fatal("expected error for nested different-device mount point")
	}
	if data, err := os.ReadFile(mountedPayload); err != nil || string(data) != "precious" {
		t.Fatalf("nested different-device payload altered or removed: data=%q err=%v", data, err)
	}
	if _, err := os.Lstat(siblingFile); !os.IsNotExist(err) {
		t.Fatalf("same-device sibling file should still be removed: err=%v", err)
	}
}
