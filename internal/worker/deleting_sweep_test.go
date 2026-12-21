package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
	engine.sweepBase = base
	engine.jobTempDir = func(context.Context) (string, error) { return raw, nil }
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

func TestCleanupSweepFailureIsNonFatal(t *testing.T) {
	engine := engineFixture(t, &fakeRunner{})
	engine.jobTempDir = func(context.Context) (string, error) {
		return "", errors.New("getconf unavailable")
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
	engine.sweepBase = base
	engine.jobTempDir = func(context.Context) (string, error) { return raw, nil }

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

func TestJobTempDirValidation(t *testing.T) {
	base, raw, realDir := tempDirFixture(t)
	uid := uint32(os.Geteuid())

	got, err := validateJobTempDir(base, raw+"\n", uid)
	if err != nil || got != "/private/var/folders/ab/cdef0123456789/T" {
		t.Fatalf("validateJobTempDir valid = (%q, %v)", got, err)
	}
	if _, err := validateJobTempDir(base, raw, uid+1); err == nil {
		t.Fatal("validateJobTempDir accepted wrong owner")
	}
	if _, err := validateJobTempDir(base, "/tmp/ab/T/", uid); err == nil {
		t.Fatal("validateJobTempDir accepted path outside /var/folders")
	}
	if _, err := validateJobTempDir(base, "/var/folders/ab/cdef0123456789/X/", uid); err == nil {
		t.Fatal("validateJobTempDir accepted non-/T leaf")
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
	if _, err := validateJobTempDir(base, raw, uid); err == nil {
		t.Fatal("validateJobTempDir followed symlink at leaf")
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
	reset := func(b string, r func(context.Context, uint32, uint32) (string, error)) {
		defaultJobTempDirCache.mu.Lock()
		defaultJobTempDirCache.base, defaultJobTempDirCache.resolve, defaultJobTempDirCache.entries = b, r, nil
		defaultJobTempDirCache.mu.Unlock()
	}
	t.Cleanup(func() { reset("", nil) })
	reset(base, func(context.Context, uint32, uint32) (string, error) {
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
	engine.sweepBase = base
	engine.jobTempDir = func(context.Context) (string, error) {
		calls++
		return currentRaw, nil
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
