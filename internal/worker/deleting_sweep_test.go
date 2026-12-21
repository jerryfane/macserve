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
