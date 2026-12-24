package worker

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A system service can still delete job files after a job's commands (#309).
// These tests delete an entry a walk has already listed.

// deleteWhenOpened removes victim when the directory or file trigger is next
// opened by a walk that stats what it opened (fstatFD).
func deleteWhenOpened(t *testing.T, trigger, victim string) {
	t.Helper()
	var want unix.Stat_t
	if err := unix.Lstat(trigger, &want); err != nil {
		t.Fatal(err)
	}
	saved := fstatFD
	t.Cleanup(func() { fstatFD = saved })
	fstatFD = func(fd int, st *unix.Stat_t) error {
		if err := saved(fd, st); err != nil {
			return err
		}
		if st.Ino != want.Ino || st.Dev != want.Dev {
			return nil
		}
		if err := os.RemoveAll(victim); err != nil {
			t.Error(err)
		}
		return saved(fd, st)
	}
}

func TestCleanupUnmountsMetalToolchainWhileEntryVanishes(t *testing.T) {
	runner := &fakeRunner{}
	engine := engineFixture(t, runner)
	workspace := filepath.Join(engine.options.WorkspaceRoot, "job")
	image := presentMetalImage(t, engine, metalPoint(workspace), studioMetalRecord(engine.options.JobUID))
	runner.hook = image.hook
	gone := filepath.Join(workspace, metalToolchainMounts, "gone")
	if err := os.Mkdir(gone, 0700); err != nil {
		t.Fatal(err)
	}
	present := lstatAt // presentMetalImage restores the original
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if name == "gone" {
			if err := os.RemoveAll(gone); err != nil {
				t.Error(err)
			}
		}
		return present(fd, name, st, flags)
	}
	if err := engine.cleanup(context.Background(), &manifest{JobID: "job"}); err != nil {
		t.Fatalf("cleanup while an entry vanishes: %v", err)
	}
	if umounts := image.umounts(); len(umounts) != 1 {
		t.Fatalf("umount commands %+v", umounts)
	}
	requireEntry(t, workspace, false)
}

func TestArchiveEntitlementsWhileEntryVanishes(t *testing.T) {
	for name, tc := range map[string]struct {
		victim  string
		refused bool
	}{
		"other entry": {victim: "Release-iphoneos/other.o"},
		"directory":   {victim: "Release-iphoneos/Other.build"},
		"requested":   {victim: "Release-iphoneos/App.app.xcent", refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			intermediates := filepath.Join(append([]string{dir}, archiveIntermediates...)...)
			trigger := filepath.Join(intermediates, "Release-iphoneos", "A.build")
			for _, sub := range []string{trigger, filepath.Join(intermediates, "Release-iphoneos", "Other.build")} {
				if err := os.MkdirAll(sub, 0700); err != nil {
					t.Fatal(err)
				}
			}
			for _, file := range []string{"App.app.xcent", "other.o"} {
				if err := os.WriteFile(filepath.Join(intermediates, "Release-iphoneos", file), []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			workspace := openWorkspace(t, dir)
			var st unix.Stat_t
			if err := unix.Fstat(int(workspace.Fd()), &st); err != nil {
				t.Fatal(err)
			}
			deleteWhenOpened(t, trigger, filepath.Join(intermediates, tc.victim))
			decode := func(_ context.Context, raw []byte) ([]byte, error) { return raw, nil }
			found, err := archiveEntitlements(context.Background(), workspace, uint64(st.Dev), map[string]bool{"App.app": true}, decode)
			if tc.refused {
				if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), `stat archive entry "Release-iphoneos/App.app.xcent"`) {
					t.Fatalf("vanished entitlements: %v", err)
				}
				return
			}
			if _, ok := found["App.app"]; err != nil || !ok {
				t.Fatalf("entitlements %v, %v", found, err)
			}
		})
	}
}

// Only what is exported is required of the products directory.
func TestScanTestProductsVanishedEntry(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"Other", testProductsPlatform} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for vanished, refused := range map[string]bool{"Other": false, testProductsPlatform: true} {
		t.Run(vanished, func(t *testing.T) {
			root := openWorkspace(t, dir)
			var st unix.Stat_t
			if err := unix.Fstat(int(root.Fd()), &st); err != nil {
				t.Fatal(err)
			}
			statat := func(fd int, name string, st *unix.Stat_t, flags int) error {
				if name == vanished {
					return unix.ENOENT
				}
				return unix.Fstatat(fd, name, st, flags)
			}
			_, err := scanTree(context.Background(), root, uint64(st.Dev), fixtureLimits, statat, keepTestProduct)
			if refused != errors.Is(err, fs.ErrNotExist) || !refused && err != nil {
				t.Fatalf("scan: %v", err)
			}
		})
	}
}

func TestResetLaunchAgentsWhileDirectoryVanishes(t *testing.T) {
	home := t.TempDir()
	agents := filepath.Join(home, "Library", "LaunchAgents")
	victim := filepath.Join(agents, "victim")
	if err := os.MkdirAll(victim, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(agents, "x.plist"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	err := resetLaunchAgentsWithStat(context.Background(), home, func(fd int, name string, st *unix.Stat_t, flags int) error {
		err := unix.Fstatat(fd, name, st, flags)
		if name == "victim" && err == nil {
			err = os.Remove(victim)
		}
		return err
	})
	if err != nil {
		t.Fatalf("reset while a directory vanishes: %v", err)
	}
	requireEntry(t, filepath.Join(agents, "x.plist"), false)
}

// A lockfile deleted right after its open has no link left: it is gone, not
// unsafely linked.
func TestLockfileVanishesAfterOpen(t *testing.T) {
	dir := t.TempDir()
	lockfile := filepath.Join(dir, "checkout", "Package.resolved")
	if err := os.Mkdir(filepath.Dir(lockfile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockfile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	deleteWhenOpened(t, lockfile, lockfile)
	digests, err := lockfiles(context.Background(), root, uint32(os.Geteuid()), false)
	if err != nil || len(digests) != 0 {
		t.Fatalf("vanished lockfile: %v %v", digests, err)
	}
}
