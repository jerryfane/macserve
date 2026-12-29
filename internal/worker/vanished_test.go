package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jerryfane/macserve/internal/evidence"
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

// A read of the entitlements that loses an entry is repeated, but never falls
// back to no entitlements when the lost entry held, or may have held, some.
func TestArchiveEntitlementsWhileEntryVanishes(t *testing.T) {
	for name, tc := range map[string]struct {
		xcent, victim string
		refused       bool
	}{
		"other entry":            {xcent: "App.app.xcent", victim: "other.o"},
		"other entry, none":      {victim: "other.o"},
		"directory":              {xcent: "App.app.xcent", victim: "Other.build"},
		"requested":              {xcent: "App.app.xcent", victim: "App.app.xcent", refused: true},
		"requested, read before": {xcent: "1/App.app.xcent", victim: "1", refused: true},
		"directory of requested": {xcent: "App.build/App.app.xcent", victim: "App.build", refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			release := filepath.Join(append(append([]string{dir}, archiveIntermediates...), "Release-iphoneos")...)
			write := func(name string) {
				path := filepath.Join(release, name)
				if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0700), os.WriteFile(path, []byte("{}"), 0600)); err != nil {
					t.Fatal(err)
				}
			}
			for _, file := range []string{"A.build/a.o", "Other.build/o.o", "other.o"} {
				write(file)
			}
			if tc.xcent != "" {
				write(tc.xcent)
			}
			workspace := openWorkspace(t, dir)
			var st unix.Stat_t
			if err := unix.Fstat(int(workspace.Fd()), &st); err != nil {
				t.Fatal(err)
			}
			deleteWhenOpened(t, filepath.Join(release, "A.build"), filepath.Join(release, tc.victim))
			decode := func(_ context.Context, raw []byte) ([]byte, error) { return raw, nil }
			found, err := archiveEntitlements(context.Background(), workspace, uint64(st.Dev), map[string]bool{"App.app": true}, decode)
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), `"Release-iphoneos/`+tc.victim) {
					t.Fatalf("vanished entitlements: %v, %v", found, err)
				}
				return
			}
			if _, ok := found["App.app"]; err != nil || ok != (tc.xcent != "") {
				t.Fatalf("entitlements %v, %v", found, err)
			}
		})
	}
}

// A scanned tree whose directory gained or lost an entry is not sealed.
func TestSealTreeRefusesChangedDirectory(t *testing.T) {
	for name, change := range map[string]func(dir string) error{
		"gained": func(dir string) error { return os.WriteFile(filepath.Join(dir, "new"), nil, 0600) },
		"lost":   func(dir string) error { return os.Remove(filepath.Join(dir, "file")) },
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			platform := filepath.Join(dir, testProductsPlatform)
			if err := errors.Join(os.Mkdir(platform, 0700), os.WriteFile(filepath.Join(platform, "file"), nil, 0600)); err != nil {
				t.Fatal(err)
			}
			// A change within one clock tick would not show in the mtime.
			if err := os.Chtimes(platform, time.Time{}, time.Unix(1, 0)); err != nil {
				t.Fatal(err)
			}
			root := openWorkspace(t, dir)
			var st unix.Stat_t
			if err := unix.Fstat(int(root.Fd()), &st); err != nil {
				t.Fatal(err)
			}
			tree, err := scanTree(context.Background(), root, uint64(st.Dev), fixtureLimits, keepTestProduct)
			if err != nil {
				t.Fatal(err)
			}
			if err := change(platform); err != nil {
				t.Fatal(err)
			}
			if _, err := sealTree(context.Background(), tree, io.Discard, fixtureLimits.bytes, testProductsTarName); err == nil || !strings.Contains(err.Error(), testProductsPlatform) {
				t.Fatalf("changed directory: %v", err)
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

// An executable that changes between the scan and its Mach-O check is an
// inconsistent read, which is read again, not a refused archive.
func TestArchiveManifestReadsAChangedExecutableAgain(t *testing.T) {
	dir, workspace := archiveWorkspace(t, archiveFixture())
	var executable unix.Stat_t
	if err := unix.Lstat(filepath.Join(dir, fixtureApp, "App"), &executable); err != nil {
		t.Fatal(err)
	}
	saved := fstatFD
	t.Cleanup(func() { fstatFD = saved })
	fstatFD = func(fd int, st *unix.Stat_t) error {
		err := saved(fd, st)
		if st.Ino == executable.Ino && st.Dev == executable.Dev {
			st.Ctim.Sec++
		}
		return err
	}
	_, _, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, fixtureSettings())
	if !errors.Is(err, evidence.ErrChanged) {
		t.Fatalf("changed executable: %v", err)
	}
}

// rewriter rewrites file in place, at the same size, while its bytes pass by.
type rewriter struct {
	t       *testing.T
	file    string
	content []byte
	done    bool
}

// rewriteInPlace overwrites path in place until its ctime advances; a write
// within one clock tick of the previous stat would leave the same ctime.
func rewriteInPlace(t *testing.T, path string, data []byte) {
	t.Helper()
	var before, after unix.Stat_t
	if err := unix.Lstat(path, &before); err != nil {
		t.Fatal(err)
	}
	for after = before; after.Ctim == before.Ctim; {
		file, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		_, err = file.Write(data)
		if err := errors.Join(err, file.Close(), unix.Lstat(path, &after)); err != nil {
			t.Fatal(err)
		}
	}
}

func (w *rewriter) Write(p []byte) (int, error) {
	if w.done || !bytes.Contains(p, w.content[:4096]) {
		return len(p), nil
	}
	w.done = true
	rewriteInPlace(w.t, w.file, bytes.Repeat([]byte("x"), len(w.content)))
	return len(p), nil
}

// A file rewritten in place while it is sealed may be a mix of old and new
// bytes, so the seal is not accepted.
func TestSealArchiveRefusesAFileRewrittenWhileCopied(t *testing.T) {
	content := bytes.Repeat([]byte("a"), 3<<20) // more than the seal buffers
	files := archiveFixture()
	files[fixtureApp+"/Assets.car"] = archiveFile{string(content), 0644}
	dir, workspace := archiveWorkspace(t, files)
	tree, _, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, fixtureSettings())
	if err != nil {
		t.Fatal(err)
	}
	defer tree.root.Close()
	sink := &rewriter{t: t, file: filepath.Join(dir, fixtureApp, "Assets.car"), content: content}
	_, _, err = sealArchive(context.Background(), tree, sink, fixtureLimits.bytes)
	if !sink.done {
		t.Fatal("the file was never copied")
	}
	if !errors.Is(err, evidence.ErrChanged) {
		t.Fatalf("file rewritten while sealed: %v", err)
	}
}

// An .xcent rewritten in place while readCheckoutPlist reads it is an
// inconsistent read, so archiveEntitlements reads it again instead of
// accepting a mix of old and new entitlements.
func TestArchiveEntitlementsReadsRewrittenXcentAgain(t *testing.T) {
	dir := t.TempDir()
	xcent := filepath.Join(append(append([]string{dir}, archiveIntermediates...), "Release-iphoneos", "App.app.xcent")...)
	if err := errors.Join(os.MkdirAll(filepath.Dir(xcent), 0700), os.WriteFile(xcent, []byte(`{"a":"old"}`), 0600)); err != nil {
		t.Fatal(err)
	}
	var want unix.Stat_t
	if err := unix.Lstat(xcent, &want); err != nil {
		t.Fatal(err)
	}
	workspace := openWorkspace(t, dir)
	var top unix.Stat_t
	if err := unix.Fstat(int(workspace.Fd()), &top); err != nil {
		t.Fatal(err)
	}
	passes := 0
	savedLstat, savedFstat := lstatAt, fstatFD
	t.Cleanup(func() { lstatAt, fstatFD = savedLstat, savedFstat })
	lstatAt = func(fd int, name string, st *unix.Stat_t, flags int) error {
		if name == "App.app.xcent" {
			passes++
		}
		return savedLstat(fd, name, st, flags)
	}
	rewrote := false
	fstatFD = func(fd int, st *unix.Stat_t) error {
		if err := savedFstat(fd, st); err != nil {
			return err
		}
		if !rewrote && st.Ino == want.Ino && st.Dev == want.Dev {
			rewrote = true
			rewriteInPlace(t, xcent, []byte(`{"a":"new"}`))
		}
		return nil
	}
	found, err := archiveEntitlements(context.Background(), workspace, uint64(top.Dev), map[string]bool{"App.app": true}, jsonPlists)
	if err != nil {
		t.Fatalf("rewritten xcent: %v", err)
	}
	if passes != 2 || string(found["App.app"].canonical) != `{"a":"new"}` {
		t.Fatalf("rewritten xcent: passes=%d canonical=%s, want 2 passes and new entitlements", passes, found["App.app"].canonical)
	}
}

// Of two targets that both prove the app by their Info.plist, one plist is
// rewritten in place while it is read: the bundle's entitlements are not
// decided from the other target alone, but read again (#337).
func TestArchiveSettingsReadsRewrittenInfoPlistAgain(t *testing.T) {
	dir, workspace := archiveWorkspace(t, settingsFixture(`{}`))
	const identifier = `{"CFBundleIdentifier":"com.example.app"}`
	files := map[string]archiveFile{
		"checkout/A/Info.plist":     {identifier, 0644},
		"checkout/B/Info.plist":     {identifier, 0644},
		"checkout/A/a.entitlements": {`{"a":"A"}`, 0644},
		"checkout/B/b.entitlements": {`{"a":"B"}`, 0644},
	}
	writeArchiveFiles(t, dir, files, sortedNames(files), 0755)
	checkout := dir + "/checkout"
	rows := []map[string]string{
		anonymousTarget(checkout, "App.app", "A/Info.plist", map[string]string{"CODE_SIGN_ENTITLEMENTS": "A/a.entitlements"}),
		anonymousTarget(checkout, "App.app", "B/Info.plist", map[string]string{"CODE_SIGN_ENTITLEMENTS": "B/b.entitlements"}),
	}
	plist := checkout + "/B/Info.plist"
	var top, want unix.Stat_t
	if err := errors.Join(unix.Fstat(int(workspace.Fd()), &top), unix.Lstat(plist, &want)); err != nil {
		t.Fatal(err)
	}
	saved := fstatFD
	t.Cleanup(func() { fstatFD = saved })
	rewrote := false
	fstatFD = func(fd int, st *unix.Stat_t) error {
		if err := saved(fd, st); err != nil {
			return err
		}
		if !rewrote && st.Ino == want.Ino && st.Dev == want.Dev {
			rewrote = true
			rewriteInPlace(t, plist, []byte(identifier))
		}
		return nil
	}
	settings := &archiveBuildSettings{workspace: dir, scheme: rows, all: rows}
	bundle := SignableBundle{Path: fixtureApp, BundleID: "com.example.app"}
	passes := 0
	var got entitlementsResolution
	err := evidence.Reread(context.Background(), func() (err error) {
		passes++
		got, err = settings.entitlements(context.Background(), workspace, uint64(top.Dev), bundle, jsonPlists)
		return err
	})
	if err != nil || passes != 2 || got.source != EntitlementsUnresolved {
		t.Fatalf("passes=%d source=%s entitlements=%s err=%v, want 2 passes and unresolved", passes, got.source, got.request.canonical, err)
	}
}

// A changed read is reported before any other failure, whatever their
// messages and order, so it is read again before a refusal decides; among
// errors of the same kind the least message is reported.
func TestFirstErrorPrefersAChangedRead(t *testing.T) {
	refused := errors.New("a refusal")
	other := errors.New("b refusal")
	changed := fmt.Errorf("z: %w", evidence.ErrChanged)
	for _, errs := range [][]error{{refused, nil, changed}, {changed, other, refused}} {
		if got := firstError(errs...); got != changed {
			t.Errorf("firstError(%v) = %v, want the changed read", errs, got)
		}
	}
	if got := firstError(other, nil, refused); got != refused {
		t.Errorf("firstError without a changed read = %v, want %v", got, refused)
	}
}

// A file that shrinks or is rewritten between isMachO's open check and its
// magic read is an inconsistent read (read again); a real read error names
// the file.
func TestArchiveManifestReadsChangedMachOAgain(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate  func(t *testing.T, fd int, execPath string, size int64)
		changed bool
	}{
		"truncated": {
			mutate: func(t *testing.T, _ int, execPath string, _ int64) {
				if err := os.Truncate(execPath, 0); err != nil {
					t.Fatal(err)
				}
			},
			changed: true,
		},
		"rewritten": {
			mutate: func(t *testing.T, _ int, execPath string, size int64) {
				rewriteInPlace(t, execPath, bytes.Repeat([]byte("x"), int(size)))
			},
			changed: true,
		},
		"read error": {
			mutate: func(t *testing.T, fd int, _ string, _ int64) {
				wfd, err := unix.Open("/dev/null", unix.O_WRONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					t.Fatal(err)
				}
				if err := errors.Join(unix.Dup2(wfd, fd), unix.Close(wfd)); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir, workspace := archiveWorkspace(t, archiveFixture())
			execPath := filepath.Join(dir, fixtureApp, "App")
			var executable unix.Stat_t
			if err := unix.Lstat(execPath, &executable); err != nil {
				t.Fatal(err)
			}
			saved := fstatFD
			t.Cleanup(func() { fstatFD = saved })
			mutated := false
			fstatFD = func(fd int, st *unix.Stat_t) error {
				if err := saved(fd, st); err != nil {
					return err
				}
				if !mutated && st.Ino == executable.Ino && st.Dev == executable.Dev {
					mutated = true
					tc.mutate(t, fd, execPath, executable.Size)
				}
				return nil
			}
			_, _, err := archiveManifest(context.Background(), workspace, fixtureRelease, jsonPlists, fixtureLimits, fixtureSettings())
			if tc.changed {
				if !errors.Is(err, evidence.ErrChanged) {
					t.Fatalf("changed executable (%s): %v", name, err)
				}
				return
			}
			if err == nil || errors.Is(err, evidence.ErrChanged) || !errors.Is(err, unix.EBADF) || !strings.Contains(err.Error(), strconv.Quote("Products/Applications/App.app/App")) {
				t.Fatalf("mach-o read error: %v", err)
			}
		})
	}
}
