// Package mounttest mounts disk images for the macOS tests that need a real
// mount.
package mounttest

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Attach mounts a fresh 4 MB HFS+ image at mountPoint as the current user, as
// a job can at any directory it owns, and detaches it when the test ends. It
// skips the test where hdiutil cannot.
func Attach(t *testing.T, mountPoint string) {
	t.Helper()
	image := filepath.Join(t.TempDir(), "image.dmg")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "create", "-quiet", "-megabytes", "4", "-fs", "HFS+", "-volname", "image", image).CombinedOutput(); err != nil {
		t.Skipf("hdiutil create unavailable: %v %s", err, out)
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-noautoopen", "-mountpoint", mountPoint, image).CombinedOutput(); err != nil {
		t.Skipf("hdiutil attach unavailable: %v %s", err, out)
	}
	t.Cleanup(func() { detach(t, mountPoint) })
}

// detach detaches the image at mountPoint. A volume just written to can stay
// busy for a moment (exit 16, Spotlight or fseventsd), even for -force, so it
// retries, plainly at first and then with -force. A detach that reports busy
// can still unmount the volume a moment later, and the next one then fails
// with exit 1, so a mount point that is no longer mounted counts as detached.
func detach(t *testing.T, mountPoint string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const plain, attempts = 3, 8
	for attempt := 1; ; attempt++ {
		args := []string{"detach", "-quiet", mountPoint}
		if attempt > plain {
			args = append(args, "-force")
		}
		out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", args...).CombinedOutput()
		if err == nil || !mounted(t, mountPoint) {
			return
		}
		if attempt == attempts || ctx.Err() != nil {
			t.Errorf("hdiutil detach failed %d times: %v %s", attempt, err, out)
			return
		}
		time.Sleep(time.Second)
	}
}

// mounted reports whether mountPoint is on another device than its parent.
func mounted(t *testing.T, mountPoint string) bool {
	t.Helper()
	var at, parent syscall.Stat_t
	if err := errors.Join(syscall.Lstat(mountPoint, &at), syscall.Lstat(filepath.Dir(mountPoint), &parent)); err != nil {
		t.Errorf("mount point: %v", err)
		return false
	}
	return at.Dev != parent.Dev
}
