// Package mounttest mounts disk images for the macOS tests that need a real
// mount.
package mounttest

import (
	"context"
	"os/exec"
	"path/filepath"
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
// retries, plainly at first and then with -force.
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
		if err == nil {
			return
		}
		if attempt == attempts || ctx.Err() != nil {
			t.Errorf("hdiutil detach failed %d times: %v %s", attempt, err, out)
			return
		}
		time.Sleep(time.Second)
	}
}
