package evidence

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

// detachImage detaches the image at mountPoint. A volume just written to can
// stay busy for a moment (exit 16, Spotlight or fseventsd), even for -force,
// so it retries, plainly at first and then with -force.
func detachImage(t *testing.T, mountPoint string) {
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

// Artifact collection never collects from or descends a mount point beneath
// the artifact root: any user can attach an image at a directory it owns.
func TestCollectRefusesRealMount(t *testing.T) {
	root, dest := t.TempDir(), filepath.Join(t.TempDir(), "export")
	mountPoint := filepath.Join(root, "logs")
	if err := os.Mkdir(mountPoint, 0700); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(t.TempDir(), "logs.dmg")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "create", "-quiet", "-megabytes", "4", "-fs", "HFS+", "-volname", "logs", image).CombinedOutput(); err != nil {
		t.Skipf("hdiutil create unavailable: %v %s", err, out)
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-noautoopen", "-mountpoint", mountPoint, image).CombinedOutput(); err != nil {
		t.Skipf("hdiutil attach unavailable: %v %s", err, out)
	}
	t.Cleanup(func() { detachImage(t, mountPoint) })
	if err := os.WriteFile(filepath.Join(mountPoint, "build.txt"), []byte("mounted"), 0600); err != nil {
		t.Fatal(err)
	}
	artifacts, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "logs/*.txt", Required: true}}, dest, Limits{}, time.Now())
	if !errors.Is(err, ErrArtifact) || len(artifacts) != 0 {
		t.Fatalf("collected through a mount point: %v %v", artifacts, err)
	}
}

// Review F1 (round 1): a real mount exactly at the artifact root is refused.
func TestCollectRefusesRealMountAtRoot(t *testing.T) {
	root, dest := filepath.Join(t.TempDir(), "workspace"), filepath.Join(t.TempDir(), "export")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(t.TempDir(), "root.dmg")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "create", "-quiet", "-megabytes", "4", "-fs", "HFS+", "-volname", "root", image).CombinedOutput(); err != nil {
		t.Skipf("hdiutil create unavailable: %v %s", err, out)
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/hdiutil", "attach", "-quiet", "-nobrowse", "-noautoopen", "-mountpoint", root, image).CombinedOutput(); err != nil {
		t.Skipf("hdiutil attach unavailable: %v %s", err, out)
	}
	t.Cleanup(func() { detachImage(t, root) })
	if err := os.WriteFile(filepath.Join(root, "build.txt"), []byte("mounted"), 0600); err != nil {
		t.Fatal(err)
	}
	artifacts, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "*.txt", Required: true}}, dest, Limits{}, time.Now())
	if !errors.Is(err, ErrArtifact) || len(artifacts) != 0 {
		t.Fatalf("collected from a root mount: %v %v", artifacts, err)
	}
}
