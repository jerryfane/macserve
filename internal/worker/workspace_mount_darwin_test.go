package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/mounttest"
)

// Jobs run with HOME at <workspace>/home, so CoreDevice could mount its devicefs
// there. Cleanup must refuse, never delete inside a mounted filesystem.
func TestWorkspaceCleanupNeverEntersNestedMount(t *testing.T) {
	workspaces, control := t.TempDir(), t.TempDir()
	mountPoint := filepath.Join(workspaces, "job", "home", "Library/Developer/CoreDevice/DeviceFS")
	if err := os.MkdirAll(mountPoint, 0700); err != nil {
		t.Fatal(err)
	}
	mounttest.Attach(t, mountPoint)
	device := filepath.Join(mountPoint, "device-node-stand-in")
	if err := os.WriteFile(device, []byte("mounted"), 0600); err != nil {
		t.Fatal(err)
	}
	wsRoot, err := os.OpenRoot(workspaces)
	if err != nil {
		t.Fatal(err)
	}
	defer wsRoot.Close()
	controlRoot, err := os.OpenRoot(control)
	if err != nil {
		t.Fatal(err)
	}
	defer controlRoot.Close()
	e := &Engine{options: Options{CleanupTimeout: time.Minute}, root: controlRoot, workspaces: wsRoot}
	if err := e.cleanup(context.Background(), &manifest{JobID: "job"}); !errors.Is(err, ErrContamination) {
		t.Fatalf("cleanup with a nested mount: %v", err)
	}
	if data, err := os.ReadFile(device); err != nil || string(data) != "mounted" {
		t.Fatalf("cleanup changed the mounted filesystem: %q %v", data, err)
	}
}

// The live budget and the lockfile digests run while job code runs and
// never descend a real mount in the workspace: its bytes are not on the
// workspace device, and a lockfile inside it is not the checkout's.
func TestWorkspaceBudgetAndLockfilesRefuseRealMount(t *testing.T) {
	workspace := t.TempDir()
	mountPoint := filepath.Join(workspace, "checkout", "ios", "Packages")
	if err := os.MkdirAll(mountPoint, 0700); err != nil {
		t.Fatal(err)
	}
	mounttest.Attach(t, mountPoint)
	if err := os.WriteFile(filepath.Join(mountPoint, "Package.resolved"), []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(workspace)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if _, err := workspaceBudget(root, 1<<40, nil); !errors.Is(err, errWorkspaceMount) {
		t.Fatalf("budget walk with a nested mount: %v", err)
	}
	if digests, err := lockfiles(context.Background(), root, uint32(os.Geteuid()), false); !errors.Is(err, errWorkspaceMount) {
		t.Fatalf("lockfile walk with a nested mount: %v %v", digests, err)
	}
}

// Review F1 (round 1): a real mount exactly at a job's workspace directory is
// refused as contamination; nothing inside it is removed.
func TestWorkspaceCleanupRefusesRealMountAtJobRoot(t *testing.T) {
	workspaces, control := t.TempDir(), t.TempDir()
	jobDir := filepath.Join(workspaces, "job")
	if err := os.Mkdir(jobDir, 0700); err != nil {
		t.Fatal(err)
	}
	mounttest.Attach(t, jobDir)
	kept := filepath.Join(jobDir, "kept")
	if err := os.WriteFile(kept, []byte("mounted"), 0600); err != nil {
		t.Fatal(err)
	}
	wsRoot, err := os.OpenRoot(workspaces)
	if err != nil {
		t.Fatal(err)
	}
	defer wsRoot.Close()
	controlRoot, err := os.OpenRoot(control)
	if err != nil {
		t.Fatal(err)
	}
	defer controlRoot.Close()
	e := &Engine{options: Options{CleanupTimeout: time.Minute}, root: controlRoot, workspaces: wsRoot}
	if err := e.cleanup(context.Background(), &manifest{JobID: "job"}); !errors.Is(err, ErrContamination) || !errors.Is(err, errWorkspaceMount) {
		t.Fatalf("cleanup with a mount at the job root: %v", err)
	}
	if data, err := os.ReadFile(kept); err != nil || string(data) != "mounted" {
		t.Fatalf("cleanup changed the mounted filesystem: %q %v", data, err)
	}
}
