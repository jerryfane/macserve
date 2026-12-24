package worker

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/jerryfane/macserve/internal/mounttest"
)

// A job can attach a disk image under ~/Library/LaunchAgents; reset must refuse
// and leave the mounted filesystem untouched.
func TestResetLaunchAgentsNeverEntersRealMount(t *testing.T) {
	home := t.TempDir()
	mountPoint := filepath.Join(home, "Library", "LaunchAgents", "volume")
	if err := os.MkdirAll(mountPoint, 0700); err != nil {
		t.Fatal(err)
	}
	mounttest.Attach(t, mountPoint)
	inside := filepath.Join(mountPoint, "job.plist")
	if err := os.WriteFile(inside, []byte("mounted"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := resetLaunchAgents(context.Background(), home); !errors.Is(err, ErrContamination) {
		t.Fatalf("reset with a mounted image: %v", err)
	}
	if data, err := os.ReadFile(inside); err != nil || string(data) != "mounted" {
		t.Fatalf("reset changed the mounted filesystem: %q %v", data, err)
	}
	t.Log("ran: real hdiutil mount under LaunchAgents refused")
}
