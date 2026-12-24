package evidence

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/mounttest"
)

// Artifact collection never collects from or descends a mount point beneath
// the artifact root: any user can attach an image at a directory it owns.
func TestCollectRefusesRealMount(t *testing.T) {
	root, dest := t.TempDir(), filepath.Join(t.TempDir(), "export")
	mountPoint := filepath.Join(root, "logs")
	if err := os.Mkdir(mountPoint, 0700); err != nil {
		t.Fatal(err)
	}
	mounttest.Attach(t, mountPoint)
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
	mounttest.Attach(t, root)
	if err := os.WriteFile(filepath.Join(root, "build.txt"), []byte("mounted"), 0600); err != nil {
		t.Fatal(err)
	}
	artifacts, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "*.txt", Required: true}}, dest, Limits{}, time.Now())
	if !errors.Is(err, ErrArtifact) || len(artifacts) != 0 {
		t.Fatalf("collected from a root mount: %v %v", artifacts, err)
	}
}
