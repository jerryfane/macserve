package maintenance

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/jerryfane/macserve/internal/mounttable"
	"github.com/jerryfane/macserve/internal/mounttest"
	"golang.org/x/sys/unix"
)

func TestMountEntryFromStudioStatfs(t *testing.T) {
	raw := studioProbe(t, "studio-devicefs-statfs.hex")
	var s unix.Statfs_t
	if len(raw) != int(unsafe.Sizeof(s)) {
		t.Skipf("probe bytes are darwin/arm64 struct statfs; this platform's is %d bytes", unsafe.Sizeof(s))
	}
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&s)), unsafe.Sizeof(s)), raw)
	if got, want := mounttable.FromStatfs(&s), darwinStatfsRecord(t, raw); got != want {
		t.Fatalf("production decoder read %+v, want %+v", got, want)
	}
}

// A job could try to hide data at the CoreDevice mount point.
func TestMutableAccountingRefusesRealImageAtCoreDevicePath(t *testing.T) {
	home := censusFixtureDir(t)
	mountPoint := filepath.Join(home, coreDeviceMountPoint)
	if err := os.MkdirAll(mountPoint, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, coreDeviceData), 0700); err != nil {
		t.Fatal(err)
	}
	mounttest.Attach(t, mountPoint)
	n, _, err := hostCensus(home, uint32(os.Geteuid())).account(context.Background(), []string{home})
	if n != -1 || err == nil || !strings.Contains(err.Error(), `"Library/Developer/CoreDevice/DeviceFS": mutable mount crossing: "hfs" mount is not the job CoreDevice devicefs`) {
		t.Fatalf("disk image at the CoreDevice path was not refused: bytes=%d err=%v", n, err)
	}
}
