package maintenance

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jerryfane/macserve/internal/worker"
)

func TestInspectCensusCountsJobTempDir(t *testing.T) {
	varRoot := censusFixtureDir(t)
	homeRoot := censusFixtureDir(t)
	tempRoot := censusFixtureDir(t)

	censusFixtureFile(t, filepath.Join(varRoot, "state"), 4096)
	censusFixtureFile(t, filepath.Join(homeRoot, "homefile"), 8192)
	deletingDir := filepath.Join(tempRoot, "Deleting-11111111-2222-3333-4444-555555555555")
	if err := os.MkdirAll(deletingDir, 0700); err != nil {
		t.Fatal(err)
	}
	censusFixtureFile(t, filepath.Join(deletingDir, "disk.img"), 65536)

	// Hardlink between homeRoot and tempRoot must be counted once.
	if err := os.Link(filepath.Join(homeRoot, "homefile"), filepath.Join(tempRoot, "hardlink")); err != nil {
		t.Fatal(err)
	}

	withoutTemp, _, err := hostCensus(homeRoot, uint32(os.Geteuid())).account(context.Background(), []string{varRoot, homeRoot})
	if err != nil {
		t.Fatal(err)
	}
	withTemp, _, err := hostCensus(homeRoot, uint32(os.Geteuid())).account(context.Background(), []string{varRoot, homeRoot, tempRoot})
	if err != nil {
		t.Fatal(err)
	}
	if withTemp <= withoutTemp {
		t.Fatalf("expected temp dir bytes to increase census: withTemp=%d withoutTemp=%d", withTemp, withoutTemp)
	}

	run := func(ctx context.Context, roots []string, jobHome string, jobUID uint32) (int64, int64, error) {
		return hostCensus(jobHome, jobUID).account(ctx, roots)
	}
	makePhase := func() inspectPhase {
		return inspectPhase{
			identity:   func() error { return nil },
			jobTempDir: func(context.Context) (string, error) { return tempRoot, nil },
			console:    func() bool { return true },
			readProtected: func() (protectedInputs, error) {
				return protectedInputs{baseline: []byte("b"), persistence: []byte("p")}, nil
			},
			baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
			mid: func(_ context.Context, obs *Observation) error {
				return nil
			},
			census:     run,
			postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) { return CoexistenceState{}, nil },
		}
	}

	// Synchronous inspection path (bg == nil).
	var syncObs Observation
	if _, err := makePhase().run(context.Background(), nil, &syncObs, []string{varRoot, homeRoot}, homeRoot, uint32(os.Geteuid()), "", ""); err != nil {
		t.Fatalf("sync inspectPhase.run failed: %v", err)
	}
	if syncObs.AccountedBytes != withTemp {
		t.Fatalf("sync AccountedBytes = %d, want %d (without temp = %d)", syncObs.AccountedBytes, withTemp, withoutTemp)
	}

	// Daemon background-tracker path (bg != nil).
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()
	bg := newBackground(bgCtx)
	bg.census.run = run
	bg.baseline.run = func(context.Context, guiBaselineKey) (string, []worker.ProcessIdentity, error) {
		return "boot-1", nil, nil
	}
	var daemonObs Observation
	if _, err := makePhase().run(context.Background(), bg, &daemonObs, []string{varRoot, homeRoot}, homeRoot, uint32(os.Geteuid()), "", ""); err != nil {
		t.Fatalf("daemon inspectPhase.run failed: %v", err)
	}
	if daemonObs.AccountedBytes != withTemp {
		t.Fatalf("daemon AccountedBytes = %d, want %d (without temp = %d)", daemonObs.AccountedBytes, withTemp, withoutTemp)
	}
}

func TestInspectCensusFailsClosedWhenJobTempDirUnresolved(t *testing.T) {
	censusCalled := false
	phase := inspectPhase{
		identity:   func() error { return nil },
		jobTempDir: func(context.Context) (string, error) { return "", errors.New("getconf failed") },
		console:    func() bool { return true },
		readProtected: func() (protectedInputs, error) {
			return protectedInputs{baseline: []byte("b"), persistence: []byte("p")}, nil
		},
		baseline: func(context.Context) (string, []worker.ProcessIdentity, error) { return "boot-1", nil, nil },
		mid:      func(context.Context, *Observation) error { return nil },
		census: func(context.Context, []string, string, uint32) (int64, int64, error) {
			censusCalled = true
			return 0, 0, nil
		},
		postCensus: func(context.Context, protectedInputs) (CoexistenceState, error) { return CoexistenceState{}, nil },
	}
	var o Observation
	if _, err := phase.run(context.Background(), nil, &o, []string{"/Library/macserve/var"}, "/Users/job", 6202, "", ""); err == nil {
		t.Fatal("expected inspectPhase.run to fail closed when jobTempDir fails")
	}
	if censusCalled {
		t.Fatal("census ran despite unresolved jobTempDir")
	}
}

// Every account writes to the shared temp dir: only what the job account owns
// there is charged, with all it holds, and nothing else is opened or refused.
func TestCensusCountsOnlyJobEntriesOfSharedTempDir(t *testing.T) {
	root := censusFixtureDir(t)
	const jobUID, otherUID = 6202, 501
	owned := filepath.Join(root, "com.apple.launchd.uDKKWYh0Eu")
	foreign := filepath.Join(root, "other")
	for _, dir := range []string{owned, foreign} {
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		censusFixtureFile(t, filepath.Join(dir, "nested"), 65536)
	}
	censusFixtureFile(t, filepath.Join(root, "job-file"), 8192)
	owners := map[string]uint32{filepath.Base(owned): jobUID, "job-file": jobUID}
	statat := func(fd int, name string, st *unix.Stat_t, flags int) error {
		err := unix.Fstatat(fd, name, st, flags)
		st.Uid = otherUID
		if uid, ok := owners[name]; ok {
			st.Uid = uid
		}
		if name == filepath.Base(foreign) {
			st.Dev++ // another account's mount is not the census's business
		}
		return err
	}
	openat := func(fd int, name string, flags int, mode uint32) (int, error) {
		if name == filepath.Base(foreign) {
			t.Error("opened another account's directory")
		}
		return unix.Openat(fd, name, flags, mode)
	}
	// An ordinary root before it is charged in full, whoever owns it.
	home := censusFixtureDir(t)
	censusFixtureFile(t, filepath.Join(home, "home-file"), 4096)
	want := censusFixtureBytes(t, home) + censusFixtureBytes(t, filepath.Join(home, "home-file")) +
		censusFixtureBytes(t, owned) + censusFixtureBytes(t, filepath.Join(owned, "nested")) + censusFixtureBytes(t, filepath.Join(root, "job-file"))
	// home, home-file, the shared directory, owned, nested and job-file: the
	// other account's entry does not use up the bound.
	c := census{base: "/", statat: statat, openat: openat, jobUID: jobUID, shared: root, maxEntries: 6}
	total, _, err := c.account(context.Background(), []string{home})
	if err != nil {
		t.Fatal(err)
	}
	if total != want {
		t.Fatalf("census charged %d bytes, want the home's and the job account's %d", total, want)
	}
	c.maxEntries = 5
	if total, _, err := c.account(context.Background(), []string{home}); err == nil {
		t.Fatalf("census of 6 entries passed a bound of 5 (%d bytes)", total)
	}
}

// The production census adds the shared temp dir to whatever roots it gets.
func TestAccountBytesCountsSharedTempDir(t *testing.T) {
	if _, err := os.Stat(worker.SharedTempDir); err != nil {
		t.Skip("no shared temp dir on this platform")
	}
	dir, err := os.MkdirTemp(worker.SharedTempDir, "macserve-census-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	censusFixtureFile(t, filepath.Join(dir, "file"), 1<<20)
	home := censusFixtureDir(t)
	without, _, err := hostCensus(home, uint32(os.Geteuid())).account(context.Background(), []string{home})
	if err != nil {
		t.Fatal(err)
	}
	with, _, err := accountBytes(context.Background(), []string{home}, home, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	if with < without+1<<20 {
		t.Fatalf("census charged %d bytes, %d without the shared temp dir: its 1 MiB file is missing", with, without)
	}
}

// Apple's ibtoold leaves its error pipe in the job account's temp dir
// (Studio, 2026-12-23: every probe and qualification of v0.1.87 was refused).
// The census must neither refuse it nor open it, which would block.
func TestMutableAccountingAcceptsNamedPipe(t *testing.T) {
	root := censusFixtureDir(t)
	censusFixtureFile(t, filepath.Join(root, "file"), 4096)
	if err := unix.Mkfifo(filepath.Join(root, "ib8x0RAg-IBTOOLD-ERROR.YtaokqCVPW"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	total, _, err := hostCensus(root, uint32(os.Geteuid())).account(ctx, []string{root})
	if err != nil {
		t.Fatal(err)
	}
	if total < 4096 {
		t.Fatalf("total = %d, want at least the regular file", total)
	}
}
