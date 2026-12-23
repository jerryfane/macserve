package worker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// staleDeletingAge is the minimum mtime age before a Deleting-<UUID>
	// directory or an ibtoold leftover in the job account's
	// DARWIN_USER_TEMP_DIR is considered abandoned and eligible for removal.
	staleDeletingAge = time.Hour
	// sweepDeletingTimeout bounds one sweep so a large backlog cannot overrun
	// a job's cleanup window or hold up the idle worker's next lease.
	sweepDeletingTimeout = 15 * time.Second
	// idleSweepInterval is the time between idle sweeps that finished.
	idleSweepInterval = 10 * time.Minute
)

// ibtooldLeftover is the name of the error pipe Apple's ibtoold leaves, for
// example ib8x0RAg-IBTOOLD-ERROR.YtaokqCVPW.
var ibtooldLeftover = regexp.MustCompile(`^[0-9A-Za-z_-]+-IBTOOLD-ERROR\.[0-9A-Za-z]+$`)

// isDeletingDeviceDirName reports whether name is CoreSimulatorService's
// deferred-deletion directory name: "Deleting-" followed by a UUID.
func isDeletingDeviceDirName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Deleting-")
	return ok && udidPattern.MatchString(rest)
}

// sweepIdle sweeps the job account's temp dir from Recover, while no job
// runs. The post-job sweep alone cannot recover a host whose leftovers exceed
// the maintenance census bound: health is then not ready and no job runs
// (#312). A sweep cut short continues at the next Recover; otherwise the next
// one is due after idleSweepInterval.
func (e *Engine) sweepIdle(ctx context.Context) {
	now := e.options.Now()
	if now.Before(e.nextIdleSweep) {
		return
	}
	if e.sweepStaleDeletingDirs(ctx, true) {
		e.nextIdleSweep = now.Add(idleSweepInterval)
	}
}

// sweepStaleDeletingDirs removes abandoned CoreSimulator Deleting-<UUID>
// directories older than staleDeletingAge from the job account's
// DARWIN_USER_TEMP_DIR, and with idle (no job runs) ibtoold's leftovers too.
// Failures are non-fatal and logged to worker stderr. It reports false when
// its time ran out while entries were being removed.
func (e *Engine) sweepStaleDeletingDirs(ctx context.Context, idle bool) (finished bool) {
	if e.jobTempDir == nil {
		if _, native := e.options.Runner.(*nativeRunner); !native {
			return true
		}
	}
	if !e.sweepMu.TryLock() {
		return true
	}
	defer e.sweepMu.Unlock()
	sweepCtx, cancel := context.WithTimeout(ctx, sweepDeletingTimeout)
	defer cancel()

	base := e.sweepBase
	if base == "" {
		base = "/"
	}
	owner := e.options.JobUID
	gid := e.options.JobGID
	if _, native := e.options.Runner.(*nativeRunner); !native {
		owner = uint32(os.Geteuid())
	}
	resolve := resolveRawJobTempDir
	if e.jobTempDir != nil {
		resolve = func(ctx context.Context, _, _ uint32) (string, error) {
			return e.jobTempDir(ctx)
		}
	}
	e.tempDirCache.base = base
	e.tempDirCache.resolve = resolve

	finished = true
	dir, baseStat, _, err := e.tempDirCache.open(sweepCtx, owner, gid)
	if err == nil {
		defer dir.Close()
		err = sweepDeletingDir(sweepCtx, dir, baseStat, owner, e.options.Now(), idle)
		finished = err == nil || sweepCtx.Err() == nil
	}
	if err != nil {
		logf := e.sweepLog
		if logf == nil {
			logf = log.Printf
		}
		logf("worker: sweep stale job temp dir leftovers: %v", err)
	}
	return finished
}

// sweepDeletingDirs opens and validates the job account's DARWIN_USER_TEMP_DIR
// and removes stale Deleting-<UUID> direct children on the same filesystem.
func sweepDeletingDirs(ctx context.Context, base, rawTempDir string, owner uint32, now time.Time) error {
	canonical, err := canonicalJobTempDir(rawTempDir)
	if err != nil {
		return err
	}
	dir, baseStat, err := openJobTempDir(base, canonical, owner)
	if err != nil {
		return err
	}
	defer dir.Close()
	return sweepDeletingDir(ctx, dir, baseStat, owner, now, false)
}

// sweepDeletingDir removes direct children of dir named Deleting-<UUID> whose
// mtime is older than staleDeletingAge, walking descriptor-relatively without
// following symlinks or crossing filesystems and stopping promptly when ctx
// expires. With idle it also removes, by the same rules, ibtooldLeftover named
// pipes and empty directories. ibtoold is a build child that can keep its pipe
// for as long as its job runs, longer than staleDeletingAge, so these are
// removed only while no job runs; they are never opened, which could block.
func sweepDeletingDir(ctx context.Context, dir *os.File, baseStat unix.Stat_t, owner uint32, now time.Time, idle bool) error {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}

	var failures []error
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		ibtoold := idle && ibtooldLeftover.MatchString(name)
		if !ibtoold && !isDeletingDeviceDirName(name) {
			continue
		}
		var entry unix.Stat_t
		if err := lstatAt(int(dir.Fd()), name, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			failures = append(failures, fmt.Errorf("%s: %w", strconv.Quote(name), err))
			continue
		}
		kind := entry.Mode & unix.S_IFMT
		if kind != unix.S_IFDIR && !(ibtoold && kind == unix.S_IFIFO) {
			failures = append(failures, fmt.Errorf("%s: refusing unexpected file type", strconv.Quote(name)))
			continue
		}
		if entry.Dev != baseStat.Dev || entry.Uid != owner {
			failures = append(failures, fmt.Errorf("%s: foreign ownership or filesystem", strconv.Quote(name)))
			continue
		}
		if now.Sub(time.Unix(entry.Mtim.Unix())) <= staleDeletingAge {
			continue
		}
		if ibtoold {
			flags := 0
			if kind == unix.S_IFDIR {
				flags = unix.AT_REMOVEDIR
			}
			if err := unix.Unlinkat(int(dir.Fd()), name, flags); err != nil && !errors.Is(err, unix.ENOENT) {
				failures = append(failures, fmt.Errorf("%s: %w", strconv.Quote(name), err))
			}
			continue
		}
		if err := removeDirSameDevice(ctx, int(dir.Fd()), name, uint64(baseStat.Dev)); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", strconv.Quote(name), err))
			if ctx.Err() != nil {
				break
			}
		}
	}
	return errors.Join(failures...)
}

// removeDirSameDevice recursively removes directory name beneath parentFD
// using descriptor-relative operations without following symlinks, refusing
// any entry on a device other than expectedDev at every level, and checking
// ctx between entries so a single tree cannot overrun the sweep deadline.
func removeDirSameDevice(ctx context.Context, parentFD int, name string, expectedDev uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return err
	}
	child := os.NewFile(uintptr(fd), name)

	var opened unix.Stat_t
	if err := fstatFD(fd, &opened); err != nil {
		child.Close()
		return err
	}
	if uint64(opened.Dev) != expectedDev {
		child.Close()
		return fmt.Errorf("%s: foreign filesystem", strconv.Quote(name))
	}

	names, readErr := child.Readdirnames(-1)
	if readErr != nil {
		child.Close()
		return readErr
	}

	var errs []error
	for _, entryName := range names {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		var st unix.Stat_t
		if err := lstatAt(fd, entryName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			errs = append(errs, fmt.Errorf("%s: %w", strconv.Quote(entryName), err))
			continue
		}
		if uint64(st.Dev) != expectedDev {
			errs = append(errs, fmt.Errorf("%s: foreign filesystem", strconv.Quote(entryName)))
			continue
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if err := removeDirSameDevice(ctx, fd, entryName, expectedDev); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", strconv.Quote(entryName), err))
				if ctx.Err() != nil {
					break
				}
			}
			continue
		}
		if err := unix.Unlinkat(fd, entryName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, fmt.Errorf("%s: %w", strconv.Quote(entryName), err))
		}
	}

	if err := child.Close(); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}
