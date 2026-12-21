package worker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	// staleDeletingAge is the minimum mtime age before a Deleting-<UUID>
	// directory in the job account's DARWIN_USER_TEMP_DIR is considered
	// abandoned by a torn-down CoreSimulatorService and eligible for removal.
	staleDeletingAge = time.Hour
	// sweepDeletingTimeout bounds one post-job sweep so a large backlog cannot
	// overrun a job's cleanup window.
	sweepDeletingTimeout = 15 * time.Second
)

// isDeletingDeviceDirName reports whether name is CoreSimulatorService's
// deferred-deletion directory name: "Deleting-" followed by a UUID.
func isDeletingDeviceDirName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Deleting-")
	return ok && udidPattern.MatchString(rest)
}

// sweepStaleDeletingDirs removes abandoned CoreSimulator Deleting-<UUID>
// directories older than staleDeletingAge from the job account's
// DARWIN_USER_TEMP_DIR. Failures are non-fatal and logged to worker stderr.
func (e *Engine) sweepStaleDeletingDirs(ctx context.Context) {
	if e.jobTempDir == nil {
		if _, native := e.options.Runner.(*nativeRunner); !native {
			return
		}
	}
	if !e.sweepMu.TryLock() {
		return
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

	dir, baseStat, _, err := e.tempDirCache.open(sweepCtx, owner, gid)
	if err == nil {
		defer dir.Close()
		err = sweepDeletingDir(sweepCtx, dir, baseStat, owner, e.options.Now())
	}
	if err != nil {
		logf := e.sweepLog
		if logf == nil {
			logf = log.Printf
		}
		logf("worker: sweep stale simulator Deleting-* dirs: %v", err)
	}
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
	return sweepDeletingDir(ctx, dir, baseStat, owner, now)
}

// sweepDeletingDir removes direct children of dir named Deleting-<UUID> whose
// mtime is older than staleDeletingAge, walking descriptor-relatively without
// following symlinks or crossing filesystems and stopping promptly when ctx
// expires.
func sweepDeletingDir(ctx context.Context, dir *os.File, baseStat unix.Stat_t, owner uint32, now time.Time) error {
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
		if !isDeletingDeviceDirName(name) {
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
		if entry.Mode&unix.S_IFMT != unix.S_IFDIR {
			failures = append(failures, fmt.Errorf("%s: refusing non-directory entry", strconv.Quote(name)))
			continue
		}
		if entry.Dev != baseStat.Dev || entry.Uid != owner {
			failures = append(failures, fmt.Errorf("%s: foreign ownership or filesystem", strconv.Quote(name)))
			continue
		}
		if now.Sub(time.Unix(entry.Mtim.Unix())) <= staleDeletingAge {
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
