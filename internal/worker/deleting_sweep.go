package worker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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
	resolve := e.jobTempDir
	if resolve == nil {
		if _, native := e.options.Runner.(*nativeRunner); !native {
			return
		}
		resolve = func(ctx context.Context) (string, error) {
			return resolveRawJobTempDir(ctx, e.options.JobUID, e.options.JobGID)
		}
	}
	if !e.sweepMu.TryLock() {
		return
	}
	defer e.sweepMu.Unlock()
	sweepCtx, cancel := context.WithTimeout(ctx, sweepDeletingTimeout)
	defer cancel()
	raw, err := resolve(sweepCtx)
	if err == nil {
		base := e.sweepBase
		if base == "" {
			base = "/"
		}
		owner := e.options.JobUID
		if _, native := e.options.Runner.(*nativeRunner); !native {
			owner = uint32(os.Geteuid())
		}
		err = sweepDeletingDirs(sweepCtx, base, raw, owner, e.options.Now())
	}
	if err != nil {
		logf := e.sweepLog
		if logf == nil {
			logf = log.Printf
		}
		logf("worker: sweep stale simulator Deleting-* dirs: %v", err)
	}
}

// sweepDeletingDirs removes direct children of the job account's
// DARWIN_USER_TEMP_DIR named Deleting-<UUID> whose mtime is older than
// staleDeletingAge, using an os.Root anchored at the validated temp dir.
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

	if base == "" {
		base = "/"
	}
	root, err := os.OpenRoot(filepath.Join(base, canonical))
	if err != nil {
		return err
	}
	defer root.Close()
	rootInfo, err := root.Stat(".")
	if err != nil {
		return err
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(rootStat.Dev) != uint64(baseStat.Dev) || rootStat.Ino != baseStat.Ino {
		return errors.New("job temporary directory changed while opening root")
	}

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
		info, err := root.Lstat(name)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			failures = append(failures, fmt.Errorf("%s: %w", strconv.Quote(name), err))
			continue
		}
		if !info.IsDir() {
			failures = append(failures, fmt.Errorf("%s: refusing non-directory entry", strconv.Quote(name)))
			continue
		}
		if now.Sub(info.ModTime()) <= staleDeletingAge {
			continue
		}
		if err := root.RemoveAll(name); err != nil && !os.IsNotExist(err) {
			failures = append(failures, fmt.Errorf("%s: %w", strconv.Quote(name), err))
		}
	}
	return errors.Join(failures...)
}
