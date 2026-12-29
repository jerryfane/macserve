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
	// staleDeletingAge is the minimum mtime age before a leftover of the job
	// account (sweepRules) is considered abandoned and eligible for removal.
	staleDeletingAge = time.Hour
	// sweepDeletingTimeout bounds one sweep so a large backlog cannot overrun
	// a job's cleanup window or hold up the idle worker's next lease.
	sweepDeletingTimeout = 15 * time.Second
	// idleSweepInterval is the time between idle sweeps that finished.
	idleSweepInterval = 10 * time.Minute
	// sharedTempDir is where a simulator's launchd keeps its directories,
	// whatever TMPDIR is. Every account writes there.
	sharedTempDir = "/private/var/tmp"
)

// ibtooldLeftover is the name of the error pipe Apple's ibtoold leaves, for
// example ib8x0RAg-IBTOOLD-ERROR.YtaokqCVPW.
var ibtooldLeftover = regexp.MustCompile(`^[0-9A-Za-z_-]+-IBTOOLD-ERROR\.[0-9A-Za-z]+$`)

// simulatorLaunchdDir is the name of a socket directory a simulator's launchd
// makes in sharedTempDir at every boot, for example
// com.apple.launchd.uDKKWYh0Eu.
var simulatorLaunchdDir = regexp.MustCompile(`^com\.apple\.launchd\.[0-9A-Za-z]{10}$`)

// isSimulatorTempDirName reports whether name is one of the directories a
// booted simulator leaves in sharedTempDir: its launchd's socket directory or
// the one named after the device.
func isSimulatorTempDirName(name string) bool {
	if id, ok := strings.CutPrefix(name, simDeviceTempPrefix); ok {
		return udidPattern.MatchString(id)
	}
	return simulatorLaunchdDir.MatchString(name)
}

// sweepRules says what a sweep removes from one directory.
type sweepRules struct {
	// tree reports the names of directories removed with all they hold.
	tree func(name string) bool
	// ibtoold also removes ibtooldLeftover pipes and empty directories.
	ibtoold bool
	// shared is a directory other accounts use too: their entries are not
	// the sweep's business, and are skipped instead of refused.
	shared bool
}

// isDeletingDeviceDirName reports whether name is CoreSimulatorService's
// deferred-deletion directory name: "Deleting-" followed by a UUID.
func isDeletingDeviceDirName(name string) bool {
	rest, ok := strings.CutPrefix(name, "Deleting-")
	return ok && udidPattern.MatchString(rest)
}

// sweepIdle sweeps the job account's leftovers from Recover, while no job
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
// DARWIN_USER_TEMP_DIR, and with idle (no job runs) ibtoold's leftovers too,
// as well as what the job account's simulators left in sharedTempDir (#273):
// a device that stays booted for longer than staleDeletingAge still uses its
// directories there, however old they look.
// Failures are non-fatal and logged to worker stderr. It reports false when
// its time ran out while entries were being removed.
func (e *Engine) sweepStaleDeletingDirs(ctx context.Context, idle bool) (finished bool) {
	if e.tempDirCache == nil {
		return true
	}
	if !e.sweepMu.TryLock() {
		return true
	}
	defer e.sweepMu.Unlock()
	sweepCtx, cancel := context.WithTimeout(ctx, sweepDeletingTimeout)
	defer cancel()

	owner := e.options.JobUID
	gid := e.options.JobGID
	if _, native := e.options.Runner.(*nativeRunner); !native {
		owner = uint32(os.Geteuid())
	}

	finished = true
	sweep := func(what string, dir *os.File, baseStat unix.Stat_t, err error, rules sweepRules) {
		if err == nil {
			defer dir.Close()
			err = sweepLeftovers(sweepCtx, dir, baseStat, owner, e.options.Now(), rules)
			finished = finished && (err == nil || sweepCtx.Err() == nil)
		}
		if err != nil {
			logf := e.sweepLog
			if logf == nil {
				logf = log.Printf
			}
			logf("worker: sweep stale %s leftovers: %v", what, err)
		}
	}
	dir, baseStat, _, err := e.tempDirCache.open(sweepCtx, owner, gid)
	sweep("job temp dir", dir, baseStat, err, sweepRules{tree: isDeletingDeviceDirName, ibtoold: idle})
	if idle && e.sharedTempDir != "" {
		// The worker's own account, root, owns the shared directory.
		dir, baseStat, err := openOwnedDir("/", e.sharedTempDir, uint32(os.Geteuid()))
		sweep(sharedTempDir, dir, baseStat, err, sweepRules{tree: isSimulatorTempDirName, shared: true})
	}
	return finished
}

// failureList keeps a sweep's first failures, at most limit, and counts the
// rest: refused entries stay, so every later sweep would log them all again.
type failureList struct {
	limit, more int
	first       []error
}

func (l *failureList) add(err error) {
	if len(l.first) == l.limit {
		l.more++
		return
	}
	l.first = append(l.first, err)
}

func (l *failureList) err() error {
	if l.more > 0 {
		return errors.Join(append(l.first, fmt.Errorf("+%d more", l.more))...)
	}
	return errors.Join(l.first...)
}

// sweepLeftovers removes the direct children of dir that rules.tree names and
// whose mtime is older than staleDeletingAge, walking descriptor-relatively
// without following symlinks or crossing filesystems and stopping promptly
// when ctx expires. With rules.ibtoold it also removes, by the same rules,
// ibtooldLeftover named pipes and empty directories. ibtoold is a build child
// that can keep its pipe for as long as its job runs, longer than
// staleDeletingAge, so these are removed only while no job runs; they are
// never opened, which could block.
func sweepLeftovers(ctx context.Context, dir *os.File, baseStat unix.Stat_t, owner uint32, now time.Time, rules sweepRules) error {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return err
	}

	failures := failureList{limit: contaminationEntries}
	var cut error
	for _, name := range names {
		if cut = ctx.Err(); cut != nil {
			break
		}
		ibtoold := rules.ibtoold && ibtooldLeftover.MatchString(name)
		if !ibtoold && !rules.tree(name) {
			continue
		}
		var entry unix.Stat_t
		if err := lstatAt(int(dir.Fd()), name, &entry, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			failures.add(fmt.Errorf("%s: stat: %w", strconv.Quote(name), err))
			continue
		}
		if rules.shared && entry.Uid != owner {
			continue
		}
		kind := entry.Mode & unix.S_IFMT
		if kind != unix.S_IFDIR && !(ibtoold && kind == unix.S_IFIFO) {
			failures.add(fmt.Errorf("%s: refusing unexpected file type", strconv.Quote(name)))
			continue
		}
		if entry.Dev != baseStat.Dev || entry.Uid != owner {
			failures.add(fmt.Errorf("%s: foreign ownership or filesystem", strconv.Quote(name)))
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
				failures.add(fmt.Errorf("%s: remove: %w", strconv.Quote(name), err))
			}
			continue
		}
		if err := removeDirSameDevice(ctx, int(dir.Fd()), name, &entry); err != nil {
			err = fmt.Errorf("%s: %w", strconv.Quote(name), err)
			if ctx.Err() != nil {
				cut = err
				break
			}
			failures.add(err)
		}
	}
	return errors.Join(failures.err(), cut)
}

// removeDirSameDevice recursively removes directory name beneath parentFD
// using descriptor-relative operations without following symlinks. listed is
// the directory's lstat the caller judged: another directory opened under the
// name is refused untouched, as is any entry on another device or of another
// owner at every level. ctx is checked between entries so a single tree
// cannot overrun the sweep deadline.
// A directory cut short gets back the mtime it was opened with, which the
// removals reset, so that the tree stays stale and the next sweep continues it.
func removeDirSameDevice(ctx context.Context, parentFD int, name string, listed *unix.Stat_t) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fd, err := unix.Openat(parentFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return fmt.Errorf("open: %w", err)
	}
	child := os.NewFile(uintptr(fd), name)

	var opened unix.Stat_t
	if err := fstatFD(fd, &opened); err != nil {
		child.Close()
		return fmt.Errorf("stat opened: %w", err)
	}
	if opened.Dev != listed.Dev {
		child.Close()
		return fmt.Errorf("%s: foreign filesystem", strconv.Quote(name))
	}
	if opened.Ino != listed.Ino {
		child.Close()
		return fmt.Errorf("%s: directory replaced before opening", strconv.Quote(name))
	}

	names, readErr := child.Readdirnames(-1)
	if readErr != nil && !errors.Is(readErr, unix.ENOENT) {
		child.Close()
		return readErr
	}

	failures := failureList{limit: 1}
	var cut error
	for _, entryName := range names {
		if cut = ctx.Err(); cut != nil {
			break
		}
		var st unix.Stat_t
		if err := lstatAt(fd, entryName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			failures.add(fmt.Errorf("%s: stat: %w", strconv.Quote(entryName), err))
			continue
		}
		if st.Dev != listed.Dev {
			failures.add(fmt.Errorf("%s: foreign filesystem", strconv.Quote(entryName)))
			continue
		}
		if st.Uid != listed.Uid {
			failures.add(fmt.Errorf("%s: foreign ownership", strconv.Quote(entryName)))
			continue
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			if err := removeDirSameDevice(ctx, fd, entryName, &st); err != nil {
				err = fmt.Errorf("%s: %w", strconv.Quote(entryName), err)
				if ctx.Err() != nil {
					cut = err
					break
				}
				failures.add(err)
			}
			continue
		}
		if err := unix.Unlinkat(fd, entryName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			failures.add(fmt.Errorf("%s: remove: %w", strconv.Quote(entryName), err))
		}
	}

	if cut != nil {
		times := []unix.Timeval{unix.NsecToTimeval(opened.Atim.Nano()), unix.NsecToTimeval(opened.Mtim.Nano())}
		if err := unix.Futimes(fd, times); err != nil {
			cut = errors.Join(cut, fmt.Errorf("restore mtime: %w", err))
		}
	}
	if err := child.Close(); err != nil {
		failures.add(err)
	}
	if err := errors.Join(failures.err(), cut); err != nil {
		return err
	}
	if err := unix.Unlinkat(parentFD, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}
