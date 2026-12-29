// Package hostguard checks native service identity before execution is enabled.
package hostguard

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Worker accepts only a root execution broker with protected configuration.
// The controller and job account are independently validated below.
func Worker(configPath string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("native workers require macOS")
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("worker execution broker must run as root")
	}
	return RootConfig(configPath)
}

func BrokerIdentity(jobUID, jobGID, controllerUID, ownerUID uint32) error {
	if runtime.GOOS != "darwin" || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("protected execution requires a macOS root broker")
	}
	if err := DistinctJobIdentity(jobUID, jobGID, controllerUID, ownerUID); err != nil {
		return err
	}
	account, err := nativeJobIdentity(jobUID, jobGID, controllerUID, ownerUID, user.LookupId, user.LookupGroup, (*user.User).GroupIds)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := JobLoginListable(ctx, account.Username); err != nil {
		return err
	}
	return jobGUISession(ctx, account.Uid, &syscall.Credential{Uid: jobUID, Gid: jobGID, Groups: []uint32{}}, "/bin/launchctl")
}

// jobGUISession checks that the job account's GUI domain exists. It only
// prints an existing domain; it never creates a GUI login. cred nil runs the
// check as the caller (tests).
func jobGUISession(ctx context.Context, uid string, cred *syscall.Credential, launchctlPath string) error {
	cmd := exec.Command(launchctlPath, "print", "gui/"+uid)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C"}
	cmd.Dir = "/"
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	_, err, cutShort := runToDeadline(ctx, cmd)
	if cutShort {
		// Still running at its deadline, the check observed nothing:
		// inconclusive, not a missing session (#215, Studio 2026-12-21
		// 04:16:49Z: a killed check published isolation_unavailable and
		// cancelled running jobs; the next probe found the session). The
		// check runs as the job account, which could stop it; that only
		// withholds evidence, and maintenance turns repeated probes without
		// evidence into invalid health after the probe outage bound. Any
		// command that ended before the deadline, including one the job
		// signalled, is judged on its own status.
		return fmt.Errorf("dedicated job GUI session check cut short: %w", ctx.Err())
	}
	if err != nil {
		return fmt.Errorf("dedicated job GUI session unavailable: %w", err)
	}
	return nil
}

func DistinctJobIdentity(jobUID, jobGID, controllerUID, ownerUID uint32) error {
	if jobUID < 501 || jobGID == 0 || controllerUID == 0 || ownerUID == 0 || jobUID == controllerUID || jobUID == ownerUID || controllerUID == ownerUID {
		return errors.New("job, owner and controller UIDs must be distinct non-root identities; job UID must be a dedicated login account")
	}
	return nil
}

// nativeJobIdentity resolves real account memberships only at native admission;
// configuration validation remains independent of accounts on the parsing host.
func nativeJobIdentity(jobUID, jobGID, controllerUID, ownerUID uint32, lookup func(string) (*user.User, error), lookupGroup func(string) (*user.Group, error), groupIDs func(*user.User) ([]string, error)) (*user.User, error) {
	account, err := lookup(strconv.FormatUint(uint64(jobUID), 10))
	if err != nil {
		return nil, err
	}
	gid := strconv.FormatUint(uint64(jobGID), 10)
	if account.Gid != gid || gid == "20" || gid == "0" {
		return nil, errors.New("job primary group must be dedicated, not staff or root")
	}
	admin, err := lookupGroup("admin")
	if err != nil {
		return nil, err
	}
	groups, err := groupIDs(account)
	if err != nil {
		return nil, err
	}
	if account.Gid == admin.Gid {
		return nil, errors.New("job account must not belong to privileged groups")
	}
	for _, group := range groups {
		if group == admin.Gid || group == "0" || group == "20" {
			return nil, errors.New("job account must not belong to staff, admin or root groups")
		}
	}
	for _, uid := range []uint32{controllerUID, ownerUID} {
		other, err := lookup(strconv.FormatUint(uint64(uid), 10))
		if err != nil {
			return nil, err
		}
		if other.Gid == gid {
			return nil, errors.New("job primary group must not be shared with owner or controller")
		}
		memberships, err := groupIDs(other)
		if err != nil {
			return nil, err
		}
		for _, group := range memberships {
			if group == gid {
				return nil, errors.New("job primary group must not be shared with owner or controller")
			}
		}
	}
	return account, nil
}

func RootDirectory(path string) error { return protectedPath(path, true) }

func RootConfig(path string) error { return protectedPath(path, false) }

// CheckProtectedPath enforces root ownership, non-writable ancestors and native
// ACL protection. Deny-only ACLs cannot grant writes; other ACLs require review.
func CheckProtectedPath(path string, directory bool) error {
	return CheckProtectedPathContext(context.Background(), path, directory)
}

// CheckProtectedPathContext preserves deny-only ACL policy within the caller's
// observation deadline.
func CheckProtectedPathContext(ctx context.Context, path string, directory bool) error {
	return checkProtectedPathACL(ctx, path, directory, true)
}

// CheckProtectedPathNoACL excludes even deny-only ACLs for owned service inputs.
func CheckProtectedPathNoACL(ctx context.Context, path string, directory bool) error {
	return checkProtectedPathACL(ctx, path, directory, false)
}

func checkProtectedPathACL(parent context.Context, path string, directory, allowDeny bool) error {
	if err := parent.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			// The deadline passed before any inspection started.
			return aclInspectionCut{fmt.Errorf("cannot inspect protected input ACL: %w", err)}
		}
		return err
	}
	if err := protectedPath(path, directory); err != nil {
		return err
	}
	for current := path; ; current = filepath.Dir(current) {
		output, err := aclListing(parent, current)
		if err != nil {
			return err
		}
		if err := checkProtectedACL(output, allowDeny); err != nil {
			return fmt.Errorf("%w: %s", err, current)
		}
		if current == filepath.Dir(current) {
			return nil
		}
	}
}

// aclCommandTimeout bounds one ACL listing command; aclListing makes at most
// aclCommandAttempts, all within the caller's deadline.
var aclCommandTimeout = 5 * time.Second

// aclCommandAttempts: a listing its own aclCommandTimeout cut short observed
// nothing and runs once more, if the caller's deadline allows. At six lanes
// and load 20-35 (Studio v0.1.56, 2026-11-14/15, #150) single small commands
// overran 5s at times, but never twice in a row.
const aclCommandAttempts = 2

// aclListing lists path's ACL (ls -lde), retrying a listing cut short by its
// own deadline (see aclCommandAttempts). A listing that ran and failed, or
// one the caller's deadline cut short, is returned at once.
func aclListing(parent context.Context, path string) ([]byte, error) {
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(parent, aclCommandTimeout)
		output, err := aclCommand(ctx, path)
		err = aclCommandError(ctx, err)
		cancel()
		if err == nil || attempt == aclCommandAttempts || !errors.Is(err, ErrACLInspectionCut) || parent.Err() != nil {
			return output, err
		}
	}
}

// aclCommand runs the ACL listing of path under ctx.
var aclCommand = func(ctx context.Context, path string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "/bin/ls", "-lde", path)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C", "HOME=/private/var/root"}
	return cmd.Output()
}

// ErrACLInspectionCut marks a protected-input ACL inspection its deadline cut
// short: the inspection command was killed at the deadline, or the deadline
// passed before it started. It observed nothing, so it is no evidence either
// way. A command that ran and failed, or whose listing shows an ACL, never
// carries it.
var ErrACLInspectionCut = errors.New("protected input ACL inspection cut short by its deadline")

// aclInspectionCut is an ACL inspection error that ErrACLInspectionCut marks,
// with the inspection's own text.
type aclInspectionCut struct{ error }

func (c aclInspectionCut) Is(target error) bool { return target == ErrACLInspectionCut }
func (c aclInspectionCut) Unwrap() error        { return c.error }

// aclCommandError is the error of one ACL inspection command run under ctx.
// exec reports a command killed at ctx's deadline as its exit ("signal:
// killed"), not the deadline; such a command found nothing, so the error also
// wraps ctx's error and callers can tell a deadline from a finding (#108).
// A deadline also carries ErrACLInspectionCut (#148).
func aclCommandError(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		err = fmt.Errorf("cannot inspect protected input ACL: %w: %w", err, ctxErr)
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return aclInspectionCut{err}
		}
		return err
	}
	return fmt.Errorf("cannot inspect protected input ACL: %w", err)
}

func checkProtectedACL(output []byte, allowDeny bool) error {
	lines := strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
	if len(lines[0]) == 0 {
		return errors.New("protected input ACL inspection unavailable")
	}
	for _, line := range lines[1:] {
		if !allowDeny || !strings.Contains(line, " deny ") {
			return errors.New("ACL requires manual review")
		}
	}
	return nil
}

func protectedPath(path string, directory bool) error {
	return ProtectedPathWith(path, directory, func(path string) (fs.FileMode, uint32, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return 0, 0, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return 0, 0, errors.New("cannot read ownership of " + path)
		}
		return info.Mode(), stat.Uid, nil
	})
}

// ProtectedPathWith requires path, clean and absolute, to be a regular file
// (a directory if directory) and each of its ancestors a directory, every one
// root-owned, no symlink and not group- or world-writable, by the mode and
// owner lstat reports.
func ProtectedPathWith(path string, directory bool, lstat func(string) (fs.FileMode, uint32, error)) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errors.New("service configuration requires a clean absolute path")
	}
	for current := path; ; current = filepath.Dir(current) {
		mode, uid, err := lstat(current)
		if err != nil {
			return err
		}
		validType := mode.IsDir()
		if current == path && !directory {
			validType = mode.IsRegular()
		}
		if !validType || uid != 0 || mode.Perm()&0022 != 0 {
			return errors.New("configuration and its parent directories must be root-owned, non-symlink and not group/world writable")
		}
		if current == filepath.Dir(current) {
			return nil
		}
	}
}
