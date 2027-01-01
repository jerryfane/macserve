//go:build darwin

package worker

import (
	"context"
	"syscall"
)

const (
	prioDarwinProcess = 4      // PRIO_DARWIN_PROCESS
	prioDarwinBG      = 0x1000 // PRIO_DARWIN_BG
)

// lowPriorityCommand clamps a job command and its children to the utility QoS
// class, below default-priority work. The background class (taskpolicy -b)
// left the compilers at a fraction of a core on an idle machine: three builds
// at once took about 760 s in it and 133 s in utility (#317).
func lowPriorityCommand(executable string, args []string) (string, []string) {
	wrapped := make([]string, 0, 6+len(args))
	wrapped = append(wrapped, "-c", "utility", "/usr/bin/nice", "-n", "10", executable)
	wrapped = append(wrapped, args...)
	return "/usr/sbin/taskpolicy", wrapped
}

// setProcessQoS applies or clears PRIO_DARWIN_BG on pid. When background is
// true and the process is already in Darwin background QoS (for example, by
// its own choice), it leaves the process untouched and reports changed=false
// so a subsequent normal request will not clear its original background QoS.
func setProcessQoS(pid int, background bool) (bool, error) {
	if background {
		r1, _, errno := syscall.Syscall(syscall.SYS_GETPRIORITY, uintptr(prioDarwinProcess), uintptr(pid), 0)
		if errno != 0 {
			return false, errno
		}
		if r1 != 0 {
			return false, nil
		}
	}
	prio := uintptr(0)
	if background {
		prio = uintptr(prioDarwinBG)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_SETPRIORITY, uintptr(prioDarwinProcess), uintptr(pid), prio); errno != 0 {
		return false, errno
	}
	return true, nil
}

// inspectProcesses lists processes from the kernel in-process, so cleanup
// confirmation never waits on a /bin/ps subprocess under simulator load.
func inspectProcesses(ctx context.Context) ([]processSample, error) {
	return identityProcesses(ctx)
}
