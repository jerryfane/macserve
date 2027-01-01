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

// setProcessQoS applies or clears PRIO_DARWIN_BG on another process.
func setProcessQoS(pid int, background bool) error {
	prio := uintptr(0)
	if background {
		prio = prioDarwinBG
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_SETPRIORITY, prioDarwinProcess, uintptr(pid), prio); errno != 0 {
		return errno
	}
	return nil
}

// inspectProcesses lists processes from the kernel in-process, so cleanup
// confirmation never waits on a /bin/ps subprocess under simulator load.
func inspectProcesses(ctx context.Context) ([]processSample, error) {
	return identityProcesses(ctx)
}
