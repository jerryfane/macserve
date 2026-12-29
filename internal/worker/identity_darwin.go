//go:build darwin

package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"golang.org/x/sys/unix"
)

func bootIdentity() (string, error) {
	raw, err := unix.SysctlRaw("kern.boottime")
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func identityProcesses(ctx context.Context) ([]processSample, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, err
	}
	samples := make([]processSample, 0, len(rows))
	for i := range rows {
		samples = append(samples, kinfoSample(&rows[i]))
	}
	return samples, ctx.Err()
}

// pWExit is P_WEXIT of <sys/proc.h>: the process is working on exiting.
const pWExit = 0x2000

func kinfoSample(k *unix.KinfoProc) processSample {
	return processSample{pid: int(k.Proc.P_pid), parent: int(k.Eproc.Ppid), group: int(k.Eproc.Pgid), uid: int(k.Eproc.Ucred.Uid), zombie: k.Proc.P_stat == 5, exiting: k.Proc.P_flag&pWExit != 0, start: startToken(&k.Proc)}
}

// kernelProcess is pid's kernel record and its command name (p_comm: its
// executable's name, at most 16 bytes; never an argument or the
// environment); ok is false once no process has pid.
func kernelProcess(pid int) (p processSample, command string, ok bool) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(k.Proc.P_pid) != pid {
		return p, "", false
	}
	return kinfoSample(k), unix.ByteSliceToString(k.Proc.P_comm[:]), true
}

// memoryProcesses reads the live processes of uid and charges each its
// phys_footprint, with the resident size alongside for diagnostics. Both come
// from the kernel in-process, so a sample never waits on a subprocess, however
// many processes a booting simulator has started. A process that exits
// between the table read and its memory read is omitted. ctx is checked
// between processes: a sample its command no longer needs stops there.
func memoryProcesses(ctx context.Context, uid int) ([]processSample, error) {
	rows, err := identityProcesses(ctx)
	if err != nil {
		return nil, err
	}
	samples := rows[:0]
	for _, p := range rows {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if p.uid != uid || p.zombie {
			continue
		}
		resident, footprint, err := processMemory(p.pid)
		if errors.Is(err, unix.ESRCH) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("read process %d memory: %w", p.pid, err)
		}
		p.rssKiB, p.footprintKiB = bytesToKiB(resident), bytesToKiB(footprint)
		samples = append(samples, p)
	}
	return samples, ctx.Err()
}

func bytesToKiB(n uint64) int64 {
	kib := n / 1024
	if n%1024 != 0 {
		kib++
	}
	return int64(kib)
}

// startToken is the kernel start time: with the PID it names one process.
func startToken(p *unix.ExternProc) string {
	return strconv.FormatInt(p.P_starttime.Sec, 10) + ":" + strconv.FormatInt(int64(p.P_starttime.Usec), 10)
}
