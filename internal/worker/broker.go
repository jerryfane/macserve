package worker

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jerryfane/macserve/internal/hostguard"
)

// ProcessIdentity is a kernel start identity, not a process name or an observed
// PID alone. Baselines are explicitly qualified by an administrator, never
// learned from processes found during worker startup. Service is optional
// launchd provenance verified at reset; see LaunchdService.
type ProcessIdentity struct {
	PID     int            `json:"pid"`
	Start   string         `json:"start"`
	Service LaunchdService `json:"service,omitzero"`
}

type GUIBaseline struct {
	JobUID            uint32              `json:"job_uid"`
	Boot              string              `json:"boot"`
	Processes         []ProcessIdentity   `json:"processes"`
	PersistenceSHA256 string              `json:"persistence_sha256"`
	Launchd           *LaunchdEnvironment `json:"launchd_environment"`
}

// LaunchdEnvironment is the root `environment` launchctl printed for the job's
// gui and user domains at reset. `launchctl setenv` there changes it and
// reaches every later launch in the domain; no process check can see that on
// a SIP-enabled host, where the kernel withholds the environment of system
// processes. The census refuses any later difference as contamination.
type LaunchdEnvironment struct {
	GUI  map[string]string `json:"gui"`
	User map[string]string `json:"user"`
}

type processScope struct {
	uid      int
	baseline GUIBaseline
	sample   processSampler
	// agents verifies launchd relaunches of absent audited processes. Nil
	// accepts none: every unaudited job-UID process is then residual.
	agents agentInspector
	// lineage reads an instance's kernel unique ID and its parent's at fork
	// (darwin p_puniqueid, processLineage); only the idle Recover's cleanup
	// of idle agents uses it, and nil (off darwin) proves no process an idle
	// agent (crash_agents.go).
	lineage func(pid int, start string) (unique, parent uint64, err error)
	// adopt is set only while worker-reset runs (see adoption).
	adopt    *adoption
	signal   func(context.Context, processSample, syscall.Signal) error
	interval time.Duration
	grace    time.Duration
	// childWait bounds admission's wait for children of tolerated launches
	// (see toleratedChildWait).
	childWait time.Duration
	// checkOnly is set only by observerScope: census returns once its errors
	// are settled and classifies nothing. In that scope (no sampler, no
	// worker-reset) no error depends on the classification (relaunches,
	// tolerated launches), which costs one launchctl print, plist and bundle
	// read per candidate and only admission and worker-reset use
	// (macserve#215).
	checkOnly bool
}

func loadBaseline(path string, uid uint32) (GUIBaseline, error) {
	var baseline GUIBaseline
	if err := hostguard.RootConfig(path); err != nil {
		return baseline, err
	}
	file, err := os.Open(path)
	if err != nil {
		return baseline, err
	}
	defer file.Close()
	decoder := json.NewDecoder(io.LimitReader(file, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&baseline); err != nil {
		return baseline, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return baseline, errors.New("trailing GUI baseline data")
	}
	boot, err := bootIdentity()
	if err != nil {
		return baseline, err
	}
	if err := validateBaseline(baseline, uid, boot); err != nil {
		return baseline, err
	}
	return baseline, nil
}

func validateBaseline(b GUIBaseline, uid uint32, boot string) error {
	if b.JobUID != uid || b.Boot == "" || b.Boot != boot || len(b.Processes) == 0 || len(b.Processes) > 4096 {
		return errors.New("GUI baseline missing or belongs to another UID or boot; administrator reconciliation required")
	}
	if b.Launchd == nil {
		return errors.New("GUI baseline lacks the job launchd domain environment (written before v0.1.11); worker-reset required")
	}
	seen := make(map[int]bool, len(b.Processes))
	for _, p := range b.Processes {
		if p.PID <= 1 || p.Start == "" || seen[p.PID] || p.Service != (LaunchdService{}) && !p.Service.valid(p.PID) {
			return errors.New("invalid GUI baseline process identity")
		}
		seen[p.PID] = true
	}
	for _, p := range b.Processes {
		if p.Service.Domain == "pid" && !seen[p.Service.Owner] {
			return errors.New("GUI baseline XPC service owner is not audited")
		}
	}
	return nil
}

var (
	errBaselineChanged = errors.New("GUI baseline process changed; worker-reset required")
	// errRelaunchUnverified is inconclusive, never contamination evidence: v0.1.8
	// refused the same state ("disappeared") without durable quarantine.
	errRelaunchUnverified = errors.New("audited GUI process exited and a surviving job process could not be verified as its launchd relaunch; worker-reset required")
)

// processCensus is one snapshot classified against the audited baseline.
// Unresolved means some audited process is gone without a verified launchd
// relaunch in this snapshot. relaunched maps such an absent audited PID to
// its verified relaunch. tolerated lists the Apple-defined and developer-tool
// launches outside the baseline (see appleLaunch, developerToolLaunch): not
// residual, but signalled by quiesce. toleratedChildren means every residual
// process is a direct child of one of them.
type processCensus struct {
	residual          []processSample
	unresolved        bool
	relaunched        map[int]processSample
	tolerated         []processSample
	toleratedChildren bool
	// refused holds, by PID, why each residual process was not a tolerated
	// launch (see toleratedLaunches); empty when those rules did not run.
	refused map[int]refusal
	// vanished are processes the tolerance rules refused that a fresh
	// snapshot no longer lists with the same identity: they exited (or
	// their PID was reused) between the sample and their verification, so
	// nothing is known about them. Not residual, but not a settled snapshot
	// either (see stillRunning).
	vanished []processSample
	// gone are the audited processes absent without a verified relaunch.
	gone []ProcessIdentity
}

// census classifies job-UID processes against the audited baseline. An audited
// process is one instance, its PID and kernel start time. That instance now
// under another UID or a zombie is refused. An audited instance that is
// simply absent is not: launchd-managed Apple helpers exit on their own, and a
// job can only end its own UID's processes, which hides or retains nothing. A
// new process stands in for an absent one only as launchd's verified relaunch
// of a recorded system service (see respawned); that includes a relaunch that
// lands on the exited audited PID number. Outside worker-reset, any other
// process on an exited audited instance's PID number is not that instance:
// the kernel hands PID numbers out again once its PID counter wraps, which
// a build host under job load does several times a day (macserve#108). It is
// classified by its own UID like a process on any other number, and a job-UID
// one is residual unless it is a verified relaunch or a tolerated launch.
// Outside worker-reset, a process launchd's record proves to be an
// Apple-defined or developer-tool launch (see appleLaunch,
// developerToolLaunch) is not residual. While worker-reset runs (s.adopt),
// the recorded unselected instances are residual although audited, a new
// system LaunchAgent that launchd started may be adopted (see adoption), and
// any other holder of a selected PID number is refused as a changed
// baseline.
func (s *processScope) census(ctx context.Context, samples []processSample) (processCensus, error) {
	if err := s.launchdUnchanged(ctx); err != nil {
		return processCensus{}, err
	}
	absent := make(map[int]string, len(s.baseline.Processes))
	for _, p := range s.baseline.Processes {
		absent[p.PID] = p.Start
	}
	var c processCensus
	var reused []int
	present := make(map[int]bool, len(s.baseline.Processes))
	for _, p := range samples {
		if start, ok := absent[p.pid]; ok && (p.start == start || s.adopt != nil) {
			if p.uid != s.uid || p.zombie || p.start == "" {
				return processCensus{}, errBaselineChanged
			}
			if p.start == start {
				delete(absent, p.pid)
				present[p.pid] = true
				if s.adopt != nil && s.adopt.terminate[p.pid] == start {
					c.residual = append(c.residual, p)
				}
				continue
			}
			reused = append(reused, p.pid)
			c.residual = append(c.residual, p)
			continue
		}
		if p.uid != s.uid || p.zombie {
			continue
		}
		if p.pid <= 1 || p.start == "" {
			return processCensus{}, errors.New("job process identity unavailable")
		}
		c.residual = append(c.residual, p)
	}
	if s.checkOnly && s.adopt == nil {
		return c, nil
	}
	if len(absent) != 0 && len(c.residual) != 0 && s.agents != nil {
		c.residual, c.relaunched = respawned(ctx, s.agents, s.uid, s.baseline, absent, c.residual)
	}
	if s.adopt == nil && len(c.residual) != 0 && s.agents != nil && s.baseline.Launchd != nil {
		// Present or relaunched audited launchd services may own the pid
		// domains of developer-tool XPC services.
		var audited []int
		for _, p := range s.baseline.Processes {
			if present[p.PID] && p.Service.Domain != "" {
				audited = append(audited, p.PID)
			}
		}
		for _, r := range c.relaunched {
			audited = append(audited, r.pid)
		}
		c.residual, c.tolerated, c.refused = toleratedLaunches(ctx, s.agents, s.uid, *s.baseline.Launchd, audited, c.residual)
		if len(c.residual) != 0 && s.sample != nil {
			var err error
			if c.residual, c.vanished, err = s.stillRunning(ctx, c.residual); err != nil {
				return processCensus{}, err
			}
		}
		c.toleratedChildren = s.childrenOf(c.residual, c.tolerated)
	}
	for _, pid := range reused {
		if slices.ContainsFunc(c.residual, func(p processSample) bool { return p.pid == pid }) {
			return processCensus{}, errBaselineChanged
		}
	}
	if s.adopt != nil && len(c.residual) != 0 && s.agents != nil {
		var adopted []ProcessIdentity
		c.residual, adopted = s.adopt.launchAgents(ctx, s.agents, s.uid, c.residual)
		// Adopted agents join the audited set at once, so later snapshots
		// verify their relaunches by recorded provenance, as for selections.
		s.baseline.Processes = append(s.baseline.Processes, adopted...)
		s.adopt.adopted = append(s.adopt.adopted, adopted...)
	}
	c.unresolved = len(c.relaunched) < len(absent)
	for _, p := range s.baseline.Processes {
		if _, ok := absent[p.PID]; ok && c.relaunched[p.PID].pid == 0 {
			c.gone = append(c.gone, p)
		}
	}
	return c, nil
}

// childrenOf reports whether every residual process is a direct child of one
// of the tolerated launches, by kernel parent of the same process instance.
func (s *processScope) childrenOf(residual, tolerated []processSample) bool {
	if len(residual) == 0 || len(tolerated) == 0 {
		return false
	}
	parents := make(map[int]bool, len(tolerated))
	for _, p := range tolerated {
		parents[p.pid] = true
	}
	for _, p := range residual {
		k, err := s.agents.kernel(p.pid)
		if err != nil || k.start != p.start || !parents[k.ppid] {
			return false
		}
	}
	return true
}

// stillRunning splits residual by a fresh snapshot into processes still
// running with the sampled identity and those that exited or whose PID now
// names another process. Apple agents launchd starts on demand can live for
// 40 ms (heard on macOS 27.0 respawns every second): one sampled alive can be
// gone before launchctl answers for it, and its refusal then says nothing
// about it. Only the kernel's own process table decides; anything still
// listed and not already exiting stays residual whatever the reason its
// verification failed. A vanished process is never admitted or taken as
// cleaned up: admission and the quiesces sample again (#251). Only the lane
// residue check ignores it and leaves it to the next admission.
func (s *processScope) stillRunning(ctx context.Context, residual []processSample) (running, vanished []processSample, err error) {
	samples, err := s.sample(ctx)
	if err != nil {
		return nil, nil, err
	}
	live := make(map[int]processSample, len(samples))
	for _, p := range samples {
		live[p.pid] = p
	}
	for _, p := range residual {
		if now, ok := live[p.pid]; ok && now.start == p.start && now.uid == p.uid && !now.zombie && !now.exiting {
			running = append(running, p)
		} else {
			vanished = append(vanished, p)
		}
	}
	return running, vanished, nil
}

// launchdUnchanged refuses when the environment launchctl prints for the job's
// gui or user domain differs from the one recorded at reset (see
// LaunchdEnvironment); a difference is contamination evidence. A job that
// sets a variable, has launchd launch a service and unsets it again before
// this check runs is not seen here; LaunchdService.InheritedSHA256 then
// refuses that relaunch if launchctl prints the variable for it.
func (s *processScope) launchdUnchanged(ctx context.Context) error {
	// Every loaded or published baseline carries the record (validateBaseline);
	// only a scope no baseline was ever loaded into has none.
	if s.baseline.Launchd == nil {
		return nil
	}
	if s.agents == nil {
		return errors.New("job launchd domain environment unavailable")
	}
	now, err := launchdEnvironment(ctx, s.agents, s.uid)
	if err != nil {
		return err
	}
	if !maps.Equal(now.GUI, s.baseline.Launchd.GUI) || !maps.Equal(now.User, s.baseline.Launchd.User) {
		return fmt.Errorf("%w: job launchd domain environment changed since worker-reset (launchctl setenv)", ErrContamination)
	}
	return nil
}

// residual returns job-UID processes outside the audited baseline (see census).
func (s *processScope) residual(ctx context.Context, samples []processSample) ([]processSample, error) {
	c, err := s.census(ctx, samples)
	return c.residual, err
}

// quiesceSettleGraces bounds one quiesce: residual processes still listed
// this many graces after it began, plus the time spent signalling, are
// contamination however recently each instance appeared (a job that keeps
// starting new processes).
const quiesceSettleGraces = 10

// escalation is a quiesce's signalling clock. Each residual instance (PID and
// start) gets SIGTERM while the quiesce is within its first grace and SIGKILL
// after, and it is a survivor only when it is still listed a grace after a
// SIGKILL to it completed. Escalation, not elapsed time, decides: a signal
// helper slowed by load (retried in signalWithRetry, #194) once judged a
// process that had only received SIGTERM a survivor (#195 review F2). The
// settle bound is extended by the time spent signalling for the same reason.
type escalation struct {
	grace       time.Duration
	termUntil   time.Time
	settleUntil time.Time
	killed      map[processInstance]time.Time
}

func newEscalation(begun time.Time, grace time.Duration) *escalation {
	return &escalation{grace: grace, termUntil: begun.Add(grace), settleUntil: begun.Add(quiesceSettleGraces * grace), killed: map[processInstance]time.Time{}}
}

// send signals p through signal with SIGTERM within the first grace and
// SIGKILL after, and records a completed SIGKILL.
func (e *escalation) send(ctx context.Context, signal func(context.Context, processSample, syscall.Signal) error, p processSample) error {
	sig := syscall.SIGTERM
	if !time.Now().Before(e.termUntil) {
		sig = syscall.SIGKILL
	}
	began := time.Now()
	err := signal(ctx, p, sig)
	e.settleUntil = e.settleUntil.Add(time.Since(began))
	if key := (processInstance{p.pid, p.start}); err == nil && sig == syscall.SIGKILL {
		if _, ok := e.killed[key]; !ok {
			e.killed[key] = time.Now()
		}
	}
	return err
}

// survivor reports whether p, listed in a snapshot taken at sampled, was
// SIGKILLed at least a grace before it.
func (e *escalation) survivor(p processSample, sampled time.Time) bool {
	at, ok := e.killed[processInstance{p.pid, p.start}]
	return ok && !sampled.Before(at.Add(e.grace))
}

// settled reports whether a snapshot taken at sampled is past the settle
// bound.
func (e *escalation) settled(sampled time.Time) bool { return !sampled.Before(e.settleUntil) }

// quiesceView is what one quiesce makes of a snapshot.
type quiesceView struct {
	tolerated []processSample // signalled, never awaited
	residual  []processSample // signalled until gone
	// leaving reports a process that is not signalled but may still be
	// listed: the snapshot is not an empty one.
	leaving bool
	// verify, if set, decides right before p's signal whether to send it;
	// the next snapshot judges a process that was left out.
	verify func(p processSample) bool
	// remain is the error for a residual process that survived its SIGKILL
	// (survivor) or is still listed past the settle bound.
	remain func(survivor bool) error
}

// settle is the census-and-settle loop of every quiesce, begun at begun: look
// judges each fresh snapshot (settled: it is past the settle bound), its
// residual processes are signalled by escalation, and a second empty snapshot
// after a settling interval ends it. Never waive a failed observation, signal,
// changed baseline or deadline as successful cleanup. look's errors are
// returned as they are.
func (s *processScope) settle(ctx context.Context, begun time.Time, look func(samples []processSample, settled bool) (quiesceView, error)) error {
	e := newEscalation(begun, s.grace)
	empty := false
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(ErrCleanup, err)
		}
		sampled := time.Now()
		samples, err := s.sample(ctx)
		if err != nil {
			return errors.Join(ErrCleanup, err)
		}
		v, err := look(samples, e.settled(sampled))
		if err != nil {
			return err
		}
		for _, p := range v.tolerated {
			if err := e.send(ctx, s.signal, p); err != nil {
				return errors.Join(ErrCleanup, err)
			}
		}
		if len(v.residual) == 0 {
			if empty && !v.leaving {
				return nil
			}
			empty = !v.leaving
		} else {
			survivor := slices.ContainsFunc(v.residual, func(p processSample) bool { return e.survivor(p, sampled) })
			if survivor || e.settled(sampled) {
				return v.remain(survivor)
			}
			empty = false
			for _, p := range v.residual {
				if v.verify != nil && !v.verify(p) {
					continue
				}
				if err := e.send(ctx, s.signal, p); err != nil {
					return errors.Join(ErrCleanup, err)
				}
			}
		}
		timer := time.NewTimer(s.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(ErrCleanup, ctx.Err())
		case <-timer.C:
		}
	}
}

// quiesce terminates residual job processes by escalation: SIGTERM within the
// first grace, SIGKILL after, and an instance still listed a grace after its
// SIGKILL completed is a survivor. An instance that first appears late, such
// as the DeviceFS extension of an fskit_agent this quiesce killed (launchd
// tears that pid domain down with a SIGTERM and a 5 s cleanup delay, v0.1.15
// tool evidence), is SIGKILLed when first seen and judged on its own time,
// not the quiesce's. Survivors are contamination evidence only when every
// audited process is present or verifiably relaunched. If one is gone without
// a verified relaunch, a survivor may be launchd bringing it back (KeepAlive)
// in a way this host could not verify, so cleanup fails without durable
// quarantine, as in v0.1.8. Tolerated launches are signalled with the
// residual processes but never awaited: launchd may start them again at once
// (heard respawns every second, the CoreSimulator/CoreDevice stack within
// seconds).
func (s *processScope) quiesce(ctx context.Context) error {
	return s.settle(ctx, time.Now(), func(samples []processSample, _ bool) (quiesceView, error) {
		c, err := s.census(ctx, samples)
		if err != nil {
			return quiesceView{}, errors.Join(ErrCleanup, err)
		}
		// A snapshot whose only refused processes vanished before
		// verification is not settled; nothing is left to signal.
		return quiesceView{tolerated: c.tolerated, residual: c.residual, leaving: len(c.vanished) != 0, remain: func(survivor bool) error {
			if c.unresolved {
				return errors.Join(ErrCleanup, s.relaunchUnverified(c))
			}
			if survivor {
				return s.contaminated("job processes remain after termination", c)
			}
			return s.contaminated("job processes keep appearing after termination", c)
		}}, nil
	})
}

func (r *nativeRunner) Quiesce(ctx context.Context) error {
	if r.scope == nil {
		return errors.New("protected job process scope is required")
	}
	if err := r.loadBaseline(); err != nil {
		return err
	}
	r.resumeAllPaused(ctx)
	return r.scope.quiesce(ctx)
}

// NewNativeRunner is only a root broker. There is no production same-UID mode.
func NewNativeRunner(options Options) (Runner, error) {
	if err := hostguard.BrokerIdentity(options.JobUID, options.JobGID, options.ControllerUID, options.OwnerUID); err != nil {
		return nil, err
	}
	if options.ProcessCleanupTimeout < 0 || options.ProcessCleanupTimeout > DefaultProcessCleanupTimeout {
		return nil, errors.New("invalid process cleanup timeout")
	}
	for _, path := range []string{options.HelperPath} {
		if err := hostguard.RootConfig(path); err != nil {
			return nil, err
		}
	}
	for _, path := range []string{options.Root, options.ExportRoot, options.WorkspaceRoot} {
		if err := hostguard.RootDirectory(path); err != nil {
			return nil, err
		}
	}
	return nativeRunnerFor(options), nil
}

// nativeRunnerFor wires the root broker's runner for options whose identities
// and protected paths NewNativeRunner has verified.
func nativeRunnerFor(options Options) *nativeRunner {
	runner := newProcessRunner()
	runner.uid = int(options.JobUID)
	// The daemon's timestamped stderr: the worker command installs it as the
	// standard logger's output before building the engine.
	runner.diagnostics = log.Writer()
	runner.command = func(command Command) *exec.Cmd {
		args := []string{"asuser", strconv.FormatUint(uint64(options.JobUID), 10), options.HelperPath, "_job-exec", strconv.FormatUint(uint64(options.JobUID), 10), strconv.FormatUint(uint64(options.JobGID), 10), command.Dir, command.Executable}
		args = append(args, command.Args...)
		return exec.Command("/bin/launchctl", args...)
	}
	runner.launchDir = "/"
	// Baseline inspection is deliberately deferred: sealed pending evidence must
	// remain deliverable even when a reboot or GUI restart requires reconciliation.
	runner.baselinePath = options.BaselinePath
	runner.persistencePath = options.PersistencePath
	runner.persistence = nativePersistenceInspector(options)
	runner.console = func() error { return hostguard.CheckConsole(options.OwnerUID) }
	runner.scope = &processScope{uid: runner.uid, sample: identityProcesses, agents: nativeAgents{}, lineage: processLineage, interval: 50 * time.Millisecond, grace: 500 * time.Millisecond, childWait: toleratedChildWait}
	runner.scope.signal = func(ctx context.Context, p processSample, sig syscall.Signal) error {
		return signalWithRetry(ctx, func(ctx context.Context) error {
			// The kernel checks the job UID, not root, at the signal operation itself.
			// A PID reused by the owner/controller/another UID can never be signalled.
			cmd := exec.CommandContext(ctx, options.HelperPath, "_job-signal", strconv.Itoa(p.pid), p.start, strconv.Itoa(int(sig)))
			cmd.Dir = "/"
			cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: options.JobUID, Gid: options.JobGID, Groups: []uint32{}}}
			cmd.WaitDelay = inspectWaitDelay
			diagnostic := &boundedBuffer{max: 4096}
			cmd.Stderr = diagnostic
			err := cmd.Run()
			if err != nil || diagnostic.err != nil {
				return fmt.Errorf("signal job process pid=%d start=%q signal=%d: %w; helper stderr=%q",
					p.pid, p.start, sig, errors.Join(err, diagnostic.err), diagnostic.String())
			}
			return nil
		})
	}
	runner.signalProcess = runner.scope.signal
	runner.qosProcess = func(ctx context.Context, p processSample, mode string) (bool, error) {
		var changed bool
		err := signalWithRetry(ctx, func(ctx context.Context) error {
			cmd := exec.CommandContext(ctx, options.HelperPath, "_job-qos", strconv.Itoa(p.pid), p.start, mode)
			cmd.Dir = "/"
			cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
			cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: options.JobUID, Gid: options.JobGID, Groups: []uint32{}}}
			cmd.WaitDelay = inspectWaitDelay
			stdout := &boundedBuffer{max: 128}
			diagnostic := &boundedBuffer{max: 4096}
			cmd.Stdout = stdout
			cmd.Stderr = diagnostic
			err := cmd.Run()
			if err != nil || diagnostic.err != nil {
				return fmt.Errorf("qos job process pid=%d start=%q mode=%s: %w; helper stderr=%q",
					p.pid, p.start, mode, errors.Join(err, diagnostic.err), diagnostic.String())
			}
			changed = strings.TrimSpace(stdout.String()) == "demoted"
			return nil
		})
		return changed, err
	}
	runner.cleanupConfirm = cmp.Or(options.ProcessCleanupTimeout, DefaultProcessCleanupTimeout)
	runner.workspaceRoot = options.WorkspaceRoot
	runner.describe = describeProcess
	runner.lineage = processLineage
	return runner
}

type childCredentials struct {
	uid, euid, gid, egid func() int
	groups               func([]int) error
	setgid, setuid       func(int) error
}

func dropJobPrivileges(uid, gid int, c childCredentials) error {
	if c.uid() != 0 || c.euid() != 0 {
		return errors.New("private child must begin as root")
	}
	if err := c.groups([]int{}); err != nil {
		return err
	}
	if err := c.setgid(gid); err != nil {
		return err
	}
	if err := c.setuid(uid); err != nil {
		return err
	}
	if c.uid() != uid || c.euid() != uid || c.gid() != gid || c.egid() != gid {
		return errors.New("job privilege drop incomplete")
	}
	return nil
}

// PrivateJobExec is an exec-only root child reached after launchctl asuser has
// attached to the pre-existing GUI domain. Untrusted executable, cwd and loader
// activity happen only after supplementary groups and all UID/GID privileges drop.
func PrivateJobExec(args []string) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || len(args) < 4 {
		return errors.New("private job exec requires broker root identity")
	}
	uid, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil || uid < 501 {
		return errors.New("invalid job UID")
	}
	gid, err := strconv.ParseUint(args[1], 10, 32)
	if err != nil || gid == 0 {
		return errors.New("invalid job GID")
	}
	if !filepath.IsAbs(args[2]) || !filepath.IsAbs(args[3]) {
		return errors.New("private job paths must be absolute")
	}
	if err := dropJobPrivileges(int(uid), int(gid), childCredentials{uid: os.Getuid, euid: os.Geteuid, gid: os.Getgid, egid: os.Getegid, groups: syscall.Setgroups, setgid: syscall.Setgid, setuid: syscall.Setuid}); err != nil {
		return err
	}
	if err := os.Chdir(args[2]); err != nil {
		return err
	}
	executable, argv := lowPriorityCommand(args[3], args[4:])
	return syscall.Exec(executable, append([]string{executable}, argv...), os.Environ())
}

func PrivateJobSignal(args []string) error {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || len(args) != 3 {
		return errors.New("private signal requires unprivileged job identity")
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil || pid <= 1 || pid == os.Getpid() {
		return errors.New("invalid signal PID")
	}
	sig, err := strconv.Atoi(args[2])
	if err != nil || !allowedJobSignal(syscall.Signal(sig)) {
		return errors.New("invalid cleanup signal")
	}
	samples, err := identityProcesses(context.Background())
	if err != nil {
		return err
	}
	return signalIdentity(samples, pid, args[1], os.Geteuid(), syscall.Signal(sig), syscall.Kill)
}

func allowedJobSignal(sig syscall.Signal) bool {
	return sig == syscall.SIGTERM || sig == syscall.SIGKILL || sig == syscall.SIGSTOP || sig == syscall.SIGCONT
}

// PrivateJobQoS is the unprivileged job-UID helper for per-job QoS control
// (_job-qos <pid> <start> background|normal). It verifies pid+start+uid
// identity before adjusting Darwin background QoS.
func PrivateJobQoS(args []string) error {
	if os.Geteuid() == 0 || os.Getuid() != os.Geteuid() || len(args) != 3 {
		return errors.New("private qos requires unprivileged job identity")
	}
	pid, err := strconv.Atoi(args[0])
	if err != nil || pid <= 1 || pid == os.Getpid() {
		return errors.New("invalid qos PID")
	}
	mode := args[2]
	if mode != "background" && mode != "normal" {
		return errors.New("invalid qos mode")
	}
	samples, err := identityProcesses(context.Background())
	if err != nil {
		return err
	}
	changed, err := qosIdentity(samples, pid, args[1], os.Geteuid(), mode, setProcessQoS)
	if err != nil {
		return err
	}
	if mode == "background" && changed {
		_, _ = fmt.Fprintln(os.Stdout, "demoted")
	} else {
		_, _ = fmt.Fprintln(os.Stdout, "unchanged")
	}
	return nil
}

func qosIdentity(samples []processSample, pid int, start string, uid int, mode string, apply func(int, bool) (bool, error)) (bool, error) {
	if uid == 0 || pid <= 1 || start == "" || (mode != "background" && mode != "normal") {
		return false, errors.New("unsafe qos identity")
	}
	for _, p := range samples {
		if p.pid != pid {
			continue
		}
		if p.uid != uid || p.start != start {
			return false, errors.New("qos target identity changed")
		}
		if p.zombie {
			return false, nil
		}
		changed, err := apply(pid, mode == "background")
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			return false, fmt.Errorf("qos job process: %w", err)
		}
		return changed, nil
	}
	return false, nil
}

func signalIdentity(samples []processSample, pid int, start string, uid int, sig syscall.Signal, kill func(int, syscall.Signal) error) error {
	if uid == 0 || pid <= 1 || start == "" {
		return errors.New("unsafe signal identity")
	}
	for _, p := range samples {
		if p.pid != pid {
			continue
		}
		if p.uid != uid || p.start != start {
			return errors.New("signal target identity changed")
		}
		if p.zombie {
			return nil
		}
		if err := kill(pid, sig); err != nil && !errors.Is(err, syscall.ESRCH) {
			return fmt.Errorf("signal job process: %w", err)
		}
		return nil
	}
	return nil
}

// jobSignalAttempts bounds the _job-signal helper runs for one cleanup
// signal, and jobSignalAttemptTimeout each run: with their pauses (1 s, 2 s)
// they fit within cleanupSignalTimeout.
const (
	jobSignalAttempts       = 3
	jobSignalAttemptTimeout = 8 * time.Second
)

// signalWithRetry runs attempt, one run of the _job-signal helper, under its
// own jobSignalAttemptTimeout. Under load the helper's fork/exec, its process
// listing or the close of its stderr pipe has outlasted the 100 ms WaitDelay
// it had ("signal job process pid=40294 … signal=15: exec: WaitDelay expired
// before I/O complete", Studio 2026-11-18 09:50Z, #194). A run that failed
// only on time, at its own deadline or its WaitDelay, is retried after a
// pause while ctx allows, up to jobSignalAttempts; any other failure (a
// changed identity, a refused signal) is returned at once. Running the helper
// again is safe: it re-reads the target's identity (PID and start) and
// signals only that instance, and repeating SIGTERM or SIGKILL changes
// nothing.
func signalWithRetry(ctx context.Context, attempt func(context.Context) error) error {
	pause := time.Second
	var err error
	for i := range jobSignalAttempts {
		if i > 0 {
			timer := time.NewTimer(pause)
			select {
			case <-ctx.Done():
				timer.Stop()
				return errors.Join(err, ctx.Err())
			case <-timer.C:
			}
			pause *= 2
		}
		run, cancel := context.WithTimeout(ctx, jobSignalAttemptTimeout)
		err = attempt(run)
		timedOut := run.Err() != nil && ctx.Err() == nil
		cancel()
		if err == nil || !timedOut && !errors.Is(err, exec.ErrWaitDelay) {
			return err
		}
	}
	return err
}
