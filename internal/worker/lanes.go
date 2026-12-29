package worker

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Lane attribution: which job-UID processes belong to which concurrently
// running job (design: PARALLEL-DESIGN.md §3). Processes of one UID cannot be
// told apart by the kernel, and process groups do not help (xcodebuild's
// children start their own), so the broker labels process instances (PID and
// kernel start time) by lineage:
//
//   - seeds: every command root the broker starts for the job (its direct
//     child, which keeps its PID through launchctl asuser, _job-exec and the
//     tool's exec); every launchd_sim whose arguments name a device directory
//     .../CoreSimulator/Devices/<UDID>/ of a UDID the job created or claimed
//     (AttachDevice, watchScriptDevices), or .../XCTestDevices/<UDID>/ of a
//     parallel-testing clone of its simulator (watchTestClones); every
//     process whose executable lies under the job's workspace or one of its
//     device directories; when only one concurrent script job is adopting
//     devices (AdoptDevices), every such launchd_sim or process started since
//     of a device no running job created;
//   - propagation: a process first seen with a labelled parent instance
//     (same PID, started no later than the child) inherits its label;
//   - labels are sticky for the instance's lifetime: a daemon reparented to
//     launchd keeps its job.
//
// Unlabelled instances are judged by the existing census (baseline, verified
// relaunches, tolerated Apple and developer-tool launches); what remains is
// unattributed. The broker's own job-UID helpers (the _job-signal child) are
// neither: they are the broker's direct children that are not command roots.
type laneTracker struct {
	mu sync.Mutex
	// broker is the broker's PID: the parent of every command root.
	broker int
	uid    int
	// workspaceRoot holds each job's workspace <workspaceRoot>/<jobID>.
	workspaceRoot string
	// describe reads an instance's executable path and, for launchd_sim
	// only (wantArgs), its NUL-joined arguments.
	describe func(pid int, wantArgs bool) (processDescription, error)
	jobs     map[string]*laneJob
	labels   map[processInstance]string
	// conflicts are instances two jobs' seeds claimed; they are never any
	// job's and are judged as unattributed.
	conflicts map[processInstance]bool
	// lineage reads an instance's kernel unique ID and its parent's at fork
	// (darwin p_puniqueid); nil follows the PPID alone. unique caches it per
	// instance; uniqueLabel maps every unique ID ever labelled, while any job
	// runs, to its label, so a process whose parent exited and was never
	// reparented in a sample keeps its job.
	lineage     func(pid int, start string) (uint64, uint64, error)
	unique      map[processInstance][2]uint64
	uniqueLabel map[uint64]string
	// busy is the start of the first job of the current busy period, the
	// span in which some job has run without a break; zero while none runs.
	busy time.Time
}

type processInstance struct {
	pid   int
	start string
}

type processDescription struct {
	executable string
	args       string
}

type laneJob struct {
	started time.Time
	// roots are command root PIDs the broker started and has not reaped.
	roots map[int]bool
	udids map[string]bool
	// adopt is when the job began adopting devices no job created; zero
	// when it does not.
	adopt time.Time
	// quiesced is when the job's latest lane quiesce began (QuiesceJob);
	// zero before its first. Crash agents started since are not its.
	quiesced time.Time
}

// laneLabelConflict marks an instance two jobs claim.
const laneLabelConflict = "\x00conflict"

func newLaneTracker(broker, uid int, workspaceRoot string, describe func(int, bool) (processDescription, error)) *laneTracker {
	// The kernel reports executables by real path (/var is /private/var).
	if real, err := filepath.EvalSymlinks(workspaceRoot); err == nil && workspaceRoot != "" {
		workspaceRoot = real
	}
	return &laneTracker{broker: broker, uid: uid, workspaceRoot: workspaceRoot, describe: describe, jobs: map[string]*laneJob{}, labels: map[processInstance]string{}, conflicts: map[processInstance]bool{}, unique: map[processInstance][2]uint64{}, uniqueLabel: map[uint64]string{}}
}

func (t *laneTracker) begin(jobID string, started time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.jobs) == 0 || started.Before(t.busy) {
		t.busy = started
	}
	t.jobs[jobID] = &laneJob{started: started, roots: map[int]bool{}, udids: map[string]bool{}}
}

// end forgets jobID's seeds. Labels of its live instances stay, so a process
// that outlives the job's cleanup is still its survivor, never unattributed.
func (t *laneTracker) end(jobID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.jobs, jobID)
	if len(t.jobs) == 0 {
		clear(t.uniqueLabel)
		t.busy = time.Time{}
	}
}

// busySince returns the start of the current busy period; ok is false
// while no job runs.
func (t *laneTracker) busySince() (since time.Time, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.busy, len(t.jobs) != 0
}

func (t *laneTracker) addRoot(jobID string, pid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if j := t.jobs[jobID]; j != nil {
		j.roots[pid] = true
	}
}

// removeRoot forgets a reaped command root: its PID may be reused.
func (t *laneTracker) removeRoot(jobID string, pid int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if j := t.jobs[jobID]; j != nil {
		delete(j.roots, pid)
	}
}

func (t *laneTracker) addDevice(jobID, udid string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if j := t.jobs[jobID]; j != nil {
		j.udids[strings.ToUpper(udid)] = true
	}
}

// adoptDevices makes jobID the adopter of devices no running job created,
// from from on.
func (t *laneTracker) adoptDevices(jobID string, from time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if j := t.jobs[jobID]; j != nil {
		j.adopt = from
	}
}

// adopter is the one job adopting devices and since when; "" when none or
// several do. Callers hold t.mu.
func (t *laneTracker) adopter() (string, time.Time) {
	id, from := "", time.Time{}
	for jobID, j := range t.jobs {
		if j.adopt.IsZero() {
			continue
		}
		if id != "" {
			return "", time.Time{}
		}
		id, from = jobID, j.adopt
	}
	return id, from
}

func (t *laneTracker) has(jobID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.jobs[jobID] != nil
}

func (t *laneTracker) active() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.jobs) != 0
}

// crashWindow is the span of crash agent starts a running job's lane
// quiesce still covers: from the job's start until its latest lane quiesce
// began; until is zero (open) before its first.
type crashWindow struct{ from, until time.Time }

func (w crashWindow) covers(started time.Time) bool {
	return !started.Before(w.from) && (w.until.IsZero() || started.Before(w.until))
}

// quiesce records that jobID's lane quiesce begins at begun and returns the
// crash agents' window it covers: from the job's start until begun. ok is
// false when jobID does not run.
func (t *laneTracker) quiesce(jobID string, begun time.Time) (crashWindow, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	j := t.jobs[jobID]
	if j == nil {
		return crashWindow{}, false
	}
	j.quiesced = begun
	return crashWindow{j.started, begun}, true
}

// crashWindows returns every running job's crashWindow.
func (t *laneTracker) crashWindows() []crashWindow {
	t.mu.Lock()
	defer t.mu.Unlock()
	windows := make([]crashWindow, 0, len(t.jobs))
	for _, j := range t.jobs {
		windows = append(windows, crashWindow{j.started, j.quiesced})
	}
	return windows
}

var deviceDirectory = regexp.MustCompile(`/CoreSimulator/Devices/([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})/`)

// testDeviceDirectory is a device directory in XCTest's device set
// (testingDeviceSet), where xcodebuild parallel testing makes its clones.
// Only a job's own clones (AttachDevice) seed it: no job adopts devices there.
var testDeviceDirectory = regexp.MustCompile(`/XCTestDevices/([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})/`)

// startBefore reports whether start token a (kernel "sec:usec") is earlier
// than b. Unparseable tokens are never earlier.
func startBefore(a, b string) bool {
	as, au, aok := parseStart(a)
	bs, bu, bok := parseStart(b)
	if !aok || !bok {
		return false
	}
	return as < bs || as == bs && au < bu
}

func parseStart(s string) (int64, int64, bool) {
	sec, usec, ok := strings.Cut(s, ":")
	if !ok {
		return 0, 0, false
	}
	a, err1 := strconv.ParseInt(sec, 10, 64)
	b, err2 := strconv.ParseInt(usec, 10, 64)
	return a, b, err1 == nil && err2 == nil
}

func startTime(s string) (time.Time, bool) {
	sec, usec, ok := parseStart(s)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(sec, usec*1000), true
}

// update labels the instances of samples (one full process table) and
// forgets instances no longer listed. It holds the tracker, which every
// lane's census, quiesce and memory charge share, so each instance is
// resolved, and its executable read, at most once per pass: an unlabelled
// tree (a booting parallel-testing clone before its UDID is the job's) was
// otherwise described again for every descendant, its launchd_sim's
// arguments once per process of the simulator.
func (t *laneTracker) update(samples []processSample) {
	t.mu.Lock()
	defer t.mu.Unlock()
	byPID := make(map[int]processSample, len(samples))
	for _, p := range samples {
		byPID[p.pid] = p
	}
	live := make(map[processInstance]bool, len(samples))
	for _, p := range samples {
		live[processInstance{p.pid, p.start}] = true
	}
	for i := range t.labels {
		if !live[i] {
			delete(t.labels, i)
		}
	}
	for i := range t.conflicts {
		if !live[i] {
			delete(t.conflicts, i)
		}
	}
	for i := range t.unique {
		if !live[i] {
			delete(t.unique, i)
		}
	}
	// A labelled instance's unique ID is recorded before it can exit
	// unsampled again; a new instance's lineage is read once.
	earliest, any := time.Time{}, false
	for _, j := range t.jobs {
		if !any || j.started.Before(earliest) {
			earliest, any = j.started, true
		}
	}
	if t.lineage != nil && any {
		for _, p := range samples {
			key := processInstance{p.pid, p.start}
			if p.uid != t.uid || p.zombie || p.pid <= 1 {
				continue
			}
			if _, ok := t.unique[key]; ok {
				continue
			}
			if started, ok := startTime(p.start); !ok || started.Before(earliest.Add(-time.Second)) {
				if _, labelled := t.labels[key]; !labelled {
					continue
				}
			}
			if u, parent, err := t.lineage(p.pid, p.start); err == nil {
				t.unique[key] = [2]uint64{u, parent}
			}
		}
	}
	resolved := map[processInstance]bool{}
	var resolve func(p processSample) string
	resolve = func(p processSample) string {
		key := processInstance{p.pid, p.start}
		if label, ok := t.labels[key]; ok {
			if ids, known := t.unique[key]; known {
				t.uniqueLabel[ids[0]] = label
			}
			return label
		}
		if t.conflicts[key] || p.uid != t.uid || p.start == "" || p.pid <= 1 || resolved[key] {
			return ""
		}
		resolved[key] = true
		seed := t.seed(p)
		var inherited string
		if parent, ok := byPID[p.parent]; ok && p.parent > 1 && !startBefore(p.start, parent.start) {
			inherited = resolve(parent)
		}
		label := seed
		switch {
		case seed == laneLabelConflict || seed != "" && inherited != "" && seed != inherited:
			t.conflicts[key] = true
			return ""
		case seed == "":
			label = inherited
		}
		ids, known := t.unique[key]
		if label == "" && known {
			// The parent at fork, by kernel unique ID, even when it has
			// exited and this process was reparented.
			label = t.uniqueLabel[ids[1]]
		}
		if label != "" {
			t.labels[key] = label
			if known {
				t.uniqueLabel[ids[0]] = label
			}
		}
		return label
	}
	for _, p := range samples {
		if p.uid == t.uid && !p.zombie {
			resolve(p)
		}
	}
}

// seed is the job whose seed claims p, laneLabelConflict when two do, or "".
// Callers hold t.mu.
func (t *laneTracker) seed(p processSample) string {
	found := ""
	claim := func(job string) {
		if found == "" || found == job {
			found = job
		} else {
			found = laneLabelConflict
		}
	}
	started, startOK := startTime(p.start)
	for id, j := range t.jobs {
		if j.roots[p.pid] && p.parent == t.broker {
			claim(id)
		}
	}
	// Descriptions are read only for instances started while some job ran:
	// the audited session and older services are never seeds.
	recent := false
	for _, j := range t.jobs {
		if startOK && !started.Before(j.started.Add(-time.Second)) {
			recent = true
		}
	}
	if !recent || t.describe == nil {
		return found
	}
	// Never cached: an exec keeps the instance (PID and start) but changes
	// its executable, so an unlabelled instance is described every update.
	d, err := t.describe(p.pid, false)
	if err != nil {
		return found
	}
	if filepath.Base(d.executable) == "launchd_sim" {
		if full, err := t.describe(p.pid, true); err == nil {
			d = full
		}
	}
	for id, j := range t.jobs {
		if startOK && started.Before(j.started.Add(-time.Second)) {
			continue
		}
		if t.workspaceRoot != "" && strings.HasPrefix(d.executable, filepath.Join(t.workspaceRoot, id)+"/") {
			claim(id)
		}
		for _, text := range []string{d.executable, d.args} {
			for _, pattern := range []*regexp.Regexp{deviceDirectory, testDeviceDirectory} {
				for _, m := range pattern.FindAllStringSubmatch(text, -1) {
					if j.udids[strings.ToUpper(m[1])] {
						claim(id)
					}
				}
			}
		}
	}
	// A device directory of no running job's device belongs to the adopter,
	// for an instance started since it adopts: the simulators a concurrent
	// script creates are booted by CoreSimulator, not by the script.
	if adopter, from := t.adopter(); adopter != "" && startOK && !started.Before(from.Add(-time.Second)) {
		for _, text := range []string{d.executable, d.args} {
			for _, m := range deviceDirectory.FindAllStringSubmatch(text, -1) {
				if !t.created(strings.ToUpper(m[1])) {
					claim(adopter)
				}
			}
		}
	}
	return found
}

// created reports whether a running job created the device udid (upper
// case). Callers hold t.mu.
func (t *laneTracker) created(udid string) bool {
	for _, j := range t.jobs {
		if j.udids[udid] {
			return true
		}
	}
	return false
}

// laneClass splits samples: every live job-UID instance labelled jobID,
// every instance labelled with any job, and the broker's own helpers.
func (t *laneTracker) classify(samples []processSample, jobID string) (mine []processSample, labelled, helpers map[processInstance]bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	labelled, helpers = map[processInstance]bool{}, map[processInstance]bool{}
	for _, p := range samples {
		if p.uid != t.uid || p.zombie {
			continue
		}
		key := processInstance{p.pid, p.start}
		if label, ok := t.labels[key]; ok {
			labelled[key] = true
			if label == jobID {
				mine = append(mine, p)
			}
			continue
		}
		if p.parent == t.broker && !t.conflicts[key] {
			helpers[key] = true
		}
	}
	return mine, labelled, helpers
}

// footprint is jobID's charged footprint in samples (KiB) and the job UID's
// whole footprint.
func (t *laneTracker) footprint(samples []processSample, jobID string) (int64, int64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	var mine, total int64
	for _, p := range samples {
		if p.uid != t.uid || p.zombie {
			continue
		}
		if p.footprintKiB < 0 || p.footprintKiB > (1<<62)-total {
			return 0, 0, errors.New("invalid worker memory sample")
		}
		total += p.footprintKiB
		if t.labels[processInstance{p.pid, p.start}] == jobID {
			mine += p.footprintKiB
		}
	}
	return mine, total, nil
}

// laneRunner is the runner side of concurrent jobs. A runner without it
// supports only one job at a time.
type laneRunner interface {
	Runner
	// BeginJob starts attributing processes to jobID; EndJob stops seeding.
	BeginJob(jobID string, started time.Time)
	EndJob(jobID string)
	// AttachDevice records a simulator UDID jobID created.
	AttachDevice(jobID, udid string)
	// AdoptDevices gives jobID, from from on, the processes of simulators no
	// running job created (AttachDevice): those a concurrent script job's
	// script creates. While several jobs adopt, none does.
	AdoptDevices(jobID string, from time.Time)
	// QuiesceJob terminates jobID's labelled processes and the crash agents
	// (crash_agents.go) started since jobID began and before this quiesce:
	// never a baseline, tolerated, unattributed or another job's process. A
	// survivor is contamination.
	QuiesceJob(ctx context.Context, jobID string) error
	// Residue describes each job-UID process no job's lineage claims and the
	// census neither audits nor tolerates (unattributed), without signalling
	// any: one entry each, none when there is no residue. A crash agent a
	// running job's lane quiesce will still terminate is not residue.
	Residue(ctx context.Context) ([]string, error)
	// LaneAdmission is Admission while other jobs run: their labelled
	// processes and the crash agents their lane quiesces will still
	// terminate are not residual, and an unattributed process refuses with
	// ErrDrain instead of contamination.
	LaneAdmission(ctx context.Context) error
	// SetCensusRefresh sets what every census of Residue and LaneAdmission
	// runs after it samples the processes and before it judges them: the
	// engine's refresh of device ownership (Engine.refreshDevices), so
	// a device created up to that sample is its job's when judged.
	SetCensusRefresh(refresh func(context.Context))
}

func (r *nativeRunner) SetCensusRefresh(refresh func(context.Context)) {
	r.censusRefresh.Store(&refresh)
}

func (r *nativeRunner) laneTracker() *laneTracker {
	r.lanesOnce.Do(func() {
		if r.lanes == nil {
			r.lanes = newLaneTracker(syscall.Getpid(), r.uid, r.workspaceRoot, r.describe)
			r.lanes.lineage = r.lineage
		}
	})
	return r.lanes
}

func (r *nativeRunner) BeginJob(jobID string, started time.Time) {
	r.laneTracker().begin(jobID, started)
	r.startLaneSampler()
}

func (r *nativeRunner) EndJob(jobID string) { r.laneTracker().end(jobID) }

func (r *nativeRunner) AttachDevice(jobID, udid string) { r.laneTracker().addDevice(jobID, udid) }

func (r *nativeRunner) AdoptDevices(jobID string, from time.Time) {
	r.laneTracker().adoptDevices(jobID, from)
}

// startLaneSampler keeps labels current while any job runs, so a child is
// first seen while its parent is still listed (laneSampleInterval bounds
// the reparenting window).
func (r *nativeRunner) startLaneSampler() {
	r.samplerMu.Lock()
	defer r.samplerMu.Unlock()
	if r.samplerRunning {
		return
	}
	r.samplerRunning = true
	tracker := r.laneTracker()
	go func() {
		ticker := time.NewTicker(laneSampleInterval)
		defer ticker.Stop()
		for range ticker.C {
			r.samplerMu.Lock()
			if !tracker.active() {
				r.samplerRunning = false
				r.samplerMu.Unlock()
				return
			}
			r.samplerMu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), r.sampleTimeout)
			samples, err := r.identities(ctx)
			cancel()
			if err == nil {
				tracker.update(samples)
			}
		}
	}()
}

const laneSampleInterval = 100 * time.Millisecond

func (r *nativeRunner) identities(ctx context.Context) ([]processSample, error) {
	if r.scope != nil && r.scope.sample != nil {
		return r.scope.sample(ctx)
	}
	return r.inspect(ctx)
}

// QuiesceJob is the lane quiesce: the quiesce algorithm (processScope.quiesce:
// SIGTERM in the first grace, SIGKILL after, an instance still listed a grace
// after its SIGKILL completed is a survivor, settle after ten graces plus the
// time spent signalling; see escalation) restricted
// to jobID's labelled instances and the crash agents (crash_agents.go) that
// started after jobID began and before this quiesce did (its crashWindow,
// which this quiesce closes): a bounded set, so a sibling that keeps
// crashing cannot make this job's quiesce keep finding new ones. Tolerated
// launches are never signalled here: they serve every job.
func (r *nativeRunner) QuiesceJob(ctx context.Context, jobID string) error {
	if r.scope == nil || r.scope.signal == nil {
		return errors.New("protected job process scope is required")
	}
	// If this job was paused, resume its stopped processes before SIGTERM.
	_ = r.SetJobPaused(ctx, jobID, false)
	tracker := r.laneTracker()
	s := r.scope
	begun := time.Now()
	window, running := tracker.quiesce(jobID, begun)
	e := newEscalation(begun, s.grace)
	// identified holds the crash agents kernel facts have named so far.
	identified := map[processInstance]bool{}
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
		tracker.update(samples)
		mine, labelled, _ := tracker.classify(samples, jobID)
		exiting := false
		if running {
			agents, leaving, err := r.crashResidue(ctx, samples, labelled, []crashWindow{window})
			if err != nil {
				return errors.Join(ErrCleanup, err)
			}
			for _, p := range slices.Concat(agents, leaving) {
				identified[processInstance{p.pid, p.start}] = true
			}
			mine = append(mine, agents...)
			// An exiting process without kernel facts may be a crash agent.
			// One this quiesce identified before is (#444); any other is
			// waited for only until the settle bound, as it may not be the
			// job's (#439).
			exiting = len(leaving) != 0 || slices.ContainsFunc(r.unreadableExiting(samples, labelled, []crashWindow{window}), func(p processSample) bool {
				return identified[processInstance{p.pid, p.start}] || !e.settled(sampled)
			})
		}
		if len(mine) == 0 {
			// A crash agent on its way out is not signalled, but the
			// snapshot that lists it is not an empty one.
			if empty && !exiting {
				return nil
			}
			empty = !exiting
		} else {
			empty = false
			survivor := false
			for _, p := range mine {
				survivor = survivor || e.survivor(p, sampled)
			}
			if survivor {
				return s.contaminated("job processes remain after lane termination", processCensus{residual: mine})
			}
			if e.settled(sampled) {
				return s.contaminated("job processes keep appearing after lane termination", processCensus{residual: mine})
			}
			for _, p := range mine {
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

// unattributedCensus is the census of samples without any job's labelled
// instances and the broker's helpers, with the labelled set.
func (r *nativeRunner) unattributedCensus(ctx context.Context, samples []processSample) (processCensus, map[processInstance]bool, error) {
	tracker := r.laneTracker()
	tracker.update(samples)
	_, labelled, helpers := tracker.classify(samples, "")
	rest := make([]processSample, 0, len(samples))
	for _, p := range samples {
		key := processInstance{p.pid, p.start}
		if !labelled[key] && !helpers[key] {
			rest = append(rest, p)
		}
	}
	c, err := r.scope.census(ctx, rest)
	return c, labelled, err
}

// crashResidue returns the crash agents (crash_agents.go) that windows cover
// among the processes the census leaves residual. The census runs first, on
// every process no job labels, exactly as without crash agents: a verified
// launchd relaunch of an audited process, a tolerated Apple-defined or
// developer-tool launch, or a process that vanished before verification is
// never a crash agent, whatever its executable. The census runs only when a
// sample holds a candidate. exiting are the candidates that vanished before
// their verification (processCensus.vanished): they may still be listed.
func (r *nativeRunner) crashResidue(ctx context.Context, samples []processSample, labelled map[processInstance]bool, windows []crashWindow) (agents, exiting []processSample, err error) {
	candidates := r.crashAgents(samples, labelled, windows)
	if len(candidates) == 0 {
		return nil, nil, nil
	}
	c, labelled, err := r.unattributedCensus(ctx, samples)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range c.vanished {
		if slices.Contains(candidates, p) {
			exiting = append(exiting, p)
		}
	}
	return r.crashAgents(c.residual, labelled, windows), exiting, nil
}

// laneCensus is the census of samples without any job's labelled instances
// and the broker's helpers, less the crash agents a running job's lane
// quiesce will still terminate (its crashWindow) and the shared agents of
// the current busy period, which the next idle full quiesce terminates
// (crash_agents.go): the processes no running job accounts for. Both are
// taken out of the census's residual processes only, after it judged them
// (see crashResidue). A crash agent that started after a job's last lane
// quiesce began is not that job's: when no other job covers it, it is
// residue. An audited process gone without a verified relaunch (unresolved)
// makes only the residual processes left beside it unverifiable: an agent
// the census could not verify as that relaunch is still stopped by a
// quiesce, and launchd starts it again if it serves the audited one (#155:
// at 13:17:13Z j_7841d25a's lane admission drained, most likely beside the
// WebKit GPU process that deferred j_645b8263 a minute later). Before it
// judges samples it runs the census refresh (SetCensusRefresh): a device
// created before the sample is then its job's, and so are its processes.
func (r *nativeRunner) laneCensus(ctx context.Context, samples []processSample) (processCensus, error) {
	if refresh := r.censusRefresh.Load(); refresh != nil {
		(*refresh)(ctx)
	}
	c, labelled, err := r.unattributedCensus(ctx, samples)
	if err != nil {
		return c, err
	}
	agents := append(r.crashAgents(c.residual, labelled, r.laneTracker().crashWindows()), r.sharedAgents(c.residual, labelled)...)
	if len(agents) == 0 {
		return c, nil
	}
	c.residual = slices.DeleteFunc(c.residual, func(p processSample) bool { return slices.Contains(agents, p) })
	// The census judged whether every residual process is a child of a
	// tolerated launch with the crash agents among them.
	c.toleratedChildren = r.scope.childrenOf(c.residual, c.tolerated)
	return c, nil
}

func (r *nativeRunner) Residue(ctx context.Context) ([]string, error) {
	if r.scope == nil {
		return nil, errors.New("protected job process scope is required")
	}
	if err := r.loadBaseline(); err != nil {
		return nil, err
	}
	// gone and candidates are the last census's audited processes that
	// exited without a verified relaunch and its unattributed ones, for the
	// log entry.
	var gone []ProcessIdentity
	var candidates []processSample
	count := func() (map[processInstance]processSample, bool, error) {
		samples, err := r.scope.sample(ctx)
		if err != nil {
			return nil, false, err
		}
		c, err := r.laneCensus(ctx, samples)
		if err != nil {
			return nil, false, err
		}
		found := make(map[processInstance]processSample, len(c.residual))
		for _, p := range c.residual {
			found[processInstance{p.pid, p.start}] = p
		}
		gone, candidates = c.gone, c.residual
		return found, c.unresolved, nil
	}
	residue, unresolved, err := settledResidue(ctx, count)
	if err != nil {
		return nil, err
	}
	entries := make([]string, 0, len(residue)+1)
	for _, p := range residue {
		entries = append(entries, r.residueEntry(p))
	}
	if unresolved {
		entries = append(entries, "unresolved census: audited process(es) gone without a verified relaunch beside unattributed ones: "+goneList(gone)+"; unattributed: "+r.scope.candidateList(candidates))
	}
	return entries, nil
}

// goneList names audited processes by PID, start, launchd label and
// executable, at most contaminationEntries of them, each bounded.
func goneList(gone []ProcessIdentity) string {
	parts := make([]string, 0, min(len(gone), contaminationEntries)+1)
	for _, p := range gone[:min(len(gone), contaminationEntries)] {
		parts = append(parts, fmt.Sprintf("pid=%d start=%s label=%q exe=%q", p.PID, p.Start, clip(p.Service.Label, contaminationPathBytes), clip(p.Service.Executable, contaminationPathBytes)))
	}
	if more := len(gone) - contaminationEntries; more > 0 {
		parts = append(parts, fmt.Sprintf("+%d more", more))
	}
	return strings.Join(parts, "; ")
}

// residueEntry names an unattributed process for the root-only worker log:
// its PID, kernel parent, start, executable and arguments, each bounded.
func (r *nativeRunner) residueEntry(p processSample) string {
	entry := fmt.Sprintf("pid=%d ppid=%d start=%s", p.pid, p.parent, p.start)
	if r.describe == nil {
		return entry + " command=unavailable"
	}
	d, err := r.describe(p.pid, true)
	if err != nil {
		return entry + " command=unavailable"
	}
	return entry + fmt.Sprintf(" exe=%q args=%q", clip(d.executable, contaminationPathBytes), clip(strings.ReplaceAll(d.args, "\x00", " "), residueArgsBytes))
}

const residueArgsBytes = 400

// settledResidue returns the residual instances listed by count both now
// and residueSettle later, sorted by PID. unresolved reports a second census
// that was unresolved and listed residual processes, none persisting: it
// counts as one. An audited process that exited with no unattributed process
// beside it is not residue: launchd-managed Apple agents exit on their own,
// and the idle admission accepts that state too.
func settledResidue(ctx context.Context, count func() (map[processInstance]processSample, bool, error)) ([]processSample, bool, error) {
	first, _, err := count()
	if err != nil || len(first) == 0 {
		return nil, false, err
	}
	// Short-lived build helpers (SwiftPM's double-forked git, live
	// 2026-11-10) can be listed in one snapshot: only an instance still
	// running residueSettle later is residue.
	timer := time.NewTimer(residueSettle)
	select {
	case <-ctx.Done():
		timer.Stop()
		return nil, false, ctx.Err()
	case <-timer.C:
	}
	second, unresolved, err := count()
	if err != nil {
		return nil, false, err
	}
	var persisting []processSample
	for key, p := range second {
		if _, ok := first[key]; ok {
			persisting = append(persisting, p)
		}
	}
	slices.SortFunc(persisting, func(a, b processSample) int { return a.pid - b.pid })
	// An audited process gone without a verified relaunch beside processes
	// nothing attributes: one of them may be that relaunch, unverifiable
	// while jobs run (the idle admission refuses it as well).
	return persisting, len(persisting) == 0 && len(second) != 0 && unresolved, nil
}

// residueSettle is how long an unattributed process must persist to count
// as residue while jobs run.
var residueSettle = time.Second

// laneRelaunchWait is how long a lane admission waits for unattributed
// processes beside an audited process that exited. launchd's relaunch of it
// stays; a short-lived process a neighbouring lane started a moment ago, which
// nothing attributes to its job yet, exits. On 2026-12-24 a 1.5 s old
// /sbin/mount beside an exited IMTransferAgent refused a job (#324). The idle
// admission has no neighbours and does not wait.
const laneRelaunchWait = 3 * time.Second

func (r *nativeRunner) LaneAdmission(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, hotPersistenceAttempts*persistenceAdmissionTimeout)
	defer cancel()
	if r.scope == nil || r.persistence == nil {
		return errors.New("native persistence inspection unavailable")
	}
	if r.console == nil {
		return errors.New("console admission inspection unavailable")
	}
	if err := r.console(); err != nil {
		return fmt.Errorf("job admission refused: %w", err)
	}
	if err := r.loadBaseline(); err != nil {
		return err
	}
	if err := r.inspectPersistence(ctx); err != nil {
		return err
	}
	cancel()
	return r.laneQuiet(parent)
}

// laneQuiet is LaneAdmission's process census beside the running jobs.
func (r *nativeRunner) laneQuiet(parent context.Context) error {
	ctx, cancel := context.WithTimeout(parent, r.scope.childWait+persistenceAdmissionTimeout)
	defer cancel()
	err := r.scope.observeQuietWith(ctx, r.laneCensus, laneRelaunchWait)
	if errors.Is(err, errRelaunchUnverified) && !hasContamination(err) {
		// While other jobs run, the relaunch cannot be verified: the full
		// quiesce at idle decides (see Engine.Recover). The error keeps
		// errRelaunchUnverified and its names: the engine refuses only the
		// job being admitted, which the controller returns to the queue
		// (#206).
		return fmt.Errorf("%w: %w", ErrDrain, err)
	}
	if hasContamination(err) {
		// While other jobs run, an unattributed process cannot be judged:
		// the full quiesce at idle decides (see Engine.Recover).
		return fmt.Errorf("%w: %s", ErrDrain, PublicReason(err))
	}
	return err
}
