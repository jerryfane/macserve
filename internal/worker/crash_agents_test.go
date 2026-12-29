package worker

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/launchctlprint"
	"github.com/jerryfane/macserve/internal/model"
)

// The Apple processes a crash starts in the job's session (Studio, v0.1.55,
// 2026-11-14 worker log): the crash dialog and two XPC services.
const (
	problemReporter    = "/System/Library/CoreServices/Problem Reporter.app/Contents/MacOS/Problem Reporter"
	setStoreUpdate     = "/System/Library/PrivateFrameworks/CascadeSets.framework/Versions/A/XPCServices/SetStoreUpdateService.xpc/Contents/MacOS/SetStoreUpdateService"
	speechSynthesisXPC = "/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/SpeechSynthesis.framework/Versions/A/XPCServices/SpeechSynthesisServerXPC.xpc/Contents/MacOS/SpeechSynthesisServerXPC"
)

// crashHost is a native runner over an in-memory job-account process table
// whose kernel facts come from fakeAgents; a signal ends the process.
// forkedBy is read by launchdLineage when an idle test installs it.
type crashHost struct {
	runner    *nativeRunner
	agents    *fakeAgents
	mu        sync.Mutex
	live      map[int]processSample
	signalled []int
	forkedBy  map[int]int
}

const crashUID = 600

func newCrashHost() *crashHost {
	h := &crashHost{agents: newFakeAgents(), live: map[int]processSample{}}
	for _, exe := range []string{problemReporter, setStoreUpdate, speechSynthesisXPC} {
		h.agents.sip[exe] = true
	}
	baseline := laneSample(50, 1, crashUID, time.Now().Unix()-1000)
	h.live[50] = baseline
	r := newProcessRunner()
	r.uid = crashUID
	r.scope = &processScope{uid: crashUID, baseline: GUIBaseline{Processes: []ProcessIdentity{{PID: 50, Start: baseline.start}}, Launchd: &LaunchdEnvironment{GUI: map[string]string{}, User: map[string]string{}}}, agents: h.agents, interval: time.Millisecond, grace: 20 * time.Millisecond,
		sample: func(context.Context) ([]processSample, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			out := make([]processSample, 0, len(h.live))
			for _, p := range h.live {
				out = append(out, p)
			}
			return out, nil
		},
		signal: func(_ context.Context, p processSample, _ syscall.Signal) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.signalled = append(h.signalled, p.pid)
			delete(h.live, p.pid)
			return nil
		}}
	r.lanes = trackerFor(syscall.Getpid(), crashUID, map[int]processDescription{})
	h.runner = r
	return h
}

// add starts a job-UID process with parent ppid at start whose kernel
// facts name exe; platform and its SIP flag are the agents' as set.
func (h *crashHost) add(pid, ppid int, start time.Time, exe string, platform bool) {
	p := processSample{pid: pid, parent: ppid, uid: crashUID, start: fmt.Sprintf("%d:%d", start.Unix(), start.Nanosecond()/1000), footprintKiB: 1024}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.live[pid] = p
	h.agents.procs[pid] = agentProcess{start: p.start, uid: crashUID, ppid: ppid, executable: exe, platform: platform}
}

func (h *crashHost) running(pid int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.live[pid]
	return ok
}

func (h *crashHost) samples() []processSample {
	return must(h.runner.scope.sample(context.Background()))
}

// residual is the lane census's unattributed PIDs, sorted.
func (h *crashHost) residual(t *testing.T) []int {
	t.Helper()
	c, err := h.runner.laneCensus(context.Background(), h.samples())
	if err != nil {
		t.Fatal(err)
	}
	var pids []int
	for _, p := range c.residual {
		pids = append(pids, p.pid)
	}
	slices.Sort(pids)
	return pids
}

// The crash dialog and its two XPC services, started by launchd while jobs
// run, are the running jobs' to stop: the lane census does not count them.
// Anything that fails one kernel fact stays unattributed: an unknown Apple
// agent, a crash agent older than every running job, a copy of the dialog
// outside SIP, one the job forked itself, and one that is not a platform
// binary (#146).
func TestLaneCensusLeavesCrashAgentsToRunningJobs(t *testing.T) {
	h := newCrashHost()
	now := time.Now()
	h.runner.lanes.begin("a", now.Add(-time.Minute))
	h.runner.lanes.begin("b", now.Add(-30*time.Second))
	h.add(100, 1, now, problemReporter, true)
	h.add(101, 1, now, setStoreUpdate, true)
	h.add(102, 1, now, speechSynthesisXPC, true)
	// Not crash agents.
	h.add(200, 1, now, "/System/Library/PrivateFrameworks/IMTransferServices.framework/IMTransferAgent.app/Contents/MacOS/IMTransferAgent", true)
	h.add(201, 1, now.Add(-2*time.Minute), problemReporter, true)
	h.add(202, 1, now, "/Users/job/Problem Reporter.app/Contents/MacOS/Problem Reporter", true)
	h.add(203, 1, now, problemReporter, true)
	h.agents.procs[203] = agentProcess{start: h.live[203].start, uid: crashUID, ppid: 1, executable: problemReporter + " ", platform: true}
	h.add(204, 300, now, problemReporter, true)
	h.add(205, 1, now, setStoreUpdate, false)
	if got, want := h.residual(t), []int{200, 201, 202, 203, 204, 205}; !slices.Equal(got, want) {
		t.Fatalf("unattributed %v, want %v", got, want)
	}
	// With no job running nothing is any job's: all of them are residual.
	h.runner.lanes.end("a")
	h.runner.lanes.end("b")
	if got := h.residual(t); !slices.Contains(got, 100) || !slices.Contains(got, 101) || !slices.Contains(got, 102) {
		t.Fatalf("crash agents left out with no job running: %v", got)
	}
}

// A crash agent that is already exiting is not signalled, but the lane
// quiesce does not end while it is still listed (#431 review).
func TestLaneQuiesceWaitsForAnExitingCrashAgent(t *testing.T) {
	h := newCrashHost()
	now := time.Now()
	h.runner.lanes.begin("a", now.Add(-time.Minute))
	h.add(100, 1, now.Add(-time.Second), problemReporter, true)
	h.mu.Lock()
	p := h.live[100]
	p.exiting = true
	h.live[100] = p
	h.mu.Unlock()
	h.runner.lanes.update(h.samples())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := h.runner.QuiesceJob(ctx, "a"); !errors.Is(err, ErrCleanup) {
		t.Fatalf("QuiesceJob with a listed exiting agent = %v, want ErrCleanup", err)
	}
	if len(h.signalled) != 0 {
		t.Fatalf("signalled %v", h.signalled)
	}
	h.mu.Lock()
	delete(h.live, 100)
	h.mu.Unlock()
	if err := h.runner.QuiesceJob(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
}

// An exiting process with a crash agent's executable that the census never
// verified may be a launch it protects: once its kernel facts are gone it is
// waited for only until the settle bound and does not fail the cleanup (#447).
func TestLaneQuiesceBoundsAnUnverifiedExitingCrashAgentWithoutFacts(t *testing.T) {
	h := newCrashHost()
	now := time.Now()
	h.runner.lanes.begin("a", now.Add(-time.Minute))
	h.add(100, 1, now.Add(-time.Second), problemReporter, true)
	h.mu.Lock()
	p := h.live[100]
	p.exiting = true
	h.live[100] = p
	h.mu.Unlock()
	h.runner.lanes.update(h.samples())
	sample, taken := h.runner.scope.sample, 0
	h.runner.scope.sample = func(ctx context.Context) ([]processSample, error) {
		if taken++; taken == 3 {
			h.mu.Lock()
			delete(h.agents.procs, 100)
			h.mu.Unlock()
		}
		return sample(ctx)
	}
	settle := quiesceSettleGraces * h.runner.scope.grace
	ctx, cancel := context.WithTimeout(context.Background(), 5*settle)
	defer cancel()
	began := time.Now()
	if err := h.runner.QuiesceJob(ctx, "a"); err != nil || time.Since(began) < settle {
		t.Fatalf("QuiesceJob with a listed unverified process = %v after %s, want nil after %s", err, time.Since(began), settle)
	}
	if len(h.signalled) != 0 {
		t.Fatalf("signalled %v", h.signalled)
	}
}

// A crash agent that loses its kernel facts right after the census refused it
// is still signalled, and waited for while it stays listed (#448).
func TestLaneQuiesceKeepsACrashAgentThatLosesItsFactsAfterTheCensus(t *testing.T) {
	h := newCrashHost()
	now := time.Now()
	h.runner.lanes.begin("a", now.Add(-time.Minute))
	h.add(100, 1, now.Add(-time.Second), problemReporter, true)
	h.runner.lanes.update(h.samples())
	sample, taken := h.runner.scope.sample, 0
	h.runner.scope.sample = func(ctx context.Context) ([]processSample, error) {
		out, err := sample(ctx)
		// The second sample is the first census's fresh snapshot.
		if taken++; taken == 2 {
			h.mu.Lock()
			delete(h.agents.procs, 100)
			p := h.live[100]
			p.exiting = true
			h.live[100] = p
			h.mu.Unlock()
		}
		return out, err
	}
	h.runner.scope.signal = func(_ context.Context, p processSample, _ syscall.Signal) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.signalled = append(h.signalled, p.pid)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*quiesceSettleGraces*h.runner.scope.grace)
	defer cancel()
	if err := h.runner.QuiesceJob(ctx, "a"); !errors.Is(err, ErrCleanup) {
		t.Fatalf("QuiesceJob with a listed crash agent = %v, want ErrCleanup", err)
	}
	if !slices.Equal(h.signalled, []int{100}) {
		t.Fatalf("signalled %v, want 100 once", h.signalled)
	}
}

// The same holds once the kernel no longer answers for an exiting agent this
// quiesce signalled (#433). An exiting process it cannot identify is waited
// for only until the settle bound and does not fail the cleanup (#439), and
// one from before the job is not waited for.
func TestLaneQuiesceWaitsForAnExitingCrashAgentWithoutFacts(t *testing.T) {
	for _, signalled := range []bool{false, true} {
		t.Run(fmt.Sprintf("signalled=%v", signalled), func(t *testing.T) {
			h := newCrashHost()
			now := time.Now()
			h.runner.lanes.begin("a", now.Add(-time.Minute))
			h.add(100, 1, now.Add(-time.Second), problemReporter, true)
			h.add(101, 1, now.Add(-2*time.Minute), problemReporter, true)
			// exit marks pid exiting and unreadable; h.mu is held.
			exit := func(pid int) {
				p := h.live[pid]
				p.exiting = true
				h.live[pid] = p
				delete(h.agents.procs, pid)
			}
			h.mu.Lock()
			exit(101)
			if !signalled {
				exit(100)
			}
			h.mu.Unlock()
			h.runner.scope.signal = func(_ context.Context, p processSample, _ syscall.Signal) error {
				h.mu.Lock()
				defer h.mu.Unlock()
				h.signalled = append(h.signalled, p.pid)
				exit(p.pid)
				return nil
			}
			h.runner.lanes.update(h.samples())
			settle := quiesceSettleGraces * h.runner.scope.grace
			ctx, cancel := context.WithTimeout(context.Background(), 5*settle)
			defer cancel()
			began := time.Now()
			err := h.runner.QuiesceJob(ctx, "a")
			var want []int
			if signalled {
				want = []int{100}
				if !errors.Is(err, ErrCleanup) {
					t.Fatalf("QuiesceJob with a listed exiting agent it signalled = %v, want ErrCleanup", err)
				}
			} else if waited := time.Since(began); err != nil || waited < settle {
				t.Fatalf("QuiesceJob with a listed unidentified process = %v after %s, want nil after %s", err, waited, settle)
			}
			if !slices.Equal(h.signalled, want) {
				t.Fatalf("signalled %v, want %v", h.signalled, want)
			}
			h.mu.Lock()
			delete(h.live, 100)
			h.mu.Unlock()
			began = time.Now()
			if err := h.runner.QuiesceJob(context.Background(), "a"); err != nil {
				t.Fatal(err)
			}
			if waited := time.Since(began); waited >= settle {
				t.Fatalf("waited %s for a process from before the job", waited)
			}
		})
	}
}

// A job's lane quiesce stops the crash agents that started while it ran,
// with the quiesce's signals, and none that started before it began: those
// are an older job's to stop. One that starts after the lane quiesce of
// every job that began before it is no running job's: residue (#146).
func TestLaneQuiesceStopsCrashAgentsStartedDuringTheJob(t *testing.T) {
	h := newCrashHost()
	now := time.Now()
	h.runner.lanes.begin("old", now.Add(-time.Minute))
	h.runner.lanes.begin("new", now.Add(-10*time.Second))
	h.add(100, 1, now.Add(-30*time.Second), problemReporter, true)
	h.add(101, 1, now.Add(-30*time.Second), setStoreUpdate, true)
	h.add(102, 1, now.Add(-time.Second), speechSynthesisXPC, true)
	h.add(200, 1, now.Add(-time.Second), "/System/Library/PrivateFrameworks/CoreParsec.framework/parsec-fbf", true)
	h.runner.lanes.update(h.samples())
	if err := h.runner.QuiesceJob(context.Background(), "new"); err != nil {
		t.Fatal(err)
	}
	if h.running(102) || !h.running(100) || !h.running(101) || !h.running(200) || !h.running(50) {
		t.Fatalf("QuiesceJob(new) signalled %v", h.signalled)
	}
	if err := h.runner.QuiesceJob(context.Background(), "old"); err != nil {
		t.Fatal(err)
	}
	if h.running(100) || h.running(101) || !h.running(200) || !h.running(50) {
		t.Fatalf("QuiesceJob(old) signalled %v", h.signalled)
	}
	h.add(103, 1, time.Now(), problemReporter, true)
	if got := h.residual(t); !slices.Equal(got, []int{103, 200}) {
		t.Fatalf("unattributed after both lane quiesces %v, want [103 200]", got)
	}
}

// crashLanes is laneFake whose lane quiesce and residue are a native
// runner's over crashHost's process table.
type crashLanes struct {
	*laneFake
	host *crashHost
}

func (f *crashLanes) BeginJob(job string, started time.Time) {
	f.laneFake.BeginJob(job, started)
	f.host.runner.lanes.begin(job, started)
}

func (f *crashLanes) EndJob(job string) {
	f.laneFake.EndJob(job)
	f.host.runner.lanes.end(job)
}

func (f *crashLanes) QuiesceJob(ctx context.Context, job string) error {
	f.laneFake.event("quiesce " + job)
	return f.host.runner.QuiesceJob(ctx, job)
}

// Quiesce is the full quiesce of a job that holds the whole account (it
// finalizes alone), over crashHost's process table.
func (f *crashLanes) Quiesce(ctx context.Context) error {
	f.laneFake.event("quiesce")
	return f.host.runner.scope.quiesce(ctx)
}

func (f *crashLanes) Residue(ctx context.Context) ([]string, error) {
	c, err := f.host.runner.laneCensus(ctx, f.host.samples())
	if err != nil {
		return nil, err
	}
	residue := []string{}
	for _, p := range c.residual {
		residue = append(residue, fmt.Sprintf("pid=%d", p.pid))
	}
	return residue, nil
}

// laneCrash runs job-a and job-b side by side; while both run, job-a's test
// crashes and launchd starts the processes add names. job-a then finalizes
// beside job-b. It returns job-a's outcome and job-b's gate and outcome.
func laneCrash(t *testing.T, add func(h *crashHost, at time.Time)) (*Engine, *crashHost, laneOutcome, chan struct{}, chan laneOutcome) {
	t.Helper()
	host := newCrashHost()
	runner := &crashLanes{laneFake: newLaneFake(), host: host}
	engine := laneEngine(t, runner, 2)
	source, data := sourceFixture(t)
	gateA, gateB := runner.gate("job-a"), runner.gate("job-b")
	a := runLane(engine, fixtureLaneJob(t, "job-a", model.Build), source, data)
	<-runner.started
	b := runLane(engine, fixtureLaneJob(t, "job-b", model.Build), source, data)
	<-runner.started
	add(host, time.Now())
	close(gateA)
	return engine, host, <-a, gateB, b
}

// Studio, v0.1.55, 2026-11-14: a crashing test made launchd start the crash
// dialog and two XPC services; every lane that finalized beside others then
// deferred its verdict and drained the engine, and six lanes sat idle for
// 30-40 minutes until the slowest job ended. Now the finalizing job stops
// them, keeps the verdict not_required, and new lanes start (#146).
func TestCrashAgentsBesideRunningJobsDoNotDeferOrDrain(t *testing.T) {
	engine, host, first, gateB, b := laneCrash(t, func(h *crashHost, at time.Time) {
		h.add(100, 1, at, problemReporter, true)
		h.add(101, 1, at, setStoreUpdate, true)
		h.add(102, 1, at, speechSynthesisXPC, true)
	})
	if first.err != nil || first.result.State != model.Succeeded || !first.result.CleanupOK || first.result.Concurrency.IdleVerdict != IdleNotRequired || first.result.Concurrency.UnattributedResidue != 0 {
		t.Fatalf("crash agents deferred the job: %+v %v", first.result, first.err)
	}
	for _, pid := range []int{100, 101, 102} {
		if host.running(pid) {
			t.Fatalf("crash agent %d survived the lane cleanup (signalled %v)", pid, host.signalled)
		}
	}
	if err := engine.LaneReady(context.Background()); err != nil {
		t.Fatalf("engine stopped admitting after the crash: %v", err)
	}
	close(gateB)
	if second := <-b; second.err != nil || !second.result.CleanupOK {
		t.Fatalf("sibling: %+v %v", second.result, second.err)
	}
}

// Any other unattributed process beside a running job still defers the
// finalizing job's verdict and drains the engine, and the lane cleanup does
// not signal it: only the idle check judges it (#146 changes nothing here).
func TestUnknownProcessBesideRunningJobsStillDefersAndDrains(t *testing.T) {
	const unknown = "/System/Library/PrivateFrameworks/IMTransferServices.framework/IMTransferAgent.app/Contents/MacOS/IMTransferAgent"
	engine, host, first, gateB, b := laneCrash(t, func(h *crashHost, at time.Time) {
		h.add(100, 1, at, problemReporter, true)
		h.add(200, 1, at, unknown, true)
		h.agents.sip[unknown] = true
	})
	if first.err != nil || first.result.State != model.Succeeded || !first.result.CleanupOK || first.result.Concurrency.IdleVerdict != IdleDeferred || first.result.Concurrency.UnattributedResidue != 1 {
		t.Fatalf("unknown process beside a sibling: %+v %v", first.result, first.err)
	}
	if !host.running(200) || host.running(100) {
		t.Fatalf("lane cleanup signalled %v", host.signalled)
	}
	if err := engine.LaneReady(context.Background()); !errors.Is(err, ErrDrain) {
		t.Fatalf("engine admits beside an unknown process: %v", err)
	}
	close(gateB)
	if second := <-b; second.err != nil || !second.result.CleanupOK {
		t.Fatalf("sibling: %+v %v", second.result, second.err)
	}
}

// protectedCrashRunner is a native runner over scope's census and the
// mutable process table rows (every row launchd's child), whose signals end
// the process. One job runs from 15 s after the epoch, before every
// fixture's start.
func protectedCrashRunner(scope *processScope, rows []processSample) (*nativeRunner, func(int) bool, *[]int) {
	var mu sync.Mutex
	live := map[int]processSample{}
	for _, p := range rows {
		p.parent = 1
		live[p.pid] = p
	}
	var signalled []int
	scope.sample = func(context.Context) ([]processSample, error) {
		mu.Lock()
		defer mu.Unlock()
		out := make([]processSample, 0, len(live))
		for _, p := range live {
			out = append(out, p)
		}
		return out, nil
	}
	scope.signal = func(_ context.Context, p processSample, _ syscall.Signal) error {
		mu.Lock()
		defer mu.Unlock()
		signalled = append(signalled, p.pid)
		delete(live, p.pid)
		return nil
	}
	r := newProcessRunner()
	r.uid = scope.uid
	r.scope = scope
	r.lanes = trackerFor(syscall.Getpid(), scope.uid, map[int]processDescription{})
	r.lanes.begin("a", time.Unix(15, 0))
	running := func(pid int) bool {
		mu.Lock()
		defer mu.Unlock()
		_, ok := live[pid]
		return ok
	}
	return r, running, &signalled
}

// A crash agent's executable does not override the census: an instance of an
// allowlisted XPC service that is a verified launchd relaunch of an audited
// process, or a tolerated developer-tool launch, serves every job. A lane
// quiesce never signals it and the lane census (Residue, LaneReady,
// LaneAdmission) still judges it as before, while the plain crash dialog
// beside it is the job's to stop (#149 review).
func TestLaneQuiesceKeepsCensusProtectedCrashAgentExecutables(t *testing.T) {
	const dialog = 700
	type world struct {
		scope     *processScope
		agents    *fakeAgents
		rows      []processSample
		protected int
		// residual is what the lane census must leave unattributed.
		residual []int
	}
	worlds := map[string]func(t *testing.T) world{
		"verified relaunch": func(*testing.T) world {
			// The audited XPC service 101 of corespeechd (100) runs the
			// allowlisted SpeechSynthesisServerXPC; launchd relaunched both
			// (300, 301) after a crash. 200 is an escaped job process.
			s, agents, rows := relaunchWorld()
			xpc := speechXPCService(100)
			xpc.Executable = speechSynthesisXPC
			s.baseline.Processes[0].Service = xpc
			agents.run(301, "20:1", xpc)
			s.baseline.Launchd = &LaunchdEnvironment{GUI: map[string]string{}, User: map[string]string{}}
			return world{s, agents, rows, 301, []int{200}}
		},
		"tolerated developer-tool launch": func(t *testing.T) world {
			// SetStoreUpdateService as an XPCService of the job's user
			// domain, proven like CoreSimulatorService.
			s, agents, rows := devtoolWorld(t)
			const pid = 600
			bundle := strings.TrimSuffix(setStoreUpdate, "/Contents/MacOS/SetStoreUpdateService")
			target := "user/" + strconv.Itoa(testJobUID) + "/com.apple.CascadeSets.SetStoreUpdateService"
			agents.procs[pid] = agentProcess{start: "50:600", uid: testJobUID, ppid: 1, executable: setStoreUpdate, platform: true, program: setStoreUpdate, argv: joinArgs([]string{setStoreUpdate})}
			agents.services[target] = launchctlprint.Snapshot{Target: target, State: "running", PID: pid, Path: bundle, Type: "XPCService", BundleID: "com.apple.CascadeSets.SetStoreUpdateService", Program: setStoreUpdate}
			agents.bundles[bundle] = [2]string{"com.apple.CascadeSets.SetStoreUpdateService", "SetStoreUpdateService"}
			return world{s, agents, append(rows, sample(pid, "50:600")), pid, nil}
		},
	}
	for name, build := range worlds {
		t.Run(name, func(t *testing.T) {
			w := build(t)
			for _, exe := range []string{problemReporter, setStoreUpdate, speechSynthesisXPC} {
				w.agents.sip[exe] = true
			}
			w.agents.procs[dialog] = agentProcess{start: "60:0", uid: testJobUID, ppid: 1, executable: problemReporter, platform: true}
			rows := append(w.rows, sample(dialog, "60:0"))
			c, err := w.scope.census(context.Background(), rows)
			if err != nil || slices.Contains(pids(c.residual), w.protected) || c.unresolved {
				t.Fatalf("fixture: %d is not census-protected: residual %v unresolved %v (%v)", w.protected, pids(c.residual), c.unresolved, err)
			}
			r, running, signalled := protectedCrashRunner(w.scope, rows)
			lane, err := r.laneCensus(context.Background(), must(w.scope.sample(context.Background())))
			if err != nil || lane.unresolved || !slices.Equal(pids(lane.residual), w.residual) {
				t.Fatalf("lane census: residual %v unresolved %v (%v), want residual %v", pids(lane.residual), lane.unresolved, err, w.residual)
			}
			if err := r.QuiesceJob(context.Background(), "a"); err != nil {
				t.Fatal(err)
			}
			if !running(w.protected) || running(dialog) {
				t.Fatalf("lane quiesce signalled %v; protected %d must stay, dialog %d must go", *signalled, w.protected, dialog)
			}
		})
	}
}

// The Apple per-user agents of #155 (Studio, v0.1.58 worker log,
// 2026-11-13/15): Spotlight's importer, and WebKit's out-of-process
// services as the kernel names them, in the sealed OS cryptex.
const (
	mdworker         = "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker"
	webKitXPC        = "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/"
	webKitGPU        = webKitXPC + "com.apple.WebKit.GPU.xpc/Contents/MacOS/com.apple.WebKit.GPU"
	webKitContent    = webKitXPC + "com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent"
	webKitNetworking = webKitXPC + "com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
	selfIngestors    = "/System/Library/ExtensionKit/Extensions/"
	gmsIngestor      = selfIngestors + "GMSSELFIngestor.appex/Contents/MacOS/GMSSELFIngestor"
	telemetryIngest  = selfIngestors + "IFTelemetrySELFIngestor.appex/Contents/MacOS/IFTelemetrySELFIngestor"
	biomeIngestor    = selfIngestors + "BiomeSELFIngestor.appex/Contents/MacOS/BiomeSELFIngestor"
	reportIngestor   = selfIngestors + "AppleIntelligenceReportingSELFIngestor.appex/Contents/MacOS/AppleIntelligenceReportingSELFIngestor"
)

// sealAgents marks the #155 agents' executables SIP-restricted.
func sealAgents(h *crashHost) {
	for _, exe := range []string{mdworker, webKitGPU, webKitContent, webKitNetworking, gmsIngestor, telemetryIngest, biomeIngestor, reportIngestor} {
		h.agents.sip[exe] = true
	}
}

// Spotlight's mdworker, the SELF ingestor extensions and WebKit's GPU,
// WebContent and Networking services, started by launchd while jobs run,
// are not unattributed while any job of their busy period runs. A
// look-alike stays unattributed: the GPU service by the /System path
// launchd names (the kernel reports the cryptex one), a copy in the App
// cryptex or the job's home, one outside SIP, a non-platform mdworker, one
// the job forked itself, an mdworker older than the busy period, and a
// GMSSELFIngestor copy in /Library/ExtensionKit. With no job running they
// are all unattributed (#155).
func TestLaneCensusLeavesSharedAgentsToTheBusyPeriod(t *testing.T) {
	h := newCrashHost()
	sealAgents(h)
	now := time.Now()
	h.runner.lanes.begin("a", now.Add(-time.Minute))
	h.runner.lanes.begin("b", now.Add(-30*time.Second))
	for i, exe := range []string{mdworker, webKitGPU, webKitContent, webKitNetworking, gmsIngestor, telemetryIngest, biomeIngestor, reportIngestor} {
		h.add(100+i, 1, now.Add(-45*time.Second), exe, true)
	}
	const libraryGMS = "/Library/ExtensionKit/Extensions/GMSSELFIngestor.appex/Contents/MacOS/GMSSELFIngestor"
	const systemGPU = "/System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.GPU.xpc/Contents/MacOS/com.apple.WebKit.GPU"
	appGPU := strings.Replace(webKitGPU, "/Cryptexes/OS/", "/Cryptexes/App/", 1)
	for _, exe := range []string{systemGPU, appGPU, libraryGMS} {
		h.agents.sip[exe] = true
	}
	h.add(200, 1, now, systemGPU, true)
	h.add(201, 1, now, appGPU, true)
	h.add(202, 1, now, "/Users/job/mdworker", true)
	h.add(203, 1, now, webKitGPU, true)
	h.agents.procs[203] = agentProcess{start: h.live[203].start, uid: crashUID, ppid: 1, executable: webKitGPU + "2", platform: true}
	h.add(204, 1, now, mdworker, false)
	h.add(205, 300, now, mdworker, true)
	h.add(206, 1, now.Add(-2*time.Minute), mdworker, true)
	h.add(207, 1, now, libraryGMS, true)
	if got, want := h.residual(t), []int{200, 201, 202, 203, 204, 205, 206, 207}; !slices.Equal(got, want) {
		t.Fatalf("unattributed %v, want %v", got, want)
	}
	// a ends; b still runs, and the agents, which started before b began,
	// are still its busy period's.
	h.runner.lanes.end("a")
	if got := h.residual(t); slices.ContainsFunc(got, func(pid int) bool { return pid < 200 }) {
		t.Fatalf("shared agents unattributed while b runs: %v", got)
	}
	h.agents.sip[webKitGPU] = false
	if got := h.residual(t); !slices.Contains(got, 101) {
		t.Fatalf("a WebKit GPU service outside SIP is not unattributed: %v", got)
	}
	h.runner.lanes.end("b")
	if got := h.residual(t); !slices.Contains(got, 100) || !slices.Contains(got, 104) {
		t.Fatalf("shared agents left out with no job running: %v", got)
	}
}

// A lane quiesce never signals a shared agent: its client may be a sibling
// that still runs. The crash dialog beside it is the job's to stop (#155
// review).
func TestLaneQuiesceLeavesSharedAgents(t *testing.T) {
	h := newCrashHost()
	sealAgents(h)
	now := time.Now()
	h.runner.lanes.begin("a", now.Add(-time.Minute))
	h.runner.lanes.begin("b", now.Add(-30*time.Second))
	h.add(100, 1, now, problemReporter, true)
	for i, exe := range []string{mdworker, webKitGPU, webKitContent, webKitNetworking, gmsIngestor, telemetryIngest, biomeIngestor, reportIngestor} {
		h.add(101+i, 1, now, exe, true)
	}
	h.runner.lanes.update(h.samples())
	if err := h.runner.QuiesceJob(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(h.signalled, []int{100}) {
		t.Fatalf("lane quiesce signalled %v, want only the crash dialog", h.signalled)
	}
}

// Studio, v0.1.58, 2026-11-15: Spotlight's mdworker drained the engine at
// 10:45:41Z, and the WebKit GPU service deferred j_645b8263 at 13:18:15Z.
// Studio, v0.1.60, 16:40-16:50Z: the four SELF ingestors started at
// 16:39:00Z deferred j_ce4ce15b, j_c5e942db and j_bc451b92. A sibling's
// active web view, indexing and telemetry: job-a finalizes beside job-b
// without stopping them, keeps the verdict not_required and new lanes
// start; job-b, finalizing alone, stops them with the full quiesce (#155).
func TestSharedAgentsSurviveSiblingLaneCleanupUntilIdle(t *testing.T) {
	shared := []int{100, 101, 102, 103, 104, 105, 106, 107}
	engine, host, first, gateB, b := laneCrash(t, func(h *crashHost, at time.Time) {
		sealAgents(h)
		for i, exe := range []string{mdworker, webKitGPU, webKitContent, webKitNetworking, gmsIngestor, telemetryIngest, biomeIngestor, reportIngestor} {
			h.add(shared[i], 1, at, exe, true)
		}
	})
	if first.err != nil || first.result.State != model.Succeeded || !first.result.CleanupOK || first.result.Concurrency.IdleVerdict != IdleNotRequired || first.result.Concurrency.UnattributedResidue != 0 {
		t.Fatalf("shared agents deferred the job: %+v %v", first.result, first.err)
	}
	for _, pid := range shared {
		if !host.running(pid) {
			t.Fatalf("job-a's lane cleanup stopped shared agent %d while job-b runs (signalled %v)", pid, host.signalled)
		}
	}
	if err := engine.LaneReady(context.Background()); err != nil {
		t.Fatalf("engine stopped admitting beside the shared agents: %v", err)
	}
	close(gateB)
	if second := <-b; second.err != nil || !second.result.CleanupOK || second.result.Concurrency.IdleVerdict != IdleClean {
		t.Fatalf("sibling: %+v %v", second.result, second.err)
	}
	for _, pid := range shared {
		if host.running(pid) {
			t.Fatalf("idle quiesce left shared agent %d (signalled %v)", pid, host.signalled)
		}
	}
}

// A look-alike of the WebKit GPU service (the same bundle in the App
// cryptex) beside a running job still defers the finalizing job's verdict
// and drains the engine, and the lane cleanup does not signal it (#155).
func TestLookAlikeAgentBesideRunningJobsStillDefersAndDrains(t *testing.T) {
	appGPU := strings.Replace(webKitGPU, "/Cryptexes/OS/", "/Cryptexes/App/", 1)
	engine, host, first, gateB, b := laneCrash(t, func(h *crashHost, at time.Time) {
		sealAgents(h)
		h.agents.sip[appGPU] = true
		h.add(100, 1, at, mdworker, true)
		h.add(200, 1, at, appGPU, true)
	})
	if first.err != nil || first.result.State != model.Succeeded || !first.result.CleanupOK || first.result.Concurrency.IdleVerdict != IdleDeferred || first.result.Concurrency.UnattributedResidue != 1 {
		t.Fatalf("look-alike beside a sibling: %+v %v", first.result, first.err)
	}
	if !host.running(200) || !host.running(100) {
		t.Fatalf("lane cleanup signalled %v", host.signalled)
	}
	if err := engine.LaneReady(context.Background()); !errors.Is(err, ErrDrain) {
		t.Fatalf("engine admits beside a look-alike: %v", err)
	}
	close(gateB)
	if second := <-b; second.err != nil || !second.result.CleanupOK {
		t.Fatalf("sibling: %+v %v", second.result, second.err)
	}
}

// Studio, v0.1.58, 2026-11-15 13:17:13Z: j_7841d25a's lane admission found
// an audited GUI agent exited beside an unattributed process, most likely
// the WebKit GPU service started 12 s earlier, and failed with "could not be
// verified as its launchd relaunch" (cleanup unverified). A shared agent of
// the busy period is not unattributed, so the admission passes; an unknown
// process beside the exited agent still refuses it (#155).
func TestLaneAdmissionBesideExitedAuditedAgentLeavesSharedAgents(t *testing.T) {
	for _, tc := range []struct {
		name string
		exe  string
		want error
	}{
		{name: "WebKit GPU", exe: webKitGPU},
		{name: "mdworker", exe: mdworker},
		{name: "GMSSELFIngestor", exe: gmsIngestor},
		{name: "unknown", exe: "/System/Library/PrivateFrameworks/IMTransferServices.framework/IMTransferAgent.app/Contents/MacOS/IMTransferAgent", want: errRelaunchUnverified},
		{name: "idle helper while running", exe: "/System/Library/PrivateFrameworks/HelpData.framework/Versions/A/Resources/helpd", want: errRelaunchUnverified},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCrashHost()
			sealAgents(h)
			h.agents.sip[tc.exe] = true
			now := time.Now()
			h.runner.lanes.begin("a", now.Add(-time.Minute))
			h.mu.Lock()
			delete(h.live, 50)
			h.mu.Unlock()
			h.add(100, 1, now, tc.exe, true)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := h.runner.scope.observeQuietWith(ctx, h.runner.laneCensus, 0); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("lane admission census: %v, want %v", err, tc.want)
			}
		})
	}
}

// #324: a 1.5 s old /sbin/mount of a neighbouring lane beside an exited Apple
// helper refused a job. A process that stays is still refused.
func TestLaneAdmissionWaitsForShortLivedProcessBesideAnExitedAgent(t *testing.T) {
	lane := func(h *crashHost, ctx context.Context) error { return h.runner.laneQuiet(ctx) }
	for _, tc := range []struct {
		name    string
		samples int  // process lists that hold the process, about two per snapshot; 0: all
		back    bool // the audited agent is accounted for again after the first snapshot (#335)
		admit   func(*crashHost, context.Context) error
		want    error
	}{
		{name: "exits", samples: 10, admit: lane},
		{name: "exits after the agent is back", samples: 10, back: true, admit: lane},
		{name: "stays", want: errRelaunchUnverified, admit: func(h *crashHost, ctx context.Context) error {
			return h.runner.scope.observeQuietWith(ctx, h.runner.laneCensus, 50*time.Millisecond)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCrashHost()
			sealAgents(h)
			now := time.Now()
			h.runner.lanes.begin("a", now.Add(-time.Minute))
			h.mu.Lock()
			agent := h.live[50]
			delete(h.live, 50)
			h.mu.Unlock()
			h.add(100, 1, now, "/sbin/mount", true)
			list, calls := h.runner.scope.sample, 0
			h.runner.scope.sample = func(ctx context.Context) ([]processSample, error) {
				calls++
				h.mu.Lock()
				if tc.samples != 0 && calls > tc.samples {
					delete(h.live, 100)
				}
				if tc.back && calls > 2 {
					h.live[50] = agent
				}
				h.mu.Unlock()
				return list(ctx)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := tc.admit(h, ctx); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("lane admission census: %v, want %v", err, tc.want)
			}
		})
	}
}

// The fifth SELF ingestor extension of the 2026-11-30 and 2026-12-02 bursts
// (#227).
const transcriptIngest = selfIngestors + "IFTranscriptSELFIngestor.appex/Contents/MacOS/IFTranscriptSELFIngestor"

// idleBurstHost is a crash host with no job running whose audited agents
// 51-55 exited without a relaunch (the 2026-11-30 burst ended most of the
// Studio's baseline), so its census is unresolved. A process ignores
// SIGTERM, as the SELF ingestors do, and ends on SIGKILL; signals records
// every signal by PID. Its kernel lineage (launchdLineage) has launchd fork
// every process whose PPID is 1, unless h.forkedBy names its parent at fork.
func idleBurstHost() (h *crashHost, signals map[int][]syscall.Signal) {
	h = newCrashHost()
	sealAgents(h)
	h.agents.sip[transcriptIngest] = true
	for pid := 51; pid <= 55; pid++ {
		h.runner.scope.baseline.Processes = append(h.runner.scope.baseline.Processes, ProcessIdentity{PID: pid, Start: fmt.Sprintf("%d:0", time.Now().Unix()-900)})
	}
	h.forkedBy = map[int]int{}
	launchdLineage(h.runner.scope, h.agents, h.forkedBy)
	h.live[1] = processSample{pid: 1, start: "1:0"}
	signals = map[int][]syscall.Signal{}
	h.runner.scope.signal = func(_ context.Context, p processSample, sig syscall.Signal) error {
		h.mu.Lock()
		defer h.mu.Unlock()
		signals[p.pid] = append(signals[p.pid], sig)
		if sig == syscall.SIGKILL {
			delete(h.live, p.pid)
		}
		return nil
	}
	return h, signals
}

// launchdLineage gives scope the kernel lineage of agents' processes:
// launchd (PID 1, start "1:0", which the caller's samples list; its kernel
// facts are unreadable) has unique ID 1 and every other process
// 1000+PID, and a process's parent at fork is its PPID in agents unless
// forkedBy names another: the job process that forked it, which exited, so
// that the kernel now lists PPID 1 (darwin p_puniqueid, processLineage).
func launchdLineage(scope *processScope, agents *fakeAgents, forkedBy map[int]int) {
	unique := func(pid int) uint64 {
		if pid == 1 {
			return 1
		}
		return 1000 + uint64(pid)
	}
	scope.lineage = func(pid int, start string) (uint64, uint64, error) {
		if pid == 1 && start == "1:0" {
			return 1, 0, nil
		}
		p, ok := agents.procs[pid]
		if !ok || p.start != start {
			return 0, 0, syscall.ESRCH
		}
		parent, forked := forkedBy[pid]
		if !forked {
			parent = p.ppid
		}
		return unique(pid), unique(parent), nil
	}
}

// Studio, v0.1.77, 2026-12-02 11:48:20Z: a host-wide burst of Apple agents
// started the five SELF ingestor extensions (PIDs 16162-16166, parent 1, no
// launchd record the census verifies) in the job's GUI session half an hour
// after the last job ended, beside audited agents that had exited without a
// relaunch. The idle Recover refused them as an unverified relaunch at every
// poll until a person SIGKILLed them. Its cleanup of idle agents now
// terminates them (launchd forked them; SIGTERM is ignored, SIGKILL ends
// them), checks admission again and admits (#227).
func TestIdleRecoverQuiescesSELFIngestorsBesideExitedAuditedAgents(t *testing.T) {
	h, signals := idleBurstHost()
	ingestors := []string{reportIngestor, biomeIngestor, gmsIngestor, transcriptIngest, telemetryIngest}
	now := time.Now()
	for i, exe := range ingestors {
		h.add(16162+i, 1, now, exe, true)
	}
	engine := engineFixture(t, &scopeRunner{scope: h.runner.scope})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := engine.Recover(ctx); err != nil {
		t.Fatalf("idle Recover refused the SELF ingestors: %v", err)
	}
	for i := range ingestors {
		if pid := 16162 + i; h.running(pid) || !slices.Contains(signals[pid], syscall.SIGKILL) {
			t.Fatalf("ingestor %d: running %t, signals %v", pid, h.running(pid), signals[pid])
		}
	}
	if !h.running(50) || len(signals[50]) != 0 {
		t.Fatalf("audited agent signalled: %v", signals[50])
	}
	noQuarantine(t, engine)
}

// Studio, v0.1.90, 2026-12-26 16:30Z: a host VM install while no job ran
// started four Apple private-framework helpers (parent 1, launchd-forked,
// platform binaries, SIP-restricted) in the job's GUI session beside exited
// audited agents. Idle Recover terminates them and admits (#340).
func TestIdleRecoverQuiescesAppleHelpersBesideExitedAuditedAgents(t *testing.T) {
	helpers := []string{
		"/System/Library/PrivateFrameworks/MobileDevice.framework/Resources/MobileDeviceUpdater.app/Contents/MacOS/MobileDeviceUpdater",
		"/Library/Apple/System/Library/PrivateFrameworks/MobileDevice.framework/Versions/A/XPCServices/MDRemoteServiceSupport.xpc/Contents/MacOS/MDRemoteServiceSupport",
		"/System/Library/PrivateFrameworks/HelpData.framework/Versions/A/Resources/helpd",
		"/System/Library/PrivateFrameworks/KerberosHelper/Helpers/DiskUnmountWatcher",
	}
	h, signals := idleBurstHost()
	now := time.Now()
	for i, exe := range helpers {
		h.agents.sip[exe] = true
		h.add(81960+i, 1, now, exe, true)
	}
	engine := engineFixture(t, &scopeRunner{scope: h.runner.scope})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := engine.Recover(ctx); err != nil {
		t.Fatalf("idle Recover refused the Apple helpers: %v", err)
	}
	for i := range helpers {
		if pid := 81960 + i; h.running(pid) || !slices.Contains(signals[pid], syscall.SIGKILL) {
			t.Fatalf("helper %d: running %t, signals %v", pid, h.running(pid), signals[pid])
		}
	}
	if !h.running(50) || len(signals[50]) != 0 {
		t.Fatalf("audited agent signalled: %v", signals[50])
	}
	noQuarantine(t, engine)
}

// Anything else unattributed beside exited audited agents still refuses the
// idle admission as an unverified relaunch, and nothing is signalled: a path
// outside the allowed directories, a job's own binary, /bin/sh or
// /usr/bin/python3 submitted to launchd, an uncleaned path with "..", a SELF ingestor
// copy outside /System, a non-platform binary or one outside SIP, one the job
// forked itself, one the job forked whose parent exited so that its PPID is
// now 1 (#230 review F2), one without kernel lineage (off darwin), and an
// eligible helper beside an unknown agent (#227, #340).
func TestIdleRecoverStillRefusesOtherUnattributedProcesses(t *testing.T) {
	const coreServices = "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter"
	const libraryGMS = "/Library/ExtensionKit/Extensions/GMSSELFIngestor.appex/Contents/MacOS/GMSSELFIngestor"
	const helpd = "/System/Library/PrivateFrameworks/HelpData.framework/Versions/A/Resources/helpd"
	const jobBinary = "/Users/job/bin/helper"
	const dotDotPath = "/System/Library/PrivateFrameworks/HelpData.framework/../CoreServices/ControlCenter"
	for name, add := range map[string]func(h *crashHost, now time.Time){
		"outside allowed dirs": func(h *crashHost, now time.Time) { h.add(100, 1, now, coreServices, true) },
		"look-alike":           func(h *crashHost, now time.Time) { h.add(100, 1, now, libraryGMS, true) },
		"job binary beside helper": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, helpd, true)
			h.add(101, 1, now, jobBinary, false)
		},
		"bin sh submitted to launchd": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, helpd, true)
			h.add(101, 1, now, "/bin/sh", true)
		},
		"usr bin python3 submitted to launchd": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, helpd, true)
			h.add(101, 1, now, "/usr/bin/python3", true)
		},
		"dotdot path": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, dotDotPath, true)
		},
		"non-platform in allowed dir": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, helpd, false)
		},
		"outside SIP": func(h *crashHost, now time.Time) {
			h.agents.sip[gmsIngestor] = false
			h.add(100, 1, now, gmsIngestor, true)
		},
		"helper outside SIP": func(h *crashHost, now time.Time) {
			h.agents.sip[helpd] = false
			h.add(100, 1, now, helpd, true)
		},
		"forked": func(h *crashHost, now time.Time) { h.add(100, 300, now, gmsIngestor, true) },
		"reparented fork": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, gmsIngestor, true)
			h.forkedBy[100] = 300
		},
		"helper reparented fork": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, helpd, true)
			h.forkedBy[100] = 300
		},
		"no kernel lineage": func(h *crashHost, now time.Time) {
			h.runner.scope.lineage = nil
			h.add(100, 1, now, gmsIngestor, true)
		},
		"beside outside allowed dirs": func(h *crashHost, now time.Time) {
			h.add(100, 1, now, gmsIngestor, true)
			h.add(101, 1, now, coreServices, true)
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, signals := idleBurstHost()
			for _, p := range []string{coreServices, libraryGMS, helpd, "/bin/sh", "/usr/bin/python3", dotDotPath} {
				h.agents.sip[p] = true
			}
			add(h, time.Now())
			engine := engineFixture(t, &scopeRunner{scope: h.runner.scope})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := engine.Recover(ctx); !errors.Is(err, errRelaunchUnverified) || !errors.Is(err, errIdleAgentsRefused) || hasContamination(err) {
				t.Fatalf("idle Recover: %v, want an unverified relaunch and a refused cleanup", err)
			}
			if len(signals) != 0 || !h.running(100) {
				t.Fatalf("idle Recover signalled %v", signals)
			}
			noQuarantine(t, engine)
		})
	}
}

// #230 review F1, probe 1: the admission's snapshot authorizes nothing. An
// unrelated process (not a platform binary) that appears after the
// admission refused only SELF ingestors, before the cleanup's first census
// or between two of its snapshots, ends the cleanup with the refusal
// standing; it is never signalled, and before the first census nothing is.
// The first version SIGKILLed it in its full quiesce and admitted (#227).
func TestIdleRecoverRefusesUnrelatedProcessThatAppearsDuringTheCleanup(t *testing.T) {
	const escaped = "/Users/job/Library/Caches/escaped"
	// The admission refuses at its first snapshot (sample call 1); the
	// cleanup's snapshots follow.
	for name, appear := range map[string]int{"before the cleanup's census": 2, "between cleanup snapshots": 3} {
		t.Run(name, func(t *testing.T) {
			h, signals := idleBurstHost()
			now := time.Now()
			h.add(16162, 1, now, gmsIngestor, true)
			h.add(16163, 1, now, biomeIngestor, true)
			sample, calls := h.runner.scope.sample, 0
			h.runner.scope.sample = func(ctx context.Context) ([]processSample, error) {
				if calls++; calls == appear {
					h.add(200, 1, time.Now(), escaped, false)
				}
				return sample(ctx)
			}
			engine := engineFixture(t, &scopeRunner{scope: h.runner.scope})
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := engine.Recover(ctx); !errors.Is(err, errRelaunchUnverified) || !errors.Is(err, errIdleAgentsRefused) || hasContamination(err) {
				t.Fatalf("idle Recover: %v, want an unverified relaunch and a refused cleanup", err)
			}
			if calls < appear || !h.running(200) || len(signals[200]) != 0 {
				t.Fatalf("late process: appeared %t, running %t, signals %v", calls >= appear, h.running(200), signals[200])
			}
			if appear == 2 && len(signals) != 0 {
				t.Fatalf("cleanup refused at its first census but signalled %v", signals)
			}
			noQuarantine(t, engine)
		})
	}
}

// An idle agent beside a complete audited baseline is not the cleanup's to
// stop: no audited process is gone without a verified relaunch, so the cleanup
// refuses it and signals nothing (#452).
func TestIdleCleanupRefusesAnIdleAgentWhenNoAuditedProcessIsGone(t *testing.T) {
	h, signals := idleBurstHost()
	h.runner.scope.baseline.Processes = h.runner.scope.baseline.Processes[:1] // 50, which runs
	h.add(100, 1, time.Now(), gmsIngestor, true)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.runner.scope.quiesceIdleAgents(ctx); !errors.Is(err, errIdleAgentsRefused) {
		t.Fatalf("cleanup: %v, want a refusal", err)
	}
	if len(signals) != 0 || !h.running(100) {
		t.Fatalf("signals %v, agent running %t; want none and running", signals, h.running(100))
	}
}

// An idle agent is verified again right before its own signal: once the first
// signal has gone out, the other agent's PID no longer proves an idle agent,
// so it is not signalled and the next snapshot refuses the cleanup.
func TestIdleRecoverVerifiesEachAgentRightBeforeItsSignal(t *testing.T) {
	h, signals := idleBurstHost()
	now := time.Now()
	h.add(100, 1, now, gmsIngestor, true)
	h.add(101, 1, now, gmsIngestor, true)
	signal := h.runner.scope.signal
	h.runner.scope.signal = func(ctx context.Context, p processSample, sig syscall.Signal) error {
		h.mu.Lock()
		delete(h.agents.procs, 201-p.pid)
		h.mu.Unlock()
		return signal(ctx, p, sig)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := h.runner.scope.quiesceIdleAgents(ctx); !errors.Is(err, errIdleAgentsRefused) {
		t.Fatalf("cleanup: %v, want a refusal", err)
	}
	if len(signals[100])+len(signals[101]) != 1 {
		t.Fatalf("signals %v, want exactly one", signals)
	}
}

// #230 review F1, probe 2: the cleanup signals idle agents alone. The
// Apple-defined launches the census tolerates beside them (heard, and the
// cloud pairing agent), which refused nothing, are never signalled, though
// the drain's full quiesce signals them; Problem Reporter and a SELF
// ingestor beside an audited agent gone without a relaunch are SIGKILLed,
// and the idle Recover admits (#227).
func TestIdleRecoverLeavesToleratedLaunchesAlone(t *testing.T) {
	scope, agents, rows := appleWorld()
	scope.baseline.Processes = append(scope.baseline.Processes, ProcessIdentity{PID: 51, Start: "5:0"})
	agents.sip[problemReporter], agents.sip[gmsIngestor] = true, true
	for pid, exe := range map[int]string{700: problemReporter, 701: gmsIngestor} {
		agents.procs[pid] = agentProcess{start: "60:0", uid: testJobUID, ppid: 1, executable: exe, platform: true}
		rows = append(rows, processSample{pid: pid, group: pid, parent: 1, uid: testJobUID, start: "60:0"})
	}
	launchdLineage(scope, agents, nil)
	rows = append(rows, processSample{pid: 1, start: "1:0"})
	var mu sync.Mutex
	live := map[int]processSample{}
	for _, p := range rows {
		live[p.pid] = p
	}
	signals := map[int][]syscall.Signal{}
	scope.sample = func(context.Context) ([]processSample, error) {
		mu.Lock()
		defer mu.Unlock()
		out := make([]processSample, 0, len(live))
		for _, p := range live {
			out = append(out, p)
		}
		return out, nil
	}
	scope.signal = func(_ context.Context, p processSample, sig syscall.Signal) error {
		mu.Lock()
		defer mu.Unlock()
		signals[p.pid] = append(signals[p.pid], sig)
		if sig == syscall.SIGKILL {
			delete(live, p.pid)
		}
		return nil
	}
	c, err := scope.census(context.Background(), rows)
	if err != nil || !c.unresolved || !slices.Equal(pids(c.tolerated), []int{400, 401}) {
		t.Fatalf("fixture: tolerated %v unresolved %v (%v), want heard and the pairing agent tolerated beside an exited audited agent", pids(c.tolerated), c.unresolved, err)
	}
	engine := engineFixture(t, &scopeRunner{scope: scope})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := engine.Recover(ctx); err != nil {
		t.Fatalf("idle Recover: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, pid := range []int{100, 400, 401} {
		if _, ok := live[pid]; !ok || len(signals[pid]) != 0 {
			t.Fatalf("%d: running %t, signals %v; only idle agents may be signalled", pid, ok, signals[pid])
		}
	}
	for _, pid := range []int{700, 701} {
		if _, ok := live[pid]; ok || !slices.Contains(signals[pid], syscall.SIGKILL) {
			t.Fatalf("idle agent %d: running %t, signals %v", pid, ok, signals[pid])
		}
	}
	noQuarantine(t, engine)
}
