package worker

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

// Engine lane state. With Options.Lanes == 1 the engine runs one job at a
// time and every job owns the whole job account, exactly as before lanes:
// admission, preflight and final cleanup quiesce every non-baseline job-UID
// process. With more lanes:
//
//   - a job that starts while no other job runs ("solo") is admitted by the
//     full admission and preflight quiesce, and no other job starts until
//     that preflight ends;
//   - a job that starts beside others is admitted by LaneAdmission: other
//     jobs' processes are not residual, and an unattributed process refuses
//     (drain) instead of quarantining;
//   - a job whose finalization begins while no other job runs ends with the
//     full quiesce and admission (idle verdict "clean"), and no other job
//     starts until it ends;
//   - a job whose finalization begins beside others stops only its own
//     simulator and labelled processes, and the Apple crash agents
//     (crash_agents.go: the crash dialog Problem Reporter and its two XPC
//     services) that started while it ran (QuiesceJob), and then counts
//     unattributed processes: none gives idle verdict "not_required"; any
//     gives "deferred" and drains the engine, and the client holds the
//     job's completion until the idle Recover judges them. A crash agent
//     started while a running job ran, before its lane quiesce, is that
//     job's to stop, never residue and never a reason to refuse a lane
//     admission (#146). A shared agent (Spotlight's mdworker, WebKit's GPU,
//     WebContent and Networking services, the SELF ingestor extensions)
//     started since the jobs began running without a break may serve any of
//     them: no lane quiesce stops it, it is never residue nor a reason to
//     refuse a lane admission, and the next idle full quiesce stops it
//     (#155);
//   - an inspection its own deadline cut short observed nothing
//     (inspectionCut): an admission's ACL census (the registered tree's, or
//     hostguard's protected-input inspection, #148) or any other of its
//     inspections, a WaitDelay or membership lookup included (#150). At a
//     job's start, nothing of the job ran, so only that job is refused
//     (cleanup_ok, idle verdict "not_required"), the engine does not drain
//     and the next admission takes its own census. In a job's finalization,
//     after the barriers before it stopped and verified the job's
//     processes, a final barrier, admission alone or residue census beside
//     others cut short leaves the job's cleanup standing, its idle verdict
//     "deferred", the engine draining, and the client holding its
//     completion until the idle Recover judges the account (a final barrier
//     cut short also leaves the workspace to that Recover); only a finding
//     (contamination, an unattributed process) or a failure that ran keeps
//     its own verdict;
//   - while draining no job starts; Recover, which runs only when no job
//     runs, applies the full quiesce and admission and then admits again.
//
// simulator_script and ios_archive jobs run only alone (model.Job.Exclusive),
// except a simulator_script job whose template opts in to concurrency
// (model.Profile.Concurrent). Up to model.MaxConcurrentScripts such jobs may
// run beside other jobs and each other: devices a script creates are
// attributed to it by job ID in the device name (watchScriptDevices,
// adoptScriptDevices), with single-script adoption kept when one script runs.

type laneEntry struct {
	start     time.Time
	exclusive bool
	// script marks a concurrent simulator_script job.
	script bool
}

type laneSpan struct {
	job        string
	start, end time.Time
}

// lanes is the configured concurrency, at least 1.
func (e *Engine) lanes() int { return max(e.options.Lanes, 1) }

// laneMode reports whether jobs may overlap.
func (e *Engine) laneMode() bool { return e.lanes() > 1 }

// changedLocked wakes every enter waiting for the account; mu is held.
func (e *Engine) changedLocked() {
	close(e.changed)
	e.changed = make(chan struct{})
}

// enter admits job into a lane. solo reports that no other job runs, so the
// job holds the whole account until releaseAccount. It waits while a Recover
// works or waits for its turn, or another job holds the account for a
// full-account step.
func (e *Engine) enter(ctx context.Context, job model.Job) (solo bool, err error) {
	for {
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			return false, ErrClosed
		}
		if _, dup := e.running[job.ID]; dup {
			e.mu.Unlock()
			return false, ErrBusy
		}
		if !e.laneMode() {
			if len(e.running) != 0 {
				e.mu.Unlock()
				return false, ErrBusy
			}
		} else {
			// A Recover in progress or waiting may end the drain.
			if e.drain != "" && e.recovering == 0 {
				reason := e.drain
				e.mu.Unlock()
				return false, fmt.Errorf("%w: %s", ErrDrain, reason)
			}
			exclusive, scripts := job.Exclusive(), 0
			for _, other := range e.running {
				exclusive = exclusive || other.exclusive
				if other.script {
					scripts++
				}
			}
			if len(e.running) >= e.lanes() || len(e.running) != 0 && exclusive || job.Profile.Concurrent() && scripts >= model.MaxConcurrentScripts {
				e.mu.Unlock()
				return false, ErrBusy
			}
		}
		if e.accountHeld == "" && e.recovering == 0 {
			solo = len(e.running) == 0
			e.running[job.ID] = &laneEntry{start: e.options.Now(), exclusive: job.Exclusive(), script: job.Profile.Concurrent()}
			if solo && e.laneMode() {
				e.accountHeld = job.ID
			}
			e.mu.Unlock()
			return solo, nil
		}
		wait, waiting := e.changed, e.enterWaiting
		e.mu.Unlock()
		if waiting != nil {
			waiting(job.ID)
		}
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-wait:
		}
	}
}

// releaseAccount ends jobID's hold on the whole account, if it has one.
func (e *Engine) releaseAccount(jobID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.accountHeld == jobID {
		e.accountHeld = ""
		e.changedLocked()
	}
}

// holdAccountIfAlone takes the whole account for jobID's finalization when no
// other job runs, reporting whether it did.
func (e *Engine) holdAccountIfAlone(jobID string) bool {
	if !e.laneMode() {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.accountHeld == jobID {
		return true
	}
	if len(e.running) != 1 || e.running[jobID] == nil || e.accountHeld != "" {
		return false
	}
	e.accountHeld = jobID
	return true
}

// leave removes jobID from its lane and records its execution span.
func (e *Engine) leave(jobID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	entry := e.running[jobID]
	if entry == nil {
		return
	}
	delete(e.running, jobID)
	now := e.options.Now()
	e.spans = append(e.spans, laneSpan{job: jobID, start: entry.start, end: now})
	// Keep only spans that can still overlap a running job.
	oldest := now
	for _, r := range e.running {
		if r.start.Before(oldest) {
			oldest = r.start
		}
	}
	e.spans = slices.DeleteFunc(e.spans, func(s laneSpan) bool { return len(e.running) == 0 || s.end.Before(oldest) })
	if e.accountHeld == jobID {
		e.accountHeld = ""
	}
	// e.verified[jobID] outlives the job: the client seals VerifiedTree after
	// Execute returns, and RemoveExport forgets it once delivery is acked.
	e.changedLocked()
}

// overlaps lists every job that ran in the engine while jobID did, with the
// overlap in whole seconds, sorted by job ID.
func (e *Engine) overlaps(jobID string) []Overlap {
	e.mu.Lock()
	defer e.mu.Unlock()
	entry := e.running[jobID]
	out := []Overlap{}
	if entry == nil {
		return out
	}
	now := e.options.Now()
	add := func(id string, start, end time.Time) {
		from := start
		if entry.start.After(from) {
			from = entry.start
		}
		if id == jobID || end.Before(from) {
			return
		}
		out = append(out, Overlap{JobID: id, Seconds: int64(end.Sub(from) / time.Second)})
	}
	for id, r := range e.running {
		add(id, r.start, now)
	}
	for _, s := range e.spans {
		add(s.job, s.start, s.end)
	}
	slices.SortFunc(out, func(a, b Overlap) int { return strings.Compare(a.JobID, b.JobID) })
	return out
}

// setDrain stops new jobs until Recover verifies the idle account.
func (e *Engine) setDrain(reason string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.drain == "" {
		e.drain = reason
	}
	e.idlePending = true
}

// LaneReady reports whether a new job could start beside the running ones:
// ErrDrain when the engine drains or an unattributed job-account process is
// present (which then drains it), ErrBusy when every lane is taken or an
// exclusive job runs. With one lane or no job running it is nil: the next
// start is admitted by the full admission. A passing census is reused for
// laneReadyReuse.
func (e *Engine) LaneReady(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ErrClosed
	}
	if e.drain != "" {
		reason := e.drain
		e.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrDrain, reason)
	}
	running := len(e.running)
	exclusive := false
	for _, r := range e.running {
		exclusive = exclusive || r.exclusive
	}
	fresh := e.options.Now().Sub(e.readyAt) < laneReadyReuse
	e.mu.Unlock()
	if !e.laneMode() || running == 0 {
		return nil
	}
	if running >= e.lanes() || exclusive {
		return ErrBusy
	}
	if fresh {
		return nil
	}
	lanes, ok := e.options.Runner.(laneRunner)
	if !ok {
		return ErrBusy
	}
	residue, err := lanes.Residue(ctx)
	if err != nil {
		return err
	}
	if len(residue) != 0 {
		e.setDrain(fmt.Sprintf("%d unattributed job-account process(es) while jobs run", len(residue)))
		// The caller logs this error on the host only; the processes make the
		// drain diagnosable there.
		return fmt.Errorf("%w: %d unattributed job-account process(es): %s", ErrDrain, len(residue), residueList(residue))
	}
	e.mu.Lock()
	e.readyAt = e.options.Now()
	e.mu.Unlock()
	return nil
}

const laneReadyReuse = 15 * time.Second

// Running reports how many jobs execute now.
func (e *Engine) Running() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.running)
}

// laneRunner is the runner's lane interface; New refuses lanes without it.
func (e *Engine) laneRunner() laneRunner {
	lanes, _ := e.options.Runner.(laneRunner)
	return lanes
}

// accountQuiesce stops job processes for jobID: every non-baseline job-UID
// process when jobID holds the whole account (or with one lane, or for
// recovery's jobID ""), else only jobID's labelled processes.
func (e *Engine) accountQuiesce(ctx context.Context, jobID string) error {
	if jobID == "" || !e.laneMode() || e.holdsAccount(jobID) {
		return e.options.Runner.Quiesce(ctx)
	}
	return e.laneRunner().QuiesceJob(ctx, jobID)
}

func (e *Engine) holdsAccount(jobID string) bool {
	if !e.laneMode() {
		return true
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.accountHeld == jobID
}

// siblingManifests reports whether every resource manifest in names belongs
// to another running job: any other manifest is unrecovered state.
func (e *Engine) siblingManifests(jobID string, names []string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, name := range names {
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || id == jobID || e.running[id] == nil {
			return false
		}
	}
	return true
}

// laneResidue counts unattributed job-account processes after a job's lane
// quiesce beside running jobs. Attribution is not complete (a child
// reparented before it was labelled, or whose lineage could not be read, is
// unattributed), so they may be the job's own: the job records them (idle
// verdict "deferred", cleanup_ok kept) and the engine drains. The worker
// client holds such a job's completion until the idle Recover's full
// quiesce and admission give the verdict (Client.Run). A count its deadline
// cut short observed nothing and defers the same way (deferred, #150); a
// count that failed otherwise leaves the job's cleanup unverified.
func (e *Engine) laneResidue(ctx context.Context, jobID string, result *Result) (deferred string, err error) {
	residue, err := e.laneRunner().Residue(ctx)
	if inspectionCut(err) != nil {
		log.Printf("worker job %s lane cleanup verification deferred to the idle check: %v", jobID, err)
		return "unattributed process census cut short after job " + jobID, nil
	}
	if err != nil {
		return "", errors.Join(ErrCleanup, err)
	}
	result.Concurrency.UnattributedResidue = len(residue)
	if len(residue) != 0 {
		log.Printf("worker job %s lane cleanup deferred to the idle quiesce: %d unattributed job-account process(es): %s", jobID, len(residue), residueList(residue))
		e.setDrain(fmt.Sprintf("%d unattributed job-account process(es) after job %s", len(residue), jobID))
	}
	return "", nil
}

// residueList joins at most contaminationEntries residue entries.
func residueList(residue []string) string {
	list := strings.Join(residue[:min(len(residue), contaminationEntries)], "; ")
	if more := len(residue) - contaminationEntries; more > 0 {
		list += fmt.Sprintf("; +%d more", more)
	}
	return list
}

// finishLane records jobID's lane verdict before it leaves: its overlaps,
// and its idle verdict. A cleanup that is not verified drains the engine,
// and a job that ended beside others leaves the full-account check to the
// next idle Recover. A verified cleanup of a job alone is that idle check.
// Unattributed residue beside others defers the verdict to that check, and
// so does deferred, why a job's own successful cleanup could not be
// verified (its final barrier, its final admission alone or its residue
// census beside others was cut short by its deadline); the client waits for
// that check before it completes the job. deferred drains the engine at any
// lane count.
func (e *Engine) finishLane(jobID string, alone bool, deferred string, result *Result) {
	c := result.Concurrency
	c.OverlappedJobs = e.overlaps(jobID)
	if !alone && result.CleanupOK && e.checkQuarantine() != nil {
		// Another job's survivor quarantined the account while this one ran.
		result.CleanupOK = false
	}
	switch {
	case !result.CleanupOK, deferred != "":
		c.IdleVerdict = IdleDeferred
	case alone:
		c.IdleVerdict = IdleClean
	case c.UnattributedResidue != 0:
		c.IdleVerdict = IdleDeferred
	default:
		c.IdleVerdict = IdleNotRequired
	}
	if deferred != "" {
		e.setDrain(deferred)
	}
	if !e.laneMode() {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !result.CleanupOK {
		if e.drain == "" {
			e.drain = "job " + jobID + " cleanup unverified"
		}
		e.idlePending = true
	} else if alone && deferred == "" {
		e.drain, e.idlePending = "", false
	} else {
		e.idlePending = true
	}
}
