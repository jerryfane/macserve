package worker

import (
	"context"
	"log"
	"sync"
	"syscall"
	"time"
)

// jobControlRunner is the optional runner interface for per-job administrative
// pause/resume (SIGSTOP/SIGCONT) and Darwin background QoS.
type jobControlRunner interface {
	SetJobPaused(ctx context.Context, jobID string, paused bool) error
	ApplyJobQoS(ctx context.Context, jobID string, mode string) error
	ClearJobControl(jobID string)
}

// movableDeadline cancels a context when its deadline elapses, while allowing
// the deadline to freeze while paused and advance on resume. It implements
// context.Context directly (without embedding a cancelCtx) so child contexts
// observe its dynamic Deadline() and exact Err() (DeadlineExceeded vs Canceled).
type movableDeadline struct {
	mu         sync.Mutex
	parent     context.Context
	stopParent func() bool
	done       chan struct{}
	err        error
	deadline   time.Time
	paused     bool
	stopped    bool
	timer      *time.Timer
}

func (m *movableDeadline) Deadline() (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.paused || m.deadline.IsZero() {
		return time.Time{}, false
	}
	return m.deadline, true
}

func (m *movableDeadline) Done() <-chan struct{} {
	return m.done
}

func (m *movableDeadline) Err() error {
	m.mu.Lock()
	err := m.err
	m.mu.Unlock()
	return err
}

func (m *movableDeadline) Value(key any) any {
	return m.parent.Value(key)
}

func (m *movableDeadline) finishLocked(err error) {
	if m.err != nil {
		return
	}
	m.err = err
	m.stopped = true
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	close(m.done)
}

func newMovableDeadline(parent context.Context, deadline time.Time) (context.Context, *movableDeadline) {
	md := &movableDeadline{
		parent:   parent,
		done:     make(chan struct{}),
		deadline: deadline,
	}
	md.stopParent = context.AfterFunc(parent, func() {
		md.mu.Lock()
		md.finishLocked(parent.Err())
		md.mu.Unlock()
	})
	md.mu.Lock()
	if err := parent.Err(); err != nil {
		md.finishLocked(err)
	} else {
		md.armLocked()
	}
	md.mu.Unlock()
	return md, md
}

func (m *movableDeadline) armLocked() {
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if m.stopped || m.paused || m.deadline.IsZero() {
		return
	}
	remaining := time.Until(m.deadline)
	if remaining <= 0 {
		m.finishLocked(context.DeadlineExceeded)
		return
	}
	m.timer = time.AfterFunc(remaining, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.stopped || m.paused {
			return
		}
		if !time.Now().Before(m.deadline) {
			m.finishLocked(context.DeadlineExceeded)
			return
		}
		m.armLocked()
	})
}

// Update freezes the deadline timer when paused is true, or updates the
// deadline (never moving it earlier) and re-arms the timer when resumed.
func (m *movableDeadline) Update(deadline time.Time, paused bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	if !deadline.IsZero() && deadline.After(m.deadline) {
		m.deadline = deadline
	}
	m.paused = paused
	m.armLocked()
}

// Stop stops the timer and cancels the context.
func (m *movableDeadline) Stop() {
	m.mu.Lock()
	m.finishLocked(context.Canceled)
	stopParent := m.stopParent
	m.mu.Unlock()
	if stopParent != nil {
		stopParent()
	}
}

func (e *Engine) initJobControl(jobID string, parent context.Context, deadline time.Time) (context.Context, func()) {
	ctx, md := newMovableDeadline(parent, deadline)
	e.mu.Lock()
	if e.controls == nil {
		e.controls = map[string]*movableDeadline{}
	}
	e.controls[jobID] = md
	e.mu.Unlock()
	return ctx, func() {
		md.Stop()
		e.mu.Lock()
		delete(e.controls, jobID)
		e.mu.Unlock()
		if cr, ok := e.options.Runner.(jobControlRunner); ok {
			cr.ClearJobControl(jobID)
		}
	}
}

// ApplyJobControl applies the controller's heartbeat control state (extended
// deadline, pause/resume, and QoS mode) to a running job.
func (e *Engine) ApplyJobControl(ctx context.Context, jobID string, deadline time.Time, paused bool, qos string) {
	e.mu.Lock()
	md := e.controls[jobID]
	e.mu.Unlock()
	if md != nil {
		md.Update(deadline, paused)
	}
	cr, ok := e.options.Runner.(jobControlRunner)
	if !ok {
		return
	}
	if err := cr.SetJobPaused(ctx, jobID, paused); err != nil {
		log.Printf("worker job %s pause=%t control: %v", jobID, paused, err)
	}
	if err := cr.ApplyJobQoS(ctx, jobID, qos); err != nil {
		log.Printf("worker job %s qos=%q control: %v", jobID, qos, err)
	}
}

func (r *nativeRunner) isJobPaused(jobID string) bool {
	if jobID == "" {
		return false
	}
	r.controlMu.Lock()
	paused := r.pausedJobs[jobID]
	r.controlMu.Unlock()
	return paused
}

func (r *nativeRunner) jobProcesses(ctx context.Context, jobID string) ([]processSample, error) {
	samples, err := r.identities(ctx)
	if err != nil {
		return nil, err
	}
	if r.lanes != nil && r.lanes.has(jobID) {
		r.lanes.update(samples)
		mine, _, _ := r.lanes.classify(samples, jobID)
		return mine, nil
	}
	if r.scope != nil {
		c, err := r.scope.census(ctx, samples)
		if err != nil {
			return nil, err
		}
		return c.residual, nil
	}
	return nil, nil
}

func (r *nativeRunner) signalJobProcess(ctx context.Context, p processSample, sig syscall.Signal) error {
	if r.signalProcess != nil {
		return r.signalProcess(ctx, p, sig)
	}
	if r.kill != nil {
		err := r.kill(p.pid, sig)
		if signalSettled(err) {
			return nil
		}
		return err
	}
	return nil
}

func (r *nativeRunner) SetJobPaused(ctx context.Context, jobID string, paused bool) error {
	if jobID == "" {
		return nil
	}
	r.controlMu.Lock()
	if r.pausedJobs == nil {
		r.pausedJobs = map[string]bool{}
	}
	wasPaused := r.pausedJobs[jobID]
	r.pausedJobs[jobID] = paused
	if !paused && !wasPaused {
		r.controlMu.Unlock()
		return nil
	}
	r.controlMu.Unlock()

	if paused {
		mine, err := r.jobProcesses(ctx, jobID)
		if err != nil {
			return err
		}
		var firstErr error
		for _, p := range mine {
			key := processInstance{p.pid, p.start}
			r.controlMu.Lock()
			already := r.pausedProcs[jobID][key]
			r.controlMu.Unlock()
			if already {
				continue
			}
			if err := r.signalJobProcess(ctx, p, syscall.SIGSTOP); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			r.controlMu.Lock()
			if r.pausedProcs == nil {
				r.pausedProcs = map[string]map[processInstance]bool{}
			}
			if r.pausedProcs[jobID] == nil {
				r.pausedProcs[jobID] = map[processInstance]bool{}
			}
			r.pausedProcs[jobID][key] = true
			r.controlMu.Unlock()
		}
		return firstErr
	}

	// Resuming: SIGCONT every currently labelled process and any previously
	// stopped process instance (identity-checked by _job-signal).
	mine, err := r.jobProcesses(ctx, jobID)
	targets := map[processInstance]processSample{}
	for _, p := range mine {
		targets[processInstance{p.pid, p.start}] = p
	}
	r.controlMu.Lock()
	prev := r.pausedProcs[jobID]
	delete(r.pausedProcs, jobID)
	r.controlMu.Unlock()
	for key := range prev {
		if _, ok := targets[key]; !ok {
			targets[key] = processSample{pid: key.pid, start: key.start}
		}
	}
	firstErr := err
	for _, p := range targets {
		if sigErr := r.signalJobProcess(ctx, p, syscall.SIGCONT); sigErr != nil && firstErr == nil {
			firstErr = sigErr
		}
	}
	return firstErr
}

// ApplyJobQoS puts a job's processes into Darwin background QoS, or takes them
// out again. A forked child inherits the setting from its parent, so "normal"
// restores every current process of the job, not only those set here. That
// never lifts a process that chose background itself: the kernel keeps its own
// setting apart.
//
// Each heartbeat makes one pass over the processes not yet set. The return to
// normal ends with the first pass that sees no new process: one forked before
// its parent was restored shows up in the next pass. A build that keeps
// starting processes can keep the passes going until it ends.
func (r *nativeRunner) ApplyJobQoS(ctx context.Context, jobID string, mode string) error {
	if jobID == "" || r.qosProcess == nil {
		return nil
	}
	background := mode == "background"
	r.controlMu.Lock()
	state := r.qosApplied[jobID]
	if state == nil && !background {
		r.controlMu.Unlock()
		return nil
	}
	if state == nil || state.background != background {
		state = &jobQoS{background: background, done: map[processInstance]bool{}}
		if r.qosApplied == nil {
			r.qosApplied = map[string]*jobQoS{}
		}
		r.qosApplied[jobID] = state
	}
	r.controlMu.Unlock()
	if !background {
		mode = "normal"
	}
	found, err := r.setJobQoS(ctx, jobID, mode, state.done)
	if err != nil || found || background {
		return err
	}
	r.controlMu.Lock()
	delete(r.qosApplied, jobID)
	r.controlMu.Unlock()
	return nil
}

// setJobQoS sets mode on the job's current processes that are not in done, and
// adds them to it. It reports whether there were any.
func (r *nativeRunner) setJobQoS(ctx context.Context, jobID, mode string, done map[processInstance]bool) (found bool, firstErr error) {
	mine, err := r.jobProcesses(ctx, jobID)
	if err != nil {
		return false, err
	}
	for _, p := range mine {
		key := processInstance{p.pid, p.start}
		if done[key] {
			continue
		}
		found = true
		if err := r.qosProcess(ctx, p, mode); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		done[key] = true
	}
	return found, firstErr
}

func (r *nativeRunner) ClearJobControl(jobID string) {
	if jobID == "" {
		return
	}
	r.controlMu.Lock()
	delete(r.pausedJobs, jobID)
	delete(r.pausedProcs, jobID)
	delete(r.qosApplied, jobID)
	r.controlMu.Unlock()
}

func (r *nativeRunner) resumeAllPaused(ctx context.Context) {
	r.controlMu.Lock()
	var ids []string
	for id, paused := range r.pausedJobs {
		if paused {
			ids = append(ids, id)
		}
	}
	for id := range r.pausedProcs {
		if !r.pausedJobs[id] {
			ids = append(ids, id)
		}
	}
	r.controlMu.Unlock()
	for _, id := range ids {
		_ = r.SetJobPaused(ctx, id, false)
	}
}
