package controller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"slices"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/protocol"
)

func (c *Controller) register(ctx context.Context, registration protocol.Registration) error {
	if !safeID(registration.Epoch) || !registration.Quiescent || registration.Lanes < 0 || registration.Lanes > model.MaxConcurrentJobs {
		return store.ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return ErrNotReady
	}
	if err := c.fenceUndelivered(ctx, registration.Epoch); err != nil {
		return err
	}
	if err := c.options.Store.RegisterWorker(ctx, registration.Epoch); err != nil {
		return err
	}
	c.epoch = registration.Epoch
	c.workerLanes = max(registration.Lanes, 1)
	c.workerIdle = len(c.active) == 0
	c.seen(c.options.Now())
	return nil
}

// fenceUndelivered ends, before a new worker epoch registers, every lease of
// an older epoch never delivered. One worker epoch serves every lane and
// cannot change under a live job, but a new epoch is a worker that recovered
// quiescence holding no lease: the older epoch's worker is gone (restarted,
// or drained). Its leases never delivered would otherwise hold their lanes,
// and refuse this registration, until their deadline. A delivered lease is
// work the worker may still clean up: it keeps its heartbeat and cleanup
// windows, and the registration is refused (ErrTransition) until they end it.
// A lease still preparing is cancelled and refuses with ErrNotReady until
// prepare ends it. Callers hold c.mu, which is released around source removal.
func (c *Controller) fenceUndelivered(ctx context.Context, epoch string) error {
	var stale []*execution
	for _, a := range c.active {
		if a.job.WorkerEpoch == epoch {
			continue
		}
		if a.offered {
			return store.ErrTransition
		}
		stale = append(stale, a)
	}
	if len(stale) == 0 {
		return nil
	}
	// A replaced epoch never registers again; it must not end the leases
	// of the epoch that replaced it.
	if fenced, err := c.options.Store.EpochFenced(ctx, epoch); err != nil {
		return err
	} else if fenced {
		return store.ErrLease
	}
	// The fence is durable before c.mu is released: the older epoch can
	// neither register again (restoring c.epoch) nor be offered these
	// leases while their sources are removed, and prepare ends its
	// preparations as fenced.
	for _, a := range stale {
		if err := c.options.Store.FenceEpoch(ctx, a.job.WorkerEpoch); err != nil {
			return err
		}
	}
	c.epoch = ""
	preparing := false
	for _, a := range stale {
		a.fencing = true
		a.cancel()
		if !a.ready {
			preparing = true
			continue
		}
		job, err := c.options.Store.Get(ctx, a.job.ID)
		if err != nil {
			return err
		}
		c.endUndelivered(ctx, a, job, c.options.Now())
		if c.closed {
			return ErrNotReady
		}
	}
	if preparing {
		return ErrNotReady
	}
	// c.mu was released: refuse unless every older lease has ended.
	for _, a := range c.active {
		if a.job.WorkerEpoch != epoch {
			return store.ErrTransition
		}
	}
	return nil
}

// endUndelivered ends a's prepared lease never delivered: it removes the
// source, then records why the lease was not delivered. a is never offered
// from now on. Callers hold c.mu, which is released around the removal.
func (c *Controller) endUndelivered(ctx context.Context, a *execution, job model.Job, now time.Time) {
	a.fencing = true
	c.mu.Unlock()
	cleanupErr := c.removeSource(job.ID)
	c.mu.Lock()
	// A lease delivered before the fence is live work: checkExecution's
	// heartbeat and cleanup windows end it, not a preparation failure.
	if !c.holds(a) || a.offered {
		return
	}
	state, reason := model.Cancelled, "cancelled before lease delivery"
	if job.Deadline != nil && !now.Before(*job.Deadline) {
		state = model.TimedOut
	} else if !job.CancelRequested {
		state, reason = model.Interrupted, fencedBeforeDelivery
	}
	if c.options.Store.FailPreparation(ctx, job.ID, job.LeaseToken, state, cleanupErr == nil, reason, now) == nil {
		c.release(a)
		if cleanupErr != nil {
			c.epoch = ""
		}
	}
}

// undeliveredWait is how long a prepared lease may wait beside a delivered
// sibling for its worker to ask for work (/next) before it returns to the
// queue. A worker polls every poll_seconds (at most 30 s) while it has a free
// lane; it stops asking only while it drains (an unattributed job-account
// process beside a running job), which lasts until the sibling ends.
const undeliveredWait = time.Minute

// requeuedUndelivered is the reason of a job a requeued lease returned to
// the queue.
const requeuedUndelivered = "returned to queue: the worker stopped asking for another lane before delivery"

// workerStoppedAsking reports whether a's prepared lease has waited
// undeliveredWait beside a delivered sibling of its epoch without the worker
// asking for work. A lease with no delivered sibling is never requeued: an
// idle worker runs its idle Recover before asking, however long it takes.
// Callers hold c.mu.
func (c *Controller) workerStoppedAsking(a *execution, now time.Time) bool {
	if a.fencing || now.Sub(a.readyAt) < undeliveredWait || now.Sub(c.lastNext) < undeliveredWait {
		return false
	}
	return slices.ContainsFunc(c.active, func(b *execution) bool { return b != a && b.offered && b.job.WorkerEpoch == a.job.WorkerEpoch })
}

// requeueUndelivered returns a's prepared lease, never delivered, to the
// queue (returnToQueue): the job waits as queued, at no cost to its deadline,
// until the worker asks again. A lease whose requeue failed ends
// interrupted: its source is gone, so it can no longer be delivered.
// Callers hold c.mu, which is released around the source removal.
func (c *Controller) requeueUndelivered(ctx context.Context, a *execution, job model.Job, now time.Time) {
	outcome, err := c.returnToQueue(ctx, a, job, requeuedUndelivered, now, false)
	switch {
	case outcome == returnRequeued:
		log.Printf("controller returned undelivered lease to the queue: job=%s lane=%d: no work request for %s beside a running lane", job.ID, job.Lane, undeliveredWait)
	case err != nil && c.holds(a) && !errors.Is(err, errSourceKept):
		log.Printf("controller undelivered lease requeue failed: job=%s: %v", job.ID, err)
		if err := c.options.Store.FailPreparation(ctx, job.ID, job.LeaseToken, model.Interrupted, true, "undelivered lease could not return to the queue", now); err != nil {
			log.Printf("controller undelivered lease could not end: job=%s: %v", job.ID, err)
			return
		}
		c.release(a)
	}
}

// queueReturn is what returnToQueue did with a lease.
type queueReturn int

const (
	// returnUnchanged: the lease was not ended here. It is no longer held
	// or its delivery changed while c.mu was released, or a store call
	// failed (returnToQueue's error) and it is still active.
	returnUnchanged queueReturn = iota
	// returnBusy: another caller is ending the lease (a.returning); nothing
	// was touched, its source included.
	returnBusy
	// returnRequeued: the job is queued again (committed).
	returnRequeued
	// returnEnded: the source could not be removed; the lease ended
	// interrupted and the epoch is fenced (committed).
	returnEnded
)

// errSourceKept is returnToQueue's failure to end a lease whose source it
// could not remove: the lease is still active and its source may remain.
var errSourceKept = errors.New("lease source removal failed and the lease could not end")

// returnToQueue returns a's lease of job, still preparing, to the queue: its
// source is removed and the job waits as queued with reason, keeping its id,
// sequence, attempt and check run, until a worker claims it in fair order
// with a new lease and deadline. delivered is whether the worker received
// the lease: the worker then refused it while draining, and its epoch is
// fenced with the requeue (Store.RequeueFenced), so only the epoch the
// worker registers after its idle check claims again. One caller at a time
// owns the ending of a lease (a.returning): the source is removed by job
// id, so a second caller removing it after the owner requeued could delete
// the source of the job's next lease; a second caller returns returnBusy
// without touching anything. A source that could not be removed ends the
// lease interrupted and fences the epoch, as endUndelivered does. A failed
// store call leaves a active (with a.fencing set) for the caller and returns
// its error. Callers hold c.mu, which is released around the removal.
func (c *Controller) returnToQueue(ctx context.Context, a *execution, job model.Job, reason string, now time.Time, delivered bool) (queueReturn, error) {
	if a.returning {
		return returnBusy, nil
	}
	a.returning, a.fencing = true, true
	defer func() { a.returning = false }()
	c.mu.Unlock()
	cleanupErr := c.removeSource(job.ID)
	c.mu.Lock()
	if !c.holds(a) || a.offered != delivered {
		return returnUnchanged, nil
	}
	if cleanupErr != nil {
		if err := c.options.Store.FailPreparation(ctx, job.ID, job.LeaseToken, model.Interrupted, false, "lease source removal failed", now); err != nil {
			return returnUnchanged, fmt.Errorf("%w: %w", errSourceKept, err)
		}
		a.cancel()
		c.release(a)
		c.epoch = ""
		return returnEnded, nil
	}
	requeue := c.options.Store.Requeue
	if delivered {
		requeue = c.options.Store.RequeueFenced
	}
	if err := requeue(ctx, job.ID, job.LeaseToken, reason, now); err != nil {
		return returnUnchanged, err
	}
	if delivered && c.epoch == job.WorkerEpoch {
		c.epoch = ""
	}
	a.cancel()
	c.release(a)
	return returnRequeued, nil
}

// DefaultSimulatorStartGap staggers the starts of simulator jobs. A simulator
// job is starting from its claim until the worker reports it running or until
// the gap after its lease was delivered, whichever comes first;
// while one is, no other simulator job is claimed (store.Claim's
// holdSimulators). The worker reports running only after source extraction,
// toolchain observation, the simulator's boot and the prepare commands (a
// template's build-for-testing or build), so running alone would hold the
// next start for a whole build; the delivery bound releases it once the boot
// is over. Evidence on the Studio: four simulator jobs claimed within 8 s
// slowed every maintenance probe past its deadline for about 50 s, until the
// last valid health expired and readiness cancelled them, while jobs that
// started one at a time did not; booting simulators kept the GUI-baseline
// check near the probe deadline for over 40 s (#108). A minute after delivery
// one job's boot is over before the next job's begins, and six lanes fill in
// about five minutes.
//
// An administrator may widen the gap up to MaxSimulatorStartGap at run time
// (SetSimulatorStartGap), to keep a job's build and first tests apart from the
// next start as well. A wider gap therefore always runs its full length after
// the delivery: a job that reports running does not end it.
const (
	DefaultSimulatorStartGap = time.Minute
	MaxSimulatorStartGap     = 5 * time.Minute
)

// SetSimulatorStartGap sets the gap in whole seconds, from
// DefaultSimulatorStartGap to MaxSimulatorStartGap. It applies to the jobs
// already starting too, and only until the controller restarts, which
// returns to the default.
func (c *Controller) SetSimulatorStartGap(seconds int) error {
	if seconds < int(DefaultSimulatorStartGap/time.Second) || seconds > int(MaxSimulatorStartGap/time.Second) {
		return store.ErrInvalid
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.simulatorStartGap = time.Duration(seconds) * time.Second
	return nil
}

// startingSimulator reports whether a, whose current record is job, is a
// simulator job still starting under gap (DefaultSimulatorStartGap): not
// delivered, or delivered less than gap ago and, under the default gap, not
// yet running. Callers hold c.mu.
func startingSimulator(a *execution, job model.Job, now time.Time, gap time.Duration) bool {
	if !job.Request.Kind.UsesSimulator() || a.offered && now.Sub(a.offeredAt) >= gap {
		return false
	}
	return job.State == model.Preparing || gap > DefaultSimulatorStartGap
}

// next hands out at most one lease per call. running lists the jobs the worker
// executes in any phase: an offered lease still preparing is offered again only
// when the worker does not run it, meaning the earlier response was lost. A
// worker before lanes sends none and runs one job, so its preparing lease is
// always offered again. Otherwise a job is claimed when a lane is free; a
// simulator job only while no other is starting (startingSimulator).
func (c *Controller) next(ctx context.Context, epoch string, running []string) (*protocol.Lease, error) {
	gate, err := c.options.Gate(ctx)
	if err != nil {
		return nil, ErrNotReady
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrNotReady
	}
	if epoch == "" || c.epoch != epoch {
		return nil, store.ErrLease
	}
	c.lastNext = c.options.Now()
	c.seen(c.lastNext)
	if len(c.active) == 0 {
		c.workerIdle = true
	}
	if gate.CancelActive && len(c.active) > 0 {
		if err := c.cancelForGate(ctx, gate, nil, c.options.Now()); err != nil {
			return nil, err
		}
	}
	service, err := c.options.Store.ServiceState(ctx)
	if err != nil {
		return nil, err
	}
	if service.Quarantined || service.Paused && len(c.active) == 0 {
		return nil, nil
	}
	var offer *execution
	var lease *protocol.Lease
	starting := false
	for _, a := range c.active {
		job, err := c.options.Store.Get(ctx, a.job.ID)
		if err != nil {
			return nil, err
		}
		c.noteCancel(job)
		if now := c.options.Now(); job.Deadline != nil && !a.judgedAt(now).Before(*job.Deadline) {
			if _, err := c.cancelJob(ctx, job, "job deadline exceeded", model.CancelReason{Source: model.CancelDeadline}, now); err != nil {
				return nil, err
			}
			continue
		}
		starting = starting || startingSimulator(a, job, c.options.Now(), c.simulatorStartGap)
		// A preparing lease may be retried when its HTTP response was lost. Running
		// and finalizing leases are never handed out a second time, nor is a
		// lease being fenced or claimed by another epoch.
		if offer != nil || !a.ready || a.fencing || job.WorkerEpoch != epoch || job.State != model.Preparing || job.CancelRequested || a.offered && slices.Contains(running, job.ID) {
			continue
		}
		offer, lease = a, &protocol.Lease{Job: job, Token: job.LeaseToken, Source: a.source.Source}
	}
	if offer != nil {
		// Every delivery starts the lease's heartbeat window anew: the
		// worker counts its window from when it asked for the lease it
		// received (#174), and a resent offer is one the worker asked for.
		c.beatMu.Lock()
		if !offer.offered {
			offer.offered = true
			offer.offeredAt = c.options.Now()
		}
		offer.heartbeat = c.options.Now()
		c.beatMu.Unlock()
		return lease, nil
	}
	// A held completion waits for the worker's idle check: nothing new
	// starts beside the processes it waits on.
	if slices.ContainsFunc(c.active, func(a *execution) bool { return !a.heldAt.IsZero() }) {
		return nil, nil
	}
	lanes := c.lanes()
	if !gate.Ready || gate.CancelActive || len(c.active) >= lanes {
		return nil, nil
	}
	job, err := c.options.Store.Claim(ctx, epoch, c.options.Now(), lanes, starting, gate)
	if errors.Is(err, store.ErrNoJob) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	duration := min(c.options.SourceTimeout, job.Deadline.Sub(c.options.Now()))
	prepCtx, cancel := context.WithTimeout(c.ctx, duration)
	a := &execution{job: job, cancel: cancel}
	c.beatMu.Lock()
	c.active = append(c.active, a)
	c.beatMu.Unlock()
	c.prep.Add(1)
	go c.prepare(prepCtx, a)
	return nil, nil
}

func (c *Controller) prepare(ctx context.Context, a *execution) {
	defer c.prep.Done()
	if c.options.BeforeDispatch != nil {
		if err := c.options.BeforeDispatch(ctx, a.job); err != nil {
			state, reason := model.Cancelled, "dispatch admission revalidation failed"
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				state, reason = model.TimedOut, "dispatch admission revalidation deadline exceeded"
			}
			var refusal DispatchCancel
			cancelled := state == model.Cancelled && errors.As(err, &refusal)
			a.cancel()
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.holds(a) {
				now := c.options.Now()
				if cancelled {
					err = c.options.Store.CancelPreparation(context.Background(), a.job.ID, a.job.LeaseToken, reason, refusal.Cause, now)
				} else {
					err = c.options.Store.FailPreparation(context.Background(), a.job.ID, a.job.LeaseToken, state, true, reason, now)
				}
				if err == nil {
					c.release(a)
				}
			}
			return
		}
	}
	// A consumer whose test products left the pool ends here, cleanly and
	// before anything is created for it: there is nothing to run.
	if ref := a.job.Request.Products; ref != nil {
		product, err := c.options.Store.GetProduct(ctx, ref.SHA256)
		if errors.Is(err, store.ErrNotFound) || err == nil && product.EvictedAt != nil {
			a.cancel()
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.holds(a) {
				if failErr := c.options.Store.FailPreparation(context.Background(), a.job.ID, a.job.LeaseToken, model.Failed, true, store.ErrProductsUnavailable.Error(), c.options.Now()); failErr == nil {
					c.release(a)
				}
			}
			return
		}
	}
	// Authorize before recording source debt, but persist the intent before
	// Prepare can create anything. Recovery therefore still covers crashes.
	if err := c.options.Store.RequireSourceCleanup(ctx, a.job.ID); err != nil {
		a.cancel()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.holds(a) {
			if failErr := c.options.Store.FailPreparation(context.Background(), a.job.ID, a.job.LeaseToken, model.Failed, true, "source cleanup intent could not be persisted", c.options.Now()); failErr == nil {
				c.release(a)
			}
		}
		return
	}
	descriptor, err := c.options.Source.Prepare(ctx, a.job)
	if err == nil {
		err = validateSource(ctx, descriptor, a.job.Request.SHA)
	}
	if err == nil {
		err = ctx.Err()
	}
	// A cancellation recorded after this read is ended by checkExecution
	// (an undelivered lease) and refused by next.
	job, getErr := c.options.Store.Get(context.Background(), a.job.ID)
	err = errors.Join(err, getErr)
	c.mu.Lock()
	if err == nil && !job.CancelRequested && !c.closed {
		a.source = descriptor
		a.ready = true
		a.readyAt = c.options.Now()
		c.mu.Unlock()
		return
	}
	a.cancel()
	c.mu.Unlock()
	cleanupErr := c.removeSource(a.job.ID)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.holds(a) {
		return
	}
	state, reason := model.Failed, "source preparation failed"
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || job.Deadline != nil && !c.options.Now().Before(*job.Deadline) {
		state, reason = model.TimedOut, "source preparation deadline exceeded"
	} else if job.CancelRequested || c.closed {
		state, reason = model.Cancelled, "source preparation cancelled"
	} else if c.epoch != a.job.WorkerEpoch {
		state, reason = model.Interrupted, fencedBeforeDelivery
	}
	if failErr := c.options.Store.FailPreparation(context.Background(), a.job.ID, a.job.LeaseToken, state, cleanupErr == nil, reason, c.options.Now()); failErr == nil {
		c.release(a)
		if cleanupErr != nil {
			c.epoch = ""
		}
	}
}

// slowMaintenance is how long a sweep or prune may take before it is logged.
const slowMaintenance = 2 * time.Second

func (c *Controller) monitor() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	sweep := time.NewTicker(time.Minute)
	defer sweep.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-ticker.C:
			c.checkActive(c.ctx)
		case <-sweep.C:
			if err := c.sweep(c.ctx); err != nil && c.ctx.Err() == nil {
				log.Printf("controller sweep failed: %v", err)
			}
		}
	}
}

// fencedBeforeDelivery ends a lease never delivered because its worker epoch
// was fenced (a sibling lane's cleanup failed, its heartbeat was lost, or the
// worker registered a new epoch): the draining or restarted worker can no
// longer ask for it, and it would hold its lane and keep the worker's next
// epoch from registering until its deadline.
const fencedBeforeDelivery = "worker epoch fenced before lease delivery"

// checkActive reads the active jobs without c.mu, so a slow store holds
// neither the worker's requests nor its heartbeats behind it; only their
// cancellations take c.mu.
func (c *Controller) checkActive(ctx context.Context) {
	gate, gateErr := c.options.Gate(ctx)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.noteGate(gate, gateErr)
	executions := slices.Clone(c.active)
	now := c.options.Now()
	c.mu.Unlock()
	jobs := make([]model.Job, len(executions))
	for i, a := range executions {
		job, err := c.options.Store.Get(ctx, a.job.ID)
		if err != nil {
			return
		}
		jobs[i] = job
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	// Enforce admin QoS auto-revert (30 min) and pause auto-resume (30 min)
	// before checking deadlines.
	for i, a := range executions {
		if !c.holds(a) {
			continue
		}
		if a.qos == protocol.QoSBackground && !a.qosUntil.IsZero() && !now.Before(a.qosUntil) {
			c.beatMu.Lock()
			a.qos = ""
			a.qosUntil = time.Time{}
			c.beatMu.Unlock()
		}
		if a.paused && !a.pausedAt.IsZero() && !now.Before(a.pausedAt.Add(AdminPauseMaxDuration)) {
			if extended, err := c.resumeExecution(ctx, a, now); err == nil {
				d := extended
				jobs[i].Deadline = &d
			}
		}
		if a.job.Deadline != nil && (jobs[i].Deadline == nil || a.job.Deadline.After(*jobs[i].Deadline)) {
			d := *a.job.Deadline
			jobs[i].Deadline = &d
		}
	}
	// A job past its deadline records the deadline as its cause before any
	// readiness cancellation can.
	for i, a := range executions {
		if job := jobs[i]; c.holds(a) && job.Deadline != nil && !a.judgedAt(now).Before(*job.Deadline) {
			if _, err := c.cancelJob(ctx, job, "job deadline exceeded", model.CancelReason{Source: model.CancelDeadline}, now); err != nil {
				c.mu.Unlock()
				return
			}
		}
	}
	if len(executions) > 0 && (gate.CancelActive || gateErr != nil) {
		if c.cancelForGate(ctx, gate, gateErr, now) != nil {
			c.mu.Unlock()
			return
		}
	}
	c.mu.Unlock()
	for _, a := range executions {
		c.checkExecution(ctx, a, now)
	}
}

// checkExecution enforces one execution's cancellation, delivery and
// heartbeat windows; a lost heartbeat fails only that job and fences the
// epoch, while sibling lanes continue on their own leases. Its store read
// runs without c.mu.
func (c *Controller) checkExecution(ctx context.Context, a *execution, now time.Time) {
	job, err := c.options.Store.Get(ctx, a.job.ID)
	if err != nil {
		return
	}
	c.noteCancel(job)
	c.mu.Lock()
	if c.closed || !c.holds(a) {
		c.mu.Unlock()
		return
	}
	if a.job.Deadline != nil && (job.Deadline == nil || a.job.Deadline.After(*job.Deadline)) {
		d := *a.job.Deadline
		job.Deadline = &d
	}
	deadline := job.Deadline != nil && !a.judgedAt(now).Before(*job.Deadline)
	if job.CancelRequested && a.cancellingSince.IsZero() {
		a.cancellingSince = now
		// A late monitor tick must not restart the worker's cleanup budget.
		if deadline && job.Deadline.Before(a.cancellingSince) {
			a.cancellingSince = *job.Deadline
		}
	}
	if !a.offered {
		fenced := c.epoch != job.WorkerEpoch
		if job.CancelRequested || fenced {
			a.cancel()
		}
		if !a.ready || !job.CancelRequested && !fenced {
			if a.ready && !job.CancelRequested && c.workerStoppedAsking(a, now) {
				c.requeueUndelivered(ctx, a, job, now)
			}
			c.mu.Unlock()
			return
		}
		c.endUndelivered(ctx, a, job, now)
		c.mu.Unlock()
		return
	}
	if c.alive(a, job, now) {
		c.mu.Unlock()
		return
	}
	state, reason := model.Interrupted, "worker heartbeat lost; quiescence required"
	if deadline {
		state, reason = model.TimedOut, "deadline cleanup not confirmed; quiescence required"
	}
	if c.options.Store.Fail(ctx, job.ID, job.LeaseToken, state, false, reason, now) != nil {
		c.mu.Unlock()
		return
	}
	c.release(a)
	c.epoch = ""
	a.cancel()
	c.mu.Unlock()
	_ = c.removeSource(job.ID)
}

// alive reports whether a's delivered lease is within its windows. A held
// completion waits for the worker's idle check, which runs once no other
// unheld execution is active: it lives on heartbeats while another is, then
// for the idle check and its delivery. A cancelled execution stops its
// execution-context heartbeat while the worker still owns bounded cleanup
// and evidence-delivery work. Finalizing is likewise live work, not a lost
// worker. Neither heartbeats nor repeated stage requests extend these fixed
// windows indefinitely. Callers hold c.mu.
func (c *Controller) alive(a *execution, job model.Job, now time.Time) bool {
	c.beatMu.Lock()
	beat := a.heartbeat
	c.beatMu.Unlock()
	if !a.heldAt.IsZero() {
		if a.idleSince.IsZero() && !slices.ContainsFunc(c.active, func(b *execution) bool { return b != a && b.heldAt.IsZero() }) {
			a.idleSince = now
		}
		window := c.options.CleanupTimeout + c.options.DeliveryTimeout + c.options.HeartbeatTimeout
		return now.Sub(beat) <= c.options.HeartbeatTimeout && (a.idleSince.IsZero() || now.Sub(a.idleSince) <= window)
	}
	finishing := a.cancellingSince
	if !a.finalizingSince.IsZero() && (finishing.IsZero() || a.finalizingSince.Before(finishing)) {
		finishing = a.finalizingSince
	}
	if finishing.IsZero() {
		return now.Sub(beat) <= c.options.HeartbeatTimeout
	}
	return now.Sub(finishing) <= FinalizingWindow(c.options, job.Request)
}

// sweep removes only ID-addressed private exports and trims the products
// pool (unused test products expire), then prunes their metadata. Artifact
// expiry remains enforced by getters even between sweep intervals.
// A sweep or prune slower than slowMaintenance is logged with its counts.
func (c *Controller) sweep(ctx context.Context) error {
	started := time.Now()
	var scanned, removed int
	var counts store.PruneCounts
	defer func() {
		if elapsed := time.Since(started); elapsed > slowMaintenance {
			log.Printf("controller sweep slow: duration=%s artifacts_scanned=%d artifacts_removed=%d pruned_jobs=%d pruned_log_rows=%d", elapsed.Round(time.Millisecond), scanned, removed, counts.Jobs, counts.LogRows)
		}
	}()
	c.evidenceMu.Lock()
	defer c.evidenceMu.Unlock()
	c.mu.Lock()
	c.maintaining = true
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.maintaining = false; c.mu.Unlock() }()
	service, err := c.options.Store.ServiceState(ctx)
	if err != nil {
		return err
	}
	gate, err := c.options.Gate(ctx)
	if err != nil {
		return err
	}
	if service.Paused || !cleanupAllowed(gate) {
		return nil
	}
	cleanupErr := c.retrySourceCleanup(ctx)
	c.poolKnown = false
	dir, err := c.root.Open("artifacts")
	if err != nil {
		return err
	}
	defer dir.Close()
	now := c.options.Now()
	for {
		names, readErr := dir.Readdirnames(128)
		for _, id := range names {
			if !safeID(id) {
				continue
			}
			scanned++
			job, err := c.options.Store.Get(ctx, id)
			if errors.Is(err, store.ErrNotFound) || err == nil && job.State.Terminal() && job.FinishedAt != nil && !now.Before(job.FinishedAt.Add(7*24*time.Hour)) {
				if err := c.root.RemoveAll("artifacts/" + id); err != nil {
					return err
				}
				removed++
			} else if err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if err := c.trimPool(ctx, 0, maxArtifactPoolBytes); err != nil {
		return err
	}
	if err := c.trimProducts(ctx, 0, c.productsBudget); err != nil {
		return err
	}
	pruneStarted := time.Now()
	counts, err = c.options.Store.Prune(ctx, now)
	if elapsed := time.Since(pruneStarted); elapsed > slowMaintenance {
		log.Printf("controller prune slow: duration=%s expired_jobs=%d log_jobs=%d log_rows=%d jobs=%d batches=%d", elapsed.Round(time.Millisecond), counts.Expired, counts.LogJobs, counts.LogRows, counts.Jobs, counts.Batches)
	}
	if err != nil {
		return errors.Join(cleanupErr, err)
	}
	if c.options.PruneReceipts != nil {
		return errors.Join(cleanupErr, c.options.PruneReceipts(ctx))
	}
	return cleanupErr
}

func safeID(value string) bool {
	if value == "" || len(value) > 128 {
		return false
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func privateRegular(file *os.File) (os.FileInfo, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("evidence is not a private regular file")
	}
	return info, nil
}
