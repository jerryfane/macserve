package controller

import (
	"context"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/protocol"
)

const (
	// AdminQoSMaxDuration bounds how long background QoS stays active after
	// the last background request before auto-reverting to normal.
	AdminQoSMaxDuration = 30 * time.Minute
	// AdminPauseMaxDuration bounds how long a build job stays paused before
	// auto-resuming.
	AdminPauseMaxDuration = 30 * time.Minute
	// AdminPauseMinRemaining is the minimum remaining deadline required to
	// pause a running build job.
	AdminPauseMinRemaining = 10 * time.Minute
)

// SetJobQoS sets or clears background QoS on a running (delivered) job.
// Allowed for any job kind; does not extend deadlines.
func (c *Controller) SetJobQoS(ctx context.Context, id, mode string) (JobQoSStatus, error) {
	if mode != protocol.QoSBackground && mode != protocol.QoSNormal {
		return JobQoSStatus{}, store.ErrInvalid
	}
	job, err := c.options.Store.Get(ctx, id)
	if err != nil {
		return JobQoSStatus{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.execution(id)
	if c.closed || a == nil || !a.offered || !isControlRunning(job) {
		return JobQoSStatus{}, ErrJobNotRunning
	}
	now := c.options.Now().UTC()
	c.beatMu.Lock()
	if mode == protocol.QoSBackground {
		until := now.Add(AdminQoSMaxDuration)
		a.qos = protocol.QoSBackground
		a.qosUntil = until
		c.beatMu.Unlock()
		return JobQoSStatus{JobID: id, Mode: protocol.QoSBackground, RevertAt: &until}, nil
	}
	a.qos = ""
	a.qosUntil = time.Time{}
	c.beatMu.Unlock()
	return JobQoSStatus{JobID: id, Mode: protocol.QoSNormal}, nil
}

// PauseJob pauses a running plain build job (not build_for_testing, not
// simulator/archive kinds) with at least AdminPauseMinRemaining left before
// its deadline.
func (c *Controller) PauseJob(ctx context.Context, id string) (JobPauseStatus, error) {
	job, err := c.options.Store.Get(ctx, id)
	if err != nil {
		return JobPauseStatus{}, err
	}
	if !isPausableJob(job) {
		return JobPauseStatus{}, ErrJobPauseUnsupported
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.execution(id)
	if c.closed || a == nil || !a.offered || !isControlRunning(job) {
		return JobPauseStatus{}, ErrJobNotRunning
	}
	now := c.options.Now().UTC()
	deadline := job.Deadline
	if a.job.Deadline != nil && (deadline == nil || a.job.Deadline.After(*deadline)) {
		d := *a.job.Deadline
		deadline = &d
	}
	if deadline == nil {
		return JobPauseStatus{}, ErrJobNotRunning
	}
	// If already paused, return the existing pause state without resetting
	// pausedAt so the 30-minute auto-resume cap cannot be pushed out.
	if a.paused {
		pausedAt := a.pausedAt
		autoResume := pausedAt.Add(AdminPauseMaxDuration)
		return JobPauseStatus{
			JobID:        id,
			Paused:       true,
			PausedAt:     &pausedAt,
			AutoResumeAt: &autoResume,
			Deadline:     deadline,
		}, nil
	}
	if deadline.Sub(now) < AdminPauseMinRemaining {
		return JobPauseStatus{}, ErrJobPauseDeadline
	}
	c.beatMu.Lock()
	a.paused = true
	a.pausedAt = now
	c.beatMu.Unlock()
	autoResume := now.Add(AdminPauseMaxDuration)
	return JobPauseStatus{
		JobID:        id,
		Paused:       true,
		PausedAt:     &now,
		AutoResumeAt: &autoResume,
		Deadline:     deadline,
	}, nil
}

// ResumeJob resumes a paused build job and extends its deadline by the paused
// duration. Calling resume on a running job that is not paused is a no-op.
func (c *Controller) ResumeJob(ctx context.Context, id string) (JobPauseStatus, error) {
	job, err := c.options.Store.Get(ctx, id)
	if err != nil {
		return JobPauseStatus{}, err
	}
	if !isPausableJob(job) {
		return JobPauseStatus{}, ErrJobPauseUnsupported
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.execution(id)
	if c.closed || a == nil || !a.offered || !isControlRunning(job) {
		return JobPauseStatus{}, ErrJobNotRunning
	}
	now := c.options.Now().UTC()
	if !a.paused {
		deadline := job.Deadline
		if a.job.Deadline != nil && (deadline == nil || a.job.Deadline.After(*deadline)) {
			d := *a.job.Deadline
			deadline = &d
		}
		return JobPauseStatus{JobID: id, Paused: false, Deadline: deadline}, nil
	}
	extended, err := c.resumeExecution(ctx, a, now)
	if err != nil {
		return JobPauseStatus{}, err
	}
	return JobPauseStatus{JobID: id, Paused: false, Deadline: &extended}, nil
}

// resumeExecution ends a's current pause, atomically extending its deadline in
// the store by the paused duration and recording the interval on a. Callers
// hold c.mu, never c.beatMu.
func (c *Controller) resumeExecution(ctx context.Context, a *execution, now time.Time) (time.Time, error) {
	if !a.paused {
		if a.job.Deadline != nil {
			return *a.job.Deadline, nil
		}
		return time.Time{}, store.ErrLease
	}
	pausedAt := a.pausedAt
	resumedAt := now.UTC()
	if resumedAt.Before(pausedAt) {
		resumedAt = pausedAt
	}
	delta := resumedAt.Sub(pausedAt)
	var extended time.Time
	if a.job.Deadline != nil {
		extended = *a.job.Deadline
	}
	if delta > 0 {
		var err error
		extended, err = c.options.Store.ExtendDeadline(ctx, a.job.ID, a.job.LeaseToken, delta, resumedAt)
		if err != nil {
			return time.Time{}, err
		}
	}
	c.beatMu.Lock()
	a.paused = false
	a.pausedAt = time.Time{}
	if delta > 0 {
		d := extended
		a.job.Deadline = &d
		a.pausedIntervals = append(a.pausedIntervals, model.PauseInterval{
			PausedAt:  pausedAt.UTC(),
			ResumedAt: resumedAt,
		})
	}
	c.beatMu.Unlock()
	return extended, nil
}

func isControlRunning(job model.Job) bool {
	return (job.State == model.Preparing || job.State == model.Running) && !job.CancelRequested
}

func isPausableJob(job model.Job) bool {
	return job.Request.Kind == model.Build &&
		!job.Request.BuildForTesting &&
		job.Request.Simulator == nil &&
		job.Profile.Kind == model.Build &&
		!job.Profile.BuildForTesting
}
