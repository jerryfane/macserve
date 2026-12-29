package store

import (
	"context"
	"database/sql"

	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/model"
)

// QueueView is the queue as Claim reads it, for read-only reporting: every
// queued job in the claim order (claimOrder) and every active job, oldest claim
// first, from one read transaction. It claims, expires and reserves nothing,
// so a queued job past its TTL still shows until the next claim or admission
// expires it.
type QueueView struct {
	Queued []model.Job
	Active []model.Job
	passed map[string]bool
}

// QueueView reads the queue without a write reservation.
func (s *Store) QueueView(ctx context.Context) (QueueView, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return QueueView{}, err
	}
	defer tx.Rollback()
	active, err := activeJobs(ctx, tx)
	if err != nil {
		return QueueView{}, err
	}
	fair, classes, err := s.queued(ctx, tx)
	if err != nil {
		return QueueView{}, err
	}
	return QueueView{Queued: s.claimOrder(fair, classes), Active: active, passed: s.heldPassed()}, nil
}

// PassesHeld is the queued build Claim takes instead of held, the simulator
// job at the head that the start stagger holds, if any (passHeld).
func (v QueueView) PassesHeld(held model.Job, gate health.GateState, lanes int) (model.Job, bool) {
	return passHeld(v.Queued, held, v.passed, v.Active, gate, lanes)
}

// QueueCounts counts the active and the queued jobs of every repository in
// one aggregate over the state index, decoding no job: the cheap form of
// QueueView for frequently polled service counts.
func (s *Store) QueueCounts(ctx context.Context) (active, queued int, err error) {
	err = s.db.QueryRowContext(ctx, "SELECT COALESCE(SUM(state<>'queued'),0),COALESCE(SUM(state='queued'),0) FROM jobs WHERE state IN ('queued',"+activeStates+")").Scan(&active, &queued)
	return active, queued, err
}

// MemoryAdmits reports whether Claim's concurrent memory cap
// (ConcurrentMemoryCapMiB) admits job beside v's active jobs.
func (v QueueView) MemoryAdmits(job model.Job) bool {
	return memoryAdmits(v.Active, job)
}

// DiskAdmits reports whether Claim's per-kind disk reserve check admits job
// beside v's active jobs under gate and lanes.
func (v QueueView) DiskAdmits(job model.Job, gate health.GateState, lanes int) bool {
	return diskAdmits(v.Active, job, gate, lanes)
}
