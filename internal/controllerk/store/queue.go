package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

func requestBytes(request model.Request) ([]byte, string, error) {
	if !validSHA(request.SHA) || !controllerconfig.ValidRepository(request.Repo) || !validOpaque(request.Profile, 256) || !validOpaque(request.Xcode.Version, 128) || !validOpaque(request.Xcode.Build, 128) || request.TimeoutSeconds <= 0 || request.TimeoutSeconds > request.Kind.MaxTimeoutSeconds() || request.Context.PullRequest < 0 {
		return nil, "", ErrInvalid
	}
	if !request.Kind.Known() {
		return nil, "", ErrInvalid
	}
	if request.Kind.UsesSimulator() && request.Simulator == nil {
		return nil, "", ErrInvalid
	}
	if request.Shard != "" && !validOpaque(request.Shard, 32) {
		return nil, "", ErrInvalid
	}
	// An empty list marshals like none, so a replay would take it for the
	// shard's job.
	if request.Only != nil && len(request.Only) == 0 {
		return nil, "", ErrInvalid
	}
	if f := request.Flutter; f != nil && !validOpaque(f.Version, 128) {
		return nil, "", ErrInvalid
	}
	if sim := request.Simulator; sim != nil && (!validOpaque(sim.Runtime, 256) || !validOpaque(sim.RuntimeBuild, 128) || !validOpaque(sim.DeviceType, 256)) {
		return nil, "", ErrInvalid
	}
	data, err := json.Marshal(request)
	if err != nil {
		return nil, "", err
	}
	if len(data) > 16<<10 {
		return nil, "", ErrInvalid
	}
	digest := sha256.Sum256(data)
	return data, hex.EncodeToString(digest[:]), nil
}

func validSHA(sha string) bool {
	if len(sha) != 40 {
		return false
	}
	for _, c := range sha {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func profileBytes(admission model.Admission) ([]byte, error) {
	request, profile := admission.Request, admission.Profile
	if profile.ID != request.Profile || profile.Repo != request.Repo || profile.Kind != request.Kind || profile.Xcode != request.Xcode || profile.Version <= 0 || profile.DefaultTimeoutSeconds <= 0 || profile.MaxTimeoutSeconds < profile.DefaultTimeoutSeconds || profile.MaxTimeoutSeconds > profile.Kind.MaxTimeoutSeconds() || request.TimeoutSeconds > profile.MaxTimeoutSeconds || profile.MemoryLimitMiB <= 0 || !validOpaque(profile.DeveloperDir, 4096) {
		return nil, ErrInvalid
	}
	if t := profile.Template; t != nil {
		// A template snapshot carries no recipe: the worker derives it from the
		// repository's .macserve.json. Everything else must come from the
		// template, and a test or script template's simulator and shard from the
		// request.
		owner, _, _ := strings.Cut(request.Repo, "/")
		if t.ID != profile.ID || t.Version != profile.Version || t.Kind != profile.Kind || t.Xcode != profile.Xcode || t.DeveloperDir != profile.DeveloperDir || t.DefaultTimeoutSeconds != profile.DefaultTimeoutSeconds || t.MaxTimeoutSeconds != profile.MaxTimeoutSeconds || t.MemoryLimitMiB != profile.MemoryLimitMiB || !slices.Contains(t.Owners, owner) || profile.WorkDir != "" || len(profile.Prepare) != 0 || profile.Run.Executable != "" || len(profile.Run.Args) != 0 || len(profile.GeneratedFiles) != 0 || len(profile.Artifacts) != 0 || len(profile.RequiredTests) != 0 || profile.Shard != request.Shard {
			return nil, ErrInvalid
		}
		// A Flutter template's request names its pinned version exactly.
		if (t.Flutter == nil) != (request.Flutter == nil) || t.Flutter != nil && request.Flutter.Version != t.Flutter.Version {
			return nil, ErrInvalid
		}
		if !t.Kind.UsesSimulator() {
			if profile.Simulator != nil || profile.Shard != "" {
				return nil, ErrInvalid
			}
		} else if profile.Simulator == nil || !slices.Contains(t.Simulators, *profile.Simulator) || profile.Shard == "" {
			return nil, ErrInvalid
		}
	} else if !validOpaque(profile.Run.Executable, 4096) || profile.Shard != "" || request.Shard != "" || request.Flutter != nil || profile.Kind == model.SimulatorScript || profile.Kind == model.IOSArchive {
		return nil, ErrInvalid
	}
	if (request.Simulator == nil) != (profile.Simulator == nil) || request.Simulator != nil && *request.Simulator != *profile.Simulator {
		return nil, ErrInvalid
	}
	// A build-for-testing producer is a non-Flutter build template job whose
	// snapshot carries the request's flag.
	if profile.BuildForTesting != request.BuildForTesting || request.BuildForTesting && (profile.Template == nil || profile.Kind != model.Build || profile.Template.Flutter != nil) {
		return nil, ErrInvalid
	}
	// A consumer of sealed test products is a non-Flutter test template job
	// whose snapshot carries the request's reference.
	if (profile.Products == nil) != (request.Products == nil) || request.Products != nil && (*profile.Products != *request.Products || profile.Template == nil || !profile.Kind.Tests() || profile.Template.Flutter != nil || request.BuildForTesting || !profiles.ValidProductsRef(*request.Products)) {
		return nil, ErrInvalid
	}
	// A test list belongs to a test template job whose snapshot carries it.
	if !slices.Equal(profile.Only, request.Only) || request.Only != nil && (profile.Template == nil || !profile.Kind.Tests() || profiles.ValidateSelectors(request.Only) != nil) {
		return nil, ErrInvalid
	}
	data, err := json.Marshal(profile)
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, ErrInvalid
	}
	digest, err := profile.SnapshotDigest()
	if err != nil || admission.ProfileDigest != digest {
		return nil, ErrInvalid
	}
	return data, nil
}

// Replay compares a request with its admitted snapshot without inserting work.
// The single lookup is the replay's linearization point: pruning afterward
// cannot turn the snapshot into a new admission.
func (s *Store) Replay(ctx context.Context, principal, key string, request model.Request) (model.Job, error) {
	original, err := s.Lookup(ctx, principal, key)
	if err != nil {
		return model.Job{}, err
	}
	request.Repo = strings.ToLower(request.Repo)
	request.SHA = strings.ToLower(request.SHA)
	if request.TimeoutSeconds == 0 {
		request.TimeoutSeconds = original.Profile.DefaultTimeoutSeconds
	}
	// A test template admits an omitted simulator as its first pin, not as
	// whichever pin the original request chose, so an omitted-simulator
	// resubmission of a job that chose another pin is a conflict.
	if t := original.Profile.Template; request.Simulator == nil && t != nil && len(t.Simulators) != 0 {
		first := t.Simulators[0]
		request.Simulator = &first
	}
	_, digest, err := requestBytes(request)
	if err != nil {
		return model.Job{}, err
	}
	if original.RequestDigest != digest {
		return model.Job{}, ErrConflict
	}
	return original, nil
}

// Enqueue checks idempotency before capacity and current profile validation. A
// retry keeps its first profile snapshot even when the supplied profile changed.
func (s *Store) Enqueue(ctx context.Context, principal, key string, admission model.Admission, now time.Time) (model.Job, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Job{}, false, err
	}
	defer tx.Rollback()
	job, replay, err := s.enqueueTx(ctx, tx, principal, key, admission, now)
	if err != nil && !errors.Is(err, ErrFull) {
		return model.Job{}, false, err
	}
	if commitErr := tx.Commit(); commitErr != nil {
		return model.Job{}, false, commitErr
	}
	return job, replay, err
}

// enqueueTx is shared by private API and GitHub admissions. The caller owns
// the commit, including any intake provenance that must precede worker claims.
func (s *Store) enqueueTx(ctx context.Context, tx *sql.Tx, principal, key string, admission model.Admission, now time.Time) (model.Job, bool, error) {
	if !validOpaque(principal, 256) || !validOpaque(key, 256) || !validTime(now) {
		return model.Job{}, false, ErrInvalid
	}
	request, digest, err := requestBytes(admission.Request)
	if err != nil {
		return model.Job{}, false, err
	}
	original, err := scanJob(tx.QueryRowContext(ctx, "SELECT "+jobColumns+" FROM jobs WHERE principal=? AND idempotency_key=?", principal, key))
	if err == nil {
		if original.RequestDigest != digest {
			return model.Job{}, false, ErrConflict
		}
		return original, true, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return model.Job{}, false, err
	}
	profile, err := profileBytes(admission)
	if err != nil {
		return model.Job{}, false, err
	}
	// A replay above returns its first admission's provenance, like its first
	// profile snapshot: both are server-derived facts of that admission.
	provenance, err := releaseBytes(admission)
	if err != nil {
		return model.Job{}, false, err
	}
	if ref := admission.Request.Products; ref != nil {
		if err := consumableProducts(ctx, tx, admission.Request, *ref); err != nil {
			return model.Job{}, false, err
		}
	}
	if _, err := s.expire(ctx, tx, now); err != nil {
		return model.Job{}, false, err
	}
	var total, own int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*),COALESCE(SUM(principal=?),0) FROM jobs WHERE state NOT IN ("+terminalStates+")", principal).Scan(&total, &own); err != nil {
		return model.Job{}, false, err
	}
	if total >= s.options.QueueLimit || own >= s.options.PerPrincipalLimit {
		// The caller commits expiry even when outstanding work fills capacity.
		return model.Job{}, false, ErrFull
	}
	id, err := randomToken("j_")
	if err != nil {
		return model.Job{}, false, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO jobs(id,principal,idempotency_key,repo,request,profile,request_digest,profile_digest,state,created_at,updated_at,release_provenance) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, id, principal, key, admission.Request.Repo, request, profile, digest, admission.ProfileDigest, model.Queued, now.UnixNano(), now.UnixNano(), provenance)
	if err != nil {
		return model.Job{}, false, err
	}
	job, err := getTx(ctx, tx, id)
	if err != nil {
		return model.Job{}, false, err
	}
	return job, false, nil
}

// fairOrder lists every queued job in the fair order: first the oldest queued
// job of the repository that has waited longest since its last claim, then
// the rest of that repository's queued jobs, then the next repository's. A
// repository's last claim is the newest started_at among its retained jobs
// (only Claim sets started_at); a repository with none goes first, and ties
// fall back to submission order of the repositories' oldest queued jobs. A
// burst from one repository therefore delays another repository's job by at
// most one claim per other waiting repository, and each repository stays
// FIFO. The order relies on the claim clock not stepping backwards; a
// backwards step only reorders repositories until the clock passes the
// earlier claims again.
const fairOrder = `SELECT ` + jobColumns + ` FROM jobs AS queued WHERE state='queued' ORDER BY (SELECT MAX(started_at) FROM jobs WHERE jobs.repo=queued.repo) NULLS FIRST,(SELECT MIN(sequence) FROM jobs WHERE jobs.repo=queued.repo AND state='queued'),sequence`

// Claim holds a database write reservation from eligibility checks through lease
// assignment. It claims only while fewer than lanes jobs are active and none of
// them is exclusive (model.Job.Exclusive), and assigns the lowest free lane. The
// head of the claim order (claimOrder: the fair order with fast-tier GitHub
// work ahead of full-tier shards, #193) is chosen over every queued job: an
// exclusive head waits until no job is active, and nothing behind it is
// claimed meanwhile. A simulator_script
// job whose template opts in to concurrency (model.Profile.Concurrent) is
// claimed like a test job, up to model.MaxConcurrentScripts active at once;
// once that limit is reached, the next such job waits without blocking the
// jobs behind it, which are claimed in the claim order. holdSimulators is set while
// another simulator job is still starting (the controller's start stagger): a
// head that uses a simulator then waits, and at most one build behind it is
// claimed meanwhile (passHeld); any other head is claimed as usual. Beside
// active jobs, Claim also enforces the concurrent memory cap and the per-kind
// disk reserves against gate and lanes; when nothing is running the readiness
// gate's own single-job check governs. The database additionally
// prohibits two active rows on one lane, even if a future caller bypasses the
// normal dispatch path.
func (s *Store) Claim(ctx context.Context, workerEpoch string, now time.Time, lanes int, holdSimulators bool, gate health.GateState) (model.Job, error) {
	if !validOpaque(workerEpoch, 256) || !validTime(now) || lanes < 1 || lanes > model.MaxConcurrentJobs {
		return model.Job{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		if contention(err) {
			return model.Job{}, ErrNoJob
		}
		return model.Job{}, err
	}
	defer tx.Rollback()
	if _, err := s.expire(ctx, tx, now); err != nil {
		return model.Job{}, err
	}
	var blocked bool
	if err := tx.QueryRowContext(ctx, "SELECT paused OR quarantined OR "+sourceCleanupPending+" FROM service_state WHERE singleton=1").Scan(&blocked); err != nil {
		return model.Job{}, err
	}
	running, err := activeJobs(ctx, tx)
	if err != nil {
		return model.Job{}, err
	}
	lane := freeLane(running, lanes)
	if blocked || len(running) >= lanes || lane == 0 || slices.ContainsFunc(running, model.Job.Exclusive) {
		if err := tx.Commit(); err != nil {
			return model.Job{}, err
		}
		return model.Job{}, ErrNoJob
	}
	var stale bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM invalid_epochs WHERE epoch=?)", workerEpoch).Scan(&stale); err != nil {
		return model.Job{}, err
	}
	if stale {
		return model.Job{}, ErrLease
	}
	var acknowledged string
	if err := tx.QueryRowContext(ctx, "SELECT acknowledged_epoch FROM service_state WHERE singleton=1").Scan(&acknowledged); err != nil {
		return model.Job{}, err
	}
	if acknowledged != "" && acknowledged != workerEpoch {
		return model.Job{}, ErrLease
	}
	concurrentScripts := 0
	for _, active := range running {
		if active.Profile.Concurrent() {
			concurrentScripts++
		}
	}
	fair, classes, err := s.queued(ctx, tx)
	if err != nil {
		return model.Job{}, err
	}
	order := s.claimOrder(fair, classes)
	job, ok := claimable(order, concurrentScripts >= model.MaxConcurrentScripts)
	held := ""
	if ok && holdSimulators && job.Request.Kind.UsesSimulator() && !(job.Exclusive() && len(running) > 0) {
		held = job.ID
		job, ok = passHeld(order, job, s.heldPassed(), running, gate, lanes)
	}
	if !ok {
		if err := tx.Commit(); err != nil {
			return model.Job{}, err
		}
		return model.Job{}, ErrNoJob
	}
	if job.Exclusive() && len(running) > 0 || !memoryAdmits(running, job) || !diskAdmits(running, job, gate, lanes) {
		if err := tx.Commit(); err != nil {
			return model.Job{}, err
		}
		return model.Job{}, ErrNoJob
	}
	deadline := now.Add(time.Duration(job.Request.TimeoutSeconds) * time.Second)
	if !validTime(deadline) {
		return model.Job{}, ErrInvalid
	}
	lease, err := randomToken("")
	if err != nil {
		return model.Job{}, err
	}
	_, err = tx.ExecContext(ctx, "UPDATE jobs SET state='preparing',worker_epoch=?,lease_token=?,started_at=?,deadline=?,updated_at=?,lane=?,reason='' WHERE id=?", workerEpoch, lease, now.UnixNano(), deadline.UnixNano(), now.UnixNano(), lane, job.ID)
	if err != nil {
		if contention(err) || uniqueViolation(err) {
			return model.Job{}, ErrNoJob
		}
		return model.Job{}, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE service_state SET acknowledged_epoch=? WHERE singleton=1", workerEpoch); err != nil {
		return model.Job{}, err
	}
	job, err = getTx(ctx, tx, job.ID)
	if err != nil {
		return model.Job{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.Job{}, err
	}
	s.countPass(job, fair, classes)
	s.notePassed(held, fair)
	return job, nil
}

func active(state model.State) bool {
	return state == model.Preparing || state == model.Running || state == model.Cancelling || state == model.Finalizing
}

// ExtendDeadline atomically extends a running job's deadline by delta for
// the given active lease, used when a paused build job resumes.
func (s *Store) ExtendDeadline(ctx context.Context, id, lease string, delta time.Duration, now time.Time) (time.Time, error) {
	if delta <= 0 || !validTime(now) {
		return time.Time{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, err
	}
	defer tx.Rollback()
	job, err := getTx(ctx, tx, id)
	if err != nil {
		return time.Time{}, err
	}
	if lease == "" || job.LeaseToken != lease {
		return time.Time{}, ErrLease
	}
	if !active(job.State) || job.Deadline == nil {
		return time.Time{}, ErrTransition
	}
	extended := job.Deadline.Add(delta)
	if !validTime(extended) {
		return time.Time{}, ErrInvalid
	}
	if _, err := tx.ExecContext(ctx, "UPDATE jobs SET deadline=?,updated_at=? WHERE id=?", extended.UnixNano(), now.UnixNano(), id); err != nil {
		return time.Time{}, err
	}
	if err := tx.Commit(); err != nil {
		return time.Time{}, err
	}
	return extended, nil
}

func (s *Store) Transition(ctx context.Context, id, lease string, from, to model.State, reason string, now time.Time) error {
	if !active(from) || !active(to) || !from.CanTransition(to) {
		return ErrTransition
	}
	if !validReason(reason) || !validTime(now) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	job, err := getTx(ctx, tx, id)
	if err != nil {
		return err
	}
	if lease == "" || job.LeaseToken != lease {
		return ErrLease
	}
	if job.State != from {
		return ErrTransition
	}
	_, err = tx.ExecContext(ctx, "UPDATE jobs SET state=?,reason=?,updated_at=?,cancel_requested=cancel_requested OR ? WHERE id=?", to, reason, now.UnixNano(), to == model.Cancelling, id)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if to == model.Cancelling {
		s.published(job)
	}
	return nil
}

// Requeue returns a preparing job whose lease was never delivered to the
// queue: it releases its lane, lease, epoch, start and deadline, and keeps its
// sequence, so the fair order claims it again (with a new deadline) as it
// would have before. Only the controller calls it, for a lease no worker
// received, after removing the job's source.
func (s *Store) Requeue(ctx context.Context, id, lease, reason string, now time.Time) error {
	return s.requeue(ctx, id, lease, reason, now, false)
}

// RequeueFenced is Requeue for a delivered lease the worker refused before
// the job started because it drains (#214): in the same transaction it
// fences the lease's epoch permanently, so no request of that epoch, an
// outstanding /next included, claims the job (or any other) again; only the
// epoch the worker registers after its idle check passes does.
func (s *Store) RequeueFenced(ctx context.Context, id, lease, reason string, now time.Time) error {
	return s.requeue(ctx, id, lease, reason, now, true)
}

func (s *Store) requeue(ctx context.Context, id, lease, reason string, now time.Time, fence bool) error {
	if !validReason(reason) || !validTime(now) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	job, err := getTx(ctx, tx, id)
	if err != nil {
		return err
	}
	if lease == "" || job.LeaseToken != lease {
		return ErrLease
	}
	if job.State != model.Preparing || job.CancelRequested {
		return ErrTransition
	}
	if fence {
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO invalid_epochs(epoch) VALUES(?)", job.WorkerEpoch); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, "UPDATE jobs SET state='queued',worker_epoch='',lease_token='',started_at=NULL,deadline=NULL,lane=NULL,reason=?,updated_at=? WHERE id=?", reason, now.UnixNano(), id)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// cancelTx requests cancellation and records cause as the job's cancel reason.
// Only the first request is recorded; a cancelled or terminal job is unchanged.
func cancelTx(ctx context.Context, tx *sql.Tx, job model.Job, reason string, cause model.CancelReason, now time.Time) error {
	if job.State.Terminal() || job.CancelRequested {
		return nil
	}
	recorded, err := cancelReasonBytes(cause, now)
	if err != nil {
		return err
	}
	state := job.State
	var finished any
	if state == model.Queued {
		state = model.Cancelled
		finished = now.UnixNano()
	} else if state == model.Preparing || state == model.Running {
		state = model.Cancelling
	}
	_, err = tx.ExecContext(ctx, "UPDATE jobs SET state=?,cancel_requested=1,reason=?,cancel_reason=?,updated_at=?,finished_at=? WHERE id=?", state, reason, recorded, now.UnixNano(), finished, job.ID)
	return err
}

// Cancel requests cancellation of a job for cause. The returned job carries
// the cancel reason recorded by the first request.
func (s *Store) Cancel(ctx context.Context, id, reason string, cause model.CancelReason, now time.Time) (model.Job, error) {
	if !validReason(reason) || !validTime(now) || !validCancelReason(cause) {
		return model.Job{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Job{}, err
	}
	defer tx.Rollback()
	job, err := getTx(ctx, tx, id)
	if err != nil {
		return model.Job{}, err
	}
	if err := cancelTx(ctx, tx, job, reason, cause, now); err != nil {
		return model.Job{}, err
	}
	job, err = getTx(ctx, tx, id)
	if err != nil {
		return model.Job{}, err
	}
	if err := tx.Commit(); err != nil {
		return model.Job{}, err
	}
	if job.CancelRequested {
		s.published(job)
	}
	return job, nil
}

// Finish stores the complete result envelope (including caller-supplied exit
// metadata) together with the terminal state and optional infrastructure retry
// hint in the same lease-bound transaction. A non-empty hint is valid only for
// a failed completion whose cleanup was confirmed. Cleanup uncertainty
// quarantines dispatch in the same transaction that releases the job's lane;
// sibling lanes keep their leases until they finish.
func (s *Store) Finish(ctx context.Context, id, lease string, state model.State, result json.RawMessage, cleanupOK bool, reason string, infraRetry model.InfraRetry, peakWorkspaceBytes int64, now time.Time) error {
	if !model.Finalizing.CanTransition(state) || state == model.Succeeded && !cleanupOK {
		return ErrTransition
	}
	if int64(len(result)) > s.options.MaxResultBytes {
		return ErrResultLimit
	}
	if result != nil && !json.Valid(result) || !validReason(reason) || !validTime(now) || !infraRetry.Valid() || (infraRetry != "" && (state != model.Failed || !cleanupOK)) || peakWorkspaceBytes < 0 {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	job, err := getTx(ctx, tx, id)
	if err != nil {
		return err
	}
	if lease == "" || job.LeaseToken != lease {
		return ErrLease
	}
	if job.State != model.Finalizing || job.CancelRequested && state == model.Succeeded {
		return ErrTransition
	}
	if !cleanupOK {
		if err := quarantine(ctx, tx, job.WorkerEpoch, "cleanup could not be proven"); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, "UPDATE jobs SET state=?,result=?,cleanup_ok=?,reason=?,infra_retry=?,peak_workspace_bytes=?,updated_at=?,finished_at=? WHERE id=?", state, []byte(result), cleanupOK, reason, infraRetry, peakWorkspaceBytes, now.UnixNano(), now.UnixNano(), id)
	if err != nil {
		return err
	}
	job.State, job.CleanupOK, job.InfraRetry, job.PeakWorkspaceBytes = state, cleanupOK, infraRetry, peakWorkspaceBytes
	if err = initInfraRetryDecisionTx(ctx, tx, job, now); err != nil {
		return err
	}
	return tx.Commit()
}

// expire ends every queued job past the queue TTL and returns how many.
func (s *Store) expire(ctx context.Context, tx *sql.Tx, now time.Time) (int64, error) {
	cutoff := now.Add(-s.options.QueueTTL)
	if !validTime(cutoff) {
		return 0, fmt.Errorf("%w: expiry time outside supported range", ErrInvalid)
	}
	result, err := tx.ExecContext(ctx, "UPDATE jobs SET state='expired',reason='queue TTL elapsed',updated_at=?,finished_at=? WHERE state='queued' AND created_at<=?", now.UnixNano(), now.UnixNano(), cutoff.UnixNano())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

// PruneCounts is what one Prune changed.
type PruneCounts struct {
	// Expired counts queued jobs past the queue TTL; LogJobs the terminal
	// jobs whose logs passed log retention; LogRows the log records
	// deleted; Jobs the terminal jobs past retention; Products the products
	// pool eviction proofs past retention.
	Expired, LogJobs, LogRows, Jobs, Products int64
	// Batches counts the write transactions.
	Batches int
}

// Prune retains terminal metadata and idempotency for Retention after terminal
// completion, products pool eviction proofs for Retention after eviction, and
// log records for LogRetention. It does not delete artifact or products
// bytes, which the caller owns. Every step runs in bounded batches, each its
// own short write transaction (pruneBatch), so the single store connection
// is released between them and no request waits behind an unbounded delete
// (#167). A Prune interrupted between batches leaves nothing inconsistent: a
// job's logs are tombstoned before any record is deleted, and the next Prune
// resumes.
func (s *Store) Prune(ctx context.Context, now time.Time) (PruneCounts, error) {
	var counts PruneCounts
	retained, logged := now.Add(-s.options.Retention), now.Add(-s.options.LogRetention)
	if !validTime(now) || !validTime(retained) || !validTime(logged) {
		return counts, ErrInvalid
	}
	n, err := s.pruneBatch(ctx, &counts, func(tx *sql.Tx) (int64, error) { return s.expire(ctx, tx, now) })
	counts.Expired = n
	if err != nil {
		return counts, err
	}
	// A job past retention loses its logs with it; tombstoning them first
	// bounds the deletion of its records like any other.
	if retained.After(logged) {
		logged = retained
	}
	for {
		n, err := s.pruneBatch(ctx, &counts, func(tx *sql.Tx) (int64, error) { return expireLogs(ctx, tx, logged) })
		counts.LogJobs += n
		if err != nil {
			return counts, err
		}
		if n < pruneBatchJobs {
			break
		}
	}
	for {
		n, err := s.pruneBatch(ctx, &counts, func(tx *sql.Tx) (int64, error) { return deleteExpiredLogs(ctx, tx) })
		counts.LogRows += n
		if err != nil {
			return counts, err
		}
		if n == 0 {
			break
		}
	}
	for {
		n, err := s.pruneBatch(ctx, &counts, func(tx *sql.Tx) (int64, error) { return deleteEvictionProofs(ctx, tx, retained) })
		counts.Products += n
		if err != nil {
			return counts, err
		}
		if n < pruneBatchJobs {
			break
		}
	}
	for {
		n, err := s.pruneBatch(ctx, &counts, func(tx *sql.Tx) (int64, error) { return deleteRetiredJobs(ctx, tx, retained) })
		counts.Jobs += n
		if err != nil {
			return counts, err
		}
		if n == 0 {
			return counts, nil
		}
	}
}

// pruneBatch runs one bounded prune step in its own write transaction and
// returns how many rows it changed.
func (s *Store) pruneBatch(ctx context.Context, counts *PruneCounts, step func(*sql.Tx) (int64, error)) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := step(tx)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	counts.Batches++
	return n, nil
}

// ConcurrentMemoryCapMiB bounds the summed memory budgets (memory_limit_mib)
// of concurrently active jobs (PARALLEL-DESIGN.md §7.3): a job beside others
// is claimed only while the sum, with its own, stays within it. A job alone
// is never refused by it, so one lane behaves as before. 192 GiB fits six
// default 32 GiB budgets on the 256 GiB Studio; host_memory_pressure remains
// the runtime guard.
const ConcurrentMemoryCapMiB = 192 << 10

func memoryAdmits(running []model.Job, next model.Job) bool {
	if len(running) == 0 {
		return true
	}
	total := int64(next.Profile.MemoryLimitMiB)
	for _, job := range running {
		total += int64(job.Profile.MemoryLimitMiB)
	}
	return total <= ConcurrentMemoryCapMiB
}

// Per-kind disk reserves for concurrent lane admission.
const (
	buildDiskReserveBytes    int64 = 30 << 30
	archiveDiskReserveBytes  int64 = 30 << 30
	scriptDiskReserveBytes   int64 = 20 << 30
	testDiskReserveBytes     int64 = 15 << 30
	consumerDiskReserveBytes int64 = 10 << 30
)

// DiskReserve returns the disk bytes reserved for job when admitting another
// lane beside active work: build (including build-for-testing producers) and
// ios_archive reserve 30 GiB, simulator_script 20 GiB, unit_test and
// simulator_ui_test 15 GiB, and test-kind consumers (Request.Products != nil)
// 10 GiB. Unknown kinds fail closed at health.JobReservationBytes.
func DiskReserve(job model.Job) int64 {
	if job.Request.Kind.Tests() && job.Request.Products != nil {
		return consumerDiskReserveBytes
	}
	switch job.Request.Kind {
	case model.Build:
		return buildDiskReserveBytes
	case model.IOSArchive:
		return archiveDiskReserveBytes
	case model.SimulatorScript:
		return scriptDiskReserveBytes
	case model.UnitTest, model.SimulatorUITest:
		return testDiskReserveBytes
	default:
		return health.JobReservationBytes
	}
}

// diskAdmits reports whether gate's disk facts leave room for next beside
// running jobs under a lanes budget: free space must cover
// health.AdmissionFloorBytes plus the summed per-kind reserves, and accounted
// usage must stay within health.ServiceBudget(lanes) minus that same sum.
// When nothing is running it returns true so the readiness gate's own
// single-job check governs the first lane.
func diskAdmits(running []model.Job, next model.Job, gate health.GateState, lanes int) bool {
	if len(running) == 0 {
		return true
	}
	if !gate.Ready || gate.CancelActive {
		return false
	}
	need := DiskReserve(next)
	for _, job := range running {
		need += DiskReserve(job)
	}
	return gate.FreeBytes >= health.AdmissionFloorBytes+need && gate.UsedBytes >= 0 && gate.UsedBytes <= health.ServiceBudget(lanes)-need
}
