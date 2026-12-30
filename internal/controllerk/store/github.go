package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/model"
)

// GitHubRun is the durable logical requirement. Attempts and request mappings
// remain immutable when the current attempt changes. Shard is a policy matrix
// entry's shard, part of the run's check name; empty for every other run.
// Skipped is why a jobless matrix run was not run (SkipGitHub), published as
// a neutral check; Blocked, a refusal published as action_required. Awaits
// is the run key of the build-for-testing producer run a jobless matrix run
// waits for (AwaitGitHub), "" otherwise.
type GitHubRun struct {
	Key, Repository, SHA, Profile, Shard, JobID, AttemptID, Blocked, Skipped, Awaits string
	RepositoryID                                                                     int64
	PolicyRevision                                                                   int
	CheckID                                                                          int64
	PullRequests                                                                     []int
}

type GitHubRequest struct {
	CommentID             int64
	RequestID, BodySHA256 string
}

type GitHubAdmission struct {
	Run         GitHubRun
	Admission   model.Admission
	PullRequest int
	Mode        string
	Request     *GitHubRequest
	// Reusable lets the first attempt of a build-for-testing producer run
	// take over an equivalent build that already succeeded: it reports
	// whether job's result would publish as this repository's success for
	// attemptID. Nil always queues a build. AdmitGitHub calls it inside its
	// transaction, so it must not use the store.
	Reusable func(job model.Job, attemptID string) bool
}

type GitHubCursor struct {
	ETag                  string
	FullAt, CommentsSince time.Time
	Pulls                 []byte
	CommentsScanAt        time.Time
	CommentsPage          int
}

type GitHubPublication struct {
	Run        GitHubRun
	Token      string
	Generation int64
	Failures   int
}

var ErrRerunLimit = errors.New("GitHub rerun limit reached")
var ErrCorrelationLimit = errors.New("GitHub request correlation limit reached")

// github_attempts.rerun records why an attempt was created: the run's first
// attempt (0), a requested rerun (1: comment mode=rerun or the owner API
// POST /v1/admin/github/rerun), an automatic rerun (2) of an attempt the
// service ended, or a rebuild (3: mode rebuild) of a build-for-testing
// producer whose test products a waiting consumer needs but the products
// pool evicted. Requested reruns, automatic reruns and rebuilds are bounded
// separately, each at two per run in any hour.
const (
	attemptInitial   = 0
	attemptRerun     = 1
	attemptAutomatic = 2
	attemptRebuild   = 3
)

// serviceEnded reports a GitHub attempt that ended because of the service or
// its operator rather than its head, its GitHub run or its own budget: state
// cancelled or interrupted with a recorded cancel reason whose source is
//   - host_readiness or gate_error (the readiness gate),
//   - controller_shutdown (the controller stopped with it active),
//   - admin_pause (an administrator's cancel_active pause),
//   - worker_admission (the worker refused it before it ran for a cause of
//     its own, such as a registered tree ACL census cut short on a loaded
//     host),
//   - client from a principal other than the job's own (an operator's
//     POST /v1/jobs/<id>/cancel; a GitHub attempt's principal is
//     github:<repository id>, never an API principal, so every API cancel of
//     one is an operator's), or
//   - stalled (the worker ended it because its run command's output
//     stopped for its stall limit, #201),
//
// in the last two cases unless the attempt was itself an automatic rerun
// (automatic): cancelling the service's own rerun, or a rerun that stalls
// again, keeps the head cancelled.
//
// Never github (supersession or ineligibility), deadline or log_limit, nor an
// attempt interrupted without a cancel request (a lost worker or a fenced
// worker epoch) or that failed, timed out or succeeded.
func serviceEnded(job model.Job, automatic bool) bool {
	if job.State != model.Cancelled && job.State != model.Interrupted || job.CancelReason == nil {
		return false
	}
	switch job.CancelReason.Source {
	case model.CancelHostReadiness, model.CancelGateError, model.CancelShutdown, model.CancelAdminPause, model.CancelWorkerAdmission:
		return true
	case model.CancelClient:
		return job.CancelReason.Principal != job.Principal && !automatic
	case model.CancelStalled:
		return !automatic
	}
	return false
}

// rerunsAutomatically reports whether an ensure admission replaces a run's
// ended current attempt: job, its attempt kind and its infra retry decision.
// The publisher holds back the same attempts, so that GitHub never shows a
// result the rerun then replaces.
func rerunsAutomatically(job model.Job, kind int, decision string) bool {
	return serviceEnded(job, kind == attemptAutomatic) || decision == string(infraRetryDecisionPending)
}

// infraRetryDecision is the durable, single-decision disposition of a failed
// GitHub attempt that carried an infrastructure retry hint.
type infraRetryDecision string

const (
	infraRetryDecisionNone     infraRetryDecision = ""
	infraRetryDecisionPending  infraRetryDecision = "pending"
	infraRetryDecisionRerun    infraRetryDecision = "rerun"
	infraRetryDecisionDeclined infraRetryDecision = "declined"
)

const maxRerunsPerHour = 2

// infraRetryJobEligible reports whether a job's terminal completion carries a
// retryable infrastructure hint with confirmed cleanup.
func infraRetryJobEligible(job model.Job) bool {
	return job.State == model.Failed && job.CleanupOK && job.InfraRetry == model.InfraRetryRunnerLaunchRefused
}

// rerunQuotaUsedTx counts reruns of kind for runKey within the rolling
// one-hour window ending at now. Both admission and the infra-retry decision
// use this single calculation.
func rerunQuotaUsedTx(ctx context.Context, tx *sql.Tx, runKey string, kind int, now time.Time) (int, error) {
	var count int
	err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM github_attempts WHERE run_key=? AND rerun=? AND created_at>?", runKey, kind, now.Add(-time.Hour).UnixNano()).Scan(&count)
	return count, err
}

// initInfraRetryDecisionTx initializes a GitHub attempt's durable retry
// decision in the same transaction that commits a failed completion carrying
// the runner_launch_refused hint, using the shared Go eligibility and quota
// rules. Stores that never ran InitializeGitHub are unaffected.
func initInfraRetryDecisionTx(ctx context.Context, tx *sql.Tx, job model.Job, now time.Time) error {
	if !infraRetryJobEligible(job) {
		return nil
	}
	var hasGitHub bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='github_attempts')").Scan(&hasGitHub); err != nil || !hasGitHub {
		return err
	}
	var runKey string
	var kind int
	var existing string
	err := tx.QueryRowContext(ctx, "SELECT run_key, rerun, infra_retry_decision FROM github_attempts WHERE job_id=?", job.ID).Scan(&runKey, &kind, &existing)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && existing != string(infraRetryDecisionNone)) {
		return nil
	}
	if err != nil {
		return err
	}
	decision := infraRetryDecisionDeclined
	if kind != attemptAutomatic {
		used, err := rerunQuotaUsedTx(ctx, tx, runKey, attemptAutomatic, now)
		if err != nil {
			return err
		}
		if used < maxRerunsPerHour {
			decision = infraRetryDecisionPending
		}
	}
	_, err = tx.ExecContext(ctx, "UPDATE github_attempts SET infra_retry_decision=? WHERE job_id=? AND infra_retry_decision=?", string(decision), job.ID, string(infraRetryDecisionNone))
	return err
}

// declineInfraRetry atomically transitions a pending attempt to declined. Every
// path that declines a pending infra-retry decision calls this function.
func declineInfraRetry(ctx context.Context, tx *sql.Tx, jobID string) (bool, error) {
	res, err := tx.ExecContext(ctx, "UPDATE github_attempts SET infra_retry_decision=? WHERE job_id=? AND infra_retry_decision=?", string(infraRetryDecisionDeclined), jobID, string(infraRetryDecisionPending))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// DeclineGitHubInfraRetry atomically transitions runKey's current attempt from
// pending to declined. It reports whether a pending decision was declined.
func (s *Store) DeclineGitHubInfraRetry(ctx context.Context, runKey string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var jobID string
	err = tx.QueryRowContext(ctx, `SELECT r.current_job
 FROM github_runs r
 JOIN github_attempts a ON a.job_id=r.current_job
 WHERE r.run_key=? AND a.infra_retry_decision=?`, runKey, string(infraRetryDecisionPending)).Scan(&jobID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	declined, err := declineInfraRetry(ctx, tx, jobID)
	if err != nil || !declined {
		return false, err
	}
	return true, tx.Commit()
}

// InitializeGitHub is additive for existing private-API stores. The triggers
// make every later job transition durable publication work in its own commit.
func (s *Store) InitializeGitHub(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, githubSchema); err != nil {
		return err
	}
	// Runs admitted before policy matrices have no shard and were not
	// skipped; runs admitted before build-for-testing producers await none.
	for _, column := range []string{"shard", "skipped", "awaits"} {
		var exists bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('github_runs') WHERE name=?)", column).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			if _, err = tx.ExecContext(ctx, "ALTER TABLE github_runs ADD COLUMN "+column+" TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
	}
	// Attempts admitted before durable infra-retry decisions have none.
	var hasDecision bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM pragma_table_info('github_attempts') WHERE name='infra_retry_decision')").Scan(&hasDecision); err != nil {
		return err
	}
	if !hasDecision {
		if _, err = tx.ExecContext(ctx, "ALTER TABLE github_attempts ADD COLUMN infra_retry_decision TEXT NOT NULL DEFAULT ''"); err != nil {
			return err
		}
	}
	// A waiting run's check names its producer's current job: each new job
	// of the producer run republishes it.
	if _, err = tx.ExecContext(ctx, githubAwaitsTrigger); err != nil {
		return err
	}
	// Retry decisions are initialized in Go inside Store.Finish; drop any
	// legacy SQL trigger from earlier schemas.
	if _, err = tx.ExecContext(ctx, "DROP TRIGGER IF EXISTS github_infra_retry_pending"); err != nil {
		return err
	}
	return tx.Commit()
}

const githubSchema = `
CREATE TABLE IF NOT EXISTS github_runs (
 run_key TEXT PRIMARY KEY, repository_id INTEGER NOT NULL, repository TEXT NOT NULL,
 sha TEXT NOT NULL, profile TEXT NOT NULL, policy_revision INTEGER NOT NULL,
 current_job TEXT NOT NULL DEFAULT '', attempt_id TEXT NOT NULL DEFAULT '',
 check_id INTEGER NOT NULL DEFAULT 0, blocked TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS github_attempts (
 job_id TEXT PRIMARY KEY, run_key TEXT NOT NULL REFERENCES github_runs(run_key),
 attempt_id TEXT NOT NULL UNIQUE, created_at INTEGER NOT NULL, rerun INTEGER NOT NULL,
 infra_retry_decision TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS github_requests (
 repository_id INTEGER NOT NULL, comment_id INTEGER NOT NULL,
 request_id TEXT NOT NULL, body_sha256 TEXT NOT NULL,
 run_key TEXT NOT NULL REFERENCES github_runs(run_key), job_id TEXT NOT NULL,
 PRIMARY KEY(repository_id,comment_id)
);
CREATE TABLE IF NOT EXISTS github_run_pulls (
 run_key TEXT NOT NULL REFERENCES github_runs(run_key), pull_request INTEGER NOT NULL,
 PRIMARY KEY(run_key,pull_request)
);
CREATE TABLE IF NOT EXISTS github_outbox (
 run_key TEXT PRIMARY KEY REFERENCES github_runs(run_key), generation INTEGER NOT NULL DEFAULT 1,
 next_at INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0,
 lease_token TEXT NOT NULL DEFAULT '', lease_until INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS github_cursors (
 repository_id INTEGER PRIMARY KEY, etag TEXT NOT NULL, full_at INTEGER NOT NULL,
 comments_since INTEGER NOT NULL, pulls BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS github_comment_scans (
 repository_id INTEGER PRIMARY KEY, started_at INTEGER NOT NULL, page INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS github_current_runs (
 repository_id INTEGER NOT NULL, run_key TEXT NOT NULL, eligible INTEGER NOT NULL,
 PRIMARY KEY(repository_id,run_key)
);
CREATE INDEX IF NOT EXISTS github_runs_repository ON github_runs(repository_id);
CREATE INDEX IF NOT EXISTS github_attempts_run ON github_attempts(run_key);
CREATE TABLE IF NOT EXISTS github_observed_heads (
 repository_id INTEGER NOT NULL, pull_request INTEGER NOT NULL, sha TEXT NOT NULL,
 eligible INTEGER NOT NULL, observed_at INTEGER NOT NULL,
 PRIMARY KEY(repository_id,pull_request,sha)
);
CREATE TRIGGER IF NOT EXISTS github_job_publication AFTER UPDATE OF state,result,cancel_requested ON jobs
BEGIN
 INSERT INTO github_outbox(run_key)
 SELECT run_key FROM github_runs WHERE current_job=NEW.id
 ON CONFLICT(run_key) DO UPDATE SET generation=generation+1;
END;
`

// githubAwaitsTrigger makes publication work of each jobless, unblocked,
// unskipped run awaiting a producer run whose current job changed (its
// first attempt, a rerun or a rebuild): the waiting check names that job.
// It is created after the awaits column, which stores from before
// build-for-testing producers lack.
const githubAwaitsTrigger = `
CREATE INDEX IF NOT EXISTS github_runs_awaits ON github_runs(awaits) WHERE awaits<>'';
CREATE TRIGGER IF NOT EXISTS github_awaits_publication AFTER UPDATE OF current_job ON github_runs
WHEN NEW.current_job<>OLD.current_job
BEGIN
 INSERT INTO github_outbox(run_key)
 SELECT run_key FROM github_runs WHERE awaits=NEW.run_key AND current_job='' AND blocked='' AND skipped=''
 ON CONFLICT(run_key) DO UPDATE SET generation=generation+1;
END;
`

const githubRunColumns = "run_key,repository_id,repository,sha,profile,shard,policy_revision,current_job,attempt_id,check_id,blocked,skipped,awaits"

func scanGitHubRun(row scanner) (GitHubRun, error) {
	var run GitHubRun
	err := row.Scan(&run.Key, &run.RepositoryID, &run.Repository, &run.SHA, &run.Profile, &run.Shard, &run.PolicyRevision, &run.JobID, &run.AttemptID, &run.CheckID, &run.Blocked, &run.Skipped, &run.Awaits)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	return run, err
}

// githubDirty records new content to publish for a run. Failures of older
// content do not count against it, but a retry deadline (next_at) stays.
func githubDirty(ctx context.Context, tx *sql.Tx, key string) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO github_outbox(run_key) VALUES(?) ON CONFLICT(run_key) DO UPDATE SET generation=generation+1,failures=0`, key)
	return err
}

// AdmitGitHub coalesces automatic and comment intake using the same queue
// transaction as Enqueue. A worker can never see an unlinked GitHub job.
// An automatic first admission (mode ensure, no comment request) that the
// queue has no space for records the run waiting, without a job, and returns
// ErrFull; a later admission of the run starts its first attempt. The first
// attempt of a producer run may instead be an equivalent build that already
// succeeded (reusableBuildTx), which needs no queue space.
func (s *Store) AdmitGitHub(ctx context.Context, input GitHubAdmission, now time.Time) (GitHubRun, error) {
	r := input.Run
	if !validOpaque(r.Key, 256) || r.RepositoryID <= 0 || r.PolicyRevision <= 0 || input.PullRequest <= 0 || !validTime(now) || (input.Mode != "ensure" && input.Mode != "rerun" && input.Mode != "rebuild") || input.Mode == "rebuild" && (input.Request != nil || !input.Admission.Request.BuildForTesting) || r.Repository != input.Admission.Request.Repo || r.SHA != input.Admission.Request.SHA || r.Profile != input.Admission.Request.Profile || r.Shard != input.Admission.Request.Shard {
		return GitHubRun{}, ErrInvalid
	}
	if q := input.Request; q != nil && (q.CommentID <= 0 || !validOpaque(q.RequestID, 128) || len(q.BodySHA256) != 64) {
		return GitHubRun{}, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return GitHubRun{}, err
	}
	defer tx.Rollback()
	if q := input.Request; q != nil {
		var key, digest, requestID, jobID string
		err = tx.QueryRowContext(ctx, "SELECT run_key,body_sha256,request_id,job_id FROM github_requests WHERE repository_id=? AND comment_id=?", r.RepositoryID, q.CommentID).Scan(&key, &digest, &requestID, &jobID)
		if err == nil {
			if key != r.Key || digest != q.BodySHA256 || requestID != q.RequestID {
				return GitHubRun{}, ErrConflict
			}
			previous, err := scanGitHubRun(tx.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", key))
			if err != nil {
				return GitHubRun{}, err
			}
			previous.JobID = jobID
			if err = tx.QueryRowContext(ctx, "SELECT attempt_id FROM github_attempts WHERE job_id=?", jobID).Scan(&previous.AttemptID); err != nil {
				return GitHubRun{}, err
			}
			return previous, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return GitHubRun{}, err
		}
	}
	existing, err := scanGitHubRun(tx.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", r.Key))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return GitHubRun{}, err
	}
	found := err == nil
	if found {
		r = existing
	}
	var count int
	if input.Request != nil {
		if err = tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM github_requests WHERE run_key=?", r.Key).Scan(&count); err != nil {
			return GitHubRun{}, err
		}
		if count >= 128 {
			return GitHubRun{}, ErrCorrelationLimit
		}
	}
	create := r.JobID == ""
	kind := attemptInitial
	prevJobID := r.JobID
	pendingInfraRetry := false
	if !create {
		job, err := getTx(ctx, tx, r.JobID)
		if errors.Is(err, ErrNotFound) {
			// Retention pruned the attempt's ended job (Prune deletes only
			// terminal jobs): an ensure keeps the run as it is, while a
			// requested rerun or a rebuild starts a new attempt of the
			// unchanged run.
			job, err = model.Job{ID: r.JobID, State: model.Expired}, nil
		}
		if err != nil {
			return GitHubRun{}, err
		}
		var current int
		var decision string
		if err = tx.QueryRowContext(ctx, "SELECT rerun,infra_retry_decision FROM github_attempts WHERE job_id=?", r.JobID).Scan(&current, &decision); err != nil {
			return GitHubRun{}, err
		}
		pendingInfraRetry = decision == string(infraRetryDecisionPending)
		if input.Mode == "rerun" && job.State.Terminal() {
			create, kind = true, attemptRerun
		} else if input.Mode == "rebuild" && job.State.Terminal() {
			create, kind = true, attemptRebuild
		} else if input.Mode == "ensure" && rerunsAutomatically(job, current, decision) {
			create, kind = true, attemptAutomatic
		}
	}
	// Keep the current check's update and attempt replacement ordered across
	// independent controller handles. A crashed publisher's reservation expires.
	if create || r.Blocked != "" || r.Skipped != "" {
		var publishing bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM github_outbox WHERE run_key=? AND lease_until>?)", r.Key, now.UnixNano()).Scan(&publishing); err != nil {
			return GitHubRun{}, err
		}
		if publishing && kind == attemptAutomatic {
			// The next poll retries the automatic rerun decision.
			create, kind = false, attemptInitial
		} else if publishing {
			return GitHubRun{}, ErrFull
		}
	}
	if kind != attemptInitial {
		// Requested reruns (comment mode=rerun, owner API) and automatic reruns
		// are bounded separately, each at two per run per hour.
		count, err = rerunQuotaUsedTx(ctx, tx, r.Key, kind, now)
		if err != nil {
			return GitHubRun{}, err
		}
		if count >= maxRerunsPerHour && kind == attemptAutomatic {
			// Over the bound the current attempt stands. For a hinted attempt
			// the quota refusal is final so a later poll never reruns it.
			create, kind = false, attemptInitial
			if pendingInfraRetry {
				if _, err = declineInfraRetry(ctx, tx, prevJobID); err != nil {
					return GitHubRun{}, err
				}
			}
		} else if count >= maxRerunsPerHour {
			return GitHubRun{}, ErrRerunLimit
		}
	}
	dirty := create || r.Blocked != "" || r.Skipped != "" || input.Request != nil
	if !found {
		_, err = tx.ExecContext(ctx, "INSERT INTO github_runs(run_key,repository_id,repository,sha,profile,shard,policy_revision) VALUES(?,?,?,?,?,?,?)", r.Key, r.RepositoryID, r.Repository, r.SHA, r.Profile, r.Shard, r.PolicyRevision)
		if err != nil {
			return GitHubRun{}, err
		}
	}
	if create && kind == attemptInitial && input.Mode == "ensure" && input.Reusable != nil {
		r.JobID, r.AttemptID, err = reusableBuildTx(ctx, tx, r, input, now)
		if err != nil {
			return GitHubRun{}, err
		}
		create = r.JobID == ""
	}
	if create {
		attempt, err := randomToken("a_")
		if err != nil {
			return GitHubRun{}, err
		}
		job, _, err := s.enqueueTx(ctx, tx, githubPrincipal(r.RepositoryID), attempt, input.Admission, now)
		if errors.Is(err, ErrFull) && r.JobID == "" && input.Mode == "ensure" && input.Request == nil {
			return GitHubRun{}, awaitQueueTx(ctx, tx, r, found, input.PullRequest)
		}
		if err != nil {
			return GitHubRun{}, err
		}
		if pendingInfraRetry {
			if kind == attemptAutomatic {
				if _, err = tx.ExecContext(ctx, "UPDATE github_attempts SET infra_retry_decision=? WHERE job_id=? AND infra_retry_decision=?", string(infraRetryDecisionRerun), prevJobID, string(infraRetryDecisionPending)); err != nil {
					return GitHubRun{}, err
				}
			} else {
				if _, err = declineInfraRetry(ctx, tx, prevJobID); err != nil {
					return GitHubRun{}, err
				}
			}
		}
		r.JobID = job.ID
		r.AttemptID = attempt
		_, err = tx.ExecContext(ctx, "INSERT INTO github_attempts(job_id,run_key,attempt_id,created_at,rerun) VALUES(?,?,?,?,?)", job.ID, r.Key, attempt, now.UnixNano(), kind)
		if err != nil {
			return GitHubRun{}, err
		}
	}
	r.Blocked, r.Skipped, r.Awaits = "", "", ""
	_, err = tx.ExecContext(ctx, "UPDATE github_runs SET current_job=?,attempt_id=?,blocked='',skipped='',awaits='' WHERE run_key=?", r.JobID, r.AttemptID, r.Key)
	if err != nil {
		return GitHubRun{}, err
	}
	_, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO github_run_pulls(run_key,pull_request) VALUES(?,?)", r.Key, input.PullRequest)
	if err != nil {
		return GitHubRun{}, err
	}
	if q := input.Request; q != nil {
		_, err = tx.ExecContext(ctx, "INSERT INTO github_requests(repository_id,comment_id,request_id,body_sha256,run_key,job_id) VALUES(?,?,?,?,?,?)", r.RepositoryID, q.CommentID, q.RequestID, q.BodySHA256, r.Key, r.JobID)
		if err != nil {
			return GitHubRun{}, err
		}
	}
	if dirty {
		if err = githubDirty(ctx, tx, r.Key); err != nil {
			return GitHubRun{}, err
		}
	}
	if err = tx.Commit(); err != nil {
		return GitHubRun{}, err
	}
	return r, nil
}

// githubPrincipal is the principal of every job a repository's runs admit.
func githubPrincipal(repositoryID int64) string {
	return fmt.Sprintf("github:%d", repositoryID)
}

// awaitQueueTx records r, whose first job the queue has no space for, as
// waiting: a run of pull without a job, blocked or skipped reason or awaited
// producer, whose check says it waits for queue space. Only a new run or a
// change from blocked, skipped or awaiting a producer is publication work,
// so a run that keeps waiting is not republished every poll. The queue
// expiry enqueueTx applied commits too.
func awaitQueueTx(ctx context.Context, tx *sql.Tx, r GitHubRun, found bool, pull int) error {
	changed := !found || r.Blocked != "" || r.Skipped != "" || r.Awaits != ""
	if found && changed {
		if _, err := tx.ExecContext(ctx, "UPDATE github_runs SET blocked='',skipped='',awaits='' WHERE run_key=?", r.Key); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO github_run_pulls(run_key,pull_request) VALUES(?,?)", r.Key, pull); err != nil {
		return err
	}
	if changed {
		if err := githubDirty(ctx, tx, r.Key); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return ErrFull
}

// AwaitGitHub records r, a matrix run of pull request pull, as waiting for
// the build-for-testing producer run awaits: a run without a job, blocked or
// skipped reason, whose check says it waits for that build. No job exists
// until the poller admits the run with the producer's test products. Only a
// new run or a change (another producer run, or from blocked or skipped) is
// publication work; a new job of the producer run republishes it
// (githubAwaitsTrigger). Only a run without an attempt can wait:
// ErrConflict refuses a run that already has a job.
func (s *Store) AwaitGitHub(ctx context.Context, r GitHubRun, awaits string, pull int, now time.Time) error {
	if !validOpaque(r.Key, 256) || !validOpaque(awaits, 256) || awaits == r.Key || r.RepositoryID <= 0 || !controllerconfig.ValidRepository(r.Repository) || !validSHA(r.SHA) || !validOpaque(r.Profile, 256) || !validOpaque(r.Shard, 32) || r.PolicyRevision <= 0 || pull <= 0 || !validTime(now) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	changed := true
	old, err := scanGitHubRun(tx.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", r.Key))
	if errors.Is(err, ErrNotFound) {
		_, err = tx.ExecContext(ctx, "INSERT INTO github_runs(run_key,repository_id,repository,sha,profile,shard,policy_revision,awaits) VALUES(?,?,?,?,?,?,?,?)", r.Key, r.RepositoryID, r.Repository, r.SHA, r.Profile, r.Shard, r.PolicyRevision, awaits)
	} else if err == nil {
		if old.JobID != "" {
			return ErrConflict
		}
		changed = old.Awaits != awaits || old.Blocked != "" || old.Skipped != ""
		if changed {
			// Keep the check's update ordered after a live publication,
			// as BlockGitHub and SkipGitHub do.
			var publishing bool
			if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM github_outbox WHERE run_key=? AND lease_until>?)", r.Key, now.UnixNano()).Scan(&publishing); err != nil {
				return err
			}
			if publishing {
				return ErrFull
			}
			_, err = tx.ExecContext(ctx, "UPDATE github_runs SET awaits=?,blocked='',skipped='' WHERE run_key=?", awaits, r.Key)
		}
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO github_run_pulls(run_key,pull_request) VALUES(?,?)", r.Key, pull); err != nil {
		return err
	}
	if changed {
		if err = githubDirty(ctx, tx, r.Key); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GitHubRun returns the run of key, ErrNotFound when none was recorded.
func (s *Store) GitHubRun(ctx context.Context, key string) (GitHubRun, error) {
	return scanGitHubRun(s.db.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", key))
}

func (s *Store) GitHubByJob(ctx context.Context, jobID string) (GitHubRun, error) {
	run, err := scanGitHubRun(s.db.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=(SELECT run_key FROM github_attempts WHERE job_id=?)", jobID))
	if err != nil {
		return run, err
	}
	// Provenance belongs to this immutable attempt, not the current one.
	run.JobID = jobID
	if err = s.db.QueryRowContext(ctx, "SELECT attempt_id FROM github_attempts WHERE job_id=?", jobID).Scan(&run.AttemptID); err != nil {
		return run, err
	}
	run.PullRequests, err = s.GitHubPulls(ctx, run.Key)
	return run, err
}

func (s *Store) GitHubPulls(ctx context.Context, key string) ([]int, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT pull_request FROM github_run_pulls WHERE run_key=? ORDER BY pull_request", key)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []int
	for rows.Next() {
		var n int
		if err = rows.Scan(&n); err != nil {
			return nil, err
		}
		result = append(result, n)
	}
	return result, rows.Err()
}

// GitHubRunsByHead returns the runs of one head, profile and shard ("" for a
// run of no policy matrix entry), with their pull requests, in the repository
// named by ID, by name, or by both (0 and "" leave that one open). Several
// runs exist only when the policy revision, pins or repository identity
// changed; the caller selects the one its current policy admits.
func (s *Store) GitHubRunsByHead(ctx context.Context, repositoryID int64, repository, sha, profile, shard string) ([]GitHubRun, error) {
	if repositoryID < 0 || repositoryID == 0 && repository == "" || !validSHA(sha) || !validOpaque(profile, 256) || shard != "" && !validOpaque(shard, 32) {
		return nil, ErrInvalid
	}
	rows, err := s.db.QueryContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE (?=0 OR repository_id=?) AND (?='' OR repository=?) AND sha=? AND profile=? AND shard=? ORDER BY run_key",
		repositoryID, repositoryID, repository, repository, sha, profile, shard)
	if err != nil {
		return nil, err
	}
	var runs []GitHubRun
	for rows.Next() {
		run, err := scanGitHubRun(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		runs = append(runs, run)
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for i := range runs {
		if runs[i].PullRequests, err = s.GitHubPulls(ctx, runs[i].Key); err != nil {
			return nil, err
		}
	}
	return runs, nil
}

func (s *Store) GitHubRuns(ctx context.Context, repoID int64) ([]GitHubRun, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE repository_id=?", repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var runs []GitHubRun
	for rows.Next() {
		r, err := scanGitHubRun(rows)
		if err != nil {
			return nil, err
		}
		runs = append(runs, r)
	}
	return runs, rows.Err()
}

// GitHubActiveRuns avoids revisiting retained audit history on every poll.
func (s *Store) GitHubActiveRuns(ctx context.Context, repoID int64) ([]GitHubRun, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE repository_id=? AND current_job IN (SELECT id FROM jobs WHERE state NOT IN ("+terminalStates+"))", repoID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var runs []GitHubRun
	for rows.Next() {
		run, err := scanGitHubRun(rows)
		if err != nil {
			return nil, err
		}
		runs = append(runs, run)
	}
	return runs, rows.Err()
}

// GitHubTrackedRepositories maps each repository ID that still has a current
// run, a run with an unfinished job or a jobless run to the names its runs
// were admitted under: the durable set a departure reconciliation must
// consider, also after a restart. An obsolete jobless run needs another
// MaintainGitHub once its last publication was tried.
func (s *Store) GitHubTrackedRepositories(ctx context.Context) (map[int64][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT repository_id,repository FROM github_runs
 WHERE run_key IN (SELECT run_key FROM github_current_runs) OR current_job=''
 OR current_job IN (SELECT id FROM jobs WHERE state NOT IN (`+terminalStates+`))
 ORDER BY repository_id,repository`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tracked := make(map[int64][]string)
	for rows.Next() {
		var id int64
		var name string
		if err = rows.Scan(&id, &name); err != nil {
			return nil, err
		}
		tracked[id] = append(tracked[id], name)
	}
	return tracked, rows.Err()
}

// GitHubRequests is the comment requests that run runKey answered with jobID.
// Another run may share the job (reusableBuildTx); its requests are its own.
func (s *Store) GitHubRequests(ctx context.Context, runKey, jobID string) ([]GitHubRequest, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT comment_id,request_id,body_sha256 FROM github_requests WHERE run_key=? AND job_id=? ORDER BY comment_id", runKey, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	requests := make([]GitHubRequest, 0)
	for rows.Next() {
		var q GitHubRequest
		if err = rows.Scan(&q.CommentID, &q.RequestID, &q.BodySHA256); err != nil {
			return nil, err
		}
		requests = append(requests, q)
	}
	return requests, rows.Err()
}

// WithdrawGitHub cancels the current job of run key if it is still queued and
// leaves the run without a job, so its check waits and the next ensure
// admission starts a first attempt. A job that left the queue is untouched.
func (s *Store) WithdrawGitHub(ctx context.Context, key, reason string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	run, err := scanGitHubRun(tx.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", key))
	if err != nil {
		return err
	}
	if run.JobID == "" {
		return nil
	}
	job, err := getTx(ctx, tx, run.JobID)
	if errors.Is(err, ErrNotFound) || err == nil && job.State != model.Queued {
		return nil
	}
	if err != nil {
		return err
	}
	// Keep the check's update ordered after a live publication, as BlockGitHub does.
	var publishing bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM github_outbox WHERE run_key=? AND lease_until>?)", key, now.UnixNano()).Scan(&publishing); err != nil {
		return err
	}
	if publishing {
		return ErrFull
	}
	if err = cancelTx(ctx, tx, job, reason, model.CancelReason{Source: model.CancelGitHub, Detail: reason}, now); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "UPDATE github_runs SET current_job='',attempt_id='' WHERE run_key=?", key); err != nil {
		return err
	}
	if err = githubDirty(ctx, tx, key); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	s.published(job)
	return nil
}

// BlockGitHub records a non-success requirement without ever admitting code.
// Existing active work is cancelled atomically with the publication request,
// and the cancellation is published to the OnCancel observer.
func (s *Store) BlockGitHub(ctx context.Context, r GitHubRun, reason string, now time.Time) error {
	if !validOpaque(r.Key, 256) || r.RepositoryID <= 0 || !controllerconfig.ValidRepository(r.Repository) || !validSHA(r.SHA) || !validOpaque(r.Profile, 256) || r.Shard != "" && !validOpaque(r.Shard, 32) || r.PolicyRevision <= 0 || !validReason(reason) || reason == "" || !validTime(now) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var publishing bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM github_outbox WHERE run_key=? AND lease_until>?)", r.Key, now.UnixNano()).Scan(&publishing); err != nil {
		return err
	}
	if publishing {
		return ErrFull
	}
	var cancelled model.Job
	old, err := scanGitHubRun(tx.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", r.Key))
	if errors.Is(err, ErrNotFound) {
		_, err = tx.ExecContext(ctx, "INSERT INTO github_runs(run_key,repository_id,repository,sha,profile,shard,policy_revision,blocked) VALUES(?,?,?,?,?,?,?,?)", r.Key, r.RepositoryID, r.Repository, r.SHA, r.Profile, r.Shard, r.PolicyRevision, reason)
	} else if err == nil {
		if old.Blocked == reason && old.Skipped == "" && old.Awaits == "" {
			return nil
		}
		_, err = tx.ExecContext(ctx, "UPDATE github_runs SET blocked=?,skipped='',awaits='' WHERE run_key=?", reason, r.Key)
		if err == nil && old.JobID != "" {
			if _, err = declineInfraRetry(ctx, tx, old.JobID); err == nil {
				cancelled, err = getTx(ctx, tx, old.JobID)
				if err == nil {
					err = cancelTx(ctx, tx, cancelled, reason, model.CancelReason{Source: model.CancelGitHub, Detail: reason}, now)
				}
			}
		}
	}
	if err != nil {
		return err
	}
	if err = githubDirty(ctx, tx, r.Key); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	if cancelled.ID != "" {
		s.published(cancelled)
	}
	return nil
}

// SkipGitHub records that a run (matrix entry or profile) of pull request pull
// is not run (why: summary), published as a neutral check, without admitting
// code. The run keeps its pull request like an admitted run, so an owner rerun
// can still start its first attempt. Only a run without an attempt can be
// skipped: ErrConflict refuses a run that already has a job.
func (s *Store) SkipGitHub(ctx context.Context, r GitHubRun, pull int, summary string, now time.Time) error {
	if !validOpaque(r.Key, 256) || r.RepositoryID <= 0 || !controllerconfig.ValidRepository(r.Repository) || !validSHA(r.SHA) || !validOpaque(r.Profile, 256) || r.Shard != "" && !validOpaque(r.Shard, 32) || r.PolicyRevision <= 0 || pull <= 0 || !validReason(summary) || summary == "" || !validTime(now) {
		return ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var publishing bool
	if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM github_outbox WHERE run_key=? AND lease_until>?)", r.Key, now.UnixNano()).Scan(&publishing); err != nil {
		return err
	}
	if publishing {
		return ErrFull
	}
	changed := true
	old, err := scanGitHubRun(tx.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", r.Key))
	if errors.Is(err, ErrNotFound) {
		_, err = tx.ExecContext(ctx, "INSERT INTO github_runs(run_key,repository_id,repository,sha,profile,shard,policy_revision,skipped) VALUES(?,?,?,?,?,?,?,?)", r.Key, r.RepositoryID, r.Repository, r.SHA, r.Profile, r.Shard, r.PolicyRevision, summary)
	} else if err == nil {
		if old.JobID != "" {
			return ErrConflict
		}
		changed = old.Skipped != summary || old.Blocked != "" || old.Awaits != ""
		if changed {
			_, err = tx.ExecContext(ctx, "UPDATE github_runs SET skipped=?,blocked='',awaits='' WHERE run_key=?", summary, r.Key)
		}
	}
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO github_run_pulls(run_key,pull_request) VALUES(?,?)", r.Key, pull); err != nil {
		return err
	}
	if changed {
		if err = githubDirty(ctx, tx, r.Key); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) GitHubCursor(ctx context.Context, repositoryID int64) (GitHubCursor, error) {
	var c GitHubCursor
	var full, since int64
	err := s.db.QueryRowContext(ctx, "SELECT etag,full_at,comments_since,pulls FROM github_cursors WHERE repository_id=?", repositoryID).Scan(&c.ETag, &full, &since, &c.Pulls)
	if errors.Is(err, sql.ErrNoRows) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if full != 0 {
		c.FullAt = time.Unix(0, full).UTC()
	}
	if since != 0 {
		c.CommentsSince = time.Unix(0, since).UTC()
	}
	var scanAt int64
	err = s.db.QueryRowContext(ctx, "SELECT started_at,page FROM github_comment_scans WHERE repository_id=?", repositoryID).Scan(&scanAt, &c.CommentsPage)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return c, err
	}
	if scanAt != 0 {
		c.CommentsScanAt = time.Unix(0, scanAt).UTC()
	}
	return c, nil
}
func (s *Store) SaveGitHubCursor(ctx context.Context, id int64, c GitHubCursor) error {
	var full, since int64
	if !c.FullAt.IsZero() {
		full = c.FullAt.UnixNano()
	}
	if !c.CommentsSince.IsZero() {
		since = c.CommentsSince.UnixNano()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `INSERT INTO github_cursors(repository_id,etag,full_at,comments_since,pulls) VALUES(?,?,?,?,?) ON CONFLICT(repository_id) DO UPDATE SET etag=excluded.etag,full_at=excluded.full_at,comments_since=excluded.comments_since,pulls=excluded.pulls`, id, c.ETag, full, since, c.Pulls); err != nil {
		return err
	}
	var scanAt int64
	if !c.CommentsScanAt.IsZero() {
		scanAt = c.CommentsScanAt.UnixNano()
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO github_comment_scans(repository_id,started_at,page) VALUES(?,?,?) ON CONFLICT(repository_id) DO UPDATE SET started_at=excluded.started_at,page=excluded.page`, id, scanAt, c.CommentsPage); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) ObserveGitHubHead(ctx context.Context, repoID int64, pr int, sha string, eligible bool, now time.Time) error {
	if !validSHA(sha) || pr <= 0 || repoID <= 0 || !validTime(now) {
		return ErrInvalid
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO github_observed_heads(repository_id,pull_request,sha,eligible,observed_at) VALUES(?,?,?,?,?) ON CONFLICT(repository_id,pull_request,sha) DO UPDATE SET eligible=excluded.eligible,observed_at=excluded.observed_at`, repoID, pr, sha, eligible, now.UnixNano())
	return err
}

// AutomaticRerunDeferral bounds how long NextGitHubPublication holds back an
// ended attempt waiting for its automatic rerun: one the service ended
// (serviceEnded), or a failure whose infra retry is still pending. On the Studio
// the poll that acts on an ended job came up to 496 s after it (137 builds,
// 2026-12-22..26).
const AutomaticRerunDeferral = 10 * time.Minute

// automaticRerunDueTx reports whether key is an eligible current run with
// automatic rerun quota left, so the next ensure poll will replace its ended
// attempt and publishing that attempt would flash a failing check first (#280).
func automaticRerunDueTx(ctx context.Context, tx *sql.Tx, key string, now time.Time) (bool, error) {
	var eligible bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM github_current_runs WHERE run_key=? AND eligible=1)", key).Scan(&eligible); err != nil || !eligible {
		return false, err
	}
	used, err := rerunQuotaUsedTx(ctx, tx, key, attemptAutomatic, now)
	if err != nil {
		return false, err
	}
	return used < maxRerunsPerHour, nil
}

// NextGitHubPublication reserves one current logical check. Network calls must
// finish within one minute; the longer lease tolerates a lost response/restart.
//
// Among due work: best-effort policy rejections (a blocked run without a job)
// last, so they never starve requirements; then fresh work first (a new run,
// a heal, or a run whose current job was admitted or changed state since its
// work was due: jobs.updated_at moves only with state), then periodic repairs
// (ReconcileGitHubPublications, due at their time) and retries, oldest first;
// then runs that never got a check first; then the oldest job transition. A
// run_key order alone let the same repairs win every cycle and starve the
// rest: waiting runs, new attempts and finished ones never got a check (#159).
// An attempt the service ended (serviceEnded), or a failure with a pending
// infra retry, whose automatic rerun is still due is skipped, so its check is
// not flashed cancelled or failed before the rerun replaces the attempt (#280).
// The wait ends AutomaticRerunDeferral after the attempt.
func (s *Store) NextGitHubPublication(ctx context.Context, now time.Time) (GitHubPublication, error) {
	return s.nextGitHubPublication(ctx, now, false)
}

// NextGitHubPublicationHoldingReruns is NextGitHubPublication, but an attempt
// whose automatic rerun is due is skipped however long ago it ended. It is for
// a poll that has not walked every repository yet (#344), and for the first
// AutomaticRerunDeferral after the controller's first walk: after a stop an
// attempt can be older than that before any poll could rerun it (#348, #351).
func (s *Store) NextGitHubPublicationHoldingReruns(ctx context.Context, now time.Time) (GitHubPublication, error) {
	return s.nextGitHubPublication(ctx, now, true)
}

func (s *Store) nextGitHubPublication(ctx context.Context, now time.Time, holdReruns bool) (GitHubPublication, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return GitHubPublication{}, err
	}
	defer tx.Rollback()
	type candidate struct {
		key        string
		generation int64
		failures   int
		replaced   bool // its attempt ended in a way an automatic rerun replaces
	}
	rows, err := tx.QueryContext(ctx, `SELECT o.run_key,o.generation,o.failures,r.blocked,r.skipped,COALESCE(j.state,''),COALESCE(j.principal,''),j.cancel_reason,COALESCE(j.updated_at,0),COALESCE(a.rerun,0),COALESCE(a.infra_retry_decision,'')
 FROM github_outbox o JOIN github_runs r ON r.run_key=o.run_key LEFT JOIN jobs j ON j.id=r.current_job LEFT JOIN github_attempts a ON a.job_id=r.current_job
 WHERE o.next_at<=? AND o.lease_until<=?
 ORDER BY r.current_job='' AND r.blocked<>'',CASE WHEN j.updated_at>o.next_at THEN 0 ELSE o.next_at END,r.check_id<>0,COALESCE(j.updated_at,0),o.run_key`, now.UnixNano(), now.UnixNano())
	if err != nil {
		return GitHubPublication{}, err
	}
	var candidates []candidate
	for rows.Next() {
		var c candidate
		var blocked, skipped, decision string
		var job model.Job
		var cancelReason []byte
		var updated int64
		var kind int
		if err = rows.Scan(&c.key, &c.generation, &c.failures, &blocked, &skipped, &job.State, &job.Principal, &cancelReason, &updated, &kind, &decision); err != nil {
			rows.Close()
			return GitHubPublication{}, err
		}
		if len(cancelReason) > 0 {
			if err = json.Unmarshal(cancelReason, &job.CancelReason); err != nil {
				rows.Close()
				return GitHubPublication{}, err
			}
		}
		// Without holdReruns the deferral is bounded: a run the poller holds back
		// (draft, awaiting products) instead of rerunning still publishes
		// its result once AutomaticRerunDeferral has passed.
		c.replaced = blocked == "" && skipped == "" && (holdReruns || now.Sub(time.Unix(0, updated)) < AutomaticRerunDeferral) &&
			rerunsAutomatically(job, kind, decision)
		candidates = append(candidates, c)
		if !c.replaced {
			break
		}
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return GitHubPublication{}, err
	}
	var chosen *candidate
	for i := range candidates {
		c := &candidates[i]
		if c.replaced {
			due, err := automaticRerunDueTx(ctx, tx, c.key, now)
			if err != nil {
				return GitHubPublication{}, err
			}
			if due {
				continue
			}
		}
		chosen = c
		break
	}
	if chosen == nil {
		return GitHubPublication{}, ErrNotFound
	}
	p := GitHubPublication{Generation: chosen.generation, Failures: chosen.failures}
	key := chosen.key
	p.Run, err = scanGitHubRun(tx.QueryRowContext(ctx, "SELECT "+githubRunColumns+" FROM github_runs WHERE run_key=?", key))
	if err != nil {
		return p, err
	}
	p.Token, err = randomToken("")
	if err != nil {
		return p, err
	}
	_, err = tx.ExecContext(ctx, "UPDATE github_outbox SET lease_token=?,lease_until=? WHERE run_key=?", p.Token, now.Add(10*time.Minute).UnixNano(), key)
	if err != nil {
		return p, err
	}
	if err = tx.Commit(); err != nil {
		return p, err
	}
	return p, nil
}

func (s *Store) FinishGitHubPublication(ctx context.Context, p GitHubPublication, checkID int64, retryAt time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var token string
	if err = tx.QueryRowContext(ctx, "SELECT lease_token FROM github_outbox WHERE run_key=?", p.Run.Key).Scan(&token); err != nil {
		return err
	}
	if token != p.Token {
		return ErrLease
	}
	if checkID > 0 {
		_, err = tx.ExecContext(ctx, "UPDATE github_runs SET check_id=? WHERE run_key=? AND current_job=?", checkID, p.Run.Key, p.Run.JobID)
		if err != nil {
			return err
		}
	}
	if retryAt.IsZero() {
		_, err = tx.ExecContext(ctx, "DELETE FROM github_outbox WHERE run_key=? AND generation=?", p.Run.Key, p.Generation)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE github_outbox SET lease_token='',lease_until=0,failures=0,next_at=0 WHERE run_key=?", p.Run.Key)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE github_outbox SET lease_token='',lease_until=0,failures=failures+(generation=?),next_at=? WHERE run_key=?", p.Generation, retryAt.UnixNano(), p.Run.Key)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

// ReconcileGitHubPublications repairs only current eligible requirements.
// Ineligible heads fail closed even without a check; their initial rejection is
// not periodically republished. Retained attempts/correlations are audit history.
// A repair not already pending is due at now, behind fresh work and earlier
// repairs (NextGitHubPublication).
func (s *Store) ReconcileGitHubPublications(ctx context.Context, repositoryID int64, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO github_outbox(run_key,next_at)
 SELECT run_key,? FROM github_runs WHERE repository_id=?
 AND run_key IN (SELECT run_key FROM github_current_runs WHERE repository_id=? AND eligible=1)
 ON CONFLICT(run_key) DO UPDATE SET generation=generation+1`, now.UnixNano(), repositoryID, repositoryID)
	return err
}

// HealGitHubPublications makes publication work, due at once, of at most limit
// runs that should have a check but never got one and have no pending
// publication: a run of a pull request, neither blocked nor with a check ID,
// that is current and eligible or has an unfinished job, and that publishable
// accepts. That covers a waiting or skipped run, an active attempt and a
// terminal attempt of a current head, whose check then reports its stored
// result. publishable excludes runs the publisher permanently refuses (a
// repository whose policy was removed keeps its last current-run snapshot):
// healed, they would take the budget every pass and never get a check. It
// runs inside the store's transaction and must not use the store. It
// returns the runs marked, in run_key order.
func (s *Store) HealGitHubPublications(ctx context.Context, limit int, publishable func(GitHubRun) bool) ([]string, error) {
	if limit <= 0 || publishable == nil {
		return nil, ErrInvalid
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT `+githubRunColumns+` FROM github_runs r WHERE check_id=0 AND blocked=''
 AND EXISTS(SELECT 1 FROM github_run_pulls p WHERE p.run_key=r.run_key)
 AND NOT EXISTS(SELECT 1 FROM github_outbox o WHERE o.run_key=r.run_key)
 AND (run_key IN (SELECT run_key FROM github_current_runs WHERE eligible=1)
 OR current_job IN (SELECT id FROM jobs WHERE state NOT IN (`+terminalStates+`)))
 ORDER BY run_key`)
	if err != nil {
		return nil, err
	}
	var keys []string
	for len(keys) < limit && rows.Next() {
		run, err := scanGitHubRun(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		if publishable(run) {
			keys = append(keys, run.Key)
		}
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for _, key := range keys {
		if err = githubDirty(ctx, tx, key); err != nil {
			return nil, err
		}
	}
	return keys, tx.Commit()
}

// supersededRun is the blocked reason of a run that stopped being current
// while it waited. Blocked, not skipped: a skipped run's neutral check would
// pass branch protection if its commit became current again.
const supersededRun = "This run stopped being current before a job started: its head was superseded, or its pull request closed or is no longer eligible. Nothing was tested."

// MaintainGitHub replaces the current-head snapshot (key to eligibility) and retires obsolete work.
// Active jobs, live publisher leases, and provenance for retained jobs survive.
// So does a run whose attempt another run took over (reusableBuildTx): the
// attempt's record is the provenance of the other run's current job too.
// Jobless heads have no audit correlations and are retired immediately;
// obsolete terminal publications get 24 hours to drain before being retired.
// A jobless run whose check may still show it queued is retired only after a
// last publication was tried (#137): one that still waits is blocked as
// supersededRun, and one already blocked or skipped keeps its pending
// publication until that failed once.
func (s *Store) MaintainGitHub(ctx context.Context, repositoryID int64, keys map[string]bool, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "DELETE FROM github_current_runs WHERE repository_id=?", repositoryID); err != nil {
		return err
	}
	for key, eligible := range keys {
		if _, err = tx.ExecContext(ctx, "INSERT INTO github_current_runs(repository_id,run_key,eligible) VALUES(?,?,?)", repositoryID, key, eligible); err != nil {
			return err
		}
	}
	// Decline any pending infra-retry decision on runs that are no longer
	// current or eligible (superseded, closed, policy-removed, or blocked).
	if _, err = tx.ExecContext(ctx, `UPDATE github_attempts
 SET infra_retry_decision=?
 WHERE infra_retry_decision=?
 AND job_id IN (
  SELECT current_job FROM github_runs
  WHERE repository_id=? AND current_job!=''
  AND run_key NOT IN (SELECT run_key FROM github_current_runs WHERE repository_id=? AND eligible=1)
 )`, string(infraRetryDecisionDeclined), string(infraRetryDecisionPending), repositoryID, repositoryID); err != nil {
		return err
	}
	obsolete := `repository_id=? AND run_key NOT IN (SELECT run_key FROM github_current_runs WHERE repository_id=?)`
	waiting := obsolete + ` AND current_job='' AND blocked='' AND skipped='' AND check_id<>0`
	if _, err = tx.ExecContext(ctx, `INSERT INTO github_outbox(run_key) SELECT run_key FROM github_runs WHERE `+waiting+`
 ON CONFLICT(run_key) DO UPDATE SET generation=generation+1,failures=0`, repositoryID, repositoryID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE github_runs SET blocked=?,awaits='' WHERE `+waiting, supersededRun, repositoryID, repositoryID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `DELETE FROM github_outbox WHERE lease_until<=? AND run_key IN
 (SELECT run_key FROM github_runs WHERE `+obsolete+` AND
 (current_job='' AND (check_id=0 OR github_outbox.failures>0) OR current_job<>'' AND NOT EXISTS(SELECT 1 FROM jobs WHERE id=current_job)
 OR current_job IN (SELECT id FROM jobs WHERE state IN (`+terminalStates+`) AND finished_at<=?)))`,
		now.UnixNano(), repositoryID, repositoryID, now.Add(-24*time.Hour).UnixNano()); err != nil {
		return err
	}
	retired := `SELECT run_key FROM github_runs WHERE ` + obsolete + `
 AND run_key NOT IN (SELECT run_key FROM github_outbox)
 AND NOT EXISTS(SELECT 1 FROM jobs WHERE id=github_runs.current_job)
 AND NOT EXISTS(SELECT 1 FROM github_attempts a JOIN jobs j ON j.id=a.job_id WHERE a.run_key=github_runs.run_key)
 AND run_key NOT IN (SELECT a.run_key FROM github_runs o JOIN github_attempts a ON a.job_id=o.current_job WHERE o.repository_id=? AND o.run_key<>a.run_key)`
	for _, table := range []string{"github_requests", "github_run_pulls", "github_attempts", "github_runs"} {
		if _, err = tx.ExecContext(ctx, "DELETE FROM "+table+" WHERE run_key IN ("+retired+")", repositoryID, repositoryID, repositoryID); err != nil {
			return err
		}
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM github_observed_heads WHERE repository_id=? AND observed_at<?", repositoryID, now.Add(-24*time.Hour).UnixNano()); err != nil {
		return err
	}
	return tx.Commit()
}
