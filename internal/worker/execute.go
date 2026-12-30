package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"golang.org/x/sys/unix"
)

const maxLogBytes = 256 << 20

type execution struct {
	engine       *Engine
	job          model.Job
	result       *Result
	manifest     manifest
	workspace    string
	root         *os.Root
	sink         Sink
	evidenceRoot *os.Root
	// jobOwned records that prepare gave the whole workspace to the job
	// account. Before that no job command ran and the entries are the
	// worker's own, so there is nothing of the job's to check or export.
	jobOwned        bool
	ranRecipe       bool
	runOrdinaryExit bool
	runnerLaunch    *runnerLaunchScanner
	scriptErrors    *scriptErrors
	// archiveSealed records that archiveEvidence wrote an ios_archive job's
	// sealed archive and signing manifest into the protected evidence root.
	archiveSealed bool
	// sealed names the artifact sealEvidence wrote into the protected
	// evidence root: a mac_app job's app ZIP or a build-for-testing job's
	// test products.
	sealed             string
	stdout, stderr     *logWriter
	cancel             context.CancelFunc
	logs               *logState
	memoryBaseline     MemoryBaseline
	peakWorkspaceBytes atomic.Int64
}

type logState struct {
	mu        sync.Mutex
	size      int64
	err       error
	truncated bool
}
type logWriter struct {
	state  *logState
	file   *os.File
	stream string
	sink   Sink
	cancel context.CancelFunc
}

func (w *logWriter) Write(data []byte) (int, error) {
	w.state.mu.Lock()
	defer w.state.mu.Unlock()
	if w.state.err != nil {
		return 0, w.state.err
	}
	if int64(len(data)) > maxLogBytes-w.state.size {
		w.state.truncated = true
		w.state.err = errors.New("raw log limit exceeded")
		w.cancel()
		return 0, w.state.err
	}
	n, err := w.file.Write(data)
	w.state.size += int64(n)
	if err == nil && w.sink != nil {
		for offset := 0; offset < n; {
			end := min(offset+32<<10, n)
			if err = w.sink.Log(w.stream, string(data[offset:end])); err != nil {
				break
			}
			offset = end
		}
	}
	if err != nil {
		w.state.err = err
		w.cancel()
	}
	return n, err
}

type boundedBuffer struct {
	bytes.Buffer
	max int
	err error
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.err != nil {
		return 0, b.err
	}
	if len(p) > b.max-b.Len() {
		b.err = errors.New("command output limit exceeded")
		return 0, b.err
	}
	return b.Buffer.Write(p)
}

// Do not inherit bytes.Buffer.ReadFrom: os/exec's io.Copy would otherwise
// bypass Write and silently discard the output limit.
func (b *boundedBuffer) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{b}, r)
}

// finalVerificationWindow is the least a job's finalization leaves its last
// steps after the evidence steps: the final job-account barrier, the
// account's verification (admission alone, the residue census beside other
// jobs) and the workspace cleanup. Studio v0.1.56, 2026-11-15 00:08:28Z, six
// lanes: a passing UI test's evidence steps used the whole 120s cleanup
// budget, the final barrier then failed at once on the expired deadline
// ("context deadline exceeded / worker process cleanup failed / context
// deadline exceeded") and the job's cleanup was reported unverified (#150).
// A finalization takes at most CleanupTimeout plus this window (and an
// ios_archive job's uncharged archive evidence): FinalizationTimeout.
const finalVerificationWindow = 90 * time.Second

// DefaultCleanupTimeout is Options.CleanupTimeout when unset, and its
// maximum.
const DefaultCleanupTimeout = 2 * time.Minute

// FinalizationTimeout bounds a job's finalization, from its end until
// Execute returns: the cleanup budget, at most DefaultCleanupTimeout, shared
// by the writer barriers and the evidence steps, then finalVerificationWindow
// at most for the last steps, plus finalizationCommandCleanups protected
// process cleanups at their longest (processCleanupBound, #194). A command's
// cleanup ignores its context, and a command starts only while its context
// lives (nativeRunner.Run), so each context window of commands can be
// overrun by the cleanup of at most one command: the one running, or
// cleaning up, when the window ends. One finalization path has at most three
// such windows. A cancelled job: its recipe command's, before the finalizer;
// the cleanup budget's (stopWriters, the evidence commands); and the
// verification window's, whose workspace cleanup runs /sbin/umount for an
// accepted Metal toolchain mount (cleanup, unmountMetalToolchain; #195
// review F3). A finished ios_archive or build-for-testing job: the cleanup
// budget's, its ArchiveEvidenceTimeout window's (which the controller grants
// besides) and the verification window's. A stalled run command's cleanup
// (ErrStalled, the recipe command's) also waits for its stallKill first:
// stallKillBound, once. 918.5 s. The controller's finalizing and cancelling
// lease budgets are derived from it (#150 review r1).
const FinalizationTimeout = DefaultCleanupTimeout + finalVerificationWindow + finalizationCommandCleanups*processCleanupBound + stallKillBound

// finalizationCommandCleanups is how many command cleanups one finalization
// path can wait for beyond its windows (see FinalizationTimeout).
const finalizationCommandCleanups = 3

// finalInspectionTimeout bounds the account's verification in a job's
// finalization (see finalVerificationWindow), so that an inspection cut short
// (deferred to the idle check) leaves the workspace cleanup time to run. It
// exceeds toleratedChildWait, so the admission of a job that ends alone can
// still wait out a tolerated launch's child.
const finalInspectionTimeout = 45 * time.Second

// Execute runs job from source's archive. products is a consumer job's
// test products as the controller streams them (nil for any other job):
// the worker verifies and imports them before anything else of the job
// (importTestProducts).
func (e *Engine) Execute(parent context.Context, job model.Job, source Source, archive, products io.Reader, sink Sink) (result Result, returned error) {
	result = Result{State: model.Failed, Source: source, StartedAt: e.options.Now()}
	solo, err := e.enter(parent, job)
	if err != nil {
		if errors.Is(err, ErrDrain) && parent.Err() == nil {
			// enter refused the job because the worker drains (another
			// job's cleanup is unverified, or an unattributed process
			// remains) until its idle check. Nothing of the job exists
			// here: no lane, manifest, workspace, simulator or command, so
			// it has nothing of its own to clean up. It is refused
			// (cleanup_ok, idle verdict not_required) and the controller
			// returns it to the queue (#214). ErrBusy is excluded: it is
			// also the duplicate-job refusal.
			result.CleanupOK = true
			result.Concurrency = &Concurrency{Lane: max(job.Lane, 1), MaxLanes: e.lanes(), OverlappedJobs: []Overlap{}, Attribution: AttributionLineage, IdleVerdict: IdleNotRequired}
			err = fmt.Errorf("%w: %w", err, ErrDrainRefusal)
			log.Printf("worker job %s refused before it started: %v", job.ID, err)
			result.Reason = PublicReason(err)
			result.FinishedAt = e.options.Now()
		}
		return result, err
	}
	defer e.leave(job.ID)
	e.startRecording(job.ID, &result)
	defer e.stopRecording(job.ID)
	e.setVerified(job.ID, "")
	result.Concurrency = &Concurrency{Lane: max(job.Lane, 1), MaxLanes: e.lanes(), OverlappedJobs: []Overlap{}, Attribution: AttributionAccount, IdleVerdict: IdleDeferred}
	if e.laneMode() {
		// Every job is attributed from its start: a sibling may start
		// beside it at any time.
		result.Concurrency.Attribution = AttributionLineage
		lanes := e.laneRunner()
		lanes.BeginJob(job.ID, result.StartedAt)
		defer lanes.EndJob(job.ID)
	}
	job, err = validateJob(job, source)
	if err != nil {
		return result, err
	}
	if _, native := e.options.Runner.(*nativeRunner); native {
		if err := hostguard.ToolchainDirectory(job.Profile.DeveloperDir, toolchainPolicyUID(e.options.JobUID)); err != nil {
			return result, err
		}
		if pin := flutterPin(job.Profile); pin != nil {
			if err := checkFlutterTools(*pin, toolchainPolicyUID(e.options.JobUID)); err != nil {
				return result, err
			}
		}
	}
	names, err := e.registryNames()
	if err != nil {
		return result, err
	}
	if !e.siblingManifests(job.ID, names) {
		return result, ErrRecovery
	}
	stage := "admission"
	if solo {
		err = e.admission(parent)
	} else {
		stage = "lane admission"
		err = e.laneAdmission(parent)
	}
	if cut := inspectionCut(err); cut != nil && parent.Err() == nil {
		// The inspection ran out of its own time (the job's deadline and
		// cancellation are excluded) and observed nothing, and nothing of
		// the job ran, so it has nothing of its own to clean up and is no
		// evidence about the account either way: only this job is refused
		// (cleanup_ok, idle verdict not_required). The engine does not
		// drain and the client does not hold the completion: the account is
		// still judged by the evidence that admitted the running jobs, and
		// every later admission takes its own census before its job starts
		// (#148: ACL census and protected-input ACL inspection; #150: any
		// inspection's deadline, WaitDelay or membership lookup). The
		// reason names the service's admission, not the job, as the cause.
		result.CleanupOK = true
		result.Concurrency.IdleVerdict = IdleNotRequired
		err = fmt.Errorf("%s: %w", stage, cut)
		log.Printf("worker job %s refused before it ran: %v", job.ID, err)
		result.Reason = PublicReason(err)
		result.FinishedAt = e.options.Now()
		return result, err
	}
	if (solo || errors.Is(err, ErrDrain)) && errors.Is(err, errRelaunchUnverified) && !hasContamination(err) && parent.Err() == nil {
		// The lane admission found an audited GUI process exited beside an
		// unattributed one it cannot verify as its relaunch while jobs run:
		// inconclusive, and nothing of the job ran. laneAdmission drained
		// the engine, so no job starts until the idle quiesce judges the
		// account; only this job's fate differs from a drain at its end: it
		// is refused (cleanup_ok, idle verdict not_required) and the
		// controller returns it to the queue instead of failing it (#206).
		// Contamination keeps failing the job. A job that starts alone is
		// refused the same way, without a drain: a job already waiting for
		// another lane takes its own full admission, and once no lane runs
		// the client asks for no lease until an idle Recover passes (#147).
		result.CleanupOK = true
		result.Concurrency.IdleVerdict = IdleNotRequired
		err = fmt.Errorf("%s: %w: %w", stage, err, ErrRelaunchRefusal)
		log.Printf("worker job %s refused before it ran: %v", job.ID, err)
		result.Reason = PublicReason(err)
		result.FinishedAt = e.options.Now()
		return result, err
	}
	if err != nil {
		return result, err
	}
	if _, err := e.exports.Lstat(job.ID); !os.IsNotExist(err) {
		return result, errors.New("job export already exists or is inaccessible")
	}
	if _, err := e.workspaces.Lstat(job.ID); !os.IsNotExist(err) {
		return result, errors.New("job workspace already exists or is inaccessible")
	}
	deadline := time.Now().Add(time.Duration(job.Request.TimeoutSeconds) * time.Second)
	if job.Deadline != nil && job.Deadline.Before(deadline) {
		deadline = *job.Deadline
	}
	ctx, stopControl := e.initJobControl(job.ID, parent, deadline)
	defer stopControl()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	x := &execution{engine: e, job: job, result: &result, workspace: filepath.Join(e.options.WorkspaceRoot, job.ID), sink: sink, cancel: cancel, logs: &logState{}, manifest: manifest{JobID: job.ID, DeveloperDir: job.Profile.DeveloperDir}}
	if err := e.saveManifest(x.manifest); err != nil {
		return result, err
	}
	// runErr holds the run command's own error separately from independent
	// failures (which accumulate in returned), so the final decision combines
	// them once and sets InfraRetry only when no independent failure occurred.
	var runErr error
	// archiveSettings is an ios_archive job's build settings, queried as
	// the job right after its archive (queryArchiveSettings) for its
	// archive evidence.
	var archiveSettings *archiveBuildSettings
	// Only the job's deadline (ctx) and its preparation budget make it timed
	// out. Any other expired deadline, such as a process cleanup's, is the
	// worker's and fails the job (#233). prepareCtx is nil once preparation
	// succeeded: a budget that expired as it ended stopped nothing (#385).
	var prepareCtx context.Context
	var prepareCancel context.CancelFunc
	defer func() {
		cut := func(step string, err error) {
			if errors.Is(err, context.DeadlineExceeded) {
				log.Printf("worker job %s finalization step %q ran out of time: %v", job.ID, step, err)
			}
		}
		finalCtx, finalCancel := context.WithTimeout(context.Background(), e.options.CleanupTimeout)
		defer func() { finalCancel() }()
		// An ios_archive job's archive evidence, a build-for-testing job's
		// test products, and their collection run in their own
		// ArchiveEvidenceTimeout window; time spent there is not charged to
		// the cleanup budget.
		var archiveCtx context.Context
		uncharge := func(spent time.Duration) {
			deadline, _ := finalCtx.Deadline()
			finalCancel()
			finalCtx, finalCancel = context.WithDeadline(context.Background(), deadline.Add(spent))
		}
		if sink != nil {
			if stageErr := sink.Stage(model.Finalizing); stageErr != nil {
				returned = errors.Join(returned, stageErr)
			}
		}
		// With one lane, or when no other job runs now, this job holds the
		// whole account until it leaves and ends like a single job;
		// otherwise it stops only its own simulator and processes.
		alone := e.holdAccountIfAlone(job.ID)
		// Stop simulators and all escaped/orphan job-UID writers before running
		// the pinned extractor. A second UID barrier follows that subprocess.
		quietErr := e.stopWriters(finalCtx, &x.manifest, job.ID)
		if watchErr := e.stopDeviceWatch(job.ID); watchErr != nil {
			quietErr = errors.Join(quietErr, e.quarantine(watchErr))
		}
		cut("stop job processes", quietErr)
		returned = errors.Join(returned, quietErr)
		var evidenceErr error
		if quietErr == nil && x.jobOwned {
			evidenceErr = e.workspacePass(finalCtx, job.ID, false, false)
			cut("workspace pass", evidenceErr)
			returned = errors.Join(returned, evidenceErr)
		}
		evidenceStatus := testEvidenceInvalid
		var testErr error
		if quietErr == nil && evidenceErr == nil && x.jobOwned {
			if lockErr := x.checkLockfiles(finalCtx); lockErr != nil {
				cut("lockfile check", lockErr)
				returned = errors.Join(returned, lockErr)
			}
			if x.ranRecipe && job.Request.Kind.Tests() {
				evidenceStatus, testErr = x.testEvidence(finalCtx)
				cut("test evidence", testErr)
				if evidenceStatus == testEvidenceInvalid {
					returned = errors.Join(returned, testErr)
					testErr = nil
				}
			}
			if x.ranRecipe && (job.Request.Kind.Releases() || job.Request.BuildForTesting) && returned == nil && runErr == nil {
				var archiveCancel context.CancelFunc
				archiveCtx, archiveCancel = context.WithTimeout(context.Background(), ArchiveEvidenceTimeout)
				defer archiveCancel()
				start := time.Now()
				archiveErr := evidence.Reread(archiveCtx, func() error {
					if job.Request.BuildForTesting {
						return x.exportTestProducts(archiveCtx)
					}
					if job.Request.Kind == model.MacApp {
						return x.exportMacApp(archiveCtx)
					}
					return x.archiveEvidence(archiveCtx, archiveSettings)
				})
				cut("archive evidence, app or test products", archiveErr)
				returned = errors.Join(returned, archiveErr)
				uncharge(time.Since(start))
			}
		}
		if x.stdout != nil {
			// A job refused before any output still says why in its log (#269).
			x.logs.mu.Lock()
			silent := x.logs.size == 0
			x.logs.mu.Unlock()
			if silent && returned != nil {
				_, _ = io.WriteString(x.stderr, "macserve: "+PublicReason(returned)+"\n") // logs.err below
			}
			returned = errors.Join(returned, x.stdout.file.Close(), x.stderr.file.Close())
		}
		x.logs.mu.Lock()
		result.LogsTruncated = x.logs.truncated
		returned = errors.Join(returned, x.logs.err)
		x.logs.mu.Unlock()
		var collectErr error
		if x.root != nil {
			if quietErr == nil && evidenceErr == nil {
				var spent time.Duration
				spent, collectErr = x.collect(finalCtx, archiveCtx)
				cut("collection", collectErr)
				returned = errors.Join(returned, collectErr)
				uncharge(spent)
			}
			returned = errors.Join(returned, x.root.Close())
		}
		if x.evidenceRoot != nil {
			returned = errors.Join(returned, x.evidenceRoot.Close())
		}
		// The final barrier, the account's verification and the workspace
		// cleanup get at least finalVerificationWindow, however long the
		// evidence steps took before them.
		if deadline, _ := finalCtx.Deadline(); time.Until(deadline) < finalVerificationWindow {
			uncharge(finalVerificationWindow - time.Until(deadline))
		}
		barrierErr := e.accountQuiesce(finalCtx, job.ID)
		var residueErr error
		// deferred is why the job's own successful cleanup was left to the
		// idle Recover to verify (Engine.finishLane).
		deferred := ""
		// held leaves the workspace and the manifest to the idle Recover
		// (recoverOwned), which removes them after its full quiesce.
		held := false
		priorErr := errors.Join(runErr, testErr, returned)
		if quietErr == nil && !errors.Is(priorErr, ErrCleanup) && !errors.Is(priorErr, ErrRecovery) && inspectionCut(barrierErr) != nil {
			// Every barrier before it (stopWriters, and those after
			// evidence extraction and before collection) stopped and
			// verified the job's processes; this one ran out of time. The
			// job's cleanup stands, and the idle Recover's full quiesce
			// judges whatever this barrier did not, before anything removes
			// the workspace (#150).
			log.Printf("worker job %s final barrier deferred to the idle check: %v", job.ID, barrierErr)
			deferred, held, barrierErr = "final job-account barrier cut short after job "+job.ID, true, nil
		}
		cut("final barrier", barrierErr)
		quietErr = errors.Join(quietErr, barrierErr)
		if quietErr == nil && !held {
			// The inspection takes at most finalInspectionTimeout of the
			// window; the cleanup keeps the rest.
			inspectCtx, inspectCancel := context.WithTimeout(finalCtx, finalInspectionTimeout)
			if alone {
				if inspector, ok := e.options.Runner.(interface{ Admission(context.Context) error }); ok {
					quietErr = inspector.Admission(inspectCtx)
					if inspectionCut(quietErr) != nil {
						// Its own quiesce passed; the inspection observed
						// nothing before its deadline (#148, #150).
						log.Printf("worker job %s cleanup verification deferred to the idle check: %v", job.ID, quietErr)
						deferred, quietErr = "admission inspection cut short after job "+job.ID, nil
					}
				}
			} else {
				deferred, residueErr = e.laneResidue(inspectCtx, job.ID, &result)
			}
			inspectCancel()
		}
		var cleanupErr error
		if quietErr == nil && !held {
			cleanupErr = e.cleanup(finalCtx, &x.manifest)
			cut("workspace cleanup", cleanupErr)
		}
		independentErr := errors.Join(returned, quietErr, cleanupErr, residueErr)
		returned = e.quarantine(errors.Join(runErr, testErr, independentErr))
		result.CleanupOK = quietErr == nil && cleanupErr == nil && residueErr == nil && !errors.Is(returned, ErrContamination)
		e.finishLane(job.ID, alone, deferred, &result)
		switch {
		case parent.Err() == context.Canceled || job.CancelRequested:
			result.State = model.Cancelled
		case errors.Is(returned, ErrStalled):
			// The worker ended the job itself; the controller records it as
			// cancelled by the service (protocol.Completion.Stalled).
			result.State = model.Cancelled
		case errors.Is(ctx.Err(), context.DeadlineExceeded) || prepareCtx != nil && errors.Is(prepareCtx.Err(), context.DeadlineExceeded):
			result.State = model.TimedOut
		case returned != nil:
			result.State = model.Failed
		default:
			result.State = model.Succeeded
		}
		if returned != nil {
			result.Reason = PublicReason(returned)
		}
		if result.State == model.Failed && runErr != nil && x.scriptErrors != nil {
			result.Reason = x.scriptErrors.appendTo(result.Reason)
		}
		if result.State == model.Failed && result.CleanupOK && !result.LogsTruncated &&
			x.runOrdinaryExit && independentErr == nil && result.ExitCode != nil &&
			x.runnerLaunch != nil &&
			classifyRunnerLaunchRefused(job.Request.Kind, *result.ExitCode, x.runnerLaunch.matched(), result.Summary, evidenceStatus == testEvidenceNoResultBundle) {
			result.InfraRetry = model.InfraRetryRunnerLaunchRefused
		}
		result.PeakWorkspaceBytes = x.peakWorkspaceBytes.Load()
		result.FinishedAt = e.options.Now()
	}()
	if solo {
		// Beside other jobs, admission already refused any process no job
		// accounts for; there is nothing of this job's to stop yet.
		preflightCtx, preflightCancel := context.WithTimeout(context.Background(), e.options.CleanupTimeout)
		preflightErr := e.options.Runner.Quiesce(preflightCtx)
		preflightCancel()
		if preflightErr != nil {
			return result, e.quarantine(preflightErr)
		}
		e.releaseAccount(job.ID)
	}
	if job.CancelRequested {
		return result, context.Canceled
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := e.workspaces.Mkdir(job.ID, 0700); err != nil {
		return result, err
	}
	x.root, err = e.workspaces.OpenRoot(job.ID)
	if err != nil {
		return result, err
	}
	dirs := []string{"checkout", jobHomeDir, "tmp", "caches", "derived-data"}
	if job.Request.Kind.RunsScript() {
		// Created before prepare's workspace pass makes it job-owned.
		dirs = append(dirs, profiles.ScriptOutputDir)
	}
	for _, dir := range dirs {
		if err := x.root.Mkdir(dir, 0700); err != nil {
			return result, err
		}
	}
	if err := e.root.MkdirAll("evidence/"+job.ID+"/evidence", 0700); err != nil {
		return result, err
	}
	x.evidenceRoot, err = e.root.OpenRoot("evidence/" + job.ID)
	if err != nil {
		return result, err
	}
	stdout, err := x.evidenceRoot.OpenFile("evidence/stdout.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return result, err
	}
	stderr, err := x.evidenceRoot.OpenFile("evidence/stderr.log", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		stdout.Close()
		return result, err
	}
	x.stdout = &logWriter{state: x.logs, file: stdout, stream: "stdout", sink: sink, cancel: cancel}
	x.stderr = &logWriter{state: x.logs, file: stderr, stream: "stderr", sink: sink, cancel: cancel}
	prepareCtx, prepareCancel = context.WithTimeout(ctx, prepareBudget(job.Request.Kind, flutterPin(job.Profile) != nil))
	if job.Request.Products != nil {
		// The sealed products are verified before any extraction and
		// imported before any job command; a job that consumes none is
		// given none.
		if err := x.importTestProducts(prepareCtx, products); err != nil {
			prepareCancel()
			return result, err
		}
	} else if products != nil {
		prepareCancel()
		return result, errors.New("test products for a job that consumes none")
	}
	checkout, err := x.root.OpenRoot("checkout")
	if err != nil {
		prepareCancel()
		return result, err
	}
	err = extractSource(prepareCtx, checkout, archive, source, e.options.MaxWorkspaceBytes)
	if err == nil {
		e.setVerified(job.ID, source.Tree)
	}
	if err == nil && x.job.Profile.Template != nil {
		// Template jobs: the recipe is derived from the repository's
		// .macserve.json, and a Flutter job's lockfiles preflighted, before
		// any toolchain or recipe command runs.
		x.job.Profile, result.Observation.Recipe, err = templateRecipe(checkout, x.job.Profile)
	}
	closeErr := checkout.Close()
	if err = errors.Join(err, closeErr); err != nil {
		prepareCancel()
		return result, err
	}
	result.Observation.LockfileDigests, err = lockfiles(prepareCtx, x.root, uint32(os.Geteuid()), flutterPin(x.job.Profile) != nil)
	if err != nil {
		prepareCancel()
		return result, err
	}
	// Application-level monitoring can overshoot between samples. Stage-boundary
	// checks supplement the low-frequency scan without hammering DerivedData.
	monitorCtx, stopMonitor := context.WithCancel(ctx)
	monitorDone := make(chan struct{})
	diskFailure := make(chan error, 1)
	go func() {
		defer close(monitorDone)
		interval := e.workspaceMonitorInterval
		if interval <= 0 {
			interval = 5 * time.Second
		}
		timer := time.NewTimer(interval)
		defer timer.Stop()
		for {
			select {
			case <-monitorCtx.Done():
				return
			case <-timer.C:
				started := time.Now()
				if err := x.budget(e.options.MaxWorkspaceBytes); err != nil {
					diskFailure <- err
					cancel()
					return
				}
				timer.Reset(workspaceScanPause(interval, time.Since(started)))
			}
		}
	}()
	defer func() {
		stopMonitor()
		<-monitorDone
		select {
		case err := <-diskFailure:
			returned = errors.Join(returned, err)
		default:
		}
		if err := x.budget(e.options.MaxWorkspaceBytes); err != nil {
			returned = errors.Join(returned, err)
		}
	}()
	err = x.prepare(prepareCtx)
	prepareCancel()
	if err != nil {
		return result, err
	}
	prepareCtx = nil
	if err := x.checkLockfiles(ctx); err != nil {
		return result, err
	}
	if sink != nil {
		if err := sink.Stage(model.Running); err != nil {
			cancel()
			return result, err
		}
	}
	x.ranRecipe = true
	if job.Request.Kind.RunsScript() {
		if err := x.checkScript(); err != nil {
			return result, err
		}
	}
	stopWatch := func() error { return nil }
	if job.Profile.Concurrent() {
		// The simulators the script creates are this job's (see
		// beginScriptDevices and watchScriptDevices); stopWriters deletes
		// them with its own. The watch stays registered until
		// adoptScriptDevices takes over under deviceMu (so censuses still
		// discover named devices while finalization waits on deviceMu), and
		// uses context.Background so job cancellation does not drop it early.
		if err := e.beginScriptDevices(ctx, &x.manifest); err != nil {
			return result, err
		}
		// The watch is x.manifest's only writer until adoptScriptDevices stops it.
		e.watchScriptDevices(context.Background(), &x.manifest)
	}
	if job.Profile.ParallelTestingWorkers() > 0 {
		// The clones xcodebuild makes of the job's simulator are this job's
		// (see beginTestClones and watchTestClones); stopWriters deletes
		// those it leaves. The inventory runs first: the spacing gate is
		// the last step before the run, so no work after it can let
		// another lane's boot go unaccounted.
		if err := e.beginTestClones(ctx, &x.manifest); err != nil {
			return result, err
		}
		if err := e.spaceSimulatorBoots(ctx); err != nil {
			return result, err
		}
		// The watch is x.manifest's only writer until stopWatch returns.
		stopWatch = e.watchTestClones(ctx, &x.manifest)
	}
	// Only a simulator_ui_test run command is scanned for the runner-launch
	// refusal signature: never prepare, finalization, or other job kinds.
	runStdout, runStderr := io.Writer(x.stdout), io.Writer(x.stderr)
	if job.Request.Kind == model.SimulatorUITest {
		x.runnerLaunch = &runnerLaunchScanner{}
		runStdout = x.runnerLaunch.wrap(runStdout)
		runStderr = x.runnerLaunch.wrap(runStderr)
	}
	if job.Request.Kind.RunsScript() {
		x.scriptErrors = &scriptErrors{}
		runStdout, runStderr = x.scriptErrors.wrap(runStdout), x.scriptErrors.wrap(runStderr)
	}
	x.runOrdinaryExit, runErr = x.recipe(ctx, x.job.Profile.Run, x.job.Profile.StallTimeout(), runStdout, runStderr, x.runEnvironment()...)
	if runErr == nil && job.Request.Kind == model.IOSArchive {
		var settingsErr error
		archiveSettings, settingsErr = x.queryArchiveSettings(ctx)
		returned = errors.Join(returned, settingsErr)
	}
	if err := stopWatch(); err != nil {
		// A discovery listing whose cleanup failed or that found
		// contamination fails the job like one of its own commands
		// (execution.invoke), with the same quarantine authority.
		returned = errors.Join(returned, e.quarantine(err))
	}
	return result, returned
}

// checkScript requires a script job's script to be a regular source file
// reached without any symlink under the checkout, immediately before it runs.
func (x *execution) checkScript() error {
	run := x.job.Profile.Run
	relative, ok := strings.CutPrefix(strings.Join(run.Args, " "), profiles.ScriptCheckoutPrefix)
	if run.Executable != "/bin/bash" || len(run.Args) != 1 || !ok {
		return errors.New("script recipe is not a checkout script")
	}
	return x.checkCheckoutFile(relative)
}

// runEnvironment is what a script job's run command adds to environment: the
// products directory of its prepare build and its booted simulator (a mac_app
// job has neither and gets its release version instead), the output directory
// it exports and the job ID. Other kinds add nothing.
func (x *execution) runEnvironment() []string {
	output := []string{
		"MACSERVE_OUTPUT=" + filepath.Join(x.workspace, profiles.ScriptOutputDir),
		"MACSERVE_JOB_ID=" + x.job.ID,
	}
	switch x.job.Request.Kind {
	case model.SimulatorScript:
		return append([]string{
			"MACSERVE_APP_DIR=" + filepath.Join(x.workspace, "derived-data", "Build", "Products", "Debug-iphonesimulator"),
			"MACSERVE_SIMULATOR_ID=" + x.manifest.DeviceUDID,
		}, output...)
	case model.MacApp:
		release := x.job.Profile.Release
		return append(output, "MACSERVE_BUILD_NAME="+release.BuildName, "MACSERVE_BUILD_NUMBER="+release.BuildNumber)
	}
	return nil
}

// prepareBudget bounds source extraction, the simulator and every prepare
// command, always within the job deadline. A test or script job's prepare may
// include a template's build-for-testing or build, and a Flutter job's pub
// get and pod install, so those get 30 minutes; other builds keep 10.
func prepareBudget(kind model.Kind, flutter bool) time.Duration {
	if kind == model.Build && !flutter {
		return 10 * time.Minute
	}
	return 30 * time.Minute
}

func (x *execution) prepare(ctx context.Context) error {
	x.result.Observation.GeneratedDigests = make(map[string]string, len(x.job.Profile.GeneratedFiles))
	for _, generated := range x.job.Profile.GeneratedFiles {
		name := "checkout/" + generated.Path
		if !safeRelative(generated.Path) {
			return errors.New("unsafe generated file path")
		}
		size := int64(len(generated.Content))
		if size > x.engine.options.MaxWorkspaceBytes {
			return errors.New("generated file exceeds workspace budget")
		}
		if err := x.budget(x.engine.options.MaxWorkspaceBytes - size); err != nil {
			return err
		}
		if err := x.root.MkdirAll(path.Dir(name), 0700); err != nil {
			return err
		}
		file, err := x.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return fmt.Errorf("generated file would overwrite source or another generated file: %w", err)
		}
		_, writeErr := io.WriteString(file, generated.Content)
		closeErr := file.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			return err
		}
		digest := sha256.Sum256([]byte(generated.Content))
		x.result.Observation.GeneratedDigests[generated.Path] = hex.EncodeToString(digest[:])
	}
	if err := x.engine.workspacePass(ctx, x.job.ID, true, false); err != nil {
		return err
	}
	x.jobOwned = true
	if err := x.observe(ctx); err != nil {
		return err
	}
	if err := x.simulator(ctx); err != nil {
		return err
	}
	for _, command := range x.job.Profile.Prepare {
		if err := x.flutterStep(ctx, command, false); err != nil {
			return err
		}
		if _, err := x.recipe(ctx, command, 0, x.stdout, x.stderr); err != nil {
			return err
		}
		if err := x.checkWarmUp(ctx, command); err != nil {
			return err
		}
		if err := x.budget(x.engine.options.MaxWorkspaceBytes); err != nil {
			return err
		}
		if err := x.flutterStep(ctx, command, true); err != nil {
			return err
		}
	}
	return x.budget(x.engine.options.MaxWorkspaceBytes)
}

func (x *execution) invoke(ctx context.Context, command Command, stdout, stderr io.Writer) (ProcessResult, error) {
	result, _, err := x.invokeRaw(ctx, command, stdout, stderr)
	return result, err
}

func (x *execution) invokeRaw(ctx context.Context, command Command, stdout, stderr io.Writer) (ProcessResult, bool, error) {
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, false, err
	}
	result, rawErr := x.engine.run(ctx, command, stdout, stderr)
	ordinaryNonZero := ordinaryNonZeroExit(ctx, result, rawErr)
	err := rawErr
	if !result.CleanupOK {
		err = errors.Join(err, errors.New("process cleanup was not confirmed"))
	}
	if result.ExitCode != 0 || result.Signal != "" {
		err = errors.Join(err, fmt.Errorf("command failed: exit %d signal %s", result.ExitCode, result.Signal))
	}
	err = x.engine.quarantine(err)
	if errors.Is(err, ErrContamination) || errors.Is(err, ErrRecovery) {
		ordinaryNonZero = false
	}
	return result, ordinaryNonZero, err
}

// ordinaryNonZeroExit reports whether a command ended with a clean, ordinary
// non-zero process exit: no signal, no runner/memory/stall/timeout/cleanup
// error, and no context cancellation.
func ordinaryNonZeroExit(ctx context.Context, result ProcessResult, rawErr error) bool {
	if ctx.Err() != nil || !result.CleanupOK || result.ExitCode <= 0 || result.Signal != "" {
		return false
	}
	return rawErr == nil || onlyExitStatus(rawErr, result.ExitCode)
}

// command is one job command in the workspace with the job environment; a
// Flutter job's environment also names its Flutter tools (see
// flutterEnvironment).
func (x *execution) command(executable string, args []string) Command {
	env := environment(x.workspace, x.job.Profile.DeveloperDir, x.engine.options.JobUser)
	if pin := flutterPin(x.job.Profile); pin != nil {
		env = flutterEnvironment(env, x.workspace, *pin)
	}
	return Command{Executable: executable, Args: args, Dir: x.workspace, Env: env, MemoryLimitMiB: x.job.Profile.MemoryLimitMiB, JobID: x.job.ID, MemoryBaseline: &x.memoryBaseline}
}

func (x *execution) capture(ctx context.Context, executable string, args ...string) ([]byte, error) {
	output := &boundedBuffer{max: evidence.MaxTestsBytes}
	_, err := x.invoke(ctx, x.command(executable, args), io.MultiWriter(output, x.stdout), x.stderr)
	return output.Bytes(), errors.Join(err, output.err)
}

// observationProbe runs one fixed observation command as the job, bounded by
// timeout, with its output also streamed to the job log. Contamination,
// unconfirmed process cleanup and cancellation of the job itself are
// returned as err and fail the job; any other failure is returned as failure
// text, for the observation to record.
func (x *execution) observationProbe(ctx context.Context, timeout time.Duration, executable string, args ...string) (output []byte, failure string, err error) {
	probe, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	buffer := &boundedBuffer{max: evidence.MaxTestsBytes}
	result, err := x.invoke(probe, x.command(executable, args), io.MultiWriter(buffer, x.stdout), x.stderr)
	err = errors.Join(err, buffer.err)
	if err != nil && (!result.CleanupOK || errors.Is(err, ErrContamination) || errors.Is(err, ErrRecovery) || ctx.Err() != nil) {
		return nil, "", err
	}
	if err != nil {
		failure = err.Error()
	}
	return buffer.Bytes(), failure, nil
}

// observe records the toolchain observation (job_observation.go, class C).
// The observation code gets only the profile's toolchain pins and the job
// command seams, and returns values; only this method writes them into the
// result, including what was observed before a failure.
func (x *execution) observe(ctx context.Context) error {
	pins := toolchainPins{Xcode: x.job.Profile.Xcode}
	if simulator := x.job.Profile.Simulator; simulator != nil {
		pins.Simulator, pins.SimulatorRuntime = true, simulator.Runtime
	}
	observed, err := observeToolchain(ctx, pins, x.observationProbe, x.capture)
	o := &x.result.Observation
	o.MetalToolchain = observed.MetalToolchain
	o.Xcode = observed.Xcode
	o.SDKVersion = observed.SDKVersion
	o.SDKBuild = observed.SDKBuild
	o.SwiftVersion = observed.SwiftVersion
	o.OSVersion = observed.OSVersion
	o.OSBuild = observed.OSBuild
	o.Architecture = observed.Architecture
	return err
}

// recipe runs one recipe command in the work directory with the job
// environment plus env, ended as stalled after stall without output when
// stall is positive (Command.StallTimeout). It reports whether the command
// ended with an ordinary non-zero process exit.
func (x *execution) recipe(ctx context.Context, recipe model.Command, stall time.Duration, stdout, stderr io.Writer, env ...string) (bool, error) {
	command, err := x.recipeCommand(recipe, nil, stall, env...)
	if err != nil {
		return false, err
	}
	outcome, ordinaryNonZero, err := x.invokeRaw(ctx, command, stdout, stderr)
	x.result.ExitCode = &outcome.ExitCode
	x.result.Signal = outcome.Signal
	return ordinaryNonZero, err
}

// recipeCommand is the job command of one recipe command (see recipe): its
// placeholders substituted, followed by literal as is (arguments the worker
// validated, which may hold a placeholder's text), and, for xcodebuild, the
// worker's forced options in place of the recipe's.
func (x *execution) recipeCommand(recipe model.Command, literal []string, stall time.Duration, env ...string) (Command, error) {
	replacement := strings.NewReplacer("${CHECKOUT}", filepath.Join(x.workspace, "checkout"), "${WORKSPACE}", x.workspace, "${DERIVED_DATA}", filepath.Join(x.workspace, "derived-data"), "${RESULT_BUNDLE}", filepath.Join(x.workspace, "results.xcresult"), "${SIMULATOR_ID}", x.manifest.DeviceUDID, "${JOB_ID}", x.job.ID, "${DEVELOPER_DIR}", x.job.Profile.DeveloperDir, "${PRODUCTS}", filepath.Join(x.workspace, profiles.ProductsDir))
	args := make([]string, len(recipe.Args), len(recipe.Args)+len(literal))
	for i, arg := range recipe.Args {
		args[i] = replacement.Replace(arg)
	}
	args = append(args, literal...)
	executable := recipe.Executable
	if filepath.Base(executable) == "xcode-select" {
		return Command{}, errors.New("xcode-select is forbidden")
	}
	isXcode := filepath.Base(executable) == "xcodebuild"
	xcodeArgs := args
	if filepath.Base(executable) == "xcrun" {
		for i, arg := range args {
			if arg == "xcodebuild" {
				isXcode, xcodeArgs = true, args[i+1:]
				break
			}
			if arg == "xcode-select" {
				return Command{}, errors.New("xcode-select is forbidden")
			}
		}
	}
	if isXcode {
		filtered := make([]string, 0, len(args)+8)
		testing := x.job.Request.Kind.Tests()
		runsTests := runsTestAction(xcodeArgs)
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if arg == "test" || arg == "test-without-building" {
				testing = true
			}
			if arg == "-allowProvisioningUpdates" || arg == "-allowProvisioningDeviceRegistration" || strings.HasPrefix(arg, "-download") {
				return Command{}, errors.New("Xcode profile or platform fetching is forbidden")
			}
			if slices.Contains(forcedXcodeOptions, arg) {
				if i+1 == len(args) {
					return Command{}, errors.New("missing Xcode option value")
				}
				i++
				continue
			}
			if name, _, ok := strings.Cut(arg, "="); ok && slices.Contains(forcedXcodeOptions, name) || strings.HasPrefix(arg, "CODE_SIGNING_ALLOWED=") {
				continue
			}
			filtered = append(filtered, arg)
		}
		args = append(filtered, "-jobs", "4", "CODE_SIGNING_ALLOWED=NO")
		if testing {
			args = append(args, testingOptions(x.job.Profile.ParallelTestingWorkers())...)
		}
		if runsTests {
			args = append(args, retryOptions(x.job.Profile.RetryIterations())...)
			args = append(args, diagnosticsOptions...)
		}
	}
	work := path.Join("checkout", x.job.Profile.WorkDir)
	if err := noSymlinkPath(x.root, work); err != nil {
		return Command{}, err
	}
	info, err := x.root.Stat(work)
	if err != nil || !info.IsDir() {
		return Command{}, errors.New("recipe working directory does not exist")
	}
	command := x.command(executable, args)
	command.Env = append(command.Env, env...)
	command.Dir = filepath.Join(x.workspace, filepath.FromSlash(work))
	command.StallTimeout = stall
	return command, nil
}

// forcedXcodeOptions are the xcodebuild options (each with one value) the
// worker sets itself; a recipe's own are dropped.
var forcedXcodeOptions = []string{"-jobs", "-parallel-testing-enabled", "-parallel-testing-worker-count", "-maximum-parallel-testing-workers", "-maximum-concurrent-test-simulator-destinations", "-collect-test-diagnostics"}

// diagnosticsOptions turn off xcodebuild's on-failure test diagnostics on
// every command that runs tests (runsTestAction). Their default, on-failure,
// collects a sysdiagnose-like verbose log archive from the simulator for
// each failing test; with several simulator jobs and their parallel-testing
// clones running at once, that load lands on every failing clone's
// diagnosticd at once. The result bundle keeps each failure's messages,
// attachments and the app's console log.
var diagnosticsOptions = []string{"-collect-test-diagnostics", "never"}

// testingOptions are the options of a test job's xcodebuild commands: one
// simulator destination at a time and no parallel testing, or, for a UI-test
// template that opts in (model.Profile.ParallelTestingWorkers), parallel
// testing on workers clones of the job's simulator (see beginTestClones).
func testingOptions(workers int) []string {
	if workers == 0 {
		return []string{"-parallel-testing-enabled", "NO", "-maximum-concurrent-test-simulator-destinations", "1"}
	}
	return []string{"-parallel-testing-enabled", "YES", "-parallel-testing-worker-count", strconv.Itoa(workers), "-maximum-concurrent-test-simulator-destinations", "1"}
}

// retryOptions are the options of a command that runs tests (a test or
// test-without-building action, runsTestAction; not build-for-testing) of a UI-test template
// job that opts in to retries (model.Profile.RetryIterations): xcodebuild
// retries a failed test until it passes, at most iterations attempts in all.
// They combine with the parallel-testing options and the shard's
// -only-testing selectors: each selected test is retried on its own.
// xcodebuild then exits 0 when every test's last attempt passed, so success
// still requires exit 0 and the parsed verdict (evidence.MarkRetries).
func retryOptions(iterations int) []string {
	if iterations == 0 {
		return nil
	}
	return []string{"-retry-tests-on-failure", "-test-iterations", strconv.Itoa(iterations)}
}

// runsTestAction reports whether xcodebuild arguments args name a test or
// test-without-building action. An action is a bare word in action
// position: not the value of an option. Any option without an attached
// value (-name:value, -name=value) may take the next argument as its value,
// so a bare word directly after one is never an action: a scheme named
// "test" is not one. A valueless flag directly before an action only costs
// that command its retries.
func runsTestAction(args []string) bool {
	for i, arg := range args {
		if arg != "test" && arg != "test-without-building" {
			continue
		}
		if i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.ContainsAny(args[i-1], ":=") {
			return true
		}
	}
	return false
}

func noSymlinkPath(root *os.Root, name string) error {
	components := strings.Split(name, "/")
	for i := range components {
		info, err := root.Lstat(strings.Join(components[:i+1], "/"))
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink in worker path")
		}
	}
	return nil
}

// maxWorkspaceScanPause bounds the pause between two monitor scans, and so
// how long a workspace can grow unseen.
const maxWorkspaceScanPause = 30 * time.Second

// workspaceScanPause is the pause after a monitor scan that took took: 19
// times as long, so that scanning takes about a twentieth of one core at
// most, but at least interval and at most maxWorkspaceScanPause. A scan opens
// every directory: a UI test's workspace takes most of a second, which every
// five seconds was most of the worker's CPU time (#272).
func workspaceScanPause(interval, took time.Duration) time.Duration {
	return max(interval, min(19*took, maxWorkspaceScanPause))
}

// workspaceBudget charges every regular file and symlink in the workspace
// once per inode (see chargedBytes) against limit; directories are not
// charged. Special files and mount points refuse (walkSameDevice), except a
// mount tolerate accepts, which is neither descended nor charged. Exported
// artifacts keep their own logical-size bound: evidence.Collect copies them
// densely.
func workspaceBudget(root *os.Root, limit int64, tolerate nestedMountCheck) (int64, error) {
	return workspaceBudgetWith(root, limit, lstatAt, tolerate)
}

// budget is workspaceBudget of x's workspace, which tolerates Xcode's Metal
// toolchain image (metalToolchainCheck): its bytes are Apple's read-only
// asset, stored outside the workspace.
func (x *execution) budget(limit int64) error {
	total, err := workspaceBudget(x.root, limit, x.engine.metalToolchainCheck(x.job.ID))
	x.recordWorkspaceBytes(total)
	if fn := x.engine.onWorkspaceSample; fn != nil {
		fn(total)
	}
	return err
}

func (x *execution) recordWorkspaceBytes(total int64) {
	for {
		cur := x.peakWorkspaceBytes.Load()
		if total <= cur {
			return
		}
		if x.peakWorkspaceBytes.CompareAndSwap(cur, total) {
			return
		}
	}
}

func workspaceBudgetWith(root *os.Root, limit int64, statat statAt, tolerate nestedMountCheck) (int64, error) {
	dir, err := root.Open(".")
	if err != nil {
		return 0, err
	}
	defer dir.Close()
	var top unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &top); err != nil {
		return 0, err
	}
	type inode struct{ dev, ino uint64 }
	seen := make(map[inode]bool)
	var total int64
	err = walkSameDevice(context.Background(), dir, ".", uint64(top.Dev), statat, tolerate, func(_ *os.File, _, _ string, stat *unix.Stat_t) error {
		kind := stat.Mode & unix.S_IFMT
		if kind == unix.S_IFDIR {
			return nil
		}
		if kind != unix.S_IFREG && kind != unix.S_IFLNK {
			return errors.New("special file in workspace")
		}
		key := inode{uint64(stat.Dev), uint64(stat.Ino)}
		if seen[key] {
			return nil
		}
		seen[key] = true
		size, err := chargedBytes(stat)
		if err != nil {
			return err
		}
		if size > limit-total {
			return errors.New("workspace disk budget exceeded")
		}
		total += size
		return nil
	})
	return total, err
}

// lockfiles digests the dependency lockfiles under checkout; a Flutter job
// also tracks pubspec.lock.
func lockfiles(ctx context.Context, root *os.Root, owner uint32, flutter bool) (map[string]string, error) {
	return lockfilesWith(ctx, root, owner, flutter, lstatAt)
}

// lockfilesWith digests the dependency lockfiles under checkout. It runs
// after job code has run, so it walks only the workspace device (see
// walkSameDevice) and opens each lockfile from its parent's descriptor. One
// that vanishes after its stat has no digest, like one that
// vanished before the stat; checkLockfiles still refuses a tracked one.
func lockfilesWith(ctx context.Context, root *os.Root, owner uint32, flutter bool, statat statAt) (map[string]string, error) {
	top, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	var workspace unix.Stat_t
	err = unix.Fstat(int(top.Fd()), &workspace)
	top.Close()
	if err != nil {
		return nil, workspaceError("stat opened", ".", err)
	}
	device := uint64(workspace.Dev)
	checkout, err := root.OpenFile("checkout", os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer checkout.Close()
	digests := make(map[string]string)
	err = walkSameDevice(ctx, checkout, "checkout", device, statat, nil, func(parent *os.File, name, rel string, stat *unix.Stat_t) error {
		if stat.Mode&unix.S_IFMT == unix.S_IFDIR {
			return nil
		}
		switch name {
		case "Package.resolved", "Podfile.lock", "Cartfile.resolved", "Gemfile.lock", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "go.sum":
		case "pubspec.lock":
			if !flutter {
				return nil
			}
		default:
			return nil
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return fmt.Errorf("dependency lockfile %s is not regular", quotedPath(rel))
		}
		fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("open dependency lockfile %s: %w", quotedPath(rel), err)
		}
		file := os.NewFile(uintptr(fd), name)
		var opened unix.Stat_t
		if err := fstatFD(fd, &opened); err != nil {
			file.Close()
			return fmt.Errorf("stat dependency lockfile %s: %w", quotedPath(rel), err)
		}
		if opened.Nlink == 0 {
			file.Close()
			return nil
		}
		if opened.Mode&unix.S_IFMT != unix.S_IFREG || uint64(opened.Dev) != device || opened.Uid != owner || opened.Nlink != 1 || opened.Size > 16<<20 {
			file.Close()
			return fmt.Errorf("dependency lockfile %s has unsafe ownership, links, type, device or size", quotedPath(rel))
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(&contextReader{ctx: ctx, reader: file}, (16<<20)+1))
		if n > 16<<20 {
			copyErr = errors.New("dependency lockfile grew beyond limit")
		}
		closeErr := file.Close()
		if err := errors.Join(copyErr, closeErr); err != nil {
			return fmt.Errorf("read dependency lockfile %s: %w", quotedPath(rel), err)
		}
		digests[strings.TrimPrefix(rel, "checkout/")] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	return digests, err
}

func (x *execution) checkLockfiles(ctx context.Context) error {
	owner := x.engine.options.JobUID
	if _, native := x.engine.options.Runner.(*nativeRunner); !native {
		owner = uint32(os.Geteuid())
	}
	flutter := flutterPin(x.job.Profile) != nil
	after, err := lockfiles(ctx, x.root, owner, flutter)
	for name, digest := range x.result.Observation.LockfileDigests {
		if after[name] != digest {
			err = errors.Join(err, fmt.Errorf("tracked dependency lockfile mutated: %s", name))
		}
	}
	// Other jobs may create lockfiles (a package resolve writes
	// Package.resolved); in a Flutter job every lockfile is committed.
	for name, digest := range after {
		if _, exists := x.result.Observation.LockfileDigests[name]; !exists {
			if flutter {
				err = errors.Join(err, fmt.Errorf("dependency lockfile created: %s", name))
			}
			x.result.Observation.LockfileDigests[name] = digest
		}
	}
	return err
}

type testEvidenceStatus int

const (
	testEvidenceInvalid testEvidenceStatus = iota
	testEvidenceParsed
	testEvidenceNoResultBundle
)

// resultTool is the job's xcresulttool, on the Mac only if no job could have
// replaced it.
func (x *execution) resultTool() (string, error) {
	tool := filepath.Join(x.job.Profile.DeveloperDir, "usr/bin/xcresulttool")
	if _, native := x.engine.options.Runner.(*nativeRunner); native {
		if err := hostguard.ToolchainExecutable(tool, toolchainPolicyUID(x.engine.options.JobUID)); err != nil {
			return "", err
		}
	}
	return tool, nil
}

// extractTests has tool print the test tree of the workspace's result bundle.
func (x *execution) extractTests(ctx context.Context, tool, bundle string) ([]byte, error) {
	return x.capture(ctx, tool, "get", "test-results", "tests", "--schema-version", "0.4.0", "--path", filepath.Join(x.workspace, bundle), "--compact")
}

func (x *execution) testEvidence(ctx context.Context) (testEvidenceStatus, error) {
	tool, err := x.resultTool()
	if err != nil {
		return testEvidenceInvalid, err
	}
	// Decide proven bundle absence before invoking the extractor, so an
	// extractor failure is never excused as a missing result bundle (#240).
	if _, statErr := x.root.Lstat("results.xcresult"); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) {
			return testEvidenceNoResultBundle, errors.New("result bundle missing")
		}
		return testEvidenceInvalid, statErr
	}
	raw, commandErr := x.extractTests(ctx, tool, "results.xcresult")
	// Extraction can load hostile bundle contents; its descendants are subject
	// to the same barrier before parsing or sealing anything.
	if err := x.engine.stopWriters(ctx, &x.manifest, x.job.ID); err != nil {
		return testEvidenceInvalid, errors.Join(commandErr, err)
	}
	if commandErr != nil {
		return testEvidenceInvalid, commandErr
	}
	writeErr := x.writeEvidence("tests.json", raw)
	summary, parseErr := evidence.ParseTests(raw, x.job.Profile.RequiredTests, x.job.Profile.RetryIterations())
	x.result.Summary = &summary
	var failed error
	if summary.Failed > 0 {
		failed = errors.New("test evidence contains failed tests")
	}
	err = errors.Join(writeErr, parseErr, failed)
	if writeErr != nil || (summary.ParseStatus != "parsed" && summary.ParseStatus != "incomplete") {
		return testEvidenceInvalid, err
	}
	return testEvidenceParsed, err
}

func (x *execution) writeEvidence(name string, data []byte) error {
	file, err := x.evidenceRoot.OpenFile("evidence/"+name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	return errors.Join(writeErr, file.Close())
}

// collect exports the job's logs, test evidence and artifacts under ctx and
// writes the export manifest. An ios_archive job's artifacts are its sealed
// archive and signing manifest, which archiveEvidence wrote into the
// protected evidence root, and a build-for-testing job's artifact is its
// test-products.tar, which exportTestProducts wrote there; they are exported
// from there, never from the workspace, under archiveCtx, and collect
// returns the time that took so the caller does not charge it to ctx's
// cleanup budget.
func (x *execution) collect(ctx, archiveCtx context.Context) (time.Duration, error) {
	if err := x.engine.accountQuiesce(ctx, x.job.ID); err != nil {
		return 0, x.engine.quarantine(err)
	}
	if x.jobOwned {
		if err := x.engine.workspacePass(ctx, x.job.ID, false, false); err != nil {
			return 0, err
		}
	}
	dest := filepath.Join(x.engine.options.ExportRoot, x.job.ID)
	remaining := x.engine.options.MaxArtifactBytes
	var failures []error
	collect := func(ctx context.Context, source string, rules []model.ArtifactRule) {
		if remaining <= 0 {
			failures = append(failures, errors.New("artifact budget exhausted"))
			return
		}
		artifacts, err := evidence.Collect(ctx, source, rules, dest, evidence.Limits{MaxTotalBytes: remaining, MaxFileBytes: remaining, MaxEntries: maxArchiveEntries}, x.engine.options.Now())
		if err != nil {
			failures = append(failures, err)
			return
		}
		for _, artifact := range artifacts {
			remaining -= artifact.SizeBytes
		}
		x.result.Artifacts = append(x.result.Artifacts, artifacts...)
	}
	// Preserve raw logs even when required test or profile evidence is missing.
	protectedEvidence := filepath.Join(x.engine.options.Root, "evidence", x.job.ID)
	collect(ctx, protectedEvidence, []model.ArtifactRule{{Path: "evidence/stdout.log", Required: true}, {Path: "evidence/stderr.log", Required: true}})
	if x.result.Summary != nil {
		collect(ctx, x.workspace, []model.ArtifactRule{{Path: "results.xcresult", Required: true}})
		for _, artifact := range x.result.Artifacts {
			if artifact.Name == "results.xcresult.tar.gz" {
				x.result.Summary.XCResultSHA256 = artifact.SHA256
			}
		}
		if x.result.Summary.XCResultSHA256 == "" {
			failures = append(failures, errors.New("xcresult archive digest missing"))
		}
		normalized, err := json.Marshal(x.result.Summary)
		failures = append(failures, err, x.writeEvidence("summary.json", normalized))
		junit, err := evidence.JUnit(*x.result.Summary)
		failures = append(failures, err, x.writeEvidence("junit.xml", junit))
		collect(ctx, protectedEvidence, []model.ArtifactRule{{Path: "evidence/tests.json", Required: true}, {Path: "evidence/summary.json", Required: true}, {Path: "evidence/junit.xml", Required: true}})
	}
	var spent time.Duration
	switch {
	case x.job.Request.Kind == model.IOSArchive:
		// Without a sealed archive the job has already failed; nothing the
		// job left in its workspace is exported in its place.
		if x.archiveSealed {
			start := time.Now()
			collect(archiveCtx, protectedEvidence, []model.ArtifactRule{{Path: profiles.ArchiveArtifact, Required: true}, {Path: profiles.SigningManifestArtifact, Required: true}})
			spent = time.Since(start)
		}
	case x.job.Request.Kind == model.MacApp || x.job.Request.BuildForTesting:
		// As for an archive: only the sealed app ZIP or test products are
		// ever exported.
		if x.sealed != "" {
			start := time.Now()
			collect(archiveCtx, protectedEvidence, []model.ArtifactRule{{Path: x.sealed, Required: true}})
			spent = time.Since(start)
		}
	case x.jobOwned && len(x.job.Profile.Artifacts) > 0:
		// Artifact rules are workspace-relative, including explicit
		// checkout/... paths and a script job's output directory.
		collect(ctx, x.workspace, x.job.Profile.Artifacts)
	}
	if len(x.result.Artifacts) > 0 {
		data, err := json.Marshal(exportManifest{Artifacts: x.result.Artifacts})
		failures = append(failures, err)
		if err == nil {
			failures = append(failures, durableFile(x.engine.exports, x.job.ID+"/manifest.json", data))
		}
	}
	return spent, errors.Join(failures...)
}
