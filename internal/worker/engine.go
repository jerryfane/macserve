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
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/mounttable"
	"github.com/jerryfane/macserve/internal/profiles"
)

var (
	ErrBusy     = errors.New("worker is busy")
	ErrClosed   = errors.New("worker is closed")
	ErrRecovery = errors.New("worker requires recovery")
	// ErrDrain refuses a new job while other jobs run: an unattributed
	// job-account process or an unverified job cleanup must first be judged
	// by the full job-account quiesce, which runs only when no job runs.
	ErrDrain = errors.New("worker draining: job-account cleanup must be verified when no job runs")
	// ErrRelaunchRefusal is a job refused before it ran because its lane
	// admission drained the worker for an audited GUI process's relaunch it
	// could not verify beside running jobs (errRelaunchUnverified,
	// inconclusive, never contamination): the service, not the job, caused
	// the refusal, and the client reports it as one (#206).
	ErrRelaunchRefusal = errors.New("job refused before it ran; the worker drains until the idle check")
	// ErrDrainRefusal is a job refused before it started because the
	// worker drains (another job's cleanup is unverified, or an
	// unattributed process remains) until its idle check: nothing of the
	// job ran, and the client reports it as a refusal that returns the job
	// to the queue (#214).
	ErrDrainRefusal = errors.New("job never started: refused while the worker drains for its job-account check; the controller returns it to the queue")
	identifier      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	sha40           = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha64           = regexp.MustCompile(`^[0-9a-f]{64}$`)
	udidPattern     = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

type Engine struct {
	// mu guards the fields below it; it is never held across a job command.
	mu         sync.Mutex
	options    Options
	root       *os.Root
	exports    *os.Root
	workspaces *os.Root
	lock       *os.File
	closed     bool
	// recording maps a running job to its result, which records its
	// commands, including finalization and device cleanup.
	recording map[string]*Result
	// verified maps a job whose source extraction verified its Git tree to
	// that tree, until its export is removed.
	verified map[string]string
	// Lane state (see engine_lanes.go).
	running     map[string]*laneEntry
	spans       []laneSpan
	accountHeld string
	changed     chan struct{}
	// enterWaiting, when set (tests only), is called each time enter
	// waits for Recover or another job's hold on the whole account to end.
	enterWaiting func(jobID string)
	// recovering counts the Recovers in progress or waiting for their turn;
	// recoverTurn holds the one in progress.
	recovering  int
	recoverTurn chan struct{}
	drain       string
	idlePending bool
	readyAt     time.Time
	// bootsFrom is when the latest simulator boot or parallel-testing test
	// run start of any lane happened (spaceSimulatorBoots).
	bootsFrom time.Time
	// deviceWatches are the running parallel-testing jobs' clone watches
	// (watchTestClones) and concurrent script jobs' device watches
	// (watchScriptDevices), by job ID.
	deviceWatches map[string]*deviceWatch
	// deviceMu serializes simulator creation and the verification of an
	// interrupted creation across lanes, so at most one creation is ever
	// unrecorded.
	deviceMu sync.Mutex
	// mounts reads the kernel mount table (mounttable.Read); tests replace it.
	mounts func() ([]mounttable.Entry, error)
	// pause waits d or until ctx ends (contextPause); tests replace it.
	pause func(ctx context.Context, d time.Duration) error
	// controls holds each active job's movable deadline controller (job_control.go).
	controls map[string]*movableDeadline
	// sweepMu avoids concurrent sweeps racing on the same Deleting-* entries
	// when multiple lanes finish together.
	sweepMu sync.Mutex
	// nextIdleSweep is when Recover next sweeps the job account's leftovers (sweepIdle);
	// only Recover, which never runs twice at once, uses it.
	nextIdleSweep time.Time
	// sweepLog logs non-fatal sweep failures (log.Printf when nil).
	sweepLog func(format string, args ...any)
	// tempDirCache caches the resolved DARWIN_USER_TEMP_DIR path across sweeps
	// and JobTempDir probes; nil skips the sweep for fake test runners. New
	// points nativeRunner engines at defaultJobTempDirCache; tests install a
	// cache configured once for a temp root.
	tempDirCache *jobTempDirCache
	// sharedTempDir is the directory whose simulator leftovers the idle sweep
	// removes: the constant for the native runner, else empty and not swept.
	sharedTempDir string
	// workspaceMonitorInterval overrides the workspace budget monitor's 5 s
	// shortest pause (workspaceScanPause) in tests when positive.
	workspaceMonitorInterval time.Duration
	// onWorkspaceSample, when set (tests only), is called after each budget
	// sample with the charged total.
	onWorkspaceSample func(int64)
}

// VerifiedTree returns the Git tree the engine computed from jobID's
// extracted source bytes, or "" when its extraction did not verify one.
// extractSource succeeds only when the tree it computes from the bytes it
// wrote equals the descriptor, so the recorded value is the computed tree.
func (e *Engine) VerifiedTree(jobID string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.verified[jobID]
}

func (e *Engine) setVerified(jobID, tree string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if tree == "" {
		delete(e.verified, jobID)
	} else {
		e.verified[jobID] = tree
	}
}

func (e *Engine) startRecording(jobID string, result *Result) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.recording[jobID] = result
}

func (e *Engine) stopRecording(jobID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.recording, jobID)
}

// recorder is the result recording jobID's commands, or nil. A job's
// commands all run on its own execution goroutine, which alone writes it.
func (e *Engine) recorder(jobID string) *Result {
	if jobID == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.recording[jobID]
}

type manifest struct {
	JobID               string   `json:"job_id"`
	DeveloperDir        string   `json:"developer_dir"`
	DeviceUDID          string   `json:"device_udid,omitempty"`
	DeviceCreatePending bool     `json:"device_create_pending,omitempty"`
	DevicesBefore       []string `json:"devices_before"`
	// A concurrent script job's run records the simulator inventory it
	// started from (ScriptDevicesPending, ScriptDevicesBefore); its watch
	// and cleanup adopt devices owned by the job into ScriptDevices, and
	// cleanup deletes them (see beginScriptDevices, watchScriptDevices,
	// adoptScriptDevices).
	ScriptDevicesPending bool     `json:"script_devices_pending,omitempty"`
	ScriptDevicesBefore  []string `json:"script_devices_before,omitempty"`
	ScriptDevices        []string `json:"script_devices,omitempty"`
	// A parallel-testing UI test job's test run records the inventory of
	// XCTest's device set it started from (TestClonesPending,
	// TestClonesBefore); its cleanup adopts every device added since that is
	// named as a clone of its simulator as TestClones, and then deletes those
	// xcodebuild left (see beginTestClones).
	TestClonesPending bool     `json:"test_clones_pending,omitempty"`
	TestClonesBefore  []string `json:"test_clones_before,omitempty"`
	TestClones        []string `json:"test_clones,omitempty"`
}

// Decode old resource records without retaining their quarantine authority.
// An unidentified interrupted create requires proving the inventory empty.
func (m *manifest) UnmarshalJSON(data []byte) error {
	type resourceLedger manifest
	var record struct {
		resourceLedger
		LegacyActive    bool `json:"active"`
		LegacyUncertain bool `json:"process_uncertain"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&record); err != nil {
		return err
	}
	*m = manifest(record.resourceLedger)
	if record.LegacyUncertain && m.DeviceUDID == "" {
		m.DeviceCreatePending = true
	}
	return nil
}

type exportManifest struct {
	Artifacts []evidence.Artifact `json:"artifacts"`
}

func New(options Options) (*Engine, error) {
	if options.Root == "" || options.ExportRoot == "" || options.WorkspaceRoot == "" {
		return nil, errors.New("control, export and workspace roots are required")
	}
	if options.CleanupTimeout < 0 || options.CleanupTimeout > DefaultCleanupTimeout || options.MaxWorkspaceBytes < 0 || options.MaxArtifactBytes < 0 || options.Lanes < 0 || options.Lanes > model.MaxConcurrentJobs {
		return nil, errors.New("invalid worker limits")
	}
	if options.CleanupTimeout == 0 {
		options.CleanupTimeout = DefaultCleanupTimeout
	}
	if options.MaxWorkspaceBytes == 0 {
		options.MaxWorkspaceBytes = 30 << 30
	}
	if options.MaxArtifactBytes == 0 {
		options.MaxArtifactBytes = 5 << 30
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.PlistJSON == nil {
		options.PlistJSON = plutilJSON
	}
	var err error
	native := options.Runner == nil
	if native {
		options.Runner, err = NewNativeRunner(options)
		if err != nil {
			return nil, err
		}
	}
	if options.JobUser, err = jobAccountName(options.JobUser, options.JobUID, native); err != nil {
		return nil, err
	}
	if _, ok := options.Runner.(laneRunner); options.Lanes > 1 && !ok {
		return nil, errors.New("concurrent jobs require a runner with lane attribution")
	}
	for _, target := range []*string{&options.Root, &options.ExportRoot, &options.WorkspaceRoot} {
		*target, err = filepath.Abs(*target)
		if err != nil {
			return nil, err
		}
		if err := os.MkdirAll(*target, 0700); err != nil {
			return nil, err
		}
		*target, err = filepath.EvalSymlinks(*target)
		if err != nil {
			return nil, err
		}
	}
	roots := []string{options.Root, options.ExportRoot, options.WorkspaceRoot}
	for i, a := range roots {
		for _, b := range roots[i+1:] {
			if within(a, b) || within(b, a) {
				return nil, errors.New("control, export and workspace roots must not overlap")
			}
		}
	}
	if _, native := options.Runner.(*nativeRunner); native {
		for _, target := range []string{options.Root, options.ExportRoot} {
			info, err := os.Stat(target)
			if err != nil {
				return nil, err
			}
			if info.Mode().Perm()&0077 != 0 {
				return nil, errors.New("control and export roots must be root-private")
			}
		}
	}
	root, err := os.OpenRoot(options.Root)
	if err != nil {
		return nil, err
	}
	lock, err := root.OpenFile("worker.lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		root.Close()
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		root.Close()
		return nil, fmt.Errorf("exclusive worker lock: %w", err)
	}
	fail := func(err error) (*Engine, error) { lock.Close(); root.Close(); return nil, err }
	if err := root.MkdirAll("manifests", 0700); err != nil {
		return fail(err)
	}
	info, err := root.Lstat("manifests")
	if err != nil || !info.IsDir() {
		return fail(errors.New("worker manifest directory is not a real directory"))
	}
	exports, err := os.OpenRoot(options.ExportRoot)
	if err != nil {
		return fail(err)
	}
	workspaces, err := os.OpenRoot(options.WorkspaceRoot)
	if err != nil {
		exports.Close()
		return fail(err)
	}
	e := &Engine{options: options, root: root, exports: exports, workspaces: workspaces, lock: lock, recording: map[string]*Result{}, verified: map[string]string{}, running: map[string]*laneEntry{}, changed: make(chan struct{}), recoverTurn: make(chan struct{}, 1), mounts: mounttable.Read, pause: contextPause}
	if _, native := options.Runner.(*nativeRunner); native {
		e.tempDirCache = &defaultJobTempDirCache
		e.sharedTempDir = SharedTempDir
	}
	if lanes, ok := options.Runner.(laneRunner); ok {
		// Every lane census first has the running parallel-testing and
		// concurrent script jobs claim their devices (refreshDevices).
		lanes.SetCensusRefresh(e.refreshDevices)
	}
	return e, nil
}

var accountName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,254}$`)

// jobAccountName is the short name job commands see as USER and LOGNAME. A
// native engine resolves it from the configured job UID through the directory
// service (the account BrokerIdentity validated); a configured name must agree.
// An engine with an injected runner runs commands as the current user, so an
// unconfigured name is that user's. The caller's environment is never read.
func jobAccountName(configured string, jobUID uint32, native bool) (string, error) {
	uid := jobUID
	if !native {
		if configured != "" {
			if !accountName.MatchString(configured) {
				return "", errors.New("invalid job account name")
			}
			return configured, nil
		}
		uid = uint32(os.Geteuid())
	}
	account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", fmt.Errorf("job account name: %w", err)
	}
	if !accountName.MatchString(account.Username) || native && configured != "" && configured != account.Username {
		return "", errors.New("job account name does not match the job UID")
	}
	return account.Username, nil
}

func within(parent, child string) bool {
	relative, err := filepath.Rel(parent, child)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	if len(e.running) != 0 || e.recovering != 0 {
		return ErrBusy
	}
	e.closed = true
	return errors.Join(e.workspaces.Close(), e.exports.Close(), e.root.Close(), e.lock.Close())
}

func (e *Engine) saveManifest(m manifest) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return durableFile(e.root, "manifests/"+m.JobID+".json", data)
}

// durableMu serializes durable writes between the broker's concurrent jobs
// (two lanes may record the same quarantine or inconclusive record); the
// broker lock serializes broker processes.
var durableMu sync.Mutex

func durableFile(root *os.Root, name string, data []byte) error {
	durableMu.Lock()
	defer durableMu.Unlock()
	// A crashed write is never authoritative.
	if err := root.Remove(name + ".new"); err != nil && !os.IsNotExist(err) {
		return err
	}
	file, err := root.OpenFile(name+".new", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer root.Remove(name + ".new")
	_, writeErr := file.Write(data)
	syncErr := file.Sync()
	closeErr := file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		return err
	}
	if err := root.Rename(name+".new", name); err != nil {
		return err
	}
	dir, err := root.Open(filepath.Dir(name))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func readJSON(root *os.Root, name string, value any) error {
	info, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return errors.New("invalid worker registry file")
	}
	file, err := root.Open(name)
	if err != nil {
		return err
	}
	defer file.Close()
	dec := json.NewDecoder(io.LimitReader(file, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(value); err != nil {
		return err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return errors.New("trailing registry data")
	}
	return nil
}

func (e *Engine) registryNames() ([]string, error) {
	dir, err := e.root.Open("manifests")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	return dir.Readdirnames(-1)
}

// Recover retries recorded resources, then verifies admission before a new
// claim. It runs only while no job runs, and waits for a Recover already in
// progress before it does its own; no job starts until both are done (enter).
// After a job ended beside others,
// or while draining, it first quiesces the whole job account, as a job's
// final cleanup does with one lane: a survivor is contamination. Otherwise,
// an admission that refuses as an unverified relaunch runs the runner's
// cleanup of Apple idle agents (QuiesceIdleAgents, crash_agents.go, #227),
// which judges its own fresh snapshots, signals verified idle agents alone
// and refuses, signalling nothing of that snapshot, when anything else is
// unattributed; once it settles, admission is checked once more, and a
// refused cleanup keeps the admission's refusal. Passing admission ends a
// drain. Before the admission check, and whatever its verdict, it sweeps the
// job account's leftovers when that is due (sweepIdle).
func (e *Engine) Recover(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return ErrClosed
	}
	if len(e.running) != 0 {
		e.mu.Unlock()
		return ErrBusy
	}
	e.recovering++
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.recovering--
		e.changedLocked()
		e.mu.Unlock()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case e.recoverTurn <- struct{}{}:
	}
	defer func() { <-e.recoverTurn }()
	e.mu.Lock()
	idle := e.idlePending || e.drain != ""
	e.mu.Unlock()
	if err := e.checkQuarantine(); err != nil {
		return err
	}
	if idle {
		if err := e.boundedQuiesce(ctx, e.options.Runner.Quiesce); err != nil {
			return err
		}
	}
	if err := e.recoverOwned(ctx, false); err != nil {
		return err
	}
	e.sweepIdle(ctx)
	if err := e.admission(ctx); err != nil {
		cleaner, ok := e.options.Runner.(interface{ QuiesceIdleAgents(context.Context) error })
		if idle || !ok || !errors.Is(err, errRelaunchUnverified) {
			return err
		}
		if cleanupErr := e.boundedQuiesce(ctx, cleaner.QuiesceIdleAgents); cleanupErr != nil {
			return errors.Join(err, fmt.Errorf("idle cleanup of Apple idle agents: %w", cleanupErr))
		}
		log.Printf("worker idle admission refused as an unverified relaunch; the cleanup of Apple idle agents settled, checking admission again: %v", err)
		if err := e.admission(ctx); err != nil {
			return fmt.Errorf("admission after the idle cleanup of Apple idle agents: %w", err)
		}
	}
	e.mu.Lock()
	e.drain, e.idlePending = "", false
	e.mu.Unlock()
	return nil
}

// boundedQuiesce runs one of Recover's quiesces within CleanupTimeout;
// contamination it reports quarantines (see quarantine).
func (e *Engine) boundedQuiesce(ctx context.Context, quiesce func(context.Context) error) error {
	quietCtx, cancel := context.WithTimeout(ctx, e.options.CleanupTimeout)
	defer cancel()
	if err := quiesce(quietCtx); err != nil {
		return e.quarantine(err)
	}
	return nil
}

func (e *Engine) recoverOwned(ctx context.Context, reset bool) error {
	names, err := e.registryNames()
	if err != nil {
		return err
	}
	var failures []error
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		var m manifest
		if err := readJSON(e.root, "manifests/"+name, &m); err != nil {
			failures = append(failures, err)
			continue
		}
		invalid := func(id string) bool { return !udidPattern.MatchString(id) }
		if !identifier.MatchString(m.JobID) || name != m.JobID+".json" || !filepath.IsAbs(m.DeveloperDir) || (m.DeviceUDID != "" && invalid(m.DeviceUDID)) || slices.ContainsFunc(m.ScriptDevices, invalid) || slices.ContainsFunc(m.TestClones, invalid) {
			failures = append(failures, ErrRecovery)
			continue
		}
		if _, native := e.options.Runner.(*nativeRunner); native {
			if err := hostguard.ToolchainDirectory(m.DeveloperDir, toolchainPolicyUID(e.options.JobUID)); err != nil {
				failures = append(failures, err)
				continue
			}
		}
		quietCtx, cancel := context.WithTimeout(ctx, e.options.CleanupTimeout)
		quietErr := e.options.Runner.Quiesce(quietCtx)
		cancel()
		if quietErr != nil {
			failures = append(failures, e.quarantine(quietErr))
			continue
		}
		if reset {
			if err := e.resetDeviceCreation(ctx, &m); err != nil {
				failures = append(failures, e.quarantine(err))
				continue
			}
		}
		if err := e.stopWriters(ctx, &m, ""); err != nil {
			failures = append(failures, e.quarantine(err))
			continue
		}
		if err := e.cleanup(ctx, &m); err != nil {
			failures = append(failures, e.quarantine(err))
		}
	}
	return errors.Join(failures...)
}

func validateJob(job model.Job, source Source) (model.Job, error) {
	if !identifier.MatchString(job.ID) || !identifier.MatchString(job.LeaseToken) || !identifier.MatchString(job.WorkerEpoch) || job.State != model.Preparing {
		return job, errors.New("invalid job identity, lease, epoch or state")
	}
	if !sha40.MatchString(source.Commit) || !sha40.MatchString(source.Tree) || !sha64.MatchString(source.SHA256) || source.Commit != job.Request.SHA || source.SizeBytes <= 0 {
		return job, errors.New("invalid immutable source identity")
	}
	registry, err := profiles.ForSnapshot(job.Profile)
	if err != nil {
		return job, err
	}
	admission, err := registry.Resolve(job.Request)
	if err != nil {
		return job, err
	}
	data, err := json.Marshal(admission.Request)
	if err != nil {
		return job, err
	}
	digest := sha256.Sum256(data)
	if !reflect.DeepEqual(job.Profile, admission.Profile) || !reflect.DeepEqual(job.Request, admission.Request) || job.ProfileDigest != admission.ProfileDigest || job.RequestDigest != hex.EncodeToString(digest[:]) {
		return job, errors.New("job snapshot is not normalized or its digest mismatches")
	}
	if job.Deadline != nil && (job.Deadline.IsZero() || job.Deadline.Year() < 1970 || job.Deadline.Year() > 9999) {
		return job, errors.New("invalid job deadline")
	}
	// Registry returns independent copies, avoiding retaining mutable caller slices.
	job.Profile = admission.Profile
	job.Request = admission.Request
	return job, nil
}

func (e *Engine) ArtifactPath(jobID, artifactID string) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return "", ErrClosed
	}
	if !identifier.MatchString(jobID) || !sha64.MatchString(artifactID) {
		return "", errors.New("invalid export identity")
	}
	var m exportManifest
	if err := readJSON(e.exports, jobID+"/manifest.json", &m); err != nil {
		return "", err
	}
	for _, artifact := range m.Artifacts {
		if artifact.ID == artifactID {
			name := jobID + "/" + artifactID
			info, err := e.exports.Lstat(name)
			if err != nil {
				return "", err
			}
			if !info.Mode().IsRegular() || info.Size() != artifact.SizeBytes {
				return "", errors.New("export changed after sealing")
			}
			file, err := e.exports.Open(name)
			if err != nil {
				return "", err
			}
			hash := sha256.New()
			_, copyErr := io.Copy(hash, file)
			closeErr := file.Close()
			if err := errors.Join(copyErr, closeErr); err != nil {
				return "", err
			}
			if hex.EncodeToString(hash.Sum(nil)) != artifact.SHA256 {
				return "", errors.New("export digest mismatch")
			}
			return filepath.Join(e.options.ExportRoot, jobID, artifactID), nil
		}
	}
	return "", os.ErrNotExist
}

// RemoveAllExports removes every job export. Call it only after every saved
// completion is delivered: what is left then belongs to jobs whose worker
// ended before it saved one.
func (e *Engine) RemoveAllExports() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	if len(e.running) != 0 {
		return ErrBusy
	}
	dir, err := e.exports.Open(".")
	if err != nil {
		return err
	}
	names, err := dir.Readdirnames(-1)
	failures := []error{err, dir.Close()}
	for _, name := range names {
		if identifier.MatchString(name) {
			failures = append(failures, e.exports.RemoveAll(name))
		}
	}
	return errors.Join(failures...)
}

func (e *Engine) RemoveExport(jobID string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return ErrClosed
	}
	if !identifier.MatchString(jobID) {
		return errors.New("invalid export job identity")
	}
	delete(e.verified, jobID)
	return e.exports.RemoveAll(jobID)
}
