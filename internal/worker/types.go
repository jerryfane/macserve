// Package worker executes controller-approved jobs without controller credentials.
package worker

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

// ErrStalled ends a command, and so its job, whose output stopped for its
// Command.StallTimeout: the worker frees the lane instead of waiting for the
// job's deadline (#201).
var ErrStalled = errors.New("stalled")

// ErrRunnerLaunchRefused ends a simulator_ui_test job whose XCTest runner
// launch was refused by the simulator with a "prevent launch" assertion,
// with no other test failures (#237).
var ErrRunnerLaunchRefused = errors.New("runner launch refused")

type Command struct {
	Executable     string
	Args           []string
	Dir            string
	Env            []string
	MemoryLimitMiB int
	// JobID names the job the command runs for: its result records the
	// command and, with concurrent jobs, its processes are the job's lane
	// (see laneTracker), which alone its memory budget charges. Empty for
	// commands outside any job.
	JobID string
	// MemoryBaseline, shared by every command of one job, holds the job-UID
	// footprint sampled immediately before the job's first command; each
	// command is charged for footprint above it. Nil samples a baseline
	// before this command alone.
	MemoryBaseline *MemoryBaseline
	// StallTimeout, when positive, ends the command with ErrStalled once its
	// combined stdout and stderr have gone this long without a byte. The
	// runner then SIGKILLs the command's process group and every descendant
	// that left it before the group's cleanup (nativeRunner.stallKill). Only
	// a template job's run command sets it (model.Profile.StallTimeout):
	// never a prepare, evidence, simulator or cleanup command.
	StallTimeout time.Duration
}

// MemoryBaseline is the job-UID footprint that preceded a job. The runner
// sets it once, when the job's first command starts.
type MemoryBaseline struct {
	sampled bool
	kib     int64
}

type ProcessResult struct {
	ExitCode int
	Signal   string
	// PeakMemoryMiB is the charged peak: the highest sampled footprint of the
	// job UID's live processes above the command's MemoryBaseline.
	PeakMemoryMiB int64
	// HostPeakMemoryMiB is set only for a command of a job running in lane
	// mode, whose PeakMemoryMiB charges its own lane's processes: the peak
	// sampled footprint of every job-UID process.
	HostPeakMemoryMiB int64
	CleanupOK         bool
}

// Runner abstracts process execution only; production uses the native runner.
type Runner interface {
	Run(context.Context, Command, io.Writer, io.Writer) (ProcessResult, error)
	// Quiesce terminates every job-UID process outside the protected GUI baseline.
	// Failure forbids evidence sealing and another lease.
	Quiesce(context.Context) error
}

// Sink streams bounded evidence to the controller. An error cancels execution,
// but never prevents local process/device/workspace cleanup.
type Sink interface {
	Log(stream, text string) error
	Stage(model.State) error
}

type Options struct {
	Root          string
	ExportRoot    string
	WorkspaceRoot string
	JobUID        uint32
	JobGID        uint32
	// JobUser is the job account's short name, set as USER and LOGNAME for job
	// commands. New resolves it from JobUID (see jobAccountName).
	JobUser         string
	OwnerUID        uint32
	ControllerUID   uint32
	HelperPath      string
	BaselinePath    string
	PersistencePath string
	Runner          Runner
	CleanupTimeout  time.Duration
	// ProcessCleanupTimeout is how long a command's protected cleanup keeps
	// confirming its process group after the signalling window
	// (process_cleanup_seconds; 0 means DefaultProcessCleanupTimeout, its
	// maximum).
	ProcessCleanupTimeout time.Duration
	MaxWorkspaceBytes     int64
	MaxArtifactBytes      int64
	// Lanes is how many jobs Execute runs at once (max_concurrent_jobs,
	// 1..model.MaxConcurrentJobs; 0 means 1). With 1 every job owns the
	// whole job account, as before lanes existed.
	Lanes int
	// PlistJSON converts property list bytes to JSON for an ios_archive
	// job's root-side signing manifest (bundle Info.plist and requested
	// entitlements). New defaults it to /usr/bin/plutil run by the worker
	// itself, never by the job runner (see plutilJSON).
	PlistJSON PlistDecoder
	Now       func() time.Time
	// ScanLog receives one line per full persistence collection: its outcome,
	// elapsed time and slowest stages. Only the maintenance daemon sets it,
	// to its stderr (maintenance.err.log). Nil keeps a scan silent, as every
	// command-line scan (worker-persistence, worker-reset, qualify) must be:
	// their fixed-command callers refuse a successful command's stderr and
	// classify a failure by its exact stderr.
	ScanLog io.Writer
}
