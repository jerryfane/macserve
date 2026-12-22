package controller

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jerryfane/macserve/internal/buildseal"
	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/source"
	"github.com/jerryfane/macserve/internal/worker"
)

var (
	ErrNotReady = errors.New("evidence not ready")
	ErrExpired  = errors.New("evidence bytes expired")
	// ErrReceiptRefused is a definitive refusal by the receipt authority:
	// the same inputs will never be signed. The Seal hook wraps it so
	// completion records an unsuccessful terminal result, keeping the
	// worker's cleanup proof, instead of leaving the job unfinished.
	ErrReceiptRefused = errors.New("receipt refused")
	// ErrJobNotRunning refuses admin job control (qos, pause, resume) on a
	// job that is not currently running on the worker.
	ErrJobNotRunning = errors.New("job is not currently running")
	// ErrJobPauseUnsupported refuses pausing any job other than a plain build
	// job without build_for_testing.
	ErrJobPauseUnsupported = errors.New("only plain build jobs without build_for_testing can be paused")
	// ErrJobPauseDeadline refuses pausing a build job whose remaining
	// deadline is below AdminPauseMinRemaining.
	ErrJobPauseDeadline = errors.New("remaining job deadline must be at least 10 minutes to pause")
)

// DispatchCancel is a BeforeDispatch refusal that cancels the job for Cause,
// recorded as its cancel reason: a GitHub head superseded or no longer
// eligible since admission. Any other refusal cancels it without one.
type DispatchCancel struct{ Cause model.CancelReason }

func (d DispatchCancel) Error() string { return "dispatch cancelled: " + d.Cause.Detail }

type SourceProvider interface {
	Prepare(context.Context, model.Job) (source.Descriptor, error)
	Remove(string) error
}
type Status struct {
	Service     model.ServiceState `json:"service"`
	WorkerReady bool               `json:"worker_ready"`
	Quiescent   bool               `json:"quiescent"`
	// ActiveJobs lists every active job, oldest claim first.
	ActiveJobs []string `json:"active_jobs,omitempty"`
	// MaxConcurrentJobs is the controller's configured lanes.
	MaxConcurrentJobs int              `json:"max_concurrent_jobs"`
	Gate              health.GateState `json:"gate"`
	// SimulatorStartGapSeconds is the current gap between simulator starts
	// (DefaultSimulatorStartGap unless an administrator changed it).
	SimulatorStartGapSeconds int `json:"simulator_start_gap_seconds"`
	// Lanes is how many lanes claims fill now: MaxConcurrentJobs capped by
	// the registered worker's. StartingSimulators lists the simulator jobs
	// still inside their start window (startingSimulator) by their claim
	// record: one still preparing, or under a wider gap any of them, holds
	// the next simulator start.
	// CompletionHeld is set while a completion waits for the worker's idle
	// check, which holds every start. The API derives a queued job's wait
	// from them; none is serialized.
	Lanes              int      `json:"-"`
	StartingSimulators []string `json:"-"`
	CompletionHeld     bool     `json:"-"`
}
type Options struct {
	Root, Socket string
	// Lanes is max_concurrent_jobs, 1..model.MaxConcurrentJobs (0 means 1).
	// A worker registering fewer lanes caps it.
	Lanes            int
	BrokerUID        uint32
	Store            *store.Store
	Source           SourceProvider
	Gate             func(context.Context) (health.GateState, error)
	BeforeDispatch   func(context.Context, model.Job) error
	HeartbeatTimeout time.Duration
	CleanupTimeout   time.Duration
	DeliveryTimeout  time.Duration
	SourceTimeout    time.Duration
	Now              func() time.Time
	// Seal obtains the job's receipt for the normalized result. It receives
	// the worker's exact result and signed build seal, which the keyholder
	// verifies before it signs.
	Seal          func(context.Context, model.Job, worker.Result, Sealing) (json.RawMessage, error)
	PruneReceipts func(context.Context) error
	// Signer signs succeeded ios_archive jobs; nil refuses signing.
	Signer *SignerOptions
}

// Sealing is the worker's own report of a job: its exact result and the
// root worker's build seal over it.
type Sealing struct {
	Worker worker.Result
	Seal   buildseal.Envelope
}

type Completion struct {
	InputDigest     string                `json:"input_digest"`
	Result          worker.Result         `json:"result"`
	Receipt         json.RawMessage       `json:"receipt,omitempty"`
	PausedIntervals []model.PauseInterval `json:"paused_intervals,omitempty"`
	// Seal is the worker's build seal; completions recorded before seals
	// have none.
	Seal *buildseal.Envelope `json:"seal,omitempty"`
}

// JobQoSStatus is the reply of SetJobQoS.
type JobQoSStatus struct {
	JobID    string     `json:"job_id"`
	Mode     string     `json:"mode"`
	RevertAt *time.Time `json:"revert_at,omitempty"`
}

// JobPauseStatus is the reply of PauseJob and ResumeJob.
type JobPauseStatus struct {
	JobID        string     `json:"job_id"`
	Paused       bool       `json:"paused"`
	PausedAt     *time.Time `json:"paused_at,omitempty"`
	AutoResumeAt *time.Time `json:"auto_resume_at,omitempty"`
	Deadline     *time.Time `json:"deadline,omitempty"`
}
