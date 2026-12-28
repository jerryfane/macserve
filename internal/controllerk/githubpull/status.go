package githubpull

import "time"

// Why the poller waits after a cycle.
const (
	WaitPollInterval = "poll_interval"
	WaitRateLimit    = "rate_limit"
)

// PollStatus is what Run does now and did last, in memory since the
// controller started. It names no repository.
type PollStatus struct {
	// RunningSince is the start of the cycle in progress; nil between two.
	RunningSince *time.Time `json:"running_since,omitempty"`
	// Last is the last finished cycle.
	Last *PollCycle `json:"last,omitempty"`
	// LastRateLimit outlives the cycle it ended.
	LastRateLimit *RateLimit `json:"last_rate_limit,omitempty"`
}

type PollCycle struct {
	StartedAt  time.Time `json:"started_at"`
	EndedAt    time.Time `json:"ended_at"`
	Failures   int       `json:"failures"`
	NextAt     time.Time `json:"next_at"`
	WaitReason string    `json:"wait_reason"`
}

// RateLimit is a GitHub reply that asked the client to wait until RetryAt.
type RateLimit struct {
	At         time.Time `json:"at"`
	HTTPStatus int       `json:"http_status"`
	RetryAt    time.Time `json:"retry_at"`
}

// Status answers at once, also while a cycle runs.
func (p *Poller) Status() PollStatus {
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	return p.status
}
