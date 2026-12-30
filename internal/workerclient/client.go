// Package workerclient connects a credential-free native worker to its controller.
package workerclient

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jerryfane/macserve/internal/buildseal"
	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/peercred"
	"github.com/jerryfane/macserve/internal/protocol"
	"github.com/jerryfane/macserve/internal/worker"
)

type Executor interface {
	Recover(context.Context) error
	Execute(ctx context.Context, job model.Job, source worker.Source, archive, products io.Reader, sink worker.Sink) (worker.Result, error)
	ArtifactPath(string, string) (string, error)
	RemoveExport(string) error
	// RemoveAllExports removes every job export, delivered or not: call it
	// only after every saved completion is delivered.
	RemoveAllExports() error
	// VerifiedTree is the Git tree computed from a job's extracted source
	// bytes, or "" when extraction did not verify one.
	VerifiedTree(string) string
	// LaneReady reports whether another job may start beside the running
	// ones (worker.Engine.LaneReady); worker.ErrDrain means not until the
	// worker is idle.
	LaneReady(context.Context) error
}

// jobController is the optional Executor hook for applying per-job heartbeat
// control state (movable deadline, pause/resume, and background QoS).
type jobController interface {
	ApplyJobControl(ctx context.Context, jobID string, deadline time.Time, paused bool, qos string)
}

// movableDeadline cancels a lease context when its deadline elapses, freezing
// the timer while paused and advancing it when a resumed heartbeat carries a
// later deadline.
type movableDeadline struct {
	mu         sync.Mutex
	parent     context.Context
	stopParent func() bool
	done       chan struct{}
	err        error
	deadline   time.Time
	paused     bool
	stopped    bool
	timer      *time.Timer
}

func (m *movableDeadline) Deadline() (time.Time, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.paused || m.deadline.IsZero() {
		return time.Time{}, false
	}
	return m.deadline, true
}

func (m *movableDeadline) Done() <-chan struct{} { return m.done }

func (m *movableDeadline) Err() error {
	m.mu.Lock()
	err := m.err
	m.mu.Unlock()
	return err
}

func (m *movableDeadline) Value(key any) any { return m.parent.Value(key) }

func (m *movableDeadline) finishLocked(err error) {
	if m.err != nil {
		return
	}
	m.err = err
	m.stopped = true
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	close(m.done)
}

func newMovableDeadline(parent context.Context, deadline time.Time) (context.Context, *movableDeadline) {
	md := &movableDeadline{
		parent:   parent,
		done:     make(chan struct{}),
		deadline: deadline,
	}
	md.stopParent = context.AfterFunc(parent, func() {
		md.mu.Lock()
		md.finishLocked(parent.Err())
		md.mu.Unlock()
	})
	md.mu.Lock()
	if err := parent.Err(); err != nil {
		md.finishLocked(err)
	} else {
		md.armLocked()
	}
	md.mu.Unlock()
	return md, md
}

func (m *movableDeadline) armLocked() {
	if m.timer != nil {
		m.timer.Stop()
		m.timer = nil
	}
	if m.stopped || m.paused || m.deadline.IsZero() {
		return
	}
	remaining := time.Until(m.deadline)
	if remaining <= 0 {
		m.finishLocked(context.DeadlineExceeded)
		return
	}
	m.timer = time.AfterFunc(remaining, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.stopped || m.paused {
			return
		}
		if !time.Now().Before(m.deadline) {
			m.finishLocked(context.DeadlineExceeded)
			return
		}
		m.armLocked()
	})
}

func (m *movableDeadline) Update(deadline time.Time, paused bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stopped {
		return
	}
	if !deadline.IsZero() && deadline.After(m.deadline) {
		m.deadline = deadline
	}
	m.paused = paused
	m.armLocked()
}

func (m *movableDeadline) Stop() {
	m.mu.Lock()
	m.finishLocked(context.Canceled)
	stopParent := m.stopParent
	m.mu.Unlock()
	if stopParent != nil {
		stopParent()
	}
}

type Client struct {
	config  Config
	engine  Executor
	http    *http.Client
	root    *os.Root
	epoch   string
	sealKey ed25519.PrivateKey
	checks  Checks
	// holds receives the lanes whose completion waits for the idle check
	// (see Run); nil outside Run, where no completion is held.
	holds chan laneHold
}

var ErrPeerIdentity = errors.New("controller Unix peer UID mismatch")

var errRedirect = errors.New("worker redirects are forbidden")

// errArtifactFile marks a failure of the exported artifact's own file.
var errArtifactFile = errors.New("artifact file cannot be uploaded")

// artifactBody reads the left bytes of an artifact for a request and keeps the
// failure of its file, which net/http reports like a lost connection. The
// transport may still read the body after the request returned.
type artifactBody struct {
	r    io.Reader
	left int64

	mu  sync.Mutex
	err error
}

func (b *artifactBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if err == io.EOF && b.left > 0 {
		err = errors.New("it became shorter")
	}
	if err != nil && err != io.EOF {
		err = fmt.Errorf("%w: %w", errArtifactFile, err)
		b.mu.Lock()
		b.err = err
		b.mu.Unlock()
	}
	return n, err
}

func (b *artifactBody) failure() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err
}

// HTTPError is a non-2xx controller reply to Method Path (the socket URL
// path; no query, headers or body).
type HTTPError struct {
	Status       int
	Method, Path string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("controller HTTP status %d for %s %s", e.Status, e.Method, e.Path)
}

func statusError(resp *http.Response) *HTTPError {
	return &HTTPError{Status: resp.StatusCode, Method: resp.Request.Method, Path: resp.Request.URL.Path}
}

// New requires the lease authority (root registry, qualification record and
// seal key): a broker never executes a lease it resolved only from the
// controller's snapshot, and never reports a result without its seal.
func New(config Config, engine Executor) (*Client, error) {
	return NewWithChecks(config, engine, Checks{})
}

// NewWithChecks is New with the given host checks of the lease authority
// files.
func NewWithChecks(config Config, engine Executor, checks Checks) (*Client, error) {
	checks = checks.withDefaults()
	config, err := normalize(config)
	if err != nil {
		return nil, err
	}
	if engine == nil {
		return nil, errors.New("worker executor required")
	}
	if err := config.LeaseAuthority(); err != nil {
		return nil, err
	}
	sealKey, err := loadSealKey(checks, config.SealKeyFile)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(config.Root)
	if err != nil {
		return nil, err
	}
	epoch, err := newEpoch()
	if err != nil {
		root.Close()
		return nil, err
	}
	transport := &http.Transport{
		Proxy:                 nil,
		MaxConnsPerHost:       8,
		MaxIdleConnsPerHost:   4,
		ResponseHeaderTimeout: time.Duration(config.RequestTimeoutSeconds) * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", config.Socket)
			if err != nil {
				return nil, err
			}
			uid, err := peercred.UID(conn)
			if err != nil || uid != config.ControllerUID {
				conn.Close()
				return nil, ErrPeerIdentity
			}
			return conn, nil
		},
	}
	return &Client{config: config, engine: engine, root: root, epoch: epoch, sealKey: sealKey, checks: checks, http: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect }}}, nil
}

func (c *Client) Close() error { c.http.CloseIdleConnections(); return c.root.Close() }

func newEpoch() (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

func (c *Client) request(ctx context.Context, method, path, epoch, lease string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://controller"+protocol.Prefix+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set(protocol.EpochHeader, epoch)
	if lease != "" {
		req.Header.Set(protocol.LeaseHeader, lease)
	}
	return req, nil
}

func (c *Client) json(ctx context.Context, method, path, epoch, lease string, value, reply any) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.config.RequestTimeoutSeconds)*time.Second)
	defer cancel()
	var body io.Reader
	if value != nil {
		data, err := json.Marshal(value)
		if err != nil {
			return 0, err
		}
		body = bytes.NewReader(data)
	}
	req, err := c.request(ctx, method, path, epoch, lease, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, statusError(resp)
	}
	if resp.StatusCode == http.StatusNoContent || reply == nil {
		return resp.StatusCode, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil {
		return resp.StatusCode, err
	}
	if len(data) > 2<<20 {
		return resp.StatusCode, errors.New("oversized controller response")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(reply); err != nil {
		return resp.StatusCode, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return resp.StatusCode, errors.New("trailing controller JSON")
	}
	return resp.StatusCode, nil
}

func wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// laneDone is one lane's finished execution.
type laneDone struct {
	jobID string
	// keepEpoch is false when the job's end fenced the worker epoch at the
	// controller (execute): a new epoch registers after Recover.
	keepEpoch bool
	err       error
}

// laneHold is a lane whose job ended beside other jobs with unattributed
// job-account processes (idle verdict deferred): its completion waits for
// verdict, the result of the next idle Recover.
type laneHold struct {
	jobID   string
	verdict chan error
}

// heldForIdle reports whether result is a completion held for the idle
// check: the job's own cleanup succeeded, but the engine could not verify
// the account (idle verdict deferred): unattributed processes remained
// beside other jobs, and they may be the job's own, or a final barrier or
// inspection after the job's verified cleanup was cut short by its deadline.
func heldForIdle(result worker.Result) bool {
	return result.CleanupOK && result.Concurrency != nil && result.Concurrency.IdleVerdict == worker.IdleDeferred
}

// Run never executes a new lease while a saved completion from before it
// started is awaiting durable acknowledgement. Losing heartbeat or evidence
// delivery cancels local work: a request that fails transiently is retried
// until the controller would expire the lease (#174, leaseClock).
//
// It executes up to max_concurrent_jobs leases at once, each on its own
// goroutine, under one epoch. Recover runs only while no lease executes.
// A lease whose cleanup was not verified fences its epoch at the controller;
// the client then drains: it asks for no lease, lets the other lanes finish,
// and registers a new epoch only after Recover verifies the idle account.
// A job whose completion the engine could not verify (heldForIdle) is held:
// its completion waits for the next idle Recover, the full quiesce and
// admission, and is delivered then with that verdict (clean, or its cleanup
// unverified). No lease is asked for while one is held; the held lane
// leaves running, so Recover runs once the others have finished, also when
// Run returns.
// An engine drain (an unattributed job-account process while jobs run) only
// stops new lanes: nothing was fenced, so the epoch is kept, and a lease the
// controller already prepared for it is delivered after the idle Recover.
// A new epoch would make the controller interrupt that lease. With one lane
// this is the sequential loop of a single-job worker.
func (c *Client) Run(ctx context.Context) (returned error) {
	defer func() {
		if ctx.Err() != nil && errors.Is(returned, ctx.Err()) {
			returned = nil
		}
	}()
	saved, err := c.loadPendings()
	if err != nil {
		return err
	}
	for _, value := range saved {
		if err := c.deliver(ctx, value); err != nil {
			return err
		}
	}
	if err := c.engine.RemoveAllExports(); err != nil {
		log.Printf("worker could not remove leftover job exports: %v", err)
	}
	lanes := c.config.Lanes()
	running := map[string]bool{}
	done := make(chan laneDone, lanes)
	c.holds = make(chan laneHold, lanes)
	held := map[string]chan error{}
	// delivering are released held lanes until they finish.
	delivering := map[string]bool{}
	var wg sync.WaitGroup
	var fatal error
	registered, draining := false, false
	// fenced is a 410 to /next while lanes still ran: the controller had
	// retired this epoch, which one of those lanes' ends (an unverified
	// cleanup, or a drain refusal the controller requeued) must explain
	// once it is collected (#214). No lease is asked for meanwhile. If no
	// lane explains it, it is fatal like any other 410.
	var fenced error
	// engineDrain: the engine refused a lane until idle (logged once).
	engineDrain := false
	finished := func(d laneDone) {
		delete(running, d.jobID)
		delete(delivering, d.jobID)
		fatal = errors.Join(fatal, d.err)
		draining = draining || !d.keepEpoch
	}
	hold := func(h laneHold) {
		delete(running, h.jobID)
		held[h.jobID] = h.verdict
	}
	// release hands the idle verdict to every held lane, which then
	// delivers its completion.
	release := func(verdict error) {
		for id, ch := range held {
			ch <- verdict
			delivering[id] = true
		}
		clear(held)
	}
	// Lanes finish, deliver and clean up under their own bounded contexts
	// after ctx ends; Run returns only after every lane has. A held lane
	// gets its verdict from a Recover under its own bound once the other
	// lanes have finished.
	defer func() {
		for len(running) != 0 {
			select {
			case d := <-done:
				finished(d)
			case h := <-c.holds:
				hold(h)
			}
		}
		if len(held) != 0 {
			recoverCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			release(c.engine.Recover(recoverCtx))
			cancel()
		}
		wg.Wait()
	}()
	// pause waits one poll interval, returning early when a lane finishes
	// or is held.
	pause := func() error {
		timer := time.NewTimer(time.Duration(c.config.PollSeconds) * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case d := <-done:
			finished(d)
		case h := <-c.holds:
			hold(h)
		case <-timer.C:
		}
		return nil
	}
	for {
		for collected := false; !collected; {
			select {
			case d := <-done:
				finished(d)
			case h := <-c.holds:
				hold(h)
			default:
				collected = true
			}
		}
		if fatal != nil {
			return fatal
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if fenced != nil && !draining && len(running) == 0 && len(held) == 0 && len(delivering) == 0 {
			return fenced
		}
		if len(running) == 0 {
			if draining {
				// Failed cleanup, or a drain refusal the controller
				// requeued, fenced the old epoch at the controller. A
				// new epoch is registered only after Recover verifies
				// quiescence.
				if c.epoch, err = newEpoch(); err != nil {
					return err
				}
				registered, draining, fenced = false, false, nil
			}
			admissionErr := c.engine.Recover(ctx)
			if len(held) != 0 && ctx.Err() == nil {
				// The idle check every held completion waited for.
				release(admissionErr)
			}
			statusErr := c.saveAdmissionStatus(admissionErr)
			if err := errors.Join(admissionErr, statusErr); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				log.Printf("worker recovery refused admission; retrying after poll: %v", err)
				registered = false
				if err := wait(ctx, time.Duration(c.config.PollSeconds)*time.Second); err != nil {
					return err
				}
				continue
			}
			engineDrain = false
		}
		// No lease while a completion is held for, or still delivers
		// after, the idle check.
		if draining || fenced != nil || len(held) != 0 || len(delivering) != 0 || len(running) == lanes {
			if err := pause(); err != nil {
				return err
			}
			continue
		}
		if !registered {
			_, err := c.json(ctx, http.MethodPost, "/register", c.epoch, "", protocol.Registration{Epoch: c.epoch, Quiescent: true, Lanes: lanes}, nil)
			if err != nil {
				if errors.Is(err, ErrPeerIdentity) {
					return err
				}
				// 409: the controller still holds a lease of an earlier
				// epoch (a lease it delivered keeps its heartbeat and
				// cleanup windows). It ends that lease itself, so the
				// quiescent worker retries rather than exiting.
				var status *HTTPError
				if errors.As(err, &status) && status.Status == http.StatusConflict {
					log.Printf("worker registration refused while the controller ends an earlier epoch's lease; retrying after poll: %v", err)
				} else if errors.As(err, &status) && status.Status >= 400 && status.Status < 500 && status.Status != 429 {
					return err
				}
				if err := pause(); err != nil {
					return err
				}
				continue
			}
			registered = true
		}
		if len(running) != 0 {
			// A lane beside running jobs: the engine must still admit one.
			if err := c.engine.LaneReady(ctx); err != nil {
				if errors.Is(err, worker.ErrDrain) && !engineDrain {
					log.Printf("worker draining until idle: %v", err)
					engineDrain = true
				}
				if err := pause(); err != nil {
					return err
				}
				continue
			}
		}
		request := protocol.NextRequest{Running: slices.Sorted(maps.Keys(running))}
		var lease protocol.Lease
		status, err := c.json(ctx, http.MethodPost, "/next", c.epoch, "", request, &lease)
		if err != nil {
			if errors.Is(err, ErrPeerIdentity) {
				return err
			}
			var response *HTTPError
			if errors.As(err, &response) && response.Status == http.StatusGone && len(running)+len(held)+len(delivering) != 0 {
				log.Printf("worker epoch fenced while lanes run; waiting for them before recovery: %v", err)
				fenced = err
			} else if errors.As(err, &response) && response.Status >= 400 && response.Status < 500 && response.Status != 429 {
				return err
			}
			registered = false
		} else if status != http.StatusNoContent {
			if running[lease.Job.ID] {
				return errors.New("controller offered a lease a lane already executes")
			}
			running[lease.Job.ID] = true
			wg.Add(1)
			go func() {
				defer wg.Done()
				keepEpoch, err := c.execute(ctx, lease)
				done <- laneDone{jobID: lease.Job.ID, keepEpoch: keepEpoch, err: err}
			}()
			continue
		}
		if err := pause(); err != nil {
			return err
		}
	}
}

// pending is a final result awaiting durable acknowledgement. Resolution
// and SourceTree are the worker's own lease resolution and computed source
// tree; Seal is the signed build seal over them and the result. A pending
// file written before seals existed has none and is sealed on delivery.
// AdmissionRefused, Stalled, InfraRetry and PeakWorkspaceBytes are
// protocol.Completion's.
type pending struct {
	Epoch              string                    `json:"epoch"`
	Lease              protocol.Lease            `json:"lease"`
	Result             worker.Result             `json:"result"`
	Resolution         *buildseal.Resolution     `json:"resolution,omitempty"`
	SourceTree         string                    `json:"source_tree,omitempty"`
	Seal               *buildseal.Envelope       `json:"seal,omitempty"`
	AdmissionRefused   protocol.AdmissionRefusal `json:"admission_refused,omitempty"`
	Stalled            bool                      `json:"stalled,omitempty"`
	InfraRetry         model.InfraRetry          `json:"infra_retry,omitempty"`
	PeakWorkspaceBytes int64                     `json:"peak_workspace_bytes,omitempty"`
	// file is the name it was loaded from; empty for a new completion.
	file string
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

// execute runs lease's job and delivers its completion. It reports whether
// the worker keeps its epoch: false after an unverified cleanup or a refusal
// by the draining worker, either of which fenced the epoch at the
// controller, and after any failure to deliver.
func (c *Client) execute(parent context.Context, lease protocol.Lease) (keepEpoch bool, err error) {
	if !safeID(lease.Job.ID) || lease.Token == "" || lease.Job.WorkerEpoch != c.epoch || lease.Job.Deadline == nil || lease.Job.State != model.Preparing {
		return false, errors.New("invalid controller lease")
	}
	lease.Job.LeaseToken = lease.Token
	// Every request of this lease carries the epoch it was leased under.
	epoch := lease.Job.WorkerEpoch
	ctx, deadlineTimer := newMovableDeadline(parent, *lease.Job.Deadline)
	defer deadlineTimer.Stop()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// The heartbeat retries a transiently failed request (retry) and ends
	// the job only once no heartbeat succeeded for the controller's lease
	// window, never after the controller expired the lease.
	clock := newLeaseClock(time.Duration(c.config.RequestTimeoutSeconds) * time.Second)
	beatCtx, beatCancel := context.WithCancel(ctx)
	heartbeatDone := make(chan struct{})
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(time.Duration(c.config.HeartbeatSeconds) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-beatCtx.Done():
				return
			case <-ticker.C:
				var pulse protocol.Heartbeat
				err := retry(beatCtx, clock, func(ctx context.Context) error {
					sent := time.Now()
					if !sent.Before(clock.expiry()) {
						return fmt.Errorf("no heartbeat answered within the controller's %s lease window", protocol.HeartbeatTimeout)
					}
					pulse = protocol.Heartbeat{}
					_, err := c.json(ctx, http.MethodPost, "/jobs/"+lease.Job.ID+"/heartbeat", epoch, lease.Token, struct{}{}, &pulse)
					if err == nil {
						clock.renew(sent)
					}
					return err
				})
				if beatCtx.Err() != nil {
					return
				}
				if err != nil {
					cancel(fmt.Errorf("controller heartbeat: %w", err))
					return
				}
				if pulse.Cancel {
					if jc, ok := c.engine.(jobController); ok {
						jc.ApplyJobControl(beatCtx, lease.Job.ID, pulse.Deadline, false, "")
					}
					cancel(context.Canceled)
					return
				}
				deadlineTimer.Update(pulse.Deadline, pulse.Paused)
				if jc, ok := c.engine.(jobController); ok {
					jc.ApplyJobControl(beatCtx, lease.Job.ID, pulse.Deadline, pulse.Paused, pulse.QoS)
				}
				if !pulse.Paused && (pulse.Deadline.IsZero() || time.Now().After(pulse.Deadline)) {
					cancel(context.DeadlineExceeded)
					return
				}
			}
		}
	}()
	stopBeat := sync.OnceFunc(func() { beatCancel(); <-heartbeatDone })
	defer stopBeat()
	sink := newRemoteSink(c, ctx, clock, epoch, lease.Job.ID, lease.Token, cancel)
	result := worker.Result{State: model.Failed, Reason: "source transfer failed", Source: lease.Source, StartedAt: time.Now().UTC()}
	executed := false
	resolution, err := c.resolveLease(lease.Job)
	if err != nil {
		result.Reason = worker.PublicReason(err)
	} else {
		// A consumer's sealed test products are requested before the
		// source and handed to the engine, which verifies them before it
		// extracts anything. A failed request fails the job cleanly in the
		// engine (importTestProducts), never here.
		var products io.Reader
		closeProducts := func() {}
		if lease.Job.Request.Products != nil {
			products, closeProducts = c.products(ctx, lease, epoch)
		}
		var req *http.Request
		req, err = c.request(ctx, http.MethodGet, "/jobs/"+lease.Job.ID+"/source", epoch, lease.Token, nil)
		if err == nil {
			var resp *http.Response
			resp, err = c.http.Do(req)
			if err == nil {
				if resp.StatusCode != http.StatusOK {
					err = statusError(resp)
				} else {
					executed = true
					result, err = c.engine.Execute(ctx, lease.Job, lease.Source, resp.Body, products, sink)
				}
				resp.Body.Close()
			}
		}
		closeProducts()
	}
	// Every chunk the engine reported is delivered (or the job cancelled)
	// before the job's end is judged and its completion delivered.
	sink.close()
	// The cause of an early end is judged when the job's execution ended: a
	// held completion's wait for the idle check is not part of its
	// execution, so neither its deadline nor a cancellation during the hold
	// changes its result.
	held, heldCause := false, error(nil)
	if executed && c.holds != nil && heldForIdle(result) {
		held, heldCause = true, context.Cause(ctx)
		stopBeat()
		stopHold := c.holdHeartbeat(lease, epoch)
		defer stopHold()
		verdict := make(chan error, 1)
		c.holds <- laneHold{jobID: lease.Job.ID, verdict: verdict}
		if err := <-verdict; err != nil {
			log.Printf("worker job %s deferred idle check failed: %v", lease.Job.ID, err)
			result.CleanupOK = false
			reason := "deferred idle check failed: " + worker.PublicReason(err)
			if result.Reason != "" {
				reason = result.Reason + "; " + reason
			}
			result.Reason = reason
		} else {
			result.Concurrency.IdleVerdict = worker.IdleClean
		}
	}
	if !executed {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		cleanupErr := c.engine.Recover(cleanupCtx)
		cleanupCancel()
		// The engine never saw this job, so it left nothing to clean up:
		// other lanes at work say nothing against it (#184).
		if errors.Is(cleanupErr, worker.ErrBusy) {
			cleanupErr = nil
		}
		result.CleanupOK = cleanupErr == nil
		err = errors.Join(err, cleanupErr)
		if cleanupErr != nil {
			result.Reason = errors.Join(errors.New(result.Reason), errors.New(worker.PublicReason(cleanupErr))).Error()
		}
	}
	if err != nil {
		log.Printf("worker job %s failed: %v", lease.Job.ID, err)
		if result.Reason == "" {
			result.Reason = worker.PublicReason(err)
		}
	}
	if result.State == "" {
		result.State = model.Failed
		result.CleanupOK = false
	}
	if result.FinishedAt.IsZero() {
		result.FinishedAt = time.Now().UTC()
	}
	cause := context.Cause(ctx)
	if held {
		cause = heldCause
	}
	if cause != nil {
		if errors.Is(cause, context.DeadlineExceeded) {
			result.State = model.TimedOut
		} else {
			result.State = model.Cancelled
		}
		result.Reason = cause.Error()
	}
	if !result.CleanupOK {
		result.State = model.Failed
	}
	saved := pending{Epoch: epoch, Lease: lease, Result: result, Resolution: resolution}
	if executed {
		saved.SourceTree = c.engine.VerifiedTree(lease.Job.ID)
	}
	// The engine refused the job before it ran because an inspection of its
	// admission was cut short on a loaded host: the service, not the job,
	// caused the failure (protocol.Completion).
	if executed && result.State == model.Failed && result.CleanupOK && errors.Is(err, worker.ErrACLCensusUnavailable) {
		saved.AdmissionRefused = protocol.AdmissionACLCensusUnavailable
	}
	// The engine refused the job before it ran because its admission, beside
	// running jobs or alone, could not verify a relaunch (#206, #147).
	if executed && result.State == model.Failed && result.CleanupOK && errors.Is(err, worker.ErrRelaunchRefusal) {
		saved.AdmissionRefused = protocol.AdmissionRelaunchUnverified
	}
	// The engine refused the job before it started because the worker
	// drains until its idle check (#214): the controller returns it to the
	// queue.
	if executed && result.State == model.Failed && result.CleanupOK && errors.Is(err, worker.ErrDrainRefusal) {
		saved.AdmissionRefused = protocol.AdmissionWorkerDraining
	}
	// The engine ended the job itself because its run command's output
	// stopped (worker.ErrStalled), and nothing else cancelled it first.
	if executed && cause == nil && errors.Is(err, worker.ErrStalled) {
		saved.Stalled = true
	}
	// The engine classified a failed job's infrastructure retry hint
	// (e.g. simulator runner-launch refusal) without changing its failed state.
	if executed && cause == nil && result.State == model.Failed && result.CleanupOK && result.InfraRetry != "" {
		saved.InfraRetry = result.InfraRetry
	}
	saved.PeakWorkspaceBytes = result.PeakWorkspaceBytes
	seal, err := c.seal(saved)
	if err != nil {
		return false, err
	}
	saved.Seal = &seal
	if err := c.savePending(saved); err != nil {
		return false, err
	}
	// Finalization gets a separate bounded window after an execution deadline or
	// shutdown signal, so cancellation does not suppress cleanup evidence. The
	// controller's finalizing lease covers it (protocol.DeliveryTimeout).
	finalCtx, finalCancel := context.WithTimeout(context.Background(), protocol.DeliveryTimeout)
	defer finalCancel()
	var reply protocol.CompletionReply
	if err := c.deliverReply(finalCtx, saved, &reply, c.resend); err != nil {
		return false, err
	}
	if !result.CleanupOK {
		log.Printf("worker job %s cleanup unverified; retrying recovery after poll", lease.Job.ID)
	}
	// The controller retired this epoch for a drain refusal (#214), whose job
	// it requeued, or interrupted when its source could not be removed: like
	// an unverified cleanup, a new epoch registers only after
	// Recover. A refusal it judged otherwise (a cancel recorded first, or a
	// job already running) leaves the epoch valid.
	if reply.EpochRetired {
		log.Printf("worker job %s refused while draining; the controller retired this epoch until recovery", lease.Job.ID)
	}
	return result.CleanupOK && !reply.EpochRetired, nil
}

// holdHeartbeat reports a held completion to the controller and keeps its
// lease alive until the returned stop is called: through the wait for the
// idle check and the delivery after it, past the job's deadline (the
// controller does not apply it to a held completion). Only the held stage
// lets the lease outlast the controller's finalizing window, so the
// idempotent stage request is resent on every heartbeat tick until the
// controller acknowledges it.
func (c *Client) holdHeartbeat(lease protocol.Lease, epoch string) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	path := "/jobs/" + lease.Job.ID
	acknowledged, failures := false, 0
	report := func() {
		_, err := c.json(ctx, http.MethodPost, path+"/stage", epoch, lease.Token, protocol.Stage{State: model.Finalizing, Held: true}, nil)
		switch {
		case err == nil:
			acknowledged = true
			log.Printf("worker job %s completion held for the idle check", lease.Job.ID)
		case ctx.Err() == nil:
			if failures++; failures == 1 {
				log.Printf("worker job %s held completion not yet recorded by the controller; retrying each heartbeat: %v", lease.Job.ID, err)
			}
		}
	}
	report()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Duration(c.config.HeartbeatSeconds) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if !acknowledged {
					report()
				}
				var pulse protocol.Heartbeat
				if _, err := c.json(ctx, http.MethodPost, path+"/heartbeat", epoch, lease.Token, struct{}{}, &pulse); err != nil && ctx.Err() == nil {
					log.Printf("worker job %s held completion heartbeat: %v", lease.Job.ID, err)
				}
			}
		}
	}()
	return func() { cancel(); <-done }
}

// admissionStatus is an observation, never an authority for clearing quarantine.
type admissionStatus struct {
	State     string    `json:"state"`
	Reason    string    `json:"reason"`
	CheckedAt time.Time `json:"checked_at"`
}

func (c *Client) saveAdmissionStatus(admissionErr error) error {
	status := admissionStatus{State: "admitting", CheckedAt: time.Now().UTC()}
	if admissionErr != nil {
		status.State = "not_admitting"
		status.Reason = admissionErr.Error()
	}
	data, err := json.Marshal(status)
	if err != nil {
		return err
	}
	if err := c.saveState("admission-status.json", data); err != nil {
		return fmt.Errorf("write admission status: %w", err)
	}
	return nil
}

// legacyPending is the one completion file of a worker before lanes.
const legacyPending = "pending.json"

// pendingName is the completion file of jobID: one per lane's job.
func pendingName(jobID string) string { return "pending-" + jobID + ".json" }

func (c *Client) savePending(value pending) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(data) > 64<<20 {
		return errors.New("completion exceeds 64 MiB")
	}
	return c.saveState(pendingName(value.Lease.Job.ID), data)
}

func (c *Client) saveState(name string, data []byte) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := name + "-" + hex.EncodeToString(nonce[:]) + ".tmp"
	f, err := c.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer c.root.Remove(tmp)
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := c.root.Rename(tmp, name); err != nil {
		return err
	}
	dir, err := c.root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

// loadPendings reads every saved completion: one per job, and a worker's
// from before lanes, sorted by file name.
func (c *Client) loadPendings() ([]pending, error) {
	dir, err := c.root.Open(".")
	if err != nil {
		return nil, err
	}
	names, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	var values []pending
	for _, name := range names {
		if name != legacyPending && !(strings.HasPrefix(name, "pending-") && strings.HasSuffix(name, ".json")) {
			continue
		}
		value, err := c.loadPending(name)
		if err != nil {
			return nil, err
		}
		if name != legacyPending && name != pendingName(value.Lease.Job.ID) {
			return nil, errors.New("pending completion file names another job")
		}
		values = append(values, value)
	}
	return values, nil
}

func (c *Client) loadPending(name string) (pending, error) {
	var value pending
	info, err := c.root.Lstat(name)
	if err != nil {
		return value, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || info.Size() > 64<<20 {
		return value, errors.New("unsafe pending completion file")
	}
	f, err := c.root.Open(name)
	if err != nil {
		return value, err
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, (64<<20)+1))
	// Studio runs v0.1.79 (SchemaVersion 9), which never wrote the retired
	// runner_launch_refused pending field; v0.1.80 and v0.1.81 were never
	// deployed, so strict unknown-field rejection needs no legacy compat path.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&value); err != nil {
		return value, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return value, errors.New("trailing completion JSON")
	}
	if !safeID(value.Lease.Job.ID) || value.Lease.Token == "" || value.Epoch == "" || !value.AdmissionRefused.Valid() {
		return value, errors.New("invalid pending completion")
	}
	value.file = name
	return value, nil
}

// deliver sends saved's artifacts and completion, then acknowledges it.
func (c *Client) deliver(ctx context.Context, saved pending) error {
	return c.deliverReply(ctx, saved, nil, func(_ context.Context, _ string, request func() error) error { return request() })
}

// deliverReply is deliver whose non-nil reply receives the controller's
// answer to the completion; a gone lease (410) leaves it unchanged, except
// after a drain refusal sent before (below). send makes each controller
// request, once or again (resend); the local file steps stay outside it, so
// their failure is final.
func (c *Client) deliverReply(ctx context.Context, saved pending, reply *protocol.CompletionReply, send func(ctx context.Context, jobID string, request func() error) error) error {
	jobID := saved.Lease.Job.ID
	for _, artifact := range saved.Result.Artifacts {
		if !safeID(artifact.ID) || artifact.SizeBytes < 0 {
			return errors.New("invalid artifact manifest")
		}
		path, err := c.engine.ArtifactPath(jobID, artifact.ID)
		if err != nil {
			return err
		}
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() != artifact.SizeBytes {
			f.Close()
			return errors.New("artifact changed before upload")
		}
		err = send(ctx, jobID, func() error { return c.upload(ctx, saved, artifact, f) })
		f.Close()
		var status *HTTPError
		if errors.As(err, &status) && status.Status == http.StatusGone {
			return c.ackPending(saved)
		}
		if err != nil {
			return err
		}
	}
	if saved.Seal == nil {
		// A pending completion from before seals: the lease was never
		// resolved against the registry here, so the seal carries no
		// resolution or tree and supports no success receipt.
		seal, err := c.seal(pending{Lease: saved.Lease, Result: saved.Result})
		if err != nil {
			return err
		}
		saved.Seal = &seal
	}
	var into any
	if reply != nil {
		into = reply
	}
	status, sent := 0, 0
	err := send(ctx, jobID, func() (err error) {
		sent++
		status, err = c.json(ctx, http.MethodPost, "/jobs/"+jobID+"/complete", saved.Epoch, saved.Lease.Token, protocol.Completion{Result: saved.Result, Seal: *saved.Seal, AdmissionRefused: saved.AdmissionRefused, Stalled: saved.Stalled, InfraRetry: saved.InfraRetry, PeakWorkspaceBytes: saved.PeakWorkspaceBytes}, into)
		return err
	})
	if err != nil && status != http.StatusGone {
		return err
	}
	// The controller may have requeued the job and retired the epoch on an
	// earlier attempt whose answer was lost: the lease is gone either way,
	// so the worker recovers and registers a new epoch.
	if status == http.StatusGone && sent > 1 && reply != nil && saved.AdmissionRefused == protocol.AdmissionWorkerDraining {
		reply.EpochRetired = true
	}
	return c.ackPending(saved)
}

// upload sends one artifact, whose bytes f holds, from its start. A failure of
// the file itself is an errArtifactFile, unless the controller answered.
func (c *Client) upload(ctx context.Context, saved pending, artifact evidence.Artifact, f io.ReaderAt) error {
	body := &artifactBody{r: io.NewSectionReader(f, 0, artifact.SizeBytes), left: artifact.SizeBytes}
	req, err := c.request(ctx, http.MethodPut, "/jobs/"+saved.Lease.Job.ID+"/artifacts/"+artifact.ID, saved.Epoch, saved.Lease.Token, body)
	if err != nil {
		return err
	}
	metadata, err := json.Marshal(artifact)
	if err != nil {
		return err
	}
	req.Header.Set(protocol.ArtifactHeader, base64.RawURLEncoding.EncodeToString(metadata))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Length", strconv.FormatInt(artifact.SizeBytes, 10))
	req.ContentLength = artifact.SizeBytes
	// A non-nil body with ContentLength == 0 means unknown length to
	// net/http, which otherwise sends empty files as chunked uploads.
	if artifact.SizeBytes == 0 {
		req.Body = http.NoBody
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return cmp.Or(body.failure(), err)
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return statusError(resp)
	}
	return nil
}

// ackPending removes an acknowledged completion's export and its file.
func (c *Client) ackPending(saved pending) error {
	if err := c.engine.RemoveExport(saved.Lease.Job.ID); err != nil {
		return err
	}
	name := saved.file
	if name == "" {
		name = pendingName(saved.Lease.Job.ID)
	}
	if err := c.root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
