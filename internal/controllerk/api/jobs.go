package api

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/controllerk/controller"
	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/model"
)

func (h *handler) submit(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal) {
	var request model.Request
	if err := decode(w, r, &request); err != nil {
		writeError(w, err)
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 {
		writeError(w, store.ErrInvalid)
		return
	}
	if !p.AllowsRepository(request.Repo) || request.Kind == model.IOSArchive && !p.HasScope("release:archive") {
		writeError(w, ErrForbidden)
		return
	}
	job, err := h.Store.Replay(r.Context(), p.ID, keys[0], request)
	status := http.StatusOK
	if errors.Is(err, store.ErrNotFound) {
		// Only an absent replay may admit new work. Never carry an old
		// snapshot across the readiness check into Enqueue.
		current, statusErr := h.Status(r.Context())
		if statusErr != nil || !current.Gate.Ready {
			writeError(w, errUnavailable)
			return
		}
		var replay bool
		job, replay, err = Submit(r.Context(), h.Store, h.Profiles, h.BranchHeads, p, keys[0], request, h.Now())
		if !replay {
			status = http.StatusAccepted
		}
	}
	if err != nil {
		writeError(w, err)
		return
	}
	w.Header().Set("Location", "/v1/jobs/"+job.ID)
	h.renderJob(w, r, status, job)
}

func intQuery(r *http.Request, key string, fallback, max int) (int, error) {
	values, exists := r.URL.Query()[key]
	if !exists {
		return fallback, nil
	}
	if len(values) != 1 {
		return 0, store.ErrInvalid
	}
	n, err := strconv.Atoi(values[0])
	if err != nil || n < 1 || n > max {
		return 0, store.ErrInvalid
	}
	return n, nil
}

// listStates are the state= aliases of GET /v1/jobs.
var listStates = map[string][]model.State{
	"active":   {model.Preparing, model.Running, model.Finalizing, model.Cancelling},
	"terminal": {model.Succeeded, model.Failed, model.TimedOut, model.Cancelled, model.Interrupted, model.Expired},
}

// listFilter parses GET /v1/jobs' state (a comma list of job states and
// aliases; store.List refuses any other state) and order (newest or oldest).
func listFilter(r *http.Request) (store.ListFilter, error) {
	var filter store.ListFilter
	query := r.URL.Query()
	if values, exists := query["state"]; exists {
		if len(values) != 1 {
			return filter, store.ErrInvalid
		}
		for _, name := range strings.Split(values[0], ",") {
			if states, alias := listStates[name]; alias {
				filter.States = append(filter.States, states...)
			} else {
				filter.States = append(filter.States, model.State(name))
			}
		}
	}
	if values, exists := query["order"]; exists {
		if len(values) != 1 || values[0] != store.OrderNewest && values[0] != store.OrderOldest {
			return filter, store.ErrInvalid
		}
		filter.Order = values[0]
	}
	return filter, nil
}

func (h *handler) list(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal) {
	limit, err := intQuery(r, "limit", 50, 1000)
	if err != nil {
		writeError(w, err)
		return
	}
	filter, err := listFilter(r)
	if err != nil {
		writeError(w, err)
		return
	}
	repos := p.Repositories
	if repo := r.URL.Query().Get("repo"); repo != "" {
		if !p.AllowsRepository(repo) {
			writeError(w, store.ErrNotFound)
			return
		}
		repos = []string{strings.ToLower(repo)}
	}
	jobs, next, err := h.Store.List(r.Context(), repos, filter, r.URL.Query().Get("cursor"), limit)
	if err != nil {
		writeError(w, err)
		return
	}
	var queue *queueWait
	items := make([]map[string]any, 0, len(jobs))
	for _, job := range jobs {
		view := jobView(job)
		if job.State == model.Queued {
			if queue == nil {
				queue = h.queueWait(r.Context())
			}
			queue.render(view, job)
		}
		items = append(items, view)
	}
	writeJSON(w, 200, map[string]any{"items": items, "next_cursor": next})
}

func jobView(job model.Job) map[string]any {
	base := "/v1/jobs/" + job.ID
	view := map[string]any{"id": job.ID, "state": job.State, "stage": job.State, "repo": job.Request.Repo, "sha": job.Request.SHA, "kind": job.Request.Kind, "profile": job.Request.Profile, "requested": job.Request, "created_at": job.CreatedAt, "updated_at": job.UpdatedAt, "started_at": job.StartedAt, "finished_at": job.FinishedAt, "deadline": job.Deadline, "timeout_seconds": job.Request.TimeoutSeconds, "cleanup_ok": job.CleanupOK, "cancel_requested": job.CancelRequested, "blocked_by": []string{}, "links": map[string]string{"status": base, "logs": base + "/logs", "results": base + "/results", "artifacts": base + "/artifacts", "receipt": base + "/receipt"}}
	if job.State == model.Failed || job.State == model.TimedOut || job.State == model.Interrupted || job.State == model.Expired {
		view["failure_category"] = job.State
		if job.Reason != "" {
			view["failure_reason"] = job.Reason
		}
	}
	// The concurrency lane a claim assigned; none before a claim or lanes.
	if job.Lane > 0 {
		view["lane"] = job.Lane
	}
	// Why cancellation was requested; the receipt never carries it.
	if job.CancelReason != nil {
		view["cancel_reason"] = job.CancelReason
	}
	// Infrastructure retry hint recorded with a terminal failure; the receipt never carries it.
	if job.InfraRetry != "" {
		view["infra_retry"] = job.InfraRetry
	}
	// Peak workspace bytes observed during execution; the receipt never carries it.
	if job.PeakWorkspaceBytes > 0 {
		view["peak_workspace_bytes"] = job.PeakWorkspaceBytes
	}
	if len(job.Result) > 0 {
		var completion controller.Completion
		if json.Unmarshal(job.Result, &completion) == nil {
			result := completion.Result
			view["exit_code"] = result.ExitCode
			view["signal"] = result.Signal
			view["resolved"] = map[string]any{"xcode": result.Observation.Xcode, "sdk_version": result.Observation.SDKVersion, "sdk_build": result.Observation.SDKBuild, "runtime_version": result.Observation.RuntimeVersion, "runtime_build": result.Observation.RuntimeBuild, "architecture": result.Observation.Architecture}
		}
	}
	return view
}

func (h *handler) job(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/jobs/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, store.ErrNotFound)
		return
	}
	job, err := h.Store.Get(r.Context(), parts[0])
	if err != nil {
		writeError(w, err)
		return
	}
	if !p.AllowsRepository(job.Request.Repo) {
		writeError(w, store.ErrNotFound)
		return
	}
	suffix := strings.Join(parts[1:], "/")
	if suffix == "cancel" && r.Method == http.MethodPost {
		var body struct {
			Reason string `json:"reason"`
		}
		if err := decode(w, r, &body); err != nil {
			writeError(w, err)
			return
		}
		previous := job.State
		id := job.ID
		via := clientCancelProvenance(r)
		job, err = h.Store.Cancel(r.Context(), id, body.Reason, model.CancelReason{Source: model.CancelClient, Principal: p.ID, Detail: via.detail(body.Reason)}, h.Now())
		// Every client cancel, recorded or refused, logs who sent it.
		result := "state=" + string(job.State)
		if err != nil {
			result = "error=" + err.Error()
		}
		log.Printf("controller client cancel: job=%s principal=%q remote=%s ua=%q xff=%q forwarded=%q keyring=%q reason=%q request_id=%s result=%q", id, p.ID, via.remote, via.userAgent, via.forwardedFor, via.forwarded, via.keyring, store.BoundUTF8(body.Reason, store.MaxCancelDetailBytes), w.Header().Get("X-Request-ID"), result)
		if err != nil {
			writeError(w, err)
			return
		}
		status := 202
		if previous.Terminal() || previous == model.Cancelling || job.State.Terminal() {
			status = 200
		}
		h.renderJob(w, r, status, job)
		return
	}
	if suffix == "sign" && r.Method == http.MethodPost {
		h.sign(w, r, p, job)
		return
	}
	if r.Method != http.MethodGet {
		writeError(w, store.ErrNotFound)
		return
	}
	switch {
	case suffix == "signing":
		h.signing(w, r, job)
	case suffix == "":
		h.renderJob(w, r, 200, job)
	case suffix == "logs":
		h.logs(w, r, job)
	case suffix == "logs/stream":
		h.stream(w, r, job)
	case suffix == "results" || suffix == "results/junit":
		h.results(w, r, job, suffix == "results/junit")
	case suffix == "artifacts":
		h.artifacts(w, r, job)
	case strings.HasPrefix(suffix, "artifacts/") && len(parts) == 3:
		h.artifact(w, r, job, parts[2])
	case suffix == "receipt":
		if !job.State.Terminal() {
			writeError(w, controller.ErrNotReady)
			return
		}
		receipt, err := h.Receipt(r.Context(), job.ID)
		if err != nil {
			writeError(w, err)
			return
		}
		if len(receipt) == 0 || string(receipt) == "null" {
			writeError(w, controller.ErrNotReady)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(receipt)
	case suffix == "receipt/manifest":
		h.receiptManifest(w, r, job)
	default:
		writeError(w, store.ErrNotFound)
	}
}

// features names optional API behaviours a client must see advertised before
// relying on them. admin_pause_if_generation: PUT and DELETE /v1/admin/pause
// honor if_generation. A controller without it rejects the PUT field (strict
// decoder) but ignores the DELETE query, so the resume would be unconditional.
// job_only: POST /v1/jobs takes a test job's "only" list.
var features = []string{"admin_pause_if_generation", "admin_job_qos", "admin_job_pause", "job_only"}

func (h *handler) capabilities(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal) {
	status, err := h.Status(r.Context())
	if err != nil {
		writeError(w, errUnavailable)
		return
	}
	items := []map[string]any{}
	for _, profile := range h.Profiles.List() {
		if !p.AllowsRepository(profile.Repo) {
			continue
		}
		items = append(items, map[string]any{"id": profile.ID, "version": profile.Version, "repo": profile.Repo, "kind": profile.Kind, "xcode": profile.Xcode, "simulator": profile.Simulator, "default_timeout_seconds": profile.DefaultTimeoutSeconds, "max_timeout_seconds": profile.MaxTimeoutSeconds})
	}
	// Templates admit any repository of their owners; list those the
	// principal may submit for, with the owners it may use them for.
	var templates []map[string]any
	for _, template := range h.Profiles.Templates() {
		var owners []string
		for _, owner := range template.Owners {
			if p.AllowsOwner(owner) {
				owners = append(owners, owner)
			}
		}
		if len(owners) > 0 {
			item := map[string]any{"id": template.ID, "version": template.Version, "owners": owners, "kind": template.Kind, "xcode": template.Xcode, "repo_config": ".macserve.json", "default_timeout_seconds": template.DefaultTimeoutSeconds, "max_timeout_seconds": template.MaxTimeoutSeconds}
			// A test template's pinned simulators: a job may name one, or
			// omit it for the first.
			if len(template.Simulators) > 0 {
				item["simulators"] = template.Simulators
			}
			// A Flutter template's job must name this Flutter version.
			if template.Flutter != nil {
				item["flutter"] = model.FlutterRequest{Version: template.Flutter.Version}
			}
			templates = append(templates, item)
		}
	}
	// Do not expose active job IDs, trusted command recipes or filesystem
	// paths; the queue is reported only as service-wide counts.
	active, queued, err := h.Store.QueueCounts(r.Context())
	if err != nil {
		writeError(w, errUnavailable)
		return
	}
	blocked := append([]string{}, status.Gate.Blockers...)
	if status.Service.Paused {
		blocked = append(blocked, "manual_pause")
	}
	if status.Service.Quarantined {
		blocked = append(blocked, "quarantined")
	}
	body := map[string]any{"api_version": "v1", "service_version": h.ServiceVersion, "features": features, "repositories": p.Repositories, "profiles": items, "worker_ready": status.WorkerReady, "gui_ready": status.WorkerReady && status.Gate.Ready, "quiescent": status.Quiescent, "blocked_by": blocked, "paused": status.Service.Paused, "max_concurrent_jobs": status.MaxConcurrentJobs, "lanes_busy": active, "queued": queued}
	if templates != nil {
		body["templates"] = templates
	}
	// Agents pin this key to verify signer receipts.
	if h.SignerKey != nil {
		body["signer"] = h.SignerKey
	}
	writeJSON(w, 200, body)
}

func (h *handler) renderJob(w http.ResponseWriter, r *http.Request, status int, job model.Job) {
	view := jobView(job)
	if job.State == model.Queued {
		h.queueWait(r.Context()).render(view, job)
	}
	// A signing sub-status beside, never instead of, the job state.
	if job.Request.Kind == model.IOSArchive {
		record, err := h.Store.GetSigning(r.Context(), job.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeError(w, err)
			return
		}
		if err == nil {
			view["signing"] = signingView(job.ID, record)
		}
		view["links"].(map[string]string)["signing"] = "/v1/jobs/" + job.ID + "/signing"
	}
	writeJSON(w, status, view)
}
