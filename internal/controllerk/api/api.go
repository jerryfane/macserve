// Package api exposes the authenticated controller HTTP surface, without owning a listener.
package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/controllerk/controller"
	"github.com/jerryfane/macserve/internal/controllerk/githubpull"
	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

type Options struct {
	Store           *store.Store
	Profiles        *profiles.Registry
	Status          func(context.Context) (controller.Status, error)
	Artifact        func(context.Context, string, string) (*os.File, evidence.Artifact, error)
	Receipt         func(context.Context, string) (json.RawMessage, error)
	ReceiptManifest func(context.Context, string, string) (json.RawMessage, error)
	// GitHub is the controller's GitHub App; nil refuses ios_archive
	// admission and leaves a template job's .macserve.json to the worker.
	GitHub GitHub
	// Sign starts or returns a succeeded ios_archive job's signing
	// (controller.Sign); nil refuses signing. SignerKey is the signer
	// receipt key it publishes in capabilities.
	Sign      func(context.Context, string) (store.SigningRecord, error)
	SignerKey *SignerKey
	// GitHubRerun is the GitHub poller's requested rerun of one pull-mode
	// run (githubpull.Poller.Rerun) for POST /v1/admin/github/rerun; nil
	// refuses it.
	GitHubRerun func(ctx context.Context, repositoryID int64, repository, sha, profile, shard string, now time.Time) (store.GitHubRun, bool, error)
	// GitHubCheckName is a pull-mode run's check name
	// (githubpull.Poller.CheckName), which a tiered matrix entry takes from
	// its policy; required with GitHubRerun.
	GitHubCheckName func(store.GitHubRun) string
	// GitHubPoll is the GitHub poller's own state (githubpull.Poller.Status)
	// for GET /v1/admin/state; nil without GitHub pull mode.
	GitHubPoll func() githubpull.PollStatus
	// JobQoS, JobPause and JobResume are the controller's per-job admin
	// control hooks for POST /v1/admin/jobs/{id}/qos, /pause and /resume;
	// nil refuses the corresponding route with 422.
	JobQoS    func(ctx context.Context, id, mode string) (controller.JobQoSStatus, error)
	JobPause  func(ctx context.Context, id string) (controller.JobPauseStatus, error)
	JobResume func(ctx context.Context, id string) (controller.JobPauseStatus, error)
	Now       func() time.Time
	// ServiceVersion is the controller's build version, reported as
	// capabilities' service_version: the release tag for a release build.
	ServiceVersion string
}

// SignerKey is the signer receipt verification key: its key ID and base64
// Ed25519 public key.
type SignerKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
}
type handler struct{ Options }

// GitHub reads what admission needs of a repository through the controller's
// GitHub App: its default-branch head, and a root file at a commit.
type GitHub interface {
	DefaultBranchHead(ctx context.Context, repo string) (githubapi.BranchHead, error)
	RegularFile(ctx context.Context, repo, sha, name string, max int) (data []byte, found bool, err error)
}

var ErrForbidden = errors.New("scope or repository denied")

// ErrNoGitHubApp refuses an ios_archive admission on a controller without a
// GitHub App to resolve the default-branch head.
var ErrNoGitHubApp = errors.New("ios_archive admission requires the controller's GitHub App")

// errHeadUnavailable is a failed default-branch resolution; the GitHub error
// itself is not returned to the client.
var errHeadUnavailable = errors.New("default-branch head could not be resolved")

// HeadMismatchError refuses an ios_archive request whose commit is not its
// repository's current default-branch head.
type HeadMismatchError struct {
	SHA, Branch, Head string
}

func (e *HeadMismatchError) Error() string {
	return "ios_archive sha " + e.SHA + " is not the " + e.Branch + " default-branch head " + e.Head
}

// RepoConfigError refuses a template request that the .macserve.json of its
// commit cannot serve: the file is missing or invalid, or lacks the shard.
type RepoConfigError struct {
	SHA, Problem string
}

func (e *RepoConfigError) Error() string {
	return profiles.RepoConfigFile + " at commit " + e.SHA + ": " + e.Problem
}

const (
	// repoConfigTimeout bounds the .macserve.json read of one submission.
	repoConfigTimeout = 10 * time.Second
	// maxRepoConfigProblem bounds the part of a refusal the file determines.
	maxRepoConfigProblem = 1024
)

// checkRepoConfig refuses a template job whose commit's .macserve.json derives
// no recipe for it, as the worker would after the job has waited its turn. The
// worker still decides: when the file cannot be read now, the job is admitted.
func checkRepoConfig(ctx context.Context, github GitHub, admission model.Admission) error {
	if github == nil || admission.Profile.Template == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, repoConfigTimeout)
	defer cancel()
	data, found, err := github.RegularFile(ctx, admission.Request.Repo, admission.Request.SHA, profiles.RepoConfigFile, profiles.MaxRepoConfigBytes)
	if err != nil && !errors.Is(err, githubapi.ErrUnusableFile) {
		return nil
	}
	if err == nil && !found {
		return &RepoConfigError{SHA: admission.Request.SHA, Problem: "no such file or commit"}
	}
	if err == nil {
		var config model.RepoConfig
		if config, err = profiles.ParseRepoConfig(data); err == nil {
			_, err = profiles.Derive(admission.Profile, config)
		}
	}
	if err != nil {
		problem := strings.TrimPrefix(err.Error(), profiles.ErrRepoConfig.Error()+": ")
		return &RepoConfigError{SHA: admission.Request.SHA, Problem: store.BoundUTF8(strings.ToValidUTF8(problem, "\uFFFD"), maxRepoConfigProblem)}
	}
	return nil
}

func New(o Options) (http.Handler, error) {
	if o.Store == nil || o.Profiles == nil || o.Status == nil || o.Artifact == nil || o.Receipt == nil {
		return nil, errors.New("API dependencies are required")
	}
	if (o.GitHubRerun == nil) != (o.GitHubCheckName == nil) {
		return nil, errors.New("API GitHubRerun and GitHubCheckName are set together")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &handler{o}, nil
}

// Submit is shared by HTTP and authenticated coordinator integrations. Replays
// normalize defaults using the admitted snapshot, never today's profile registry.
// An ios_archive job also needs the release:archive scope, and is admitted
// only at its repository's default-branch head as github resolves it now; a
// replay keeps its first admission's provenance. A template job is refused
// when its commit's .macserve.json cannot serve it (checkRepoConfig).
func Submit(ctx context.Context, db *store.Store, registry *profiles.Registry, github GitHub, principal controllerconfig.Principal, key string, request model.Request, now time.Time) (model.Job, bool, error) {
	if !principal.HasScope("jobs:submit") || !principal.AllowsRepository(request.Repo) || request.Kind == model.IOSArchive && !principal.HasScope("release:archive") {
		return model.Job{}, false, ErrForbidden
	}
	original, err := db.Replay(ctx, principal.ID, key, request)
	if err == nil {
		return original, true, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return model.Job{}, false, err
	}
	admission, err := registry.Resolve(request)
	if err != nil {
		return model.Job{}, false, err
	}
	if admission.Request.Kind == model.IOSArchive {
		if github == nil {
			return model.Job{}, false, ErrNoGitHubApp
		}
		head, err := github.DefaultBranchHead(ctx, admission.Request.Repo)
		if err != nil {
			return model.Job{}, false, fmt.Errorf("%w: %w", errHeadUnavailable, err)
		}
		if head.SHA != admission.Request.SHA {
			return model.Job{}, false, &HeadMismatchError{SHA: admission.Request.SHA, Branch: head.Branch, Head: head.SHA}
		}
		admission.ReleaseProvenance = &model.ReleaseProvenance{RepositoryID: head.RepositoryID, DefaultBranch: head.Branch, HeadSHA: head.SHA, ResolvedAt: now.UTC(), Source: model.ProvenanceGitHubApp}
	}
	if err := checkRepoConfig(ctx, github, admission); err != nil {
		return model.Job{}, false, err
	}
	return db.Enqueue(ctx, principal.ID, key, admission, now)
}

func bearer(r *http.Request) string {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return ""
	}
	scheme, token, ok := strings.Cut(values[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return token
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		writeError(w, errUnavailable)
		return
	}
	w.Header().Set("X-Request-ID", hex.EncodeToString(id[:]))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	p, err := h.Store.Authenticate(r.Context(), bearer(r))
	if err != nil {
		writeError(w, err)
		return
	}
	path := r.URL.Path
	scope := "jobs:read"
	if strings.HasPrefix(path, "/v1/admin/") {
		scope = "service:admin"
	} else if path == "/v1/jobs" && r.Method == http.MethodPost {
		scope = "jobs:submit"
	} else if strings.HasSuffix(path, "/cancel") {
		scope = "jobs:cancel"
	} else if strings.HasSuffix(path, "/sign") && r.Method == http.MethodPost {
		scope = "release:sign"
	}
	if !p.HasScope(scope) {
		writeError(w, ErrForbidden)
		return
	}
	switch {
	case path == "/v1/capabilities" && r.Method == http.MethodGet:
		h.capabilities(w, r, p)
	case path == "/v1/jobs" && r.Method == http.MethodPost:
		h.submit(w, r, p)
	case path == "/v1/jobs" && r.Method == http.MethodGet:
		h.list(w, r, p)
	case strings.HasPrefix(path, "/v1/jobs/"):
		h.job(w, r, p)
	case path == "/v1/admin/state" && r.Method == http.MethodGet:
		state, err := h.Status(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		view := struct {
			controller.Status
			GitHubPoll *githubpull.PollStatus `json:"github_poll,omitempty"`
		}{Status: state}
		if h.GitHubPoll != nil {
			poll := h.GitHubPoll()
			view.GitHubPoll = &poll
		}
		writeJSON(w, 200, view)
	case path == "/v1/admin/pause" && r.Method == http.MethodPut:
		var body struct {
			Reason       string          `json:"reason"`
			Mode         string          `json:"mode"`
			IfGeneration json.RawMessage `json:"if_generation"`
		}
		if err := decode(w, r, &body); err != nil {
			writeError(w, err)
			return
		}
		var ifGeneration *int64
		if body.IfGeneration != nil {
			n, err := parseGeneration(string(body.IfGeneration))
			if err != nil {
				writeError(w, err)
				return
			}
			ifGeneration = &n
		}
		state, err := h.Store.Pause(r.Context(), body.Reason, body.Mode, p.ID, ifGeneration, h.Now())
		if err != nil {
			writeError(w, err)
			return
		}
		status, err := h.Status(r.Context())
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, 200, map[string]any{"generation": state.Generation, "active_jobs": status.ActiveJobs, "service": state})
	case path == "/v1/admin/pause" && r.Method == http.MethodDelete:
		ifGeneration, err := generationQuery(r)
		if err != nil {
			writeError(w, err)
			return
		}
		state, err := h.Store.Resume(r.Context(), ifGeneration)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, 200, state)
	case path == "/v1/admin/github/rerun" && r.Method == http.MethodPost:
		h.githubRerun(w, r)
	case strings.HasPrefix(path, "/v1/admin/jobs/") && r.Method == http.MethodPost:
		h.adminJob(w, r, p)
	default:
		writeError(w, store.ErrNotFound)
	}
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func writeError(w http.ResponseWriter, err error) {
	status, code, message, retry := 500, "internal_error", "request could not be completed", false
	var precondition *store.PausePreconditionError
	switch {
	case errors.Is(err, store.ErrUnauthenticated):
		status, code, message = 401, "unauthenticated", "valid bearer credential required"
		w.Header().Set("WWW-Authenticate", `Bearer realm="macserve"`)
	case errors.Is(err, ErrForbidden):
		status, code, message = 403, "forbidden", "permission denied"
	case errors.Is(err, ErrNoGitHubPull):
		status, code, message = 422, "unsupported_request", ErrNoGitHubPull.Error()
	case errors.Is(err, ErrNoAdminJobControl):
		status, code, message = 422, "unsupported_request", ErrNoAdminJobControl.Error()
	case errors.Is(err, controller.ErrJobPauseUnsupported):
		status, code, message = 422, "unsupported_request", controller.ErrJobPauseUnsupported.Error()
	case errors.Is(err, controller.ErrJobNotRunning):
		status, code, message = 409, "job_not_running", controller.ErrJobNotRunning.Error()
	case errors.Is(err, controller.ErrJobPauseDeadline):
		status, code, message = 409, "pause_deadline_too_close", controller.ErrJobPauseDeadline.Error()
	case errors.Is(err, githubpull.ErrIneligible):
		status, code, message = 409, "not_eligible", "the head is no longer an eligible open pull request head of that run"
	case errors.Is(err, githubpull.ErrNoProducts):
		status, code, message = 409, "no_test_products", githubpull.ErrNoProducts.Error()
	case errors.Is(err, store.ErrRerunLimit):
		status, code, message = 429, "rerun_limit", "at most two requested reruns per run in any hour"
	case errors.Is(err, ErrNoGitHubApp):
		status, code, message = 422, "unsupported_request", ErrNoGitHubApp.Error()
	case errors.Is(err, controller.ErrSigningUnavailable):
		status, code, message = 422, "unsupported_request", controller.ErrSigningUnavailable.Error()
	case errors.As(err, &precondition):
		status, code, message = 409, "pause_precondition_failed", "if_generation does not match the current service generation; nothing changed. Re-read the state and decide again"
	case errors.As(err, new(*HeadMismatchError)):
		status, code, message = 409, "not_default_branch_head", err.Error()
	case errors.As(err, new(*RepoConfigError)):
		status, code, message = 422, "repo_config_mismatch", err.Error()
	case errors.Is(err, errHeadUnavailable):
		status, code, message, retry = 503, "unavailable", "GitHub default-branch head could not be resolved", true
	case errors.Is(err, store.ErrNotFound), errors.Is(err, os.ErrNotExist):
		status, code, message = 404, "not_found", "resource not found"
	case errors.Is(err, store.ErrInvalid), errors.Is(err, profiles.ErrInvalid):
		status, code, message = 400, "invalid_request", "malformed or invalid request"
	case errors.Is(err, profiles.ErrUnsupported):
		status, code, message = 422, "unsupported_request", "unsupported profile, toolchain or kind"
	case errors.Is(err, store.ErrProductsUnavailable):
		status, code, message = 409, "products_unavailable", store.ErrProductsUnavailable.Error()
	case errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrTransition):
		status, code, message = 409, "conflict", "request conflicts with existing state"
	case errors.Is(err, controller.ErrNotReady):
		status, code, message = 409, "result_not_ready", "result is not ready"
	case errors.Is(err, controller.ErrExpired), errors.Is(err, store.ErrLogExpired):
		status, code, message = 410, "expired", "evidence bytes expired"
	case errors.Is(err, store.ErrFull):
		status, code, message, retry = 429, "queue_full", "queue capacity reached", true
	case errors.Is(err, errUnavailable):
		status, code, message, retry = 503, "unavailable", "service temporarily unavailable", true
	}
	if retry {
		w.Header().Set("Retry-After", "5")
	}
	body := map[string]any{"error": map[string]any{"code": code, "message": message, "retryable": retry}, "request_id": w.Header().Get("X-Request-ID")}
	// The state the precondition was checked against, so the caller can decide
	// again without a second read racing further writes.
	if precondition != nil {
		body["service"] = precondition.Current
	}
	writeJSON(w, status, body)
}

var errUnavailable = errors.New("unavailable")

// parseGeneration parses an if_generation value, the JSON number of PUT
// /v1/admin/pause or the query value of DELETE: canonical decimal digits only,
// 0 to MaxInt64 (no sign, leading zero, fraction, exponent, quotes or null).
func parseGeneration(text string) (int64, error) {
	if text == "" || len(text) > 1 && text[0] == '0' {
		return 0, store.ErrInvalid
	}
	for _, c := range []byte(text) {
		if c < '0' || c > '9' {
			return 0, store.ErrInvalid
		}
	}
	n, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return 0, store.ErrInvalid
	}
	return n, nil
}

// generationQuery is DELETE /v1/admin/pause's optional if_generation. A query
// that does not parse is refused rather than read leniently, which would drop
// the precondition and make the resume unconditional.
func generationQuery(r *http.Request) (*int64, error) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, store.ErrInvalid
	}
	values, exists := query["if_generation"]
	if !exists {
		return nil, nil
	}
	if len(values) != 1 {
		return nil, store.ErrInvalid
	}
	n, err := parseGeneration(values[0])
	if err != nil {
		return nil, err
	}
	return &n, nil
}

// decode rejects unknown fields, case aliases, duplicate keys, null roots,
// trailing values and excessive nesting, and bounds total request bytes.
func decode(w http.ResponseWriter, r *http.Request, target any) error {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return store.ErrInvalid
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return store.ErrInvalid
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' || !utf8.Valid(data) {
		return store.ErrInvalid
	}
	tokens := json.NewDecoder(bytes.NewReader(data))
	if err := jsonValue(tokens, 0, false); err != nil {
		return store.ErrInvalid
	}
	if _, err := tokens.Token(); err != io.EOF {
		return store.ErrInvalid
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return store.ErrInvalid
	}
	return nil
}

// jsonValue checks one JSON value: unique object keys, bounded depth and, for
// struct fields, lowercase ASCII snake_case names. mapKeys marks an object that
// decodes into a map (release.dart_defines), whose keys are data: uppercase
// ASCII letters, digits and '_' (profiles.ValidateRelease applies the exact rule).
func jsonValue(d *json.Decoder, depth int, mapKeys bool) error {
	if depth > 32 {
		return store.ErrInvalid
	}
	token, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return store.ErrInvalid
			}
			// Public request fields use lowercase ASCII snake_case. Reject
			// aliases before encoding/json's case-insensitive field matching,
			// including Unicode folds such as long-s in "verſion". Map keys
			// match exactly, so only their ASCII alphabet is checked here.
			for _, c := range name {
				lower := c >= 'a' && c <= 'z' && !mapKeys
				upper := c >= 'A' && c <= 'Z' && mapKeys
				if !(lower || upper || c >= '0' && c <= '9' || c == '_') {
					return store.ErrInvalid
				}
			}
			seen[name] = true
			if err := jsonValue(d, depth+1, !mapKeys && name == "dart_defines"); err != nil {
				return err
			}
		}
	case '[':
		for d.More() {
			if err := jsonValue(d, depth+1, false); err != nil {
				return err
			}
		}
	default:
		return store.ErrInvalid
	}
	_, err = d.Token()
	return err
}
