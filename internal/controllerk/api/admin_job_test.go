package api

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/controllerk/controller"
	"github.com/jerryfane/macserve/internal/controllerk/store"
)

func captureAPILog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	t.Cleanup(func() { log.SetOutput(prev); log.SetFlags(flags) })
	return &buf
}

func TestAdminJobControlAuthAndCapabilities(t *testing.T) {
	f := setup(t)
	nonAdminToken := strings.Repeat("1", 64)
	nonAdmin := principal(nonAdminToken, "reader", f.request.Repo, "jobs:submit", "jobs:read", "jobs:cancel")
	if err := f.db.ReplacePrincipals(context.Background(), []controllerconfig.Principal{f.owner, nonAdmin}); err != nil {
		t.Fatal(err)
	}
	f.options.JobQoS = func(_ context.Context, id, mode string) (controller.JobQoSStatus, error) {
		return controller.JobQoSStatus{JobID: id, Mode: mode}, nil
	}
	f.options.JobPause = func(_ context.Context, id string) (controller.JobPauseStatus, error) {
		return controller.JobPauseStatus{JobID: id, Paused: true}, nil
	}
	f.options.JobResume = func(_ context.Context, id string) (controller.JobPauseStatus, error) {
		return controller.JobPauseStatus{JobID: id, Paused: false}, nil
	}
	h, err := New(f.options)
	if err != nil {
		t.Fatal(err)
	}

	// Capabilities advertise admin_job_qos and admin_job_pause.
	w := perform(h, "GET", "/v1/capabilities", testToken, "", "")
	if w.Code != 200 {
		t.Fatalf("capabilities: %d %s", w.Code, w.Body.String())
	}
	var caps struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &caps); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(caps.Features, "admin_job_qos") || !slices.Contains(caps.Features, "admin_job_pause") {
		t.Fatalf("features %v missing admin_job_qos / admin_job_pause", caps.Features)
	}

	// Non-admin principal is refused with 403 on all three routes.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/v1/admin/jobs/job-1/qos", `{"mode":"background"}`},
		{"/v1/admin/jobs/job-1/pause", `{}`},
		{"/v1/admin/jobs/job-1/resume", `{}`},
	} {
		if w := perform(h, "POST", tc.path, nonAdminToken, "", tc.body); w.Code != 403 {
			t.Fatalf("non-admin %s: got %d, want 403 (%s)", tc.path, w.Code, w.Body.String())
		}
		if w := perform(h, "POST", tc.path, "", "", tc.body); w.Code != 401 {
			t.Fatalf("unauthenticated %s: got %d, want 401 (%s)", tc.path, w.Code, w.Body.String())
		}
	}
}

func TestSimulatorStartGapEndpoint(t *testing.T) {
	f := setup(t)
	const path = "/v1/admin/simulator-start-gap"
	if w := perform(f.handler, "PUT", path, testToken, "", `{"seconds":120}`); w.Code != 422 {
		t.Fatalf("without the hook: %d %s", w.Code, w.Body.String())
	}
	got := 0
	f.options.SetSimulatorStartGap = func(seconds int) error {
		if seconds < 60 {
			return store.ErrInvalid
		}
		got = seconds
		return nil
	}
	h, err := New(f.options)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{}`, `{"seconds":59}`, `{"seconds":90.5}`, `{"seconds":"120"}`, `{"seconds":120,"for":"x"}`} {
		if w := perform(h, "PUT", path, testToken, "", body); w.Code != 400 || got != 0 {
			t.Fatalf("%s: %d %s, set %d", body, w.Code, w.Body.String(), got)
		}
	}
	reader := principal(strings.Repeat("r", 64), "reader", f.request.Repo, "jobs:read")
	if err := f.db.ReplacePrincipals(context.Background(), []controllerconfig.Principal{f.owner, reader}); err != nil {
		t.Fatal(err)
	}
	if w := perform(h, "PUT", path, strings.Repeat("r", 64), "", `{"seconds":120}`); w.Code != 403 || got != 0 {
		t.Fatalf("without service:admin: %d, set %d", w.Code, got)
	}
	if w := perform(h, "PUT", path, testToken, "", `{"seconds":120}`); w.Code != 200 || got != 120 || !strings.Contains(w.Body.String(), `"simulator_start_gap_seconds":120`) {
		t.Fatalf("set: %d %s, set %d", w.Code, w.Body.String(), got)
	}
}

func TestAdminJobControlStrictDecodeAndAuditLog(t *testing.T) {
	f := setup(t)
	var gotQoSMode string
	var pauseCalls, resumeCalls int
	f.options.JobQoS = func(_ context.Context, id, mode string) (controller.JobQoSStatus, error) {
		gotQoSMode = mode
		return controller.JobQoSStatus{JobID: id, Mode: mode}, nil
	}
	f.options.JobPause = func(_ context.Context, id string) (controller.JobPauseStatus, error) {
		pauseCalls++
		return controller.JobPauseStatus{JobID: id, Paused: true}, nil
	}
	f.options.JobResume = func(_ context.Context, id string) (controller.JobPauseStatus, error) {
		resumeCalls++
		return controller.JobPauseStatus{JobID: id, Paused: false}, nil
	}
	h, err := New(f.options)
	if err != nil {
		t.Fatal(err)
	}
	logs := captureAPILog(t)

	// Strict decode for qos: unknown field, uppercase key, invalid mode, empty body.
	for _, bad := range []string{`{"mode":"background","extra":1}`, `{"Mode":"background"}`, `{"mode":"idle"}`, `{}`} {
		if w := perform(h, "POST", "/v1/admin/jobs/j1/qos", testToken, "", bad); w.Code != 400 {
			t.Fatalf("qos bad body %s: got %d, want 400 (%s)", bad, w.Code, w.Body.String())
		}
	}
	// Valid qos request.
	if w := perform(h, "POST", "/v1/admin/jobs/j1/qos", testToken, "", `{"mode":"background"}`); w.Code != 200 || gotQoSMode != "background" {
		t.Fatalf("qos valid: %d %s (mode=%q)", w.Code, w.Body.String(), gotQoSMode)
	}

	// Pause and resume accept empty body (even without Content-Type) or "{}".
	req := httptest.NewRequest(http.MethodPost, "/v1/admin/jobs/j1/pause", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	req.Header.Set("User-Agent", "ops-tool/1.0")
	req.Header.Set("X-Forwarded-For", "10.0.0.5")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || pauseCalls != 1 {
		t.Fatalf("pause empty body: %d %s (calls=%d)", rec.Code, rec.Body.String(), pauseCalls)
	}
	if w := perform(h, "POST", "/v1/admin/jobs/j1/resume", testToken, "", `{}`); w.Code != 200 || resumeCalls != 1 {
		t.Fatalf("resume {}: %d %s (calls=%d)", w.Code, w.Body.String(), resumeCalls)
	}
	// Reject non-empty object on pause/resume.
	if w := perform(h, "POST", "/v1/admin/jobs/j1/pause", testToken, "", `{"reason":"x"}`); w.Code != 400 {
		t.Fatalf("pause unknown field: %d %s", w.Code, w.Body.String())
	}
	if w := perform(h, "POST", "/v1/admin/jobs/j1/resume", testToken, "", `{"reason":"x"}`); w.Code != 400 {
		t.Fatalf("resume unknown field: %d %s", w.Code, w.Body.String())
	}

	// Audit log recorded provenance, principal, request_id, result.
	out := logs.String()
	for _, want := range []string{
		`controller admin job qos: job=j1 principal="coordinator"`,
		`controller admin job pause: job=j1 principal="coordinator"`,
		`ua="ops-tool/1.0" xff="10.0.0.5"`,
		`controller admin job resume: job=j1 principal="coordinator"`,
		`result="paused=true"`,
		`result="paused=false"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("audit log missing %q:\n%s", want, out)
		}
	}
}

func TestAdminJobControlErrorMappingAndNilHooks(t *testing.T) {
	f := setup(t)
	// Without hooks wired, all three routes refuse with 422 unsupported_request.
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/v1/admin/jobs/j1/qos", `{"mode":"background"}`},
		{"/v1/admin/jobs/j1/pause", `{}`},
		{"/v1/admin/jobs/j1/resume", `{}`},
	} {
		if w := perform(f.handler, "POST", tc.path, testToken, "", tc.body); w.Code != 422 || !strings.Contains(w.Body.String(), `"unsupported_request"`) {
			t.Fatalf("nil hook %s: got %d %s", tc.path, w.Code, w.Body.String())
		}
	}

	// Map controller sentinel errors accurately: 422 unsupported, 409 not running, 409 deadline too close, 404 not found.
	cases := []struct {
		name     string
		err      error
		wantCode int
		wantErr  string
	}{
		{"unsupported", controller.ErrJobPauseUnsupported, 422, "unsupported_request"},
		{"not_running", controller.ErrJobNotRunning, 409, "job_not_running"},
		{"deadline_too_close", controller.ErrJobPauseDeadline, 409, "pause_deadline_too_close"},
		{"not_found", store.ErrNotFound, 404, "not_found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := f.options
			opts.JobPause = func(context.Context, string) (controller.JobPauseStatus, error) {
				return controller.JobPauseStatus{}, tc.err
			}
			opts.Now = func() time.Time { return testTime }
			h, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			w := perform(h, "POST", "/v1/admin/jobs/j1/pause", testToken, "", `{}`)
			if w.Code != tc.wantCode || !strings.Contains(w.Body.String(), `"`+tc.wantErr+`"`) {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body.String(), tc.wantCode, tc.wantErr)
			}
		})
	}
}
