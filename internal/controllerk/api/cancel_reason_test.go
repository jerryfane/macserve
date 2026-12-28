package api

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

// A client cancel records the cancelling principal; the cause, like a
// controller-recorded one, appears in the job view and the job list, and a job
// never cancelled has none.
func TestCancelReasonInJobViewAndList(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	queued := f.submit(t, "cancel-me")
	w := perform(f.handler, "POST", "/v1/jobs/"+queued.ID+"/cancel", testToken, "", `{"reason":"superseded by a new push"}`)
	if w.Code != 200 {
		t.Fatalf("cancel %d: %s", w.Code, w.Body.String())
	}
	// httptest's peer is 192.0.2.1:1234 and its requests carry no User-Agent.
	client := map[string]any{"source": "client", "principal": "coordinator", "at": testTime.Format(time.RFC3339), "detail": `superseded by a new push [via remote=192.0.2.1:1234 ua=""]`}
	if got := decodeView(t, w.Body.Bytes())["cancel_reason"]; !reflect.DeepEqual(got, client) {
		t.Fatalf("cancel response cause: %v", got)
	}

	f.submit(t, "active")
	active, err := f.db.Claim(ctx, "api-test", testTime, 1, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.Cancel(ctx, active.ID, "host readiness requires cancellation", model.CancelReason{Source: model.CancelHostReadiness, Blockers: []string{"isolation_unavailable", "host_memory_pressure"}}, testTime.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	readiness := map[string]any{"source": "host_readiness", "blockers": []any{"isolation_unavailable", "host_memory_pressure"}, "at": testTime.Add(time.Second).Format(time.RFC3339)}
	untouched := f.submit(t, "untouched")

	want := map[string]any{queued.ID: client, active.ID: readiness, untouched.ID: nil}
	for id, cause := range want {
		w = perform(f.handler, "GET", "/v1/jobs/"+id, testToken, "", "")
		if got, ok := decodeView(t, w.Body.Bytes())["cancel_reason"]; w.Code != 200 || ok != (cause != nil) || cause != nil && !reflect.DeepEqual(got, cause) {
			t.Fatalf("GET %s %d cause: %v", id, w.Code, got)
		}
	}
	w = perform(f.handler, "GET", "/v1/jobs", testToken, "", "")
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Items) != len(want) {
		t.Fatalf("list %d: %s %v", w.Code, w.Body.String(), err)
	}
	for _, item := range list.Items {
		cause := want[item["id"].(string)]
		if got, ok := item["cancel_reason"]; ok != (cause != nil) || cause != nil && !reflect.DeepEqual(got, cause) {
			t.Fatalf("listed %s cause: %v", item["id"], got)
		}
	}
}

func decodeView(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var view map[string]any
	if err := json.Unmarshal(body, &view); err != nil {
		t.Fatalf("job view %s: %v", body, err)
	}
	return view
}

func TestInfraRetryInJobViewAndList(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.submit(t, "with-hint")
	claimed, err := f.db.Claim(ctx, "api-test", testTime, 1, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testTime); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, "exit 65", model.InfraRetryRunnerLaunchRefused, 0, testTime); err != nil {
		t.Fatal(err)
	}
	plain := f.submit(t, "plain")

	w := perform(f.handler, "GET", "/v1/jobs/"+claimed.ID, testToken, "", "")
	if w.Code != 200 {
		t.Fatalf("GET %s: %d %s", claimed.ID, w.Code, w.Body.String())
	}
	view := decodeView(t, w.Body.Bytes())
	if view["state"] != string(model.Failed) || view["infra_retry"] != string(model.InfraRetryRunnerLaunchRefused) {
		t.Fatalf("job view = %v, want state=failed infra_retry=runner_launch_refused", view)
	}
	w = perform(f.handler, "GET", "/v1/jobs/"+plain.ID, testToken, "", "")
	if _, ok := decodeView(t, w.Body.Bytes())["infra_retry"]; w.Code != 200 || ok {
		t.Fatalf("plain job unexpectedly carried infra_retry")
	}
}

// A failed job's recorded reason, such as a receipt refusal, appears in the
// job view and the job list; a job that did not fail has none.
func TestFailureReasonInJobViewAndList(t *testing.T) {
	const reason = "receipt refused: commit was removed from default branch main"
	f := setup(t)
	ctx := context.Background()
	f.submit(t, "refused")
	claimed, err := f.db.Claim(ctx, "api-test", testTime, 1, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testTime); err != nil {
		t.Fatal(err)
	}
	if err := f.db.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Failed, nil, true, reason, "", 0, testTime); err != nil {
		t.Fatal(err)
	}
	plain := f.submit(t, "plain")

	want := map[string]any{claimed.ID: reason, plain.ID: nil}
	for id, reason := range want {
		w := perform(f.handler, "GET", "/v1/jobs/"+id, testToken, "", "")
		if got := decodeView(t, w.Body.Bytes())["failure_reason"]; w.Code != 200 || got != reason {
			t.Fatalf("GET %s %d failure_reason: %v, want %v", id, w.Code, got, reason)
		}
	}
	w := perform(f.handler, "GET", "/v1/jobs", testToken, "", "")
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 || len(list.Items) != len(want) {
		t.Fatalf("list %d: %s %v", w.Code, w.Body.String(), err)
	}
	for _, item := range list.Items {
		if got := item["failure_reason"]; got != want[item["id"].(string)] {
			t.Fatalf("listed %s failure_reason: %v", item["id"], got)
		}
	}
}

func TestPeakWorkspaceBytesInJobViewAndList(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	f.submit(t, "with-peak")
	claimed, err := f.db.Claim(ctx, "api-test", testTime, 1, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testTime); err != nil {
		t.Fatal(err)
	}
	const wantPeak int64 = 512 << 20
	if err := f.db.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", wantPeak, testTime); err != nil {
		t.Fatal(err)
	}
	plain := f.submit(t, "plain")

	w := perform(f.handler, "GET", "/v1/jobs/"+claimed.ID, testToken, "", "")
	if w.Code != 200 {
		t.Fatalf("GET %s: %d %s", claimed.ID, w.Code, w.Body.String())
	}
	view := decodeView(t, w.Body.Bytes())
	if got, ok := view["peak_workspace_bytes"].(float64); !ok || int64(got) != wantPeak {
		t.Fatalf("job view peak_workspace_bytes = %v, want %d", view["peak_workspace_bytes"], wantPeak)
	}
	w = perform(f.handler, "GET", "/v1/jobs/"+plain.ID, testToken, "", "")
	if _, ok := decodeView(t, w.Body.Bytes())["peak_workspace_bytes"]; w.Code != 200 || ok {
		t.Fatalf("plain job unexpectedly carried peak_workspace_bytes")
	}
	w = perform(f.handler, "GET", "/v1/jobs", testToken, "", "")
	if w.Code != 200 {
		t.Fatalf("GET /v1/jobs: %d %s", w.Code, w.Body.String())
	}
	var list struct {
		Items []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, item := range list.Items {
		if item["id"] == claimed.ID {
			found = true
			if got, ok := item["peak_workspace_bytes"].(float64); !ok || int64(got) != wantPeak {
				t.Fatalf("list item peak_workspace_bytes = %v, want %d", item["peak_workspace_bytes"], wantPeak)
			}
		} else if item["id"] == plain.ID {
			if _, ok := item["peak_workspace_bytes"]; ok {
				t.Fatalf("plain list item unexpectedly carried peak_workspace_bytes")
			}
		}
	}
	if !found {
		t.Fatalf("job %s missing from /v1/jobs", claimed.ID)
	}
}
