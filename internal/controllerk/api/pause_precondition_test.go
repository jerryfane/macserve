package api

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
)

type pauseRefusal struct {
	Error struct {
		Code      string `json:"code"`
		Retryable bool   `json:"retryable"`
	} `json:"error"`
	Service *model.ServiceState `json:"service"`
}

func (f *fixture) serviceState(t *testing.T) model.ServiceState {
	t.Helper()
	state, err := f.db.ServiceState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func putPause(reason, ifGeneration string) string {
	body := `{"reason":"` + reason + `","mode":"drain"`
	if ifGeneration != "" {
		body += `,"if_generation":` + ifGeneration
	}
	return body + "}"
}

func TestAdminPauseIfGenerationConflict(t *testing.T) {
	f := setup(t)
	w := perform(f.handler, "PUT", "/v1/admin/pause", testToken, "", putPause("ours", "0"))
	var paused struct {
		Generation int64              `json:"generation"`
		Service    model.ServiceState `json:"service"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &paused); w.Code != 200 || err != nil || paused.Generation != 1 || paused.Service.PauseReason != "ours" {
		t.Fatalf("pause at generation 0: %d %s", w.Code, w.Body.String())
	}
	// Another holder replaces the pause; our stale acquire and release refuse.
	if w := perform(f.handler, "PUT", "/v1/admin/pause", testToken, "", putPause("theirs", "")); w.Code != 200 {
		t.Fatalf("unconditional pause: %d %s", w.Code, w.Body.String())
	}
	theirs := f.serviceState(t)
	for _, request := range []struct{ method, path, body string }{
		{"PUT", "/v1/admin/pause", putPause("ours again", "1")},
		{"DELETE", "/v1/admin/pause?if_generation=1", ""},
	} {
		w := perform(f.handler, request.method, request.path, testToken, "", request.body)
		var refusal pauseRefusal
		if err := json.Unmarshal(w.Body.Bytes(), &refusal); w.Code != 409 || err != nil || refusal.Error.Code != "pause_precondition_failed" || refusal.Error.Retryable || refusal.Service == nil || *refusal.Service != theirs {
			t.Fatalf("%s %s: %d %s; want 409 pause_precondition_failed with %+v", request.method, request.path, w.Code, w.Body.String(), theirs)
		}
		if got := f.serviceState(t); got != theirs {
			t.Fatalf("%s %s changed the state: %+v", request.method, request.path, got)
		}
	}
	w = perform(f.handler, "DELETE", "/v1/admin/pause?if_generation="+strconv.FormatInt(theirs.Generation, 10), testToken, "", "")
	var resumed model.ServiceState
	if err := json.Unmarshal(w.Body.Bytes(), &resumed); w.Code != 200 || err != nil || resumed.Paused || resumed.Generation != theirs.Generation+1 {
		t.Fatalf("resume at the current generation: %d %s", w.Code, w.Body.String())
	}
}

func TestAdminPauseIfGenerationMalformed(t *testing.T) {
	f := setup(t)
	if w := perform(f.handler, "PUT", "/v1/admin/pause", testToken, "", putPause("held", "")); w.Code != 200 {
		t.Fatalf("pause: %d %s", w.Code, w.Body.String())
	}
	held := f.serviceState(t)
	current := strconv.FormatInt(held.Generation, 10)
	for _, value := range []string{"-1", "-0", current + ".0", current + "e0", `"` + current + `"`, "null", "true", "[" + current + "]", "0" + current, "9223372036854775808"} {
		w := perform(f.handler, "PUT", "/v1/admin/pause", testToken, "", putPause("other", value))
		if w.Code != 400 || f.serviceState(t) != held {
			t.Fatalf("PUT if_generation %s: %d %s", value, w.Code, w.Body.String())
		}
	}
	for _, query := range []string{"if_generation=-1", "if_generation=", "if_generation", "if_generation=%2B" + current, "if_generation=+" + current, "if_generation=0" + current, "if_generation=" + current + "&if_generation=" + current, "if_generation=%zz", "a=1;if_generation=" + current, "if_generation=0x1", "if_generation=9223372036854775808"} {
		w := perform(f.handler, "DELETE", "/v1/admin/pause?"+query, testToken, "", "")
		if w.Code != 400 || f.serviceState(t) != held {
			t.Fatalf("DELETE ?%s: %d %s", query, w.Code, w.Body.String())
		}
	}
}

// Without if_generation the routes behave as before: a pause replaces any
// pause, a resume clears any pause, and unrelated query parameters are ignored.
func TestAdminPauseUnconditionalUnchanged(t *testing.T) {
	f := setup(t)
	for _, reason := range []string{"first", "second"} {
		if w := perform(f.handler, "PUT", "/v1/admin/pause", testToken, "", putPause(reason, "")); w.Code != 200 {
			t.Fatalf("pause %s: %d %s", reason, w.Code, w.Body.String())
		}
	}
	if state := f.serviceState(t); !state.Paused || state.PauseReason != "second" || state.Generation != 2 {
		t.Fatalf("unconditional pauses: %+v", state)
	}
	for range 2 {
		if w := perform(f.handler, "DELETE", "/v1/admin/pause?verbose=1", testToken, "", ""); w.Code != 200 {
			t.Fatalf("resume: %d %s", w.Code, w.Body.String())
		}
	}
	if state := f.serviceState(t); state.Paused || state.Generation != 3 {
		t.Fatalf("unconditional resumes: %+v", state)
	}
}

func TestCapabilitiesAdvertiseAdminPauseIfGeneration(t *testing.T) {
	f := setup(t)
	w := perform(f.handler, "GET", "/v1/capabilities", testToken, "", "")
	var body struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); w.Code != 200 || err != nil || !slices.Contains(body.Features, "admin_pause_if_generation") {
		t.Fatalf("capabilities: %d %s", w.Code, w.Body.String())
	}
}

// Seeded combinations of service generation, route and if_generation value:
// only the canonical decimal of the current generation writes; another valid
// value is refused with 409, anything else with 400, both changing nothing.
func TestAdminPauseIfGenerationRandomized(t *testing.T) {
	f := setup(t)
	rng := rand.New(rand.NewPCG(179, 2026))
	for i := range 250 {
		// Move the generation (and pause) by unconditional writes.
		for range rng.IntN(3) {
			if rng.IntN(2) == 0 {
				perform(f.handler, "PUT", "/v1/admin/pause", testToken, "", putPause("setup", ""))
			} else {
				perform(f.handler, "DELETE", "/v1/admin/pause", testToken, "", "")
			}
		}
		before := f.serviceState(t)
		g := before.Generation
		exact := strconv.FormatInt(g, 10)
		var value string
		valid := true
		switch rng.IntN(12) {
		case 0, 1, 2:
			value = exact
		case 3:
			value = strconv.FormatInt(g+1+rng.Int64N(5), 10)
		case 4:
			value = strconv.FormatInt(max(0, g-1-rng.Int64N(5)), 10)
		case 5:
			value = strconv.FormatInt(rng.Int64(), 10)
		case 6:
			value, valid = "-"+exact, false
		case 7:
			value, valid = "0"+exact, false
		case 8:
			value, valid = exact+".0", false
		case 9:
			value, valid = "1e"+strconv.Itoa(rng.IntN(3)), false
		case 10:
			value, valid = "9223372036854775808", false
		default:
			value, valid = fmt.Sprintf("0x%x", g), false
		}
		match := valid && value == exact
		del := rng.IntN(2) == 0
		reason := fmt.Sprintf("case %d", i)
		var w *httptest.ResponseRecorder
		if del {
			w = perform(f.handler, "DELETE", "/v1/admin/pause?if_generation="+url.QueryEscape(value), testToken, "", "")
		} else {
			w = perform(f.handler, "PUT", "/v1/admin/pause", testToken, "", putPause(reason, value))
		}
		after := f.serviceState(t)
		want := before
		switch {
		case match && del && before.Paused:
			want = model.ServiceState{Generation: g + 1}
		case match && !del:
			want = model.ServiceState{Paused: true, PauseReason: reason, PauseMode: "drain", Generation: g + 1}
		}
		code := 200
		if !valid {
			code = 400
		} else if !match {
			code = 409
		}
		if w.Code != code || after != want {
			t.Fatalf("case %d (delete=%v, generation %d, if_generation %q): %d %s, state %+v; want %d and %+v", i, del, g, value, w.Code, w.Body.String(), after, code, want)
		}
	}
}
