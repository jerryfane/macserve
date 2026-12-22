package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/protocol"
)

// ErrNoAdminJobControl refuses per-job admin qos/pause/resume when the
// controller did not wire the control hooks.
var ErrNoAdminJobControl = errors.New("admin job control is not enabled on this controller")

func (h *handler) adminJob(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/admin/jobs/"), "/")
	if len(parts) != 2 || parts[0] == "" {
		writeError(w, store.ErrNotFound)
		return
	}
	id, action := parts[0], parts[1]
	switch action {
	case "qos":
		h.adminJobQoS(w, r, p, id)
	case "pause":
		h.adminJobPause(w, r, p, id)
	case "resume":
		h.adminJobResume(w, r, p, id)
	default:
		writeError(w, store.ErrNotFound)
	}
}

func (h *handler) adminJobQoS(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal, id string) {
	via := clientCancelProvenance(r)
	var body struct {
		Mode string `json:"mode"`
	}
	if err := decode(w, r, &body); err != nil {
		logAdminJobControl("qos", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "error="+err.Error())
		writeError(w, err)
		return
	}
	if body.Mode != protocol.QoSBackground && body.Mode != protocol.QoSNormal {
		logAdminJobControl("qos", id, p.ID, via, body.Mode, w.Header().Get("X-Request-ID"), "error="+store.ErrInvalid.Error())
		writeError(w, store.ErrInvalid)
		return
	}
	if h.JobQoS == nil {
		logAdminJobControl("qos", id, p.ID, via, body.Mode, w.Header().Get("X-Request-ID"), "error="+ErrNoAdminJobControl.Error())
		writeError(w, ErrNoAdminJobControl)
		return
	}
	status, err := h.JobQoS(r.Context(), id, body.Mode)
	if err != nil {
		logAdminJobControl("qos", id, p.ID, via, body.Mode, w.Header().Get("X-Request-ID"), "error="+err.Error())
		writeError(w, err)
		return
	}
	logAdminJobControl("qos", id, p.ID, via, body.Mode, w.Header().Get("X-Request-ID"), "mode="+status.Mode)
	writeJSON(w, http.StatusOK, status)
}

// simulatorStartGap sets the gap between simulator starts until the
// controller restarts (controller.SetSimulatorStartGap).
func (h *handler) simulatorStartGap(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal) {
	var body struct {
		Seconds int `json:"seconds"`
	}
	err := decode(w, r, &body)
	if err == nil && h.SetSimulatorStartGap == nil {
		err = ErrNoAdminJobControl
	}
	if err == nil {
		err = h.SetSimulatorStartGap(body.Seconds)
	}
	if err != nil {
		writeError(w, err)
		return
	}
	log.Printf("controller simulator start gap set to %d s by %s (request %s)", body.Seconds, p.ID, w.Header().Get("X-Request-ID"))
	writeJSON(w, http.StatusOK, map[string]int{"simulator_start_gap_seconds": body.Seconds})
}

func (h *handler) adminJobPause(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal, id string) {
	via := clientCancelProvenance(r)
	if err := decodeEmptyOrObject(w, r); err != nil {
		logAdminJobControl("pause", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "error="+err.Error())
		writeError(w, err)
		return
	}
	if h.JobPause == nil {
		logAdminJobControl("pause", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "error="+ErrNoAdminJobControl.Error())
		writeError(w, ErrNoAdminJobControl)
		return
	}
	status, err := h.JobPause(r.Context(), id)
	if err != nil {
		logAdminJobControl("pause", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "error="+err.Error())
		writeError(w, err)
		return
	}
	logAdminJobControl("pause", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "paused=true")
	writeJSON(w, http.StatusOK, status)
}

func (h *handler) adminJobResume(w http.ResponseWriter, r *http.Request, p controllerconfig.Principal, id string) {
	via := clientCancelProvenance(r)
	if err := decodeEmptyOrObject(w, r); err != nil {
		logAdminJobControl("resume", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "error="+err.Error())
		writeError(w, err)
		return
	}
	if h.JobResume == nil {
		logAdminJobControl("resume", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "error="+ErrNoAdminJobControl.Error())
		writeError(w, ErrNoAdminJobControl)
		return
	}
	status, err := h.JobResume(r.Context(), id)
	if err != nil {
		logAdminJobControl("resume", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "error="+err.Error())
		writeError(w, err)
		return
	}
	logAdminJobControl("resume", id, p.ID, via, "", w.Header().Get("X-Request-ID"), "paused=false")
	writeJSON(w, http.StatusOK, status)
}

func logAdminJobControl(action, id, principal string, via cancelProvenance, mode, requestID, result string) {
	if mode != "" {
		log.Printf("controller admin job %s: job=%s principal=%q remote=%s ua=%q xff=%q forwarded=%q keyring=%q mode=%q request_id=%s result=%q",
			action, id, principal, via.remote, via.userAgent, via.forwardedFor, via.forwarded, via.keyring, mode, requestID, result)
		return
	}
	log.Printf("controller admin job %s: job=%s principal=%q remote=%s ua=%q xff=%q forwarded=%q keyring=%q request_id=%s result=%q",
		action, id, principal, via.remote, via.userAgent, via.forwardedFor, via.forwarded, via.keyring, requestID, result)
}

// decodeEmptyOrObject accepts an empty request body (with or without
// Content-Type) or a strict empty JSON object "{}".
func decodeEmptyOrObject(w http.ResponseWriter, r *http.Request) error {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return store.ErrInvalid
	}
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return store.ErrInvalid
	}
	if data[0] != '{' || !utf8.Valid(data) {
		return store.ErrInvalid
	}
	tokens := json.NewDecoder(bytes.NewReader(data))
	if err := jsonValue(tokens, 0, false); err != nil {
		return store.ErrInvalid
	}
	if _, err := tokens.Token(); err != io.EOF {
		return store.ErrInvalid
	}
	var empty struct{}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&empty); err != nil {
		return store.ErrInvalid
	}
	return nil
}
