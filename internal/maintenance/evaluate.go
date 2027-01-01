// Package maintenance observes native readiness; it never repairs host state.
package maintenance

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"time"

	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/worker"
)

// RecordSchema is the schema of Qualification and BoundaryEvidence. Schema 4
// (v0.1.13) removed the owner-attested fast_switch category: the job probe now
// runs in the production background context, so there is no foreground switch
// left to attest. Schema 3 records are never accepted or relabelled; they fail
// closed until a fresh schema 4 qualification is approved.
const RecordSchema = 4

// Categories are the mandatory evidence categories of a schema 4 record.
var Categories = []string{"network_reachability", "unix_socket_boundary", "owner_unaffected", "owner_home_denial", "reboot", "tool_profiles"}

type Qualification struct {
	Schema                 int               `json:"schema"`
	ApprovedAt             time.Time         `json:"approved_at"`
	JobUID                 uint32            `json:"job_uid"`
	Boot                   string            `json:"boot"`
	BaselineSHA256         string            `json:"baseline_sha256"`
	BoundaryEvidenceSHA256 string            `json:"boundary_evidence_sha256"`
	Profiles               map[string]string `json:"profiles"`
}

// BoundaryEvidence is a protected operator attestation to actual probe artifacts.
// Network probes are informational and do not enforce a network boundary.
type BoundaryEvidence struct {
	Schema      int                  `json:"schema"`
	RecordedAt  time.Time            `json:"recorded_at"`
	JobUID      uint32               `json:"job_uid"`
	Boot        string               `json:"boot"`
	Probes      []Probe              `json:"probes"`
	Coexistence *CoexistenceEvidence `json:"coexistence"`
}
type Probe struct {
	Category                   string `json:"category"`
	ArtifactSHA256             string `json:"artifact_sha256"`
	Status                     string `json:"status"`
	Attempts                   int    `json:"attempts"`
	AuthorizedControlSuccesses int    `json:"authorized_control_successes"`
	CanaryReceipts             int    `json:"canary_receipts"`
}

// Observation is the pure evaluation seam. Production fills it only from bounded
// live checks, never from JSON or a caller-provided health boolean.
type Observation struct {
	JobUID                 uint32            `json:"job_uid"`
	Boot                   string            `json:"boot"`
	BaselineSHA256         string            `json:"baseline_sha256"`
	BoundaryEvidenceSHA256 string            `json:"boundary_evidence_sha256,omitempty"`
	Profiles               map[string]string `json:"profiles"`
	IdentityValid          bool              `json:"identity_valid"`
	BaselineValid          bool              `json:"baseline_valid"`
	// ConsoleAdmissible is true only while the owner or the login window owns
	// /dev/console. A foreground job session is not the qualified state:
	// approvals and Check refuse it, published health only stops admission
	// (health.Health.ConsoleRefused).
	ConsoleAdmissible bool `json:"console_admissible"`
	// BaselineExited records audited PIDs that were absent (not reused) when
	// observed. Absence is evidence, not a refusal, in qualification and health.
	BaselineExited []worker.ProcessIdentity              `json:"baseline_exited,omitempty"`
	AccountedBytes int64                                 `json:"accounted_bytes"`
	ProductsBytes  int64                                 `json:"products_bytes,omitempty"` // the part of AccountedBytes in the products pool (accountBytes)
	MemoryPressure bool                                  `json:"memory_pressure"`
	Coexistence    *CoexistenceState                     `json:"coexistence,omitempty"`
	Persistence    worker.PersistenceAttestationMetadata `json:"persistence"`
	// AdmissionInconclusive is the broker's record of admissions refused for
	// a persisting child of a tolerated launch (never quarantine).
	AdmissionInconclusive *worker.AdmissionInconclusive `json:"admission_inconclusive,omitempty"`
}

func digest(data []byte) string { s := sha256.Sum256(data); return hex.EncodeToString(s[:]) }
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

// Evaluate does no I/O. Every rejected observation returns an explicitly invalid
// health record suitable for immediate atomic publication.
func Evaluate(now time.Time, q Qualification, e BoundaryEvidence, o Observation) (health.Health, error) {
	h := health.Health{Schema: 3, JobUID: o.JobUID, CheckedAt: now, ExpiresAt: now.Add(healthLifetime), AccountedBytes: -1, MemoryPressure: true}
	h.PersistenceLastVerified = o.Persistence.LastVerified
	h.PersistenceValid = o.Persistence.Valid
	h.PersistenceNeedsReview = o.Persistence.NeedsReview
	h.PersistenceReason = o.Persistence.Reason
	if o.AdmissionInconclusive != nil {
		h.AdmissionInconclusive = o.AdmissionInconclusive.Reason
	}
	failIn := func(step string) (health.Health, error) {
		return h, inStep(step, errors.New("maintenance qualification or live observation mismatch: "+step))
	}
	fail := func() (health.Health, error) { return failIn(stepApproval) }
	if !o.Persistence.Valid || o.Persistence.NeedsReview || !o.Persistence.RevokedAt.IsZero() || o.Persistence.LastVerified.IsZero() || o.Persistence.LastVerified.After(now) {
		return failIn(stepPersistence)
	}
	if q.Schema != RecordSchema || e.Schema != RecordSchema || q.JobUID < 501 || q.JobUID != o.JobUID || e.JobUID != o.JobUID || q.ApprovedAt.IsZero() || q.ApprovedAt.After(now) || e.RecordedAt.IsZero() || e.RecordedAt.After(q.ApprovedAt) || e.Boot != q.Boot || !o.IdentityValid || !o.BaselineValid || o.AccountedBytes < 0 {
		return fail()
	}
	for _, pair := range [][2]string{{q.Boot, o.Boot}, {q.BaselineSHA256, o.BaselineSHA256}, {q.BoundaryEvidenceSHA256, o.BoundaryEvidenceSHA256}} {
		if !validDigest(pair[0]) || pair[0] != pair[1] {
			return fail()
		}
	}
	if e.Coexistence == nil || o.Coexistence == nil || o.Coexistence.RecordedAt.After(now) {
		return fail()
	}
	if err := ValidateCoexistenceEvidence(*e.Coexistence, *o.Coexistence); err != nil {
		return failIn(stepCoexistence)
	}
	if !maps.Equal(q.Profiles, o.Profiles) {
		return fail()
	}
	for id, d := range q.Profiles {
		if id == "" || !validDigest(d) {
			return fail()
		}
	}
	required := make(map[string]bool, len(Categories))
	for _, name := range Categories {
		required[name] = false
	}
	for _, p := range e.Probes {
		seen, known := required[p.Category]
		if !known || seen || !validDigest(p.ArtifactSHA256) || p.Attempts < 0 || p.AuthorizedControlSuccesses < 0 || p.CanaryReceipts < 0 {
			return fail()
		}
		if p.Category == "network_reachability" {
			if p.Status != "not enforced in phase 1" {
				return fail()
			}
		} else if p.Status != "passed" || p.Attempts < 1 {
			return fail()
		}
		if p.Category == "owner_home_denial" && (p.AuthorizedControlSuccesses == 0 || p.CanaryReceipts != 0) {
			return fail()
		}
		required[p.Category] = true
	}
	for _, ok := range required {
		if !ok {
			return fail()
		}
	}
	h.BoundaryReceiptSHA256 = o.BoundaryEvidenceSHA256
	h.BoundaryValidated = true
	h.AccountedBytes = o.AccountedBytes
	h.ProductsBytes = o.ProductsBytes
	h.MemoryPressure = o.MemoryPressure
	h.ConsoleRefused = !o.ConsoleAdmissible
	h.QualifiedProfiles = maps.Clone(o.Profiles)
	return h, nil
}
