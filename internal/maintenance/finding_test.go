package maintenance

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/worker"
)

// Studio 2026-12-31 20:58:38Z (#498): one probe's finding cancelled three
// healthy jobs, and neither the record nor the jobs said which check had
// failed. Invalid health names the step; the error, which can hold a file
// name of another repository's job, stays in the daemon's log.
func TestInvalidHealthNamesTheFailedStep(t *testing.T) {
	const secret = "invented-other-repo-file"
	broken := errors.New(secret)
	for step, fail := range map[string]func(*inspectPhase, *background){
		"identity": func(p *inspectPhase, _ *background) { p.identity = func() error { return broken } },
		"approval": func(p *inspectPhase, _ *background) {
			p.readProtected = func() (protectedInputs, error) { return protectedInputs{}, broken }
		},
		"gui_baseline": func(_ *inspectPhase, bg *background) {
			bg.baseline.run = func(context.Context, guiBaselineKey) (string, []worker.ProcessIdentity, error) {
				return "", nil, broken
			}
		},
		"census": func(_ *inspectPhase, bg *background) {
			bg.census.run = func(context.Context, []string, string, uint32) (int64, int64, error) { return -1, -1, broken }
		},
		"coexistence": func(p *inspectPhase, _ *background) {
			p.postCensus = func(context.Context, protectedInputs) (CoexistenceState, error) { return CoexistenceState{}, broken }
		},
		"other": func(p *inspectPhase, _ *background) {
			p.mid = func(context.Context, *Observation) error { return broken }
		},
	} {
		t.Run(step, func(t *testing.T) {
			bg := newBackground(t.Context())
			bg.baseline.run = func(context.Context, guiBaselineKey) (string, []worker.ProcessIdentity, error) {
				return "boot", nil, nil
			}
			bg.census.run = func(context.Context, []string, string, uint32) (int64, int64, error) { return 1, 0, nil }
			p := inspectPhase{
				identity:      func() error { return nil },
				console:       func() bool { return true },
				readProtected: func() (protectedInputs, error) { return protectedInputs{}, nil },
				mid:           func(context.Context, *Observation) error { return nil },
				postCensus:    func(context.Context, protectedInputs) (CoexistenceState, error) { return CoexistenceState{}, nil },
			}
			fail(&p, bg)
			_, err := p.run(t.Context(), bg, &Observation{}, []string{"/Users/job"}, "/Users/job", 6202, "", "")
			if !errors.Is(err, broken) {
				t.Fatalf("err = %v", err)
			}
			requireFinding(t, err, step, secret)
		})
	}
}

// A foreground job session and a changed coexisting service are found by
// comparing with the approval, not by a failed read.
func TestRefusedObservationNamesTheStep(t *testing.T) {
	for step, change := range map[string]func(*Observation){
		"console":     func(o *Observation) { o.ConsoleAdmissible = false },
		"persistence": func(o *Observation) { o.Persistence.Valid = false },
		"coexistence": func(o *Observation) { o.Coexistence = &CoexistenceState{} },
		"approval":    func(o *Observation) { o.Boot = digest([]byte("another boot")) },
	} {
		now, q, e, o := approvedFixture()
		change(&o)
		_, err := Evaluate(now, q, e, o)
		if err == nil {
			t.Fatalf("%s: accepted", step)
		}
		requireFinding(t, err, step, "another boot")
	}
}

// A probe that cannot read the deployment's configuration says so (#500).
func TestUnreadableConfigurationNamesItself(t *testing.T) {
	missing := t.TempDir() + "/worker.json"
	_, err := observe(t.Context(), Config{WorkerConfig: missing}, nil)
	if err == nil {
		t.Fatal("accepted a missing worker configuration")
	}
	requireFinding(t, err, "configuration", missing)
	if _, err = LoadConfig(missing); err == nil {
		t.Fatal("accepted a missing maintenance configuration")
	}
	requireFinding(t, err, "configuration", missing)
}

func TestFailedMidReadNamesItself(t *testing.T) {
	const secret = "invented-other-repo-file"
	broken := errors.New(secret)
	for step, fail := range map[string]func(*midReads){
		"persistence": func(r *midReads) {
			r.persistence = func(context.Context) (worker.PersistenceAttestationMetadata, error) {
				return worker.PersistenceAttestationMetadata{}, broken
			}
		},
		"worker_admission": func(r *midReads) {
			r.admission = func() (*worker.AdmissionInconclusive, error) { return nil, broken }
		},
		"configuration": func(r *midReads) { r.profiles = func() (map[string]string, error) { return nil, broken } },
		"memory":        func(r *midReads) { r.memory = func() (bool, error) { return false, broken } },
	} {
		t.Run(step, func(t *testing.T) {
			r := midReads{
				persistence: func(context.Context) (worker.PersistenceAttestationMetadata, error) {
					return worker.PersistenceAttestationMetadata{}, nil
				},
				admission: func() (*worker.AdmissionInconclusive, error) { return nil, nil },
				profiles:  func() (map[string]string, error) { return nil, nil },
				memory:    func() (bool, error) { return false, nil },
			}
			fail(&r)
			err := r.observe(t.Context(), &Observation{})
			if !errors.Is(err, broken) {
				t.Fatalf("err = %v", err)
			}
			requireFinding(t, err, step, secret)
		})
	}
}

// A read that is not recorded would publish its zero value, such as no memory
// pressure on a host under pressure (#504).
func TestMidReadsAreRecorded(t *testing.T) {
	want := Observation{
		Persistence:           worker.PersistenceAttestationMetadata{Valid: true, Reason: "invented"},
		AdmissionInconclusive: &worker.AdmissionInconclusive{Reason: "child persists"},
		Profiles:              map[string]string{"invented": "digest"},
		MemoryPressure:        true,
	}
	var got Observation
	err := midReads{
		persistence: func(context.Context) (worker.PersistenceAttestationMetadata, error) { return want.Persistence, nil },
		admission:   func() (*worker.AdmissionInconclusive, error) { return want.AdmissionInconclusive, nil },
		profiles:    func() (map[string]string, error) { return want.Profiles, nil },
		memory:      func() (bool, error) { return want.MemoryPressure, nil },
	}.observe(t.Context(), &got)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("recorded %+v, %v; want %+v", got, err, want)
	}
}

// A job account that is missing, or whose home is elsewhere (root's), is the
// identity step, as in hostguard.BrokerIdentity.
func TestUnusableJobAccountNamesIdentity(t *testing.T) {
	for _, uid := range []uint32{4294967290, 0} {
		_, err := jobHome(uid)
		if err == nil {
			t.Fatalf("accepted the account %d", uid)
		}
		requireFinding(t, err, "identity", err.Error())
	}
}

// Valid health, and the last valid health carried over a probe that only ran
// out of time, name nothing. Invalid health after the outage bound names the
// step that kept timing out.
func TestOnlyInvalidHealthNamesAStep(t *testing.T) {
	now, q, e, o := approvedFixture()
	valid, err := Evaluate(now, q, e, o)
	if err != nil {
		t.Fatal(err)
	}
	var r probeRecord
	slow := inStep(stepCensus, probeDeadline)
	if h := r.publication(valid, nil, now); h.Finding != "" {
		t.Fatalf("valid health names %q", h.Finding)
	}
	if h := r.publication(health.Health{}, slow, now.Add(10*time.Second)); !h.BoundaryValidated || h.Finding != "" {
		t.Fatalf("carried health: %+v", h)
	}
	if h := r.publication(health.Health{}, slow, now.Add(documentedProbeOutage)); h.BoundaryValidated || h.Finding != "census" {
		t.Fatalf("health after the outage bound: %+v", h)
	}
}

func requireFinding(t *testing.T, err error, step, secret string) {
	t.Helper()
	var r probeRecord
	data, _ := json.Marshal(r.publication(health.Health{}, err, time.Now()))
	if !strings.Contains(string(data), `"finding":"`+step+`"`) || strings.Contains(string(data), secret) {
		t.Fatalf("published %s, want the step %s and no error text", data, step)
	}
}
