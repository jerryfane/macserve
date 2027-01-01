package maintenance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/worker"
	"github.com/jerryfane/macserve/internal/workerclient"
)

func publish(path string, h health.Health) error {
	if err := hostguard.RootDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	data, err := json.Marshal(h)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".health-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = f.Chmod(0644); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// Check evaluates the installed approval against live state once, without
// publishing health. It requires macOS root and a protected loaded config.
func Check(ctx context.Context, c Config) (health.Health, error) {
	if c.path == "" {
		return health.Health{}, errors.New("check requires protected configuration")
	}
	return refuseConsole(observe(ctx, c, nil))
}

// refuseConsole refuses valid health observed with a console that is not
// admissible: a running job may finish under it, an approval may not rest on it.
func refuseConsole(h health.Health, err error) (health.Health, error) {
	if err == nil && h.ConsoleRefused {
		err = errors.New("an account other than the owner holds the console")
	}
	return h, err
}

// midPersistenceStatus is the probe's mid-inspection persistence status read.
// Missing or unreadable evidence is recorded as invalid persistence, never
// readiness, and the probe continues, preserving the last successful
// timestamp without claiming a fresh scan. A read that failed without
// evidence (withoutEvidence: the probe's deadline, the status read's own 5 s
// cap, a killed ACL inspection, a raced read) is returned so publication
// carries the last valid health instead of cancelling, as for observe's
// first status read (#215, #286).
func midPersistenceStatus(ctx context.Context, opts worker.Options, read func(context.Context, worker.Options) (worker.PersistenceAttestationMetadata, error)) (worker.PersistenceAttestationMetadata, error) {
	status, err := read(ctx, opts)
	if err == nil {
		return status, nil
	}
	status.Valid = false
	if ctx.Err() != nil {
		return status, ctx.Err()
	}
	if withoutEvidence(err) {
		return status, err
	}
	return status, nil
}

// midReads are the reads of a probe that follow the GUI baseline.
type midReads struct {
	persistence func(context.Context) (worker.PersistenceAttestationMetadata, error)
	admission   func() (*worker.AdmissionInconclusive, error)
	profiles    func() (map[string]string, error)
	memory      func() (bool, error)
}

// observe records the reads in o and names the step of the one that failed.
func (r midReads) observe(ctx context.Context, o *Observation) error {
	var err error
	if o.Persistence, err = r.persistence(ctx); err != nil {
		return inStep(stepPersistence, err)
	}
	// Recorded, not refused: health stays valid and the controller's gate
	// reports a worker that keeps refusing admission inconclusively.
	if o.AdmissionInconclusive, err = r.admission(); err != nil {
		return inStep(stepAdmission, err)
	}
	if o.Profiles, err = r.profiles(); err != nil {
		return inStep(stepConfiguration, err)
	}
	o.MemoryPressure, err = r.memory()
	return inStep(stepMemory, err)
}

// profileDigests reads the protected profiles file. Profile digests are sha256
// of each normalized profile's JSON; template digests are sha256 of each
// normalized template's JSON.
func profileDigests(path string) (map[string]string, error) {
	if err := hostguard.RootConfig(path); err != nil {
		return nil, err
	}
	registry, err := profiles.Load(path)
	if err != nil {
		return nil, err
	}
	return registry.Digests(), nil
}

// jobHome is the home directory of the job account.
func jobHome(uid uint32) (string, error) {
	account, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", inStep(stepIdentity, err)
	}
	if account.HomeDir != "/Users/"+account.Username || account.Username == "" {
		return "", inStep(stepIdentity, errors.New("unsupported job home"))
	}
	return account.HomeDir, nil
}

// observe runs one probe. A nil bg runs the GUI-baseline check and the byte
// census synchronously within ctx; the daemon passes its trackers (see
// tracker).
func observe(ctx context.Context, c Config, bg *background) (health.Health, error) {
	invalid, _ := Evaluate(time.Now(), Qualification{}, BoundaryEvidence{}, Observation{})
	opts, err := persistenceOptions(c)
	if err != nil {
		return invalid, inStep(stepConfiguration, err)
	}
	status, statusErr := worker.PersistenceAttestationStatus(ctx, opts)
	if statusErr != nil {
		status.Valid = false
	}
	invalid, _ = Evaluate(time.Now(), Qualification{}, BoundaryEvidence{}, Observation{Persistence: status})
	if statusErr != nil {
		return invalid, inStep(stepPersistence, statusErr)
	}
	qdata, err := protectedRead(c.QualificationFile)
	if err != nil {
		return invalid, inStep(stepApproval, err)
	}
	var q Qualification
	if err = decode(qdata, &q); err != nil {
		return invalid, inStep(stepApproval, err)
	}
	edata, err := protectedRead(c.BoundaryEvidenceFile)
	if err != nil {
		return invalid, inStep(stepApproval, err)
	}
	var e BoundaryEvidence
	if err = decode(edata, &e); err != nil {
		return invalid, inStep(stepApproval, err)
	}
	o, err := inspect(ctx, c, bg)
	if err != nil {
		// Every later step of inspect names itself; what is left reads the
		// deployment's configuration.
		return invalid, inStep(stepConfiguration, err)
	}
	o.BoundaryEvidenceSHA256 = digest(edata)
	for p, old := range map[string][]byte{c.QualificationFile: qdata, c.BoundaryEvidenceFile: edata} {
		b, err := protectedRead(p)
		if err != nil || !bytes.Equal(b, old) {
			return invalid, inStep(stepApproval, fmt.Errorf("approval input changed: %s", p))
		}
	}
	return Evaluate(time.Now(), q, e, o)
}

// Inspect collects live facts without requiring approval records or publishing
// health. It cannot qualify the host or manufacture boundary evidence.
func Inspect(ctx context.Context, c Config) (Observation, error) {
	return inspect(ctx, c, nil)
}

func inspect(ctx context.Context, c Config, bg *background) (Observation, error) {
	invalid := Observation{}
	if runtime.GOOS != "darwin" || os.Getuid() != 0 || os.Geteuid() != 0 {
		return invalid, errors.New("maintenance inspection requires macOS root")
	}
	if c.path == "" {
		return invalid, errors.New("inspection requires protected configuration")
	}
	loaded, err := LoadConfig(c.path)
	if err != nil {
		return invalid, err
	}
	c = loaded
	for _, p := range []string{c.ControllerConfig, c.WorkerConfig} {
		if err := hostguard.RootConfig(p); err != nil {
			return invalid, err
		}
	}
	cc, err := controllerconfig.LoadConfig(c.ControllerConfig)
	if err != nil {
		return invalid, err
	}
	wc, err := workerclient.LoadConfig(c.WorkerConfig)
	if err != nil {
		return invalid, err
	}
	if cc.Root != "/Library/macserve/var/controller" || wc.Root != "/Library/macserve/var/broker" || wc.ExportRoot != "/Library/macserve/var/exports" || wc.WorkspaceRoot != workspaceRoot || cc.HealthFile != "/Library/macserve/health/current.json" || cc.JobUID != wc.JobUID || cc.OwnerUID != wc.OwnerUID || cc.Socket != wc.Socket {
		return invalid, errors.New("unsupported maintenance deployment topology")
	}
	opts := workerPersistenceOptions(wc)
	home, err := jobHome(wc.JobUID)
	if err != nil {
		return invalid, err
	}
	o := Observation{JobUID: wc.JobUID, Profiles: map[string]string{}}
	roots := []string{"/Library/macserve/var", home}
	phase := inspectPhase{
		identity: func() error {
			return hostguard.BrokerIdentity(wc.JobUID, wc.JobGID, wc.ControllerUID, wc.OwnerUID)
		},
		jobTempDir: func(tempCtx context.Context) (string, error) {
			return worker.JobTempDir(tempCtx, wc.JobUID, wc.JobGID)
		},
		console: func() bool {
			// Recorded, not refused: health stays publishable and is invalid while a
			// foreground job session (or any non-owner account) owns the console.
			return hostguard.CheckConsole(wc.OwnerUID) == nil
		},
		readProtected: func() (protectedInputs, error) {
			baseline, err := protectedRead(wc.BaselinePath)
			if err != nil {
				return protectedInputs{}, err
			}
			persistence, err := protectedRead(wc.PersistencePath)
			if err != nil {
				return protectedInputs{}, err
			}
			return protectedInputs{baseline: baseline, persistence: persistence}, nil
		},
		baseline: func(baseCtx context.Context) (string, []worker.ProcessIdentity, error) {
			return worker.ObserveGUIBaseline(baseCtx, wc.BaselinePath, wc.PersistencePath, wc.JobUID)
		},
		mid: midReads{
			persistence: func(midCtx context.Context) (worker.PersistenceAttestationMetadata, error) {
				return midPersistenceStatus(midCtx, opts, worker.PersistenceAttestationStatus)
			},
			admission: func() (*worker.AdmissionInconclusive, error) { return worker.ReadAdmissionInconclusive(wc.Root) },
			profiles:  func() (map[string]string, error) { return profileDigests(cc.ProfilesFile) },
			memory:    memoryPressure,
		}.observe,
		census: accountBytes,
		postCensus: func(postCtx context.Context, inputs protectedInputs) (CoexistenceState, error) {
			// Protected records cannot be silently replaced between their digest and use.
			for p, old := range map[string][]byte{wc.BaselinePath: inputs.baseline, wc.PersistencePath: inputs.persistence} {
				b, err := protectedRead(p)
				if err != nil || !bytes.Equal(b, old) {
					return CoexistenceState{}, inStep(stepApproval, fmt.Errorf("approval input changed: %s", p))
				}
			}
			return ObserveCoexistence(postCtx, c)
		},
	}
	coexistence, err := phase.run(ctx, bg, &o, roots, home, wc.JobUID, wc.BaselinePath, wc.PersistencePath)
	if err != nil {
		return invalid, err
	}
	o.Coexistence = &coexistence
	return o, nil
}

// protectedInputs holds the protected baseline and persistence bytes read
// before baseline observation so both paths pass them explicitly to the
// post-census reread check (and to the daemon GUI-baseline tracker).
type protectedInputs struct {
	baseline    []byte
	persistence []byte
}

// inspectPhase runs the timed identity, baseline, readiness, census, and
// post-census steps of inspect under the budgets for bg. Daemon probes
// (bg != nil) run under Run's single inspectProbeBudget deadline because slow
// observations run in background trackers; broker identity is validated before
// consulting the GUI-baseline tracker so a tracker timeout cannot hide an
// identity failure or consume the post-tracker probe reserve. Synchronous
// callers (bg == nil: Inspect, Check, qualification snapshot/carry, CLI) check
// broker identity before touching the job home, run the byte census first under
// syncCensusBudget derived from the caller's ctx, and then run the readiness
// pass with per-stage budgets derived from the caller's ctx: ObserveGUIBaseline
// gets syncBaselineBudget, PersistenceAttestationStatus keeps its own 5 s cap,
// and ObserveCoexistence applies its own 8 s / 2 s command budgets.
type inspectPhase struct {
	censusBudget  time.Duration
	identity      func() error
	jobTempDir    func(context.Context) (string, error)
	console       func() bool
	readProtected func() (protectedInputs, error)
	baseline      func(context.Context) (string, []worker.ProcessIdentity, error)
	mid           func(context.Context, *Observation) error
	census        func(context.Context, []string, string, uint32) (int64, int64, error)
	postCensus    func(context.Context, protectedInputs) (CoexistenceState, error)
}

func (p inspectPhase) run(
	ctx context.Context,
	bg *background,
	o *Observation,
	roots []string,
	jobHome string,
	jobUID uint32,
	baselinePath, persistencePath string,
) (CoexistenceState, error) {
	if p.identity == nil || p.console == nil || p.readProtected == nil || p.mid == nil || p.postCensus == nil {
		return CoexistenceState{}, errors.New("inspection phase missing required callback")
	}
	if bg == nil && (p.baseline == nil || p.census == nil) {
		return CoexistenceState{}, errors.New("synchronous inspection phase missing baseline or census callback")
	}
	censusBudget := p.censusBudget
	if censusBudget <= 0 {
		censusBudget = syncCensusBudget
	}
	if err := p.identity(); err != nil {
		return CoexistenceState{}, inStep(stepIdentity, err)
	}
	if p.jobTempDir != nil {
		tmpDir, err := p.jobTempDir(ctx)
		if err != nil {
			return CoexistenceState{}, inStep(stepCensus, fmt.Errorf("mutable census job temp dir: %w", err))
		}
		roots = append(slices.Clone(roots), tmpDir)
	}
	var err error
	if bg != nil {
		o.IdentityValid = true
		o.ConsoleAdmissible = p.console()
		inputs, err := p.readProtected()
		if err != nil {
			return CoexistenceState{}, inStep(stepApproval, err)
		}
		o.BaselineSHA256 = digest(inputs.baseline)
		o.Boot, o.BaselineExited, err = bg.baseline.check(ctx, baselinePath, persistencePath, inputs.baseline, inputs.persistence, jobUID)
		if err != nil {
			return CoexistenceState{}, inStep(stepGUIBaseline, err)
		}
		o.BaselineValid = true
		if err = p.mid(ctx, o); err != nil {
			return CoexistenceState{}, err
		}
		o.AccountedBytes, o.ProductsBytes, err = bg.census.account(ctx, roots, jobHome, jobUID)
		if err != nil {
			return CoexistenceState{}, inStep(stepCensus, err)
		}
		if err = ctx.Err(); err != nil {
			return CoexistenceState{}, inStep(stepCensus, fmt.Errorf("inspection after the census: %w", err))
		}
		coexistence, err := p.postCensus(ctx, inputs)
		return coexistence, inStep(stepCoexistence, err)
	}
	censusCtx, censusCancel := context.WithTimeout(ctx, censusBudget)
	o.AccountedBytes, o.ProductsBytes, err = p.census(censusCtx, roots, jobHome, jobUID)
	censusCancel()
	if err != nil {
		return CoexistenceState{}, err
	}
	if err = ctx.Err(); err != nil {
		return CoexistenceState{}, fmt.Errorf("inspection after the census: %w", err)
	}
	if err = p.identity(); err != nil {
		return CoexistenceState{}, err
	}
	o.IdentityValid = true
	o.ConsoleAdmissible = p.console()
	inputs, err := p.readProtected()
	if err != nil {
		return CoexistenceState{}, err
	}
	o.BaselineSHA256 = digest(inputs.baseline)
	baseCtx, baseCancel := context.WithTimeout(ctx, syncBaselineBudget)
	o.Boot, o.BaselineExited, err = p.baseline(baseCtx)
	baseCancel()
	if err != nil {
		return CoexistenceState{}, err
	}
	o.BaselineValid = true
	if err = ctx.Err(); err != nil {
		return CoexistenceState{}, fmt.Errorf("inspection readiness: %w", err)
	}
	if err = p.mid(ctx, o); err != nil {
		return CoexistenceState{}, err
	}
	if err = ctx.Err(); err != nil {
		return CoexistenceState{}, fmt.Errorf("inspection readiness: %w", err)
	}
	coexistence, err := p.postCensus(ctx, inputs)
	if err != nil {
		return CoexistenceState{}, err
	}
	if err = ctx.Err(); err != nil {
		return CoexistenceState{}, fmt.Errorf("inspection after readiness: %w", err)
	}
	return coexistence, nil
}
