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
	return observe(ctx, c, nil)
}

// observe runs one probe. A nil bg runs the GUI-baseline check and the byte
// census synchronously within ctx; the daemon passes its trackers (see
// tracker).
func observe(ctx context.Context, c Config, bg *background) (health.Health, error) {
	invalid, _ := Evaluate(time.Now(), Qualification{}, BoundaryEvidence{}, Observation{})
	opts, err := persistenceOptions(c)
	if err != nil {
		return invalid, err
	}
	status, statusErr := worker.PersistenceAttestationStatus(opts)
	if statusErr != nil {
		status.Valid = false
	}
	invalid, _ = Evaluate(time.Now(), Qualification{}, BoundaryEvidence{}, Observation{Persistence: status})
	if statusErr != nil {
		return invalid, statusErr
	}
	qdata, err := protectedRead(c.QualificationFile)
	if err != nil {
		return invalid, err
	}
	var q Qualification
	if err = decode(qdata, &q); err != nil {
		return invalid, err
	}
	edata, err := protectedRead(c.BoundaryEvidenceFile)
	if err != nil {
		return invalid, err
	}
	var e BoundaryEvidence
	if err = decode(edata, &e); err != nil {
		return invalid, err
	}
	o, err := inspect(ctx, c, bg)
	if err != nil {
		return invalid, err
	}
	o.BoundaryEvidenceSHA256 = digest(edata)
	for p, old := range map[string][]byte{c.QualificationFile: qdata, c.BoundaryEvidenceFile: edata} {
		b, err := protectedRead(p)
		if err != nil || !bytes.Equal(b, old) {
			return invalid, fmt.Errorf("approval input changed: %s", p)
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
	account, err := user.LookupId(strconv.FormatUint(uint64(wc.JobUID), 10))
	if err != nil {
		return invalid, err
	}
	if account.HomeDir != "/Users/"+account.Username || account.Username == "" {
		return invalid, errors.New("unsupported job home")
	}
	o := Observation{JobUID: wc.JobUID, Profiles: map[string]string{}}
	// Recorded, not refused: health stays publishable and is invalid while a
	// foreground job session (or any non-owner account) owns the console.
	var consoleOwner uint32
	o.ConsoleAdmissible, consoleOwner = observeConsole(wc.OwnerUID)
	baseline, err := protectedRead(wc.BaselinePath)
	if err != nil {
		return invalid, err
	}
	o.BaselineSHA256 = digest(baseline)
	persistence, err := protectedRead(wc.PersistencePath)
	if err != nil {
		return invalid, err
	}
	roots := []string{"/Library/macserve/var", account.HomeDir}
	phase := inspectPhase{
		consoleOwner: consoleOwner,
		identity: func() error {
			return hostguard.BrokerIdentity(wc.JobUID, wc.JobGID, wc.ControllerUID, wc.OwnerUID)
		},
		baseline: func(baseCtx context.Context) (string, []worker.ProcessIdentity, error) {
			return worker.ObserveGUIBaseline(baseCtx, wc.BaselinePath, wc.PersistencePath, wc.JobUID)
		},
		mid: func(obs *Observation) error {
			var err error
			obs.BaselineValid = true
			obs.Persistence, err = worker.PersistenceAttestationStatus(opts)
			if err != nil {
				// Missing/unreadable evidence is never readiness. Preserve the last
				// successful timestamp, when available, without claiming a fresh scan.
				obs.Persistence.Valid = false
			}
			// Recorded, not refused: health stays valid and the controller's gate
			// reports a worker that keeps refusing admission inconclusively.
			obs.AdmissionInconclusive, err = worker.ReadAdmissionInconclusive(wc.Root)
			if err != nil {
				return err
			}
			if err = hostguard.RootConfig(cc.ProfilesFile); err != nil {
				return err
			}
			registry, err := profiles.Load(cc.ProfilesFile)
			if err != nil {
				return err
			}
			// Profile digests are sha256 of each normalized profile's JSON; template
			// digests are sha256 of each normalized template's JSON.
			obs.Profiles = registry.Digests()
			obs.MemoryPressure, err = memoryPressure()
			return err
		},
		census: accountBytes,
		recheck: func(context.Context) (syncReadiness, error) {
			if err := hostguard.BrokerIdentity(wc.JobUID, wc.JobGID, wc.ControllerUID, wc.OwnerUID); err != nil {
				return syncReadiness{}, err
			}
			admissible, owner := observeConsole(wc.OwnerUID)
			status, statusErr := worker.PersistenceAttestationStatus(opts)
			if statusErr != nil {
				status.Valid = false
			}
			return syncReadiness{
				consoleAdmissible: admissible,
				consoleOwner:      owner,
				persistence:       status,
			}, nil
		},
		postCensus: func(postCtx context.Context) (CoexistenceState, error) {
			// Protected records cannot be silently replaced between their digest and use.
			for p, old := range map[string][]byte{wc.BaselinePath: baseline, wc.PersistencePath: persistence} {
				b, err := protectedRead(p)
				if err != nil || !bytes.Equal(b, old) {
					return CoexistenceState{}, fmt.Errorf("approval input changed: %s", p)
				}
			}
			return ObserveCoexistence(postCtx, c)
		},
	}
	coexistence, err := phase.run(ctx, bg, &o, roots, account.HomeDir, wc.JobUID, wc.BaselinePath, wc.PersistencePath, baseline, persistence)
	if err != nil {
		return invalid, err
	}
	o.Coexistence = &coexistence
	return o, nil
}

func observeConsole(ownerUID uint32) (admissible bool, consoleOwner uint32) {
	uid, err := hostguard.ConsoleUID()
	if err != nil {
		return false, 0
	}
	if err := hostguard.ConsoleAdmissible(uid, ownerUID); err != nil {
		return false, uid
	}
	return true, uid
}

// syncReadiness holds the pre-census readiness facts that a multi-minute
// synchronous census window can invalidate and that gate approval.
type syncReadiness struct {
	consoleAdmissible bool
	consoleOwner      uint32
	persistence       worker.PersistenceAttestationMetadata
}

// inspectPhase runs the timed identity, baseline, readiness, census, and
// post-census steps of inspect under the budgets for bg. Daemon probes
// (bg != nil) run under Run's single inspectProbeBudget deadline because slow
// observations run in background trackers; broker identity is validated before
// consulting the GUI-baseline tracker so a tracker timeout cannot hide an
// identity failure or consume the post-tracker probe reserve. Synchronous
// callers (bg == nil: Inspect, Check, qualification snapshot/carry, CLI) bound
// ObserveGUIBaseline to inspectProbeBudget, give the byte census
// syncCensusBudget under the caller's ctx, recheck only the readiness facts
// that the census window can invalidate (broker identity, console admissibility
// and owner, persistence attestation validity/revocation), and let
// ObserveCoexistence apply its own 8 s / 2 s command budgets.
type inspectPhase struct {
	probeBudget  time.Duration
	censusBudget time.Duration
	consoleOwner uint32
	identity     func() error
	baseline     func(context.Context) (string, []worker.ProcessIdentity, error)
	mid          func(*Observation) error
	census       func(context.Context, []string, string, uint32) (int64, int64, error)
	recheck      func(context.Context) (syncReadiness, error)
	postCensus   func(context.Context) (CoexistenceState, error)
}

func (p inspectPhase) run(
	ctx context.Context,
	bg *background,
	o *Observation,
	roots []string,
	jobHome string,
	jobUID uint32,
	baselinePath, persistencePath string,
	baselineBytes, persistenceBytes []byte,
) (CoexistenceState, error) {
	if p.postCensus == nil {
		return CoexistenceState{}, errors.New("inspection phase missing post-census check")
	}
	if bg == nil && (p.baseline == nil || p.census == nil || p.recheck == nil) {
		return CoexistenceState{}, errors.New("synchronous inspection phase missing baseline, census, or recheck callback")
	}
	probeBudget := p.probeBudget
	if probeBudget <= 0 {
		probeBudget = inspectProbeBudget
	}
	censusBudget := p.censusBudget
	if censusBudget <= 0 {
		censusBudget = syncCensusBudget
	}
	if p.identity != nil {
		if err := p.identity(); err != nil {
			return CoexistenceState{}, err
		}
	}
	o.IdentityValid = true
	var err error
	if bg != nil {
		o.Boot, o.BaselineExited, err = bg.baseline.check(ctx, baselinePath, persistencePath, baselineBytes, persistenceBytes, jobUID)
	} else {
		baseCtx, baseCancel := context.WithTimeout(ctx, probeBudget)
		o.Boot, o.BaselineExited, err = p.baseline(baseCtx)
		baseCancel()
	}
	if err != nil {
		return CoexistenceState{}, err
	}
	if p.mid != nil {
		if err = p.mid(o); err != nil {
			return CoexistenceState{}, err
		}
	}
	if bg != nil {
		o.AccountedBytes, o.ProductsBytes, err = bg.census.account(ctx, roots, jobHome, jobUID)
	} else {
		censusCtx, censusCancel := context.WithTimeout(ctx, censusBudget)
		o.AccountedBytes, o.ProductsBytes, err = p.census(censusCtx, roots, jobHome, jobUID)
		censusCancel()
	}
	if err != nil {
		return CoexistenceState{}, err
	}
	if err = ctx.Err(); err != nil {
		return CoexistenceState{}, fmt.Errorf("inspection after the census: %w", err)
	}
	if bg == nil {
		after, err := p.recheck(ctx)
		if err != nil {
			return CoexistenceState{}, fmt.Errorf("inspection: readiness after the census: %w", err)
		}
		before := syncReadiness{
			consoleAdmissible: o.ConsoleAdmissible,
			consoleOwner:      p.consoleOwner,
			persistence:       o.Persistence,
		}
		if err := checkSyncReadiness(before, after); err != nil {
			return CoexistenceState{}, err
		}
		o.Persistence = after.persistence
		if err = ctx.Err(); err != nil {
			return CoexistenceState{}, fmt.Errorf("inspection after the recheck: %w", err)
		}
	}
	return p.postCensus(ctx)
}

func checkSyncReadiness(before, after syncReadiness) error {
	if before.consoleAdmissible != after.consoleAdmissible || (before.consoleAdmissible && before.consoleOwner != after.consoleOwner) {
		return errors.New("inspection: console ownership changed during the census")
	}
	if persistenceReady(before.persistence) != persistenceReady(after.persistence) {
		return errors.New("inspection: persistence attestation changed during the census")
	}
	return nil
}

func persistenceReady(p worker.PersistenceAttestationMetadata) bool {
	return p.Valid && !p.NeedsReview && p.RevokedAt.IsZero()
}
