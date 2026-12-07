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
	if err := hostguard.BrokerIdentity(wc.JobUID, wc.JobGID, wc.ControllerUID, wc.OwnerUID); err != nil {
		return invalid, err
	}
	account, err := user.LookupId(strconv.FormatUint(uint64(wc.JobUID), 10))
	if err != nil {
		return invalid, err
	}
	if account.HomeDir != "/Users/"+account.Username || account.Username == "" {
		return invalid, errors.New("unsupported job home")
	}
	o := Observation{JobUID: wc.JobUID, IdentityValid: true, Profiles: map[string]string{}}
	// Recorded, not refused: health stays publishable and is invalid while a
	// foreground job session (or any non-owner account) owns the console.
	o.ConsoleAdmissible = hostguard.CheckConsole(wc.OwnerUID) == nil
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
		baseline: func(baseCtx context.Context) (string, []worker.ProcessIdentity, error) {
			return worker.ObserveGUIBaseline(baseCtx, wc.BaselinePath, wc.PersistencePath, wc.JobUID)
		},
		mid: func() error {
			o.BaselineValid = true
			opts, err := persistenceOptions(c)
			if err != nil {
				return err
			}
			o.Persistence, err = worker.PersistenceAttestationStatus(opts)
			if err != nil {
				// Missing/unreadable evidence is never readiness. Preserve the last
				// successful timestamp, when available, without claiming a fresh scan.
				o.Persistence.Valid = false
			}
			// Recorded, not refused: health stays valid and the controller's gate
			// reports a worker that keeps refusing admission inconclusively.
			o.AdmissionInconclusive, err = worker.ReadAdmissionInconclusive(wc.Root)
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
			o.Profiles = registry.Digests()
			o.MemoryPressure, err = memoryPressure()
			return err
		},
		census: accountBytes,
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

// inspectPhase runs the timed baseline, census, and post-census steps of
// inspect under the budgets for bg. Daemon probes (bg != nil) keep the 8 s
// inspectProbeBudget for the whole pass because slow observations run in
// background trackers. Synchronous callers (bg == nil: Inspect, Check,
// qualification snapshot/carry, CLI) bound ObserveGUIBaseline to
// inspectProbeBudget, give the byte census syncCensusBudget under the caller's
// ctx, and let ObserveCoexistence apply its own 8 s / 2 s command budgets.
type inspectPhase struct {
	probeBudget  time.Duration
	censusBudget time.Duration
	baseline     func(context.Context) (string, []worker.ProcessIdentity, error)
	mid          func() error
	census       func(context.Context, []string, string, uint32) (int64, int64, error)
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
	probeBudget := p.probeBudget
	if probeBudget <= 0 {
		probeBudget = inspectProbeBudget
	}
	censusBudget := p.censusBudget
	if censusBudget <= 0 {
		censusBudget = syncCensusBudget
	}
	if bg != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, probeBudget)
		defer cancel()
	}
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
		if err = p.mid(); err != nil {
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
	return p.postCensus(ctx)
}
