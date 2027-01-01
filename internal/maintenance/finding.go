package maintenance

import "errors"

// The steps of a probe an invalid record names (health.Health.Finding). Only
// these names leave the daemon's log: an error's text can hold file names of
// one repository's job, and the record reaches the cancelled jobs of others.
const (
	stepStarting      = "starting"
	stepStopping      = "stopping"
	stepConfiguration = "configuration"
	stepApproval      = "approval"
	stepIdentity      = "identity"
	stepConsole       = "console"
	stepGUIBaseline   = "gui_baseline"
	stepPersistence   = "persistence"
	stepCensus        = "census"
	stepCoexistence   = "coexistence"
	stepAdmission     = "worker_admission"
	stepMemory        = "memory"
	// stepOther is a failure no step claimed.
	stepOther = "other"
)

// stepError is err, met in a probe step.
type stepError struct {
	step string
	err  error
}

func (e *stepError) Error() string { return e.err.Error() }
func (e *stepError) Unwrap() error { return e.err }

// inStep names the step err was met in; an error that already names one, and
// nil, are returned unchanged.
func inStep(step string, err error) error {
	var named *stepError
	if err == nil || errors.As(err, &named) {
		return err
	}
	return &stepError{step, err}
}

// failedStep is the step err names.
func failedStep(err error) string {
	var named *stepError
	if errors.As(err, &named) {
		return named.step
	}
	return stepOther
}
