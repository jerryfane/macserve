package worker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
)

func TestIsRunnerLaunchRefused(t *testing.T) {
	const realLog = `AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. The request was denied by service delegate (SBMainWorkspace).
Failure Reason: Launch prevented due to "prevent launch" assertion
BSErrorCodeDescription = RequestDenied;
** TEST EXECUTE FAILED **
`
	const otherBundleLog = `OtherUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch org.acme.other.uitests.xctrunner.
Failure Reason: Launch prevented due to "prevent launch" assertion
** TEST EXECUTE FAILED **
`
	pseudoSummary := &evidence.Summary{
		Tests:  37,
		Passed: 36,
		Failed: 1,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{ID: "Suite/Failed to install or launch the test runner", Suite: "Suite", Name: "Failed to install or launch the test runner. (Underlying Error: ...)", Outcome: "failed", Attempt: 1},
		},
	}
	multiPseudoSummary := &evidence.Summary{
		Tests:  3,
		Passed: 1,
		Failed: 2,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{ID: "Suite/pseudo1", Suite: "Suite", Name: "Failed to install or launch the test runner (clone 1)", Outcome: "failed", Attempt: 1},
			{ID: "Suite/pseudo2", Suite: "Suite", Name: "Failed to install or launch the test runner (clone 2)", Outcome: "failed", Attempt: 1},
		},
	}
	containerPseudoSummary := &evidence.Summary{
		Tests:  1,
		Failed: 1,
		Cases: []evidence.TestCase{
			{ID: "AppUITests", Suite: "AppUITests", Name: "AppUITests", Outcome: "failed", Attempt: 1, Container: true, Failures: []string{"UI test bundle AppUITests failed", "Failed to install or launch the test runner."}},
		},
	}
	realFailureAlongsideSummary := &evidence.Summary{
		Tests:  3,
		Passed: 1,
		Failed: 2,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{ID: "Suite/testRealFail()", Suite: "Suite", Name: "testRealFail()", Outcome: "failed", Attempt: 1, Failures: []string{"assertion failed"}},
			{ID: "Suite/pseudo", Suite: "Suite", Name: "Failed to install or launch the test runner.", Outcome: "failed", Attempt: 1},
		},
	}
	realFailureAloneSummary := &evidence.Summary{
		Tests:  1,
		Failed: 1,
		Cases: []evidence.TestCase{
			{ID: "Suite/testRealFail()", Suite: "Suite", Name: "testRealFail()", Outcome: "failed", Attempt: 1, Failures: []string{"Failed to install or launch the test runner"}},
		},
	}
	inconsistentSummary := &evidence.Summary{
		Tests:  1,
		Failed: 1,
		Cases:  []evidence.TestCase{},
	}

	for _, tc := range []struct {
		name     string
		kind     model.Kind
		exitCode int
		output   string
		summary  *evidence.Summary
		want     bool
	}{
		{
			name:     "positive both strings and only pseudo failure",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  pseudoSummary,
			want:     true,
		},
		{
			name:     "positive different bundle id",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   otherBundleLog,
			summary:  pseudoSummary,
			want:     true,
		},
		{
			name:     "positive multiple pseudo nodes",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  multiPseudoSummary,
			want:     true,
		},
		{
			name:     "positive container diagnostic pseudo node",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  containerPseudoSummary,
			want:     true,
		},
		{
			name:     "positive nil summary",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  nil,
			want:     true,
		},
		{
			name:     "negative only failed-to-install-or-launch string",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   "Failed to install or launch the test runner.\n** TEST EXECUTE FAILED **\n",
			summary:  pseudoSummary,
			want:     false,
		},
		{
			name:     "negative only prevent-launch string",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   `Failure Reason: Launch prevented due to "prevent launch" assertion` + "\n",
			summary:  pseudoSummary,
			want:     false,
		},
		{
			name:     "negative real failure alongside pseudo node",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  realFailureAlongsideSummary,
			want:     false,
		},
		{
			name:     "negative real failure with marker in failure message",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  realFailureAloneSummary,
			want:     false,
		},
		{
			name:     "negative exit zero",
			kind:     model.SimulatorUITest,
			exitCode: 0,
			output:   realLog,
			summary:  pseudoSummary,
			want:     false,
		},
		{
			name:     "negative unit_test kind",
			kind:     model.UnitTest,
			exitCode: 65,
			output:   realLog,
			summary:  pseudoSummary,
			want:     false,
		},
		{
			name:     "negative build kind",
			kind:     model.Build,
			exitCode: 65,
			output:   realLog,
			summary:  pseudoSummary,
			want:     false,
		},
		{
			name:     "negative simulator_script kind",
			kind:     model.SimulatorScript,
			exitCode: 65,
			output:   realLog,
			summary:  pseudoSummary,
			want:     false,
		},
		{
			name:     "negative inconsistent summary with no failed cases",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  inconsistentSummary,
			want:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRunnerLaunchRefused(tc.kind, tc.exitCode, tc.output, tc.summary); got != tc.want {
				t.Fatalf("isRunnerLaunchRefused = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRunnerLaunchStreamSplitWrites(t *testing.T) {
	var stdout, stderr runnerLaunchStream
	var seenFailed, seenPrevented bool
	msg1 := "prefix " + runnerLaunchFailedMarker + " suffix"
	for i := 0; i < len(msg1); i++ {
		stdout.observe([]byte{msg1[i]}, &seenFailed, &seenPrevented)
	}
	if !seenFailed || seenPrevented {
		t.Fatalf("after first marker: failed=%v prevented=%v", seenFailed, seenPrevented)
	}
	msg2 := "stderr " + runnerLaunchPreventedMarker + " end"
	for i := 0; i < len(msg2); i += 7 {
		end := min(i+7, len(msg2))
		stderr.observe([]byte(msg2[i:end]), &seenFailed, &seenPrevented)
	}
	if !seenFailed || !seenPrevented {
		t.Fatalf("after second marker: failed=%v prevented=%v", seenFailed, seenPrevented)
	}
}

// #237: a simulator_ui_test job whose run command exits non-zero with the
// runner-launch refusal signature and no real test failures ends cancelled
// with ErrRunnerLaunchRefused while preserving its logs and test evidence;
// a real test failure alongside the signature still fails the job normally.
func TestRunnerLaunchRefusedJobEndsCancelledPreservingEvidence(t *testing.T) {
	const (
		pseudoReport = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","children":[{"nodeType":"Test Suite","name":"Suite","children":[{"nodeType":"Test Case","name":"testPassed()","nodeIdentifier":"AppUITests/Suite/testPassed()","result":"Passed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: ...)","nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`
		mixedReport  = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","children":[{"nodeType":"Test Suite","name":"Suite","children":[{"nodeType":"Test Case","name":"testRealFail()","nodeIdentifier":"AppUITests/Suite/testRealFail()","result":"Failed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: ...)","nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`
	)
	for _, tc := range []struct {
		name      string
		report    string
		wantState model.State
		wantErr   bool
	}{
		{"pseudo failure only", pseudoReport, model.Cancelled, true},
		{"real failure alongside pseudo", mixedReport, model.Failed, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{tests: tc.report}
			runner.hook = func(_ context.Context, c Command, stdout, stderr io.Writer) (bool, ProcessResult, error) {
				if slices.Contains(c.Args, "test-without-building") {
					if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
						_ = os.MkdirAll(bundle, 0700)
					}
					_, _ = io.WriteString(stderr, "AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.other.uitests.xctrunner.\n")
					_, _ = io.WriteString(stderr, "Failure Reason: Launch prevented due to \"prevent launch\" assertion\n** TEST EXECUTE FAILED **\n")
					return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
				}
				return false, ProcessResult{}, nil
			}
			engine := engineFixture(t, runner)
			source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
			result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
			if got := errors.Is(err, ErrRunnerLaunchRefused); got != tc.wantErr {
				t.Fatalf("ErrRunnerLaunchRefused=%v, want %v (state=%s reason=%q err=%v)", got, tc.wantErr, result.State, result.Reason, err)
			}
			if result.State != tc.wantState || !result.CleanupOK {
				t.Fatalf("state=%s cleanup_ok=%v reason=%q, want %s", result.State, result.CleanupOK, result.Reason, tc.wantState)
			}
			if tc.wantErr && !strings.HasPrefix(result.Reason, "runner launch refused:") {
				t.Fatalf("reason %q does not name runner launch refusal", result.Reason)
			}
			if result.Summary == nil || result.Summary.Failed == 0 {
				t.Fatalf("test summary was not preserved: %+v", result.Summary)
			}
			var hasStderr, hasTests bool
			for _, a := range result.Artifacts {
				if a.Name == "evidence/stderr.log" {
					hasStderr = true
				}
				if a.Name == "evidence/tests.json" {
					hasTests = true
				}
			}
			if !hasStderr || !hasTests {
				t.Fatalf("expected logs and test artifacts preserved: %+v", result.Artifacts)
			}
		})
	}
}
