package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
)

func TestClassifyRunnerLaunchRefused(t *testing.T) {
	const realLog = `AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. The request was denied by service delegate (SBMainWorkspace).
Failure Reason: Launch prevented due to "prevent launch" assertion
BSErrorCodeDescription = RequestDenied;
** TEST EXECUTE FAILED **
`
	const otherBundleLog = `OtherUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch org.acme.other.uitests.xctrunner.
Failure Reason: Launch prevented due to "prevent launch" assertion
** TEST EXECUTE FAILED **
`
	const springBoardCrashLog = `AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. The system shell (SpringBoard:42198) probably crashed. (Underlying Error: XPC error received on message reply handler)))
Error Domain=FBSOpenApplicationServiceErrorDomain Code=5
BSErrorCodeDescription = InvalidResponse;
** TEST EXECUTE FAILED **
`
	const preventLaunchName = `Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. Failure Reason: Launch prevented due to "prevent launch" assertion)`
	const requestToOpenName = `Failed to install or launch the test runner. (Underlying Error: The request to open "com.example.app.uitests.xctrunner" failed. The request was denied by service delegate (SBMainWorkspace). Failure Reason: Launch prevented due to "prevent launch" assertion)`
	const springBoardName = `Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. The system shell (SpringBoard:42198) probably crashed. (Underlying Error: XPC error received on message reply handler))`

	pseudoSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       37,
		Passed:      36,
		Failed:      1,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{ID: "Suite/Failed to install or launch the test runner", Suite: "Suite", Name: preventLaunchName, Outcome: "failed", Attempt: 1},
		},
	}
	springBoardSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{ID: "Suite/runner", Suite: "Suite", Name: springBoardName, Outcome: "failed", Attempt: 1},
		},
	}
	springBoardIncompleteShardSummary := &evidence.Summary{
		ParseStatus: "incomplete",
		Tests:       40,
		Passed:      39,
		Failed:      1,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{
				ID:       "Suite/runner-clone",
				Suite:    "Suite",
				Name:     "Failed to install or launch the test runner.",
				Outcome:  "failed",
				Attempt:  1,
				Failures: []string{springBoardName},
			},
		},
	}
	multiPseudoSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       3,
		Passed:      1,
		Failed:      2,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{ID: "Suite/pseudo1", Suite: "Suite", Name: preventLaunchName, Outcome: "failed", Attempt: 1},
			{ID: "Suite/pseudo2", Suite: "Suite", Name: springBoardName, Outcome: "failed", Attempt: 1},
		},
	}
	genericHeadingOnlySummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{ID: "Suite/pseudo", Suite: "Suite", Name: "Failed to install or launch the test runner. (Underlying Error: Code signature verification failed)", Outcome: "failed", Attempt: 1},
		},
	}
	containerPseudoSummary := &evidence.Summary{
		ParseStatus: "incomplete",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{
				ID:            "AppUITests",
				Suite:         "AppUITests",
				Name:          "AppUITests",
				Outcome:       "failed",
				Attempt:       1,
				Container:     true,
				RollupMessage: "UI test bundle AppUITests failed",
				Failures:      []string{"UI test bundle AppUITests failed", preventLaunchName},
			},
		},
	}
	containerSpringBoardSummary := &evidence.Summary{
		ParseStatus: "incomplete",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{
				ID:            "AppUITests",
				Suite:         "AppUITests",
				Name:          "AppUITests",
				Outcome:       "failed",
				Attempt:       1,
				Container:     true,
				RollupMessage: "UI test bundle AppUITests failed",
				Failures:      []string{"UI test bundle AppUITests failed", springBoardName},
			},
		},
	}
	containerWithoutRollupTagSummary := &evidence.Summary{
		ParseStatus: "incomplete",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{
				ID:        "AppUITests",
				Suite:     "AppUITests",
				Name:      "AppUITests",
				Outcome:   "failed",
				Attempt:   1,
				Container: true,
				// RollupMessage intentionally empty: arbitrary text resembling a
				// roll-up must not be ignored without structural marking.
				Failures: []string{"UI test bundle AppUITests failed", preventLaunchName},
			},
		},
	}
	containerWithExtraFailureSummary := &evidence.Summary{
		ParseStatus: "incomplete",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{
				ID:            "AppUITests",
				Suite:         "AppUITests",
				Name:          "AppUITests",
				Outcome:       "failed",
				Attempt:       1,
				Container:     true,
				RollupMessage: "UI test bundle AppUITests failed",
				Failures:      []string{"UI test bundle AppUITests failed", preventLaunchName, "Uncaught exception in suite teardown"},
			},
		},
	}
	pseudoWithExtraFailureSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       2,
		Passed:      1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{ID: "Suite/pseudo", Suite: "Suite", Name: preventLaunchName, Outcome: "failed", Attempt: 1, Failures: []string{"Uncaught exception in suite teardown"}},
		},
	}
	compoundMessageSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{
				ID:       "Suite/pseudo",
				Suite:    "Suite",
				Name:     "Failed to install or launch the test runner.",
				Outcome:  "failed",
				Attempt:  1,
				Failures: []string{`Launch prevented due to "prevent launch" assertion; Uncaught exception in suite teardown`},
			},
		},
	}
	compoundSpringBoardSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{
				ID:       "Suite/pseudo",
				Suite:    "Suite",
				Name:     "Failed to install or launch the test runner.",
				Outcome:  "failed",
				Attempt:  1,
				Failures: []string{"The system shell (SpringBoard:42198) probably crashed. Uncaught exception in suite teardown"},
			},
		},
	}
	invalidSummary := &evidence.Summary{
		ParseStatus: "invalid",
		Cases:       []evidence.TestCase{},
	}
	realFailureAlongsideSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       3,
		Passed:      1,
		Failed:      2,
		Cases: []evidence.TestCase{
			{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
			{ID: "Suite/testRealFail()", Suite: "Suite", Name: "testRealFail()", Outcome: "failed", Attempt: 1, Failures: []string{"assertion failed"}},
			{ID: "Suite/pseudo", Suite: "Suite", Name: preventLaunchName, Outcome: "failed", Attempt: 1},
		},
	}
	realFailureAloneSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       1,
		Failed:      1,
		Cases: []evidence.TestCase{
			{ID: "Suite/testRealFail()", Suite: "Suite", Name: "testRealFail()", Outcome: "failed", Attempt: 1, Failures: []string{preventLaunchName}},
		},
	}
	inconsistentSummary := &evidence.Summary{
		ParseStatus: "parsed",
		Tests:       1,
		Failed:      1,
		Cases:       []evidence.TestCase{},
	}

	for _, tc := range []struct {
		name           string
		kind           model.Kind
		exitCode       int
		output         string
		summary        *evidence.Summary
		noResultBundle bool
		want           bool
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
			name:     "positive request to open framing",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: requestToOpenName, Outcome: "failed", Attempt: 1},
				},
			},
			want: true,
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
			name:     "positive springboard crash only runner node failed",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   springBoardCrashLog,
			summary:  springBoardSummary,
			want:     true,
		},
		{
			name:     "positive springboard crash incomplete shard after passing tests",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   springBoardCrashLog,
			summary:  springBoardIncompleteShardSummary,
			want:     true,
		},
		{
			name:     "positive multiple pseudo nodes across both signatures",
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
			name:     "positive container diagnostic springboard crash",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   springBoardCrashLog,
			summary:  containerSpringBoardSummary,
			want:     true,
		},
		{
			name:           "positive nil summary when no result bundle was produced",
			kind:           model.SimulatorUITest,
			exitCode:       65,
			output:         realLog,
			summary:        nil,
			noResultBundle: true,
			want:           true,
		},
		{
			name:           "positive nil summary springboard crash no result bundle",
			kind:           model.SimulatorUITest,
			exitCode:       65,
			output:         springBoardCrashLog,
			summary:        nil,
			noResultBundle: true,
			want:           true,
		},
		{
			name:           "negative nil summary from extractor error",
			kind:           model.SimulatorUITest,
			exitCode:       65,
			output:         realLog,
			summary:        nil,
			noResultBundle: false,
			want:           false,
		},
		{
			name:     "negative invalid parse status",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  invalidSummary,
			want:     false,
		},
		{
			name:     "negative generic install-or-launch heading without specific marker",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  genericHeadingOnlySummary,
			want:     false,
		},
		{
			name:     "negative container without structural rollup mark",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  containerWithoutRollupTagSummary,
			want:     false,
		},
		{
			name:     "negative pseudo case with independent suite diagnostic",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  pseudoWithExtraFailureSummary,
			want:     false,
		},
		{
			name:     "negative container with independent suite diagnostic",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  containerWithExtraFailureSummary,
			want:     false,
		},
		{
			name:     "negative compound prevent-launch failure message",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   realLog,
			summary:  compoundMessageSummary,
			want:     false,
		},
		{
			name:     "negative compound springboard failure message",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   springBoardCrashLog,
			summary:  compoundSpringBoardSummary,
			want:     false,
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
			name:     "negative only springboard crash without runner launch heading",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   "The system shell (SpringBoard:42198) probably crashed.\n",
			summary:  springBoardSummary,
			want:     false,
		},
		{
			name:     "negative springboard crash with non-numeric pid",
			kind:     model.SimulatorUITest,
			exitCode: 65,
			output:   "Failed to install or launch the test runner.\nThe system shell (SpringBoard:abc) probably crashed.\n",
			summary:  springBoardSummary,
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
			var scanner runnerLaunchScanner
			w := scanner.wrap(io.Discard)
			for i := 0; i < len(tc.output); i += 13 {
				end := min(i+13, len(tc.output))
				if _, err := io.WriteString(w, tc.output[i:end]); err != nil {
					t.Fatal(err)
				}
			}
			if got := classifyRunnerLaunchRefused(tc.kind, tc.exitCode, scanner.matched(), tc.summary, tc.noResultBundle); got != tc.want {
				t.Fatalf("classifyRunnerLaunchRefused = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRunnerLaunchStreamSplitWrites(t *testing.T) {
	var stdout, stderr runnerLaunchStream
	var seenFailed, seenSpecific bool
	msg1 := "prefix " + runnerLaunchFailedMarker + " suffix"
	for i := 0; i < len(msg1); i++ {
		stdout.observe([]byte{msg1[i]}, &seenFailed, &seenSpecific)
	}
	if !seenFailed || seenSpecific {
		t.Fatalf("after first marker: failed=%v specific=%v", seenFailed, seenSpecific)
	}
	msg2 := "stderr " + runnerLaunchPreventedMarker + " end"
	for i := 0; i < len(msg2); i += 7 {
		end := min(i+7, len(msg2))
		stderr.observe([]byte(msg2[i:end]), &seenFailed, &seenSpecific)
	}
	if !seenFailed || !seenSpecific {
		t.Fatalf("after second marker: failed=%v specific=%v", seenFailed, seenSpecific)
	}

	for _, msg := range []string{
		"Simulator device failed to launch com.example.app.uitests.xctrunner. The system shell (SpringBoard:98765) probably crashed.",
		"Simulator device failed to launch com.example.app.uitests.xctrunner. The system shell probably crashed.",
		"No such process. (Underlying Error: Application launch for 'com.example.app' did not return a process handle nor launch error.",
	} {
		var stream runnerLaunchStream
		seenFailed, seenSpecific = true, false
		for i := 0; i < len(msg); i += 5 {
			end := min(i+5, len(msg))
			stream.observe([]byte(msg[i:end]), &seenFailed, &seenSpecific)
		}
		if !seenSpecific {
			t.Fatalf("split marker not matched: %s", msg)
		}
	}
}

// #237 redesign: a simulator_ui_test job whose run command exits non-zero with
// a runner-launch refusal/SpringBoard-crash signature and no real test failures
// stays failed with its real exit code, error, logs and test evidence, and sets
// InfraRetry=runner_launch_refused. A real test failure alongside the signature
// stays failed with no retry hint.
func TestRunnerLaunchRefusedJobEndsFailedWithHintPreservingEvidence(t *testing.T) {
	const (
		pseudoReport      = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","children":[{"nodeType":"Test Suite","name":"Suite","children":[{"nodeType":"Test Case","name":"testPassed()","nodeIdentifier":"AppUITests/Suite/testPassed()","result":"Passed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. Failure Reason: Launch prevented due to \"prevent launch\" assertion)","nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`
		springBoardReport = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","children":[{"nodeType":"Test Suite","name":"Suite","children":[{"nodeType":"Test Case","name":"testPassed()","nodeIdentifier":"AppUITests/Suite/testPassed()","result":"Passed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. The system shell (SpringBoard:42198) probably crashed. (Underlying Error: XPC error received on message reply handler))","nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`
		mixedReport       = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","children":[{"nodeType":"Test Suite","name":"Suite","children":[{"nodeType":"Test Case","name":"testRealFail()","nodeIdentifier":"AppUITests/Suite/testRealFail()","result":"Failed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. Failure Reason: Launch prevented due to \"prevent launch\" assertion)","nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`
	)
	const (
		preventStderr     = "AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.other.uitests.xctrunner.\nFailure Reason: Launch prevented due to \"prevent launch\" assertion\n** TEST EXECUTE FAILED **\n"
		springBoardStderr = "AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.other.uitests.xctrunner. The system shell (SpringBoard:42198) probably crashed. (Underlying Error: XPC error received on message reply handler)))\n** TEST EXECUTE FAILED **\n"
	)
	for _, tc := range []struct {
		name     string
		report   string
		stderr   string
		wantHint model.InfraRetry
	}{
		{"prevent launch pseudo failure only", pseudoReport, preventStderr, model.InfraRetryRunnerLaunchRefused},
		{"springboard crash pseudo failure only", springBoardReport, springBoardStderr, model.InfraRetryRunnerLaunchRefused},
		{"real failure alongside pseudo", mixedReport, preventStderr, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{tests: tc.report}
			runner.hook = func(_ context.Context, c Command, stdout, stderr io.Writer) (bool, ProcessResult, error) {
				if slices.Contains(c.Args, "test-without-building") {
					if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
						_ = os.MkdirAll(bundle, 0700)
					}
					_, _ = io.WriteString(stderr, tc.stderr)
					return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
				}
				return false, ProcessResult{}, nil
			}
			engine := engineFixture(t, runner)
			source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
			result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
			if result.State != model.Failed || !result.CleanupOK {
				t.Fatalf("state=%s cleanup_ok=%v reason=%q err=%v, want failed with cleanup_ok", result.State, result.CleanupOK, result.Reason, err)
			}
			if result.ExitCode == nil || *result.ExitCode != 65 {
				t.Fatalf("exit_code=%v, want 65", result.ExitCode)
			}
			if err == nil || !strings.Contains(err.Error(), "exit 65") {
				t.Fatalf("original exit error not preserved: err=%v reason=%q", err, result.Reason)
			}
			if result.InfraRetry != tc.wantHint {
				t.Fatalf("infra_retry=%q, want %q", result.InfraRetry, tc.wantHint)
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

func TestRunnerLaunchRefusedFailureBoundaries(t *testing.T) {
	const (
		pseudoReport = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","children":[{"nodeType":"Test Suite","name":"Suite","children":[{"nodeType":"Test Case","name":"testPassed()","nodeIdentifier":"AppUITests/Suite/testPassed()","result":"Passed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. Failure Reason: Launch prevented due to \"prevent launch\" assertion)","nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`
		suiteReport  = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","result":"Failed","children":[{"nodeType":"Test Suite","name":"Suite","result":"Failed","children":[{"nodeType":"Failure Message","name":"Uncaught exception in suite teardown"},{"nodeType":"Test Case","name":"testPassed()","nodeIdentifier":"AppUITests/Suite/testPassed()","result":"Passed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. Failure Reason: Launch prevented due to \"prevent launch\" assertion)","nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`
		truncReport  = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"Test Case","name":"testRealFail()","result":"Failed"`
	)
	writeMarkers := func(stderr io.Writer) {
		_, _ = io.WriteString(stderr, "AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.other.uitests.xctrunner.\n")
		_, _ = io.WriteString(stderr, "Failure Reason: Launch prevented due to \"prevent launch\" assertion\n** TEST EXECUTE FAILED **\n")
	}

	t.Run("lockfile_mutation", func(t *testing.T) {
		runner := &fakeRunner{tests: pseudoReport}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				if err := os.WriteFile(filepath.Join(c.Dir, "Package.resolved"), []byte("{\"version\":3}\n"), 0600); err != nil {
					return true, ProcessResult{ExitCode: 65, CleanupOK: true}, err
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{
			".macserve.json":   parallelConfig,
			"Package.resolved": "{\"version\":2}\n",
		})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q err=%v, want failed without hint", result.State, result.InfraRetry, err)
		}
		if err == nil || !strings.Contains(err.Error(), "tracked dependency lockfile mutated") {
			t.Fatalf("expected lockfile mutation error retained, got err=%v reason=%q", err, result.Reason)
		}
	})

	t.Run("memory_limit_kill", func(t *testing.T) {
		runner := &fakeRunner{tests: pseudoReport}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 137, Signal: "SIGKILL", CleanupOK: true}, fmt.Errorf("%w: sampled 2048 MiB, budget 1024 MiB", ErrMemoryLimit)
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q err=%v, want failed without hint", result.State, result.InfraRetry, err)
		}
		if !errors.Is(err, ErrMemoryLimit) {
			t.Fatalf("expected ErrMemoryLimit retained, got err=%v reason=%q", err, result.Reason)
		}
	})

	t.Run("invalid_report", func(t *testing.T) {
		runner := &fakeRunner{tests: truncReport}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q err=%v, want failed without hint", result.State, result.InfraRetry, err)
		}
		if !errors.Is(err, evidence.ErrInvalidTests) {
			t.Fatalf("expected ErrInvalidTests retained, got err=%v reason=%q", err, result.Reason)
		}
	})

	t.Run("missing_report_from_extractor_error", func(t *testing.T) {
		runner := &fakeRunner{tests: pseudoReport}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			if filepath.Base(c.Executable) == "xcresulttool" {
				return true, ProcessResult{ExitCode: 1, CleanupOK: true}, errors.New("xcresulttool crashed")
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q err=%v, want failed without hint", result.State, result.InfraRetry, err)
		}
		if err == nil || !strings.Contains(err.Error(), "xcresulttool crashed") {
			t.Fatalf("expected extractor error retained, got err=%v reason=%q", err, result.Reason)
		}
		if result.Summary != nil {
			t.Fatalf("expected nil summary on extractor failure, got %+v", result.Summary)
		}
	})

	t.Run("suite_failure_attached_to_pseudo_case", func(t *testing.T) {
		runner := &fakeRunner{tests: suiteReport}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q err=%v, want failed without hint", result.State, result.InfraRetry, err)
		}
		if err == nil || !strings.Contains(err.Error(), "test evidence contains failed tests") {
			t.Fatalf("expected failed tests error retained, got err=%v reason=%q", err, result.Reason)
		}
		if result.Summary == nil || result.Summary.Failed != 1 {
			t.Fatalf("expected summary with 1 failure preserved, got %+v", result.Summary)
		}
	})
}

// Ported review-239 probes: every case stays failed with its original error
// (never rewritten to cancelled) and sets InfraRetry only when proven.
func TestReview239Execute(t *testing.T) {
	const (
		twoRunnerSigningReport = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","children":[{"nodeType":"Test Suite","name":"Suite","children":[{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. Failure Reason: Launch prevented due to \"prevent launch\" assertion)","nodeIdentifier":"AppUITests/Suite/runner1","result":"Failed"},{"nodeType":"Test Case","name":"Failed to install or launch the test runner. (Underlying Error: Code signature verification failed)","nodeIdentifier":"AppUITests/Suite/runner2","result":"Failed","children":[{"nodeType":"Failure Message","name":"Failed to install or launch the test runner. (Underlying Error: Code signature verification failed)"}]}]}]}]}`
		compoundFailureReport  = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","result":"Failed","children":[{"nodeType":"Test Suite","name":"Suite","result":"Failed","children":[{"nodeType":"Test Case","name":"Failed to install or launch the test runner.","nodeIdentifier":"AppUITests/Suite/runner1","result":"Failed","children":[{"nodeType":"Failure Message","name":"Launch prevented due to \"prevent launch\" assertion; Uncaught exception in suite teardown"}]}]}]}]}`
	)
	writeMarkers := func(stderr io.Writer) {
		_, _ = io.WriteString(stderr, "AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner.\n")
		_, _ = io.WriteString(stderr, "Failure Reason: Launch prevented due to \"prevent launch\" assertion\n** TEST EXECUTE FAILED **\n")
	}

	t.Run("another_runner_launch_failed_signing", func(t *testing.T) {
		runner := &fakeRunner{tests: twoRunnerSigningReport}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q reason=%q err=%v, want failed without hint", result.State, result.InfraRetry, result.Reason, err)
		}
		if err == nil || !strings.Contains(err.Error(), "test evidence contains failed tests") {
			t.Fatalf("expected original test failure preserved, got err=%v", err)
		}
	})

	t.Run("compound_failure_message", func(t *testing.T) {
		runner := &fakeRunner{tests: compoundFailureReport}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q reason=%q err=%v, want failed without hint", result.State, result.InfraRetry, result.Reason, err)
		}
		if err == nil || !strings.Contains(err.Error(), "test evidence contains failed tests") {
			t.Fatalf("expected original test failure preserved, got err=%v", err)
		}
	})

	t.Run("no_bundle_unrelated_extractor_error", func(t *testing.T) {
		// Bundle absence is decided before invoking xcresulttool (#240), so an
		// absent bundle never invokes the extractor, stays failed with its
		// original errors, and records the retry hint.
		runner := &fakeRunner{}
		extractorCalled := false
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			if filepath.Base(c.Executable) == "xcresulttool" {
				extractorCalled = true
				return true, ProcessResult{ExitCode: 64, CleanupOK: true}, nil
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || extractorCalled || result.InfraRetry != model.InfraRetryRunnerLaunchRefused {
			t.Fatalf("got state=%s extractorCalled=%v infra_retry=%q reason=%q err=%v, want failed without extractor call and with hint", result.State, extractorCalled, result.InfraRetry, result.Reason, err)
		}
		if err == nil || !strings.Contains(err.Error(), "result bundle missing") {
			t.Fatalf("expected missing bundle error preserved, got err=%v", err)
		}
	})

	t.Run("present_bundle_unrelated_extractor_error", func(t *testing.T) {
		// When results.xcresult exists, any extractor failure is treated as
		// not proven: job stays failed with original error and no hint.
		runner := &fakeRunner{}
		runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
			if slices.Contains(c.Args, "test-without-building") {
				if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
					_ = os.MkdirAll(bundle, 0700)
				}
				writeMarkers(stderr)
				return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
			}
			if filepath.Base(c.Executable) == "xcresulttool" {
				return true, ProcessResult{ExitCode: 64, CleanupOK: true}, nil
			}
			return false, ProcessResult{}, nil
		}
		engine := engineFixture(t, runner)
		source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
		result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
		if result.State != model.Failed || result.InfraRetry != "" {
			t.Fatalf("got state=%s infra_retry=%q reason=%q err=%v, want failed without hint", result.State, result.InfraRetry, result.Reason, err)
		}
	})
}

func TestReview241RunnerDiagnosticBoundaries(t *testing.T) {
	const preventLaunchName = `Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner. Failure Reason: Launch prevented due to "prevent launch" assertion)`
	writeMarkers := func(stderr io.Writer) {
		_, _ = io.WriteString(stderr, "AppUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.example.app.uitests.xctrunner.\n")
		_, _ = io.WriteString(stderr, "Failure Reason: Launch prevented due to \"prevent launch\" assertion\n** TEST EXECUTE FAILED **\n")
	}

	suiteReportWithFailure := func(extra string) string {
		return fmt.Sprintf(`{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"UI test bundle","name":"AppUITests","result":"Failed","children":[{"nodeType":"Test Suite","name":"Suite","result":"Failed","children":[{"nodeType":"Failure Message","name":%q},{"nodeType":"Test Case","name":"testPassed()","nodeIdentifier":"AppUITests/Suite/testPassed()","result":"Passed"},{"nodeType":"Test Case","name":%q,"nodeIdentifier":"AppUITests/Suite/Failed to install or launch the test runner","result":"Failed"}]}]}]}`, extra, preventLaunchName)
	}

	for _, tc := range []struct {
		name         string
		extraFailure string
	}{
		{
			name:         "underlying_error_code_signature",
			extraFailure: "Underlying Error: Code signature verification failed",
		},
		{
			name:         "simulator_failed_to_launch_code_signature",
			extraFailure: "Simulator device failed to launch com.example.other.uitests.xctrunner because its code signature could not be verified",
		},
		{
			name:         "underlying_error_provisioning_profile",
			extraFailure: "Underlying Error: Provisioning profile does not match signing identity",
		},
		{
			name:         "failed_to_install_heading_with_signing_error",
			extraFailure: "Failed to install or launch the test runner. (Underlying Error: Code signature verification failed)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeRunner{tests: suiteReportWithFailure(tc.extraFailure)}
			runner.hook = func(_ context.Context, c Command, _, stderr io.Writer) (bool, ProcessResult, error) {
				if slices.Contains(c.Args, "test-without-building") {
					if bundle := argValue(c.Args, "-resultBundlePath"); bundle != "" {
						_ = os.MkdirAll(bundle, 0700)
					}
					writeMarkers(stderr)
					return true, ProcessResult{ExitCode: 65, CleanupOK: true}, nil
				}
				return false, ProcessResult{}, nil
			}
			engine := engineFixture(t, runner)
			source, data := checkoutFixture(t, map[string]string{".macserve.json": parallelConfig})
			result, err := engine.Execute(context.Background(), parallelUITestJob(t, ""), source, bytes.NewReader(data), nil, nil)
			if result.State != model.Failed || result.InfraRetry != "" {
				t.Fatalf("got state=%s infra_retry=%q err=%v, want failed without hint", result.State, result.InfraRetry, err)
			}
		})
	}
}

// #279: real xcodebuild runner-launch pseudo-nodes name the non-container case
// "<Target>-Runner encountered an error" with the diagnostic in Failures, or
// carry the specific marker deeper in the nested message. An SBMainWorkspace
// denial alone (no prevent-launch or SpringBoard marker) is not specific
// enough and still fails.
func TestClassifyRunnerEncounteredErrorPseudoNode(t *testing.T) {
	const (
		preventLaunchLog = `HerdrUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr.uitests.xctrunner. The request was denied by service delegate (SBMainWorkspace).
Failure Reason: Launch prevented due to "prevent launch" assertion
BSErrorCodeDescription = RequestDenied;
** TEST EXECUTE FAILED **
`
		springBoardLog = `HerdrUITests-Runner encountered an error (Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr.uitests.xctrunner. The system shell (SpringBoard:42198) probably crashed. (Underlying Error: XPC error received on message reply handler)))
Error Domain=FBSOpenApplicationServiceErrorDomain Code=5
BSErrorCodeDescription = InvalidResponse;
** TEST EXECUTE FAILED **
`
		runnerNodeName     = "HerdrUITests-Runner encountered an error"
		preventLaunchMsg   = `Launch prevented due to "prevent launch" assertion`
		springBoardMsg     = `Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr.uitests.xctrunner. The system shell (SpringBoard:42198) probably crashed. (Underlying Error: XPC error received on message reply handler))`
		sbWorkspaceSimMsg  = `Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr.uitests.xctrunner. The request was denied by service delegate (SBMainWorkspace).)`
		sbWorkspaceOpenMsg = `Failed to install or launch the test runner. (Underlying Error: The request to open "com.jerryfane.herdr.uitests.xctrunner" failed. The request was denied by service delegate (SBMainWorkspace).)`
		sbWorkspacePrevMsg = `The request to open "com.jerryfane.herdr.uitests.xctrunner" failed. The request was denied by service delegate (SBMainWorkspace). Failure Reason: Launch prevented due to "prevent launch" assertion`
	)

	for _, tc := range []struct {
		name    string
		output  string
		summary *evidence.Summary
		want    bool
	}{
		{
			name:   "positive_j_12429891_runner_encountered_error_prevent_launch",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       229,
				Passed:      228,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{preventLaunchMsg}},
				},
			},
			want: true,
		},
		{
			name:   "positive_j_5e9143bf_runner_encountered_error_springboard_crash",
			output: springBoardLog,
			summary: &evidence.Summary{
				ParseStatus: "incomplete",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{springBoardMsg}},
				},
			},
			want: true,
		},
		{
			name:   "negative_runner_encountered_error_sbmainworkspace_denial_alone",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       229,
				Passed:      228,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{sbWorkspaceSimMsg}},
				},
			},
			want: false,
		},
		{
			name:   "negative_failed_to_install_heading_sbmainworkspace_denial_alone",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       229,
				Passed:      228,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
					{ID: "Suite/runner", Suite: "Suite", Name: "Failed to install or launch the test runner.", Outcome: "failed", Attempt: 1, Failures: []string{sbWorkspaceOpenMsg}},
				},
			},
			want: false,
		},
		{
			name:   "positive_j_8da90e7f_runner_encountered_error_sbmainworkspace_and_prevent_launch",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       230,
				Passed:      229,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{sbWorkspacePrevMsg}},
				},
			},
			want: true,
		},
		{
			name:   "negative_runner_encountered_error_with_signing_failure",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{"Failed to install or launch the test runner. (Underlying Error: Code signature verification failed)"}},
				},
			},
			want: false,
		},
		{
			name:   "negative_runner_encountered_error_with_non_launch_message",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{"Assertion failed: expected true"}},
				},
			},
			want: false,
		},
		{
			name:   "negative_runner_encountered_error_generic_heading_only",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{"Failed to install or launch the test runner."}},
				},
			},
			want: false,
		},
		{
			name:   "negative_runner_encountered_error_empty_failures",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1},
				},
			},
			want: false,
		},
		{
			name:   "negative_runner_encountered_error_with_extra_non_launch_failure",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{preventLaunchMsg, "Uncaught exception in suite teardown"}},
				},
			},
			want: false,
		},
		{
			name:   "negative_runner_encountered_error_with_compound_message",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{preventLaunchMsg + "; Uncaught exception in suite teardown"}},
				},
			},
			want: false,
		},
		{
			name:   "negative_runner_encountered_error_alongside_genuine_failure",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       3,
				Passed:      1,
				Failed:      2,
				Cases: []evidence.TestCase{
					{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
					{ID: "Suite/testRealFail()", Suite: "Suite", Name: "testRealFail()", Outcome: "failed", Attempt: 1, Failures: []string{"assertion failed"}},
					{ID: "Suite/runner", Suite: "Suite", Name: runnerNodeName, Outcome: "failed", Attempt: 1, Failures: []string{preventLaunchMsg}},
				},
			},
			want: false,
		},
		{
			name:   "negative_bare_runner_suffix_without_target",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/runner", Suite: "Suite", Name: "-Runner encountered an error", Outcome: "failed", Attempt: 1, Failures: []string{preventLaunchMsg}},
				},
			},
			want: false,
		},
		{
			name:   "negative_real_test_with_sbmainworkspace_message",
			output: preventLaunchLog,
			summary: &evidence.Summary{
				ParseStatus: "parsed",
				Tests:       1,
				Failed:      1,
				Cases: []evidence.TestCase{
					{ID: "Suite/testRealFail()", Suite: "Suite", Name: "testRealFail()", Outcome: "failed", Attempt: 1, Failures: []string{sbWorkspaceSimMsg}},
				},
			},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var scanner runnerLaunchScanner
			if _, err := io.WriteString(scanner.wrap(io.Discard), tc.output); err != nil {
				t.Fatal(err)
			}
			if got := classifyRunnerLaunchRefused(model.SimulatorUITest, 65, scanner.matched(), tc.summary, false); got != tc.want {
				t.Fatalf("classifyRunnerLaunchRefused = %v, want %v", got, tc.want)
			}
		})
	}
}

// App-hosted tests (herdrup HerdrFontTests) launch the app itself, so the
// refused launch is named after the app, without "-Runner" (j_9a0f2554).
func TestClassifyAppHostEncounteredError(t *testing.T) {
	const name = "Herdr encountered an error"
	// herdrup j_a4c49fb8, 2026-12-24.
	const noProcess = `Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr. No such process. (Underlying Error: Application launch for 'com.jerryfane.herdr' did not return a process handle nor launch error. No such process))`
	const crash = `Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr. The system shell (SpringBoard:20974) probably crashed. (Underlying Error: The request to open "com.jerryfane.herdr" failed. The system shell (SpringBoard:20974) probably crashed. (Underlying Error: The operation couldn’t be completed. XPC error received on message reply handler)))`
	for _, tc := range []struct {
		label, name, msg string
		want             bool
	}{
		{"SpringBoard crash", name, crash, true},
		{"SpringBoard crash without a PID", name, strings.ReplaceAll(crash, " (SpringBoard:20974)", ""), true},
		{"launch without a process", name, noProcess, true},
		{"launch without a process beside another error", name, noProcess + " Herdr crashed in HerdrFontTests.testGlyphs()", false},
		{"no such process alone", name, "Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr. No such process)", false},
		{"app crash", name, "Herdr crashed in HerdrFontTests.testGlyphs()", false},
		{"launch failure of unknown cause", name, "Failed to install or launch the test runner. (Underlying Error: The code signature is invalid)", false},
		{"crash beside another error", name, crash + " Herdr crashed in HerdrFontTests.testGlyphs()", false},
		{"no target name", " encountered an error", crash, false},
		{"test that quotes the crash", "testGlyphs()", crash, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			summary := &evidence.Summary{ParseStatus: "incomplete", Tests: 32, Passed: 31, Failed: 1, Cases: []evidence.TestCase{
				{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
				{ID: tc.name, Suite: "Herdr/HerdrFontTests/System Failures", Name: tc.name, Outcome: "failed", Attempt: 1, Failures: []string{tc.msg}},
			}}
			if got := classifyRunnerLaunchRefused(model.SimulatorUITest, 65, true, summary, false); got != tc.want {
				t.Fatalf("classified %v, want %v: %q", got, tc.want, tc.msg)
			}
		})
	}
}

// #279: the exact xcresult failure messages of the Studio jobs (macserve
// results API, 2026-12-21; j_12429891 and j_8da90e7f carried the same message
// as j_2b962484), with the log heading xcodebuild prints for them.
// Each was the only failure of its job and was not re-run automatically.
func TestClassifyRunnerEncounteredErrorStudioMessages(t *testing.T) {
	const name = "HerdrUITests-Runner encountered an error"
	for _, tc := range []struct{ job, msg string }{
		{"j_2b962484", "Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr.uitests.xctrunner. The request was denied by service delegate (SBMainWorkspace). (Underlying Error: The request to open \"com.jerryfane.herdr.uitests.xctrunner\" failed. The request was denied by service delegate (SBMainWorkspace). (Underlying Error: The operation couldn’t be completed. The process failed to launch. (Underlying Error: The operation couldn’t be completed. Launch prevented due to \"prevent launch\" assertion))))"},
		{"j_5e9143bf", "Failed to install or launch the test runner. (Underlying Error: Simulator device failed to launch com.jerryfane.herdr.uitests.xctrunner. The system shell (SpringBoard:15110) probably crashed. (Underlying Error: The request to open \"com.jerryfane.herdr.uitests.xctrunner\" failed. The system shell (SpringBoard:15110) probably crashed. (Underlying Error: The operation couldn’t be completed. XPC error received on message reply handler)))"},
	} {
		t.Run(tc.job, func(t *testing.T) {
			var scanner runnerLaunchScanner
			if _, err := io.WriteString(scanner.wrap(io.Discard), name+" ("+tc.msg+")\n** TEST EXECUTE FAILED **\n"); err != nil {
				t.Fatal(err)
			}
			summary := &evidence.Summary{ParseStatus: "parsed", Tests: 229, Passed: 228, Failed: 1, Cases: []evidence.TestCase{
				{ID: "Suite/testA()", Suite: "Suite", Name: "testA()", Outcome: "passed", Attempt: 1},
				{ID: "Suite/runner", Suite: "Suite", Name: name, Outcome: "failed", Attempt: 1, Failures: []string{tc.msg}},
			}}
			if !classifyRunnerLaunchRefused(model.SimulatorUITest, 65, scanner.matched(), summary, false) {
				t.Fatalf("not classified as a runner-launch refusal: %q", tc.msg)
			}
		})
	}
}
