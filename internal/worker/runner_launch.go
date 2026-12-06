package worker

import (
	"bytes"
	"strings"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
)

const (
	runnerLaunchFailedMarker    = "Failed to install or launch the test runner"
	runnerLaunchPreventedMarker = `Launch prevented due to "prevent launch" assertion`
)

var (
	runnerLaunchFailedBytes    = []byte(runnerLaunchFailedMarker)
	runnerLaunchPreventedBytes = []byte(runnerLaunchPreventedMarker)
	runnerLaunchOverlap        = max(len(runnerLaunchFailedBytes), len(runnerLaunchPreventedBytes)) - 1
)

// isRunnerLaunchRefused reports whether a job ended because the iOS simulator
// refused to launch the XCTest runner app (#237): a simulator_ui_test job
// whose run command exited non-zero, whose output contains both runner-launch
// refusal markers, and whose parsed test results contain no failed test other
// than the runner-launch pseudo node(s).
func isRunnerLaunchRefused(kind model.Kind, exitCode int, output string, summary *evidence.Summary) bool {
	hasMarkers := strings.Contains(output, runnerLaunchFailedMarker) && strings.Contains(output, runnerLaunchPreventedMarker)
	return classifyRunnerLaunchRefused(kind, exitCode, hasMarkers, summary)
}

func classifyRunnerLaunchRefused(kind model.Kind, exitCode int, hasMarkers bool, summary *evidence.Summary) bool {
	if kind != model.SimulatorUITest || exitCode == 0 || !hasMarkers {
		return false
	}
	if summary == nil {
		return true
	}
	failedSeen := 0
	for _, c := range summary.Cases {
		if c.Outcome != "failed" || c.Superseded {
			continue
		}
		failedSeen++
		if !isRunnerLaunchPseudoNode(c) {
			return false
		}
	}
	if summary.Failed > 0 && failedSeen == 0 {
		return false
	}
	return true
}

func isRunnerLaunchPseudoNode(c evidence.TestCase) bool {
	if strings.Contains(c.Name, runnerLaunchFailedMarker) {
		return true
	}
	if c.Container {
		for _, msg := range c.Failures {
			if strings.Contains(msg, runnerLaunchFailedMarker) {
				return true
			}
		}
	}
	return false
}

// runnerLaunchStream scans one output stream incrementally for the two
// runner-launch refusal markers, keeping only a bounded overlap across writes.
type runnerLaunchStream struct {
	tail []byte
}

func (s *runnerLaunchStream) observe(data []byte, seenFailed, seenPrevented *bool) {
	if len(data) == 0 || (*seenFailed && *seenPrevented) {
		return
	}
	if len(s.tail) > 0 {
		prefixLen := min(len(data), runnerLaunchOverlap)
		window := make([]byte, 0, len(s.tail)+prefixLen)
		window = append(window, s.tail...)
		window = append(window, data[:prefixLen]...)
		if !*seenFailed && bytes.Contains(window, runnerLaunchFailedBytes) {
			*seenFailed = true
		}
		if !*seenPrevented && bytes.Contains(window, runnerLaunchPreventedBytes) {
			*seenPrevented = true
		}
	}
	if !*seenFailed && bytes.Contains(data, runnerLaunchFailedBytes) {
		*seenFailed = true
	}
	if !*seenPrevented && bytes.Contains(data, runnerLaunchPreventedBytes) {
		*seenPrevented = true
	}
	if *seenFailed && *seenPrevented {
		s.tail = nil
		return
	}
	if len(data) >= runnerLaunchOverlap {
		s.tail = append(s.tail[:0], data[len(data)-runnerLaunchOverlap:]...)
		return
	}
	s.tail = append(s.tail, data...)
	if len(s.tail) > runnerLaunchOverlap {
		copy(s.tail, s.tail[len(s.tail)-runnerLaunchOverlap:])
		s.tail = s.tail[:runnerLaunchOverlap]
	}
}
