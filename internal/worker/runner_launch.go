package worker

import (
	"bytes"
	"io"
	"strings"
	"sync"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
)

const (
	runnerLaunchFailedMarker    = "Failed to install or launch the test runner"
	runnerLaunchPreventedMarker = `Launch prevented due to "prevent launch" assertion`
	runnerLaunchOverlap         = max(len(runnerLaunchFailedMarker), len(runnerLaunchPreventedMarker)) - 1
)

var (
	runnerLaunchFailedBytes    = []byte(runnerLaunchFailedMarker)
	runnerLaunchPreventedBytes = []byte(runnerLaunchPreventedMarker)
)

// classifyRunnerLaunchRefused reports whether a simulator_ui_test job that
// ended with an ordinary non-zero exit and both runner-launch refusal markers
// has test evidence consistent with no failure other than the refused runner
// launch (#237). A nil summary counts only when noResultBundle proves no
// results.xcresult was produced, distinct from an extractor failure.
func classifyRunnerLaunchRefused(kind model.Kind, exitCode int, hasMarkers bool, summary *evidence.Summary, noResultBundle bool) bool {
	if kind != model.SimulatorUITest || exitCode <= 0 || !hasMarkers {
		return false
	}
	if summary == nil {
		return noResultBundle
	}
	if summary.ParseStatus != "parsed" && summary.ParseStatus != "incomplete" {
		return false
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
	if summary.Failed != failedSeen {
		return false
	}
	return true
}

func isRunnerLaunchDiagnostic(msg string) bool {
	return strings.Contains(msg, runnerLaunchFailedMarker) || strings.Contains(msg, runnerLaunchPreventedMarker)
}

func isContainerRollupMessage(c evidence.TestCase, msg string) bool {
	if c.ID == "" {
		return false
	}
	suffix := " " + c.ID + " failed"
	if !strings.HasSuffix(msg, suffix) {
		return false
	}
	switch strings.TrimSuffix(msg, suffix) {
	case "Test Plan", "Unit test bundle", "UI test bundle", "Test Suite", "Device", "Test Plan Configuration", "Arguments":
		return true
	default:
		return false
	}
}

func isRunnerLaunchPseudoNode(c evidence.TestCase) bool {
	if !c.Container {
		if !strings.Contains(c.Name, runnerLaunchFailedMarker) {
			return false
		}
		for _, msg := range c.Failures {
			if !isRunnerLaunchDiagnostic(msg) {
				return false
			}
		}
		return true
	}
	sawLaunchMarker := false
	for _, msg := range c.Failures {
		if strings.Contains(msg, runnerLaunchFailedMarker) {
			sawLaunchMarker = true
			continue
		}
		if isRunnerLaunchDiagnostic(msg) || isContainerRollupMessage(c, msg) {
			continue
		}
		return false
	}
	return sawLaunchMarker
}

// runnerLaunchScanner tracks whether both runner-launch refusal markers have
// appeared across wrapped output streams of a simulator_ui_test run command.
type runnerLaunchScanner struct {
	mu            sync.Mutex
	seenFailed    bool
	seenPrevented bool
}

func (s *runnerLaunchScanner) wrap(w io.Writer) io.Writer {
	return &runnerLaunchWriter{dst: w, scanner: s}
}

func (s *runnerLaunchScanner) matched() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seenFailed && s.seenPrevented
}

func (s *runnerLaunchScanner) observe(stream *runnerLaunchStream, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stream.observe(data, &s.seenFailed, &s.seenPrevented)
}

type runnerLaunchWriter struct {
	dst     io.Writer
	scanner *runnerLaunchScanner
	stream  runnerLaunchStream
}

func (w *runnerLaunchWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	if n > 0 {
		w.scanner.observe(&w.stream, p[:n])
	}
	return n, err
}

// runnerLaunchStream scans one output stream incrementally for the two
// runner-launch refusal markers, reusing fixed overlap storage across writes.
type runnerLaunchStream struct {
	tail    [runnerLaunchOverlap]byte
	tailLen int
	window  [2 * runnerLaunchOverlap]byte
}

func (s *runnerLaunchStream) observe(data []byte, seenFailed, seenPrevented *bool) {
	if len(data) == 0 || (*seenFailed && *seenPrevented) {
		return
	}
	if s.tailLen > 0 {
		prefixLen := min(len(data), runnerLaunchOverlap)
		n := copy(s.window[:], s.tail[:s.tailLen])
		n += copy(s.window[n:], data[:prefixLen])
		window := s.window[:n]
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
		s.tailLen = 0
		return
	}
	if len(data) >= runnerLaunchOverlap {
		s.tailLen = copy(s.tail[:], data[len(data)-runnerLaunchOverlap:])
		return
	}
	total := s.tailLen + len(data)
	if total <= runnerLaunchOverlap {
		s.tailLen += copy(s.tail[s.tailLen:], data)
		return
	}
	keep := runnerLaunchOverlap - len(data)
	copy(s.tail[:keep], s.tail[s.tailLen-keep:s.tailLen])
	copy(s.tail[keep:], data)
	s.tailLen = runnerLaunchOverlap
}
