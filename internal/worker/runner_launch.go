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
	springBoardCrashPrefix      = "The system shell (SpringBoard:"
	springBoardCrashSuffix      = ") probably crashed"
	runnerLaunchOverlap         = 64
	maxSpringBoardPIDDigits     = 10
)

var (
	runnerLaunchFailedBytes    = []byte(runnerLaunchFailedMarker)
	runnerLaunchPreventedBytes = []byte(runnerLaunchPreventedMarker)
	springBoardCrashPrefixB    = []byte(springBoardCrashPrefix)
	springBoardCrashSuffixB    = []byte(springBoardCrashSuffix)
)

// classifyRunnerLaunchRefused reports whether a simulator_ui_test job that
// ended with an ordinary non-zero exit and a known simulator runner-launch
// failure signature has test evidence consistent with no failure other than
// that runner-launch failure (#237). A nil summary counts only when
// noResultBundle proves no results.xcresult was produced before invoking the
// extractor, distinct from an extractor failure.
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

func findSpringBoardCrash(s string) (start, end int, ok bool) {
	offset := 0
	for {
		idx := strings.Index(s[offset:], springBoardCrashPrefix)
		if idx < 0 {
			return 0, 0, false
		}
		start = offset + idx
		pos := start + len(springBoardCrashPrefix)
		digits := 0
		for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' && digits < maxSpringBoardPIDDigits {
			pos++
			digits++
		}
		if digits > 0 && strings.HasPrefix(s[pos:], springBoardCrashSuffix) {
			return start, pos + len(springBoardCrashSuffix), true
		}
		offset = start + len(springBoardCrashPrefix)
	}
}

func containsSpringBoardCrash(data []byte) bool {
	offset := 0
	for {
		idx := bytes.Index(data[offset:], springBoardCrashPrefixB)
		if idx < 0 {
			return false
		}
		pos := offset + idx + len(springBoardCrashPrefixB)
		digits := 0
		for pos < len(data) && data[pos] >= '0' && data[pos] <= '9' && digits < maxSpringBoardPIDDigits {
			pos++
			digits++
		}
		if digits > 0 && bytes.HasPrefix(data[pos:], springBoardCrashSuffixB) {
			return true
		}
		offset = offset + idx + len(springBoardCrashPrefixB)
	}
}

func isTrailingErrorPunctuation(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '.', ',', ')', '}', '"', '\'':
		default:
			return false
		}
	}
	return true
}

func isAllowedMarkerPrefix(prefix string) bool {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return true
	}
	for _, allowed := range []string{
		"Failure Reason:",
		"NSLocalizedFailureReason =",
		"NSLocalizedDescription =",
		"Underlying Error:",
	} {
		if strings.HasSuffix(p, allowed) || strings.HasSuffix(p, allowed+` "`) {
			rest := strings.TrimSpace(strings.TrimSuffix(strings.TrimSuffix(p, `"`), allowed))
			if rest == "" || strings.Contains(rest, runnerLaunchFailedMarker) || strings.Contains(rest, "Simulator device failed to launch ") {
				return true
			}
		}
	}
	return strings.Contains(p, runnerLaunchFailedMarker) || strings.Contains(p, "Simulator device failed to launch ")
}

func isAllowedSupportingClause(seg string) bool {
	s := strings.TrimSpace(seg)
	if isTrailingErrorPunctuation(s) {
		return true
	}
	if strings.Contains(s, runnerLaunchFailedMarker) {
		return true
	}
	for _, prefix := range []string{
		"Underlying Error:",
		"Simulator device failed to launch ",
		"The request was denied by service delegate",
		"XPC error received on message reply handler",
		"BSErrorCodeDescription = RequestDenied",
		"BSErrorCodeDescription = InvalidResponse",
		"BSErrorCodeDescription = OperationFailed",
		"FBSOpenApplicationServiceErrorDomain",
		"Domain = FBSOpenApplicationServiceErrorDomain",
		"Error Domain=FBSOpenApplicationServiceErrorDomain",
		"Code = 4",
		"Code = 5",
		"Code=4",
		"Code=5",
	} {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func isAllowedMarkerSuffix(suffix string) bool {
	if isTrailingErrorPunctuation(suffix) {
		return true
	}
	trimmed := strings.TrimLeft(suffix, " \t.,)(\"'")
	trimmed = strings.TrimRight(trimmed, " \t.,)(\"'")
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{
		"Underlying Error: XPC error received on message reply handler",
		"XPC error received on message reply handler",
		"BSErrorCodeDescription = RequestDenied",
		"BSErrorCodeDescription = InvalidResponse",
		"BSErrorCodeDescription = OperationFailed",
		"FBSOpenApplicationServiceErrorDomain",
		"Domain = FBSOpenApplicationServiceErrorDomain",
		"Error Domain=FBSOpenApplicationServiceErrorDomain",
	} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

// inspectRunnerLaunchDiagnostic reports whether msg consists solely of
// runner-launch refusal/crash diagnostic clauses (never a compound message
// containing an unrelated failure) and whether it carries one of the two
// specific markers (prevent-launch assertion or SpringBoard crash).
func inspectRunnerLaunchDiagnostic(msg string) (ok bool, hasSpecific bool) {
	sawClause := false
	for _, line := range strings.FieldsFunc(msg, func(r rune) bool { return r == '\n' || r == '\r' || r == ';' }) {
		seg := strings.TrimSpace(line)
		if isTrailingErrorPunctuation(seg) {
			continue
		}
		sawClause = true
		if idx := strings.Index(seg, runnerLaunchPreventedMarker); idx >= 0 {
			prefix := seg[:idx]
			suffix := seg[idx+len(runnerLaunchPreventedMarker):]
			if !isAllowedMarkerPrefix(prefix) || !isAllowedMarkerSuffix(suffix) {
				return false, false
			}
			hasSpecific = true
			continue
		}
		if start, end, found := findSpringBoardCrash(seg); found {
			prefix := seg[:start]
			suffix := seg[end:]
			if !isAllowedMarkerPrefix(prefix) || !isAllowedMarkerSuffix(suffix) {
				return false, false
			}
			hasSpecific = true
			continue
		}
		if isAllowedSupportingClause(seg) {
			continue
		}
		return false, false
	}
	return sawClause, hasSpecific
}

func isRunnerLaunchPseudoNode(c evidence.TestCase) bool {
	if !c.Container {
		if !strings.Contains(c.Name, runnerLaunchFailedMarker) {
			return false
		}
		nameOK, sawSpecific := inspectRunnerLaunchDiagnostic(c.Name)
		if !nameOK {
			return false
		}
		for _, msg := range c.Failures {
			msgOK, msgSpecific := inspectRunnerLaunchDiagnostic(msg)
			if !msgOK {
				return false
			}
			if msgSpecific {
				sawSpecific = true
			}
		}
		return sawSpecific
	}
	sawSpecific := false
	for _, msg := range c.Failures {
		if c.RollupMessage != "" && msg == c.RollupMessage {
			continue
		}
		msgOK, msgSpecific := inspectRunnerLaunchDiagnostic(msg)
		if !msgOK {
			return false
		}
		if msgSpecific {
			sawSpecific = true
		}
	}
	return sawSpecific
}

// runnerLaunchScanner tracks whether a simulator_ui_test run command's output
// contained the runner-launch failure heading together with one of the two
// specific simulator failure markers (prevent-launch assertion or SpringBoard
// crash).
type runnerLaunchScanner struct {
	mu                   sync.Mutex
	seenFailed           bool
	seenPrevented        bool
	seenSpringBoardCrash bool
}

func (s *runnerLaunchScanner) wrap(w io.Writer) io.Writer {
	return &runnerLaunchWriter{dst: w, scanner: s}
}

func (s *runnerLaunchScanner) matched() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seenFailed && (s.seenPrevented || s.seenSpringBoardCrash)
}

func (s *runnerLaunchScanner) observe(stream *runnerLaunchStream, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stream.observe(data, &s.seenFailed, &s.seenPrevented, &s.seenSpringBoardCrash)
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

// runnerLaunchStream scans one output stream incrementally for the
// runner-launch markers, reusing fixed overlap storage across writes.
type runnerLaunchStream struct {
	tail    [runnerLaunchOverlap]byte
	tailLen int
	window  [2 * runnerLaunchOverlap]byte
}

func (s *runnerLaunchStream) observe(data []byte, seenFailed, seenPrevented, seenSpringBoardCrash *bool) {
	if len(data) == 0 || (*seenFailed && (*seenPrevented || *seenSpringBoardCrash)) {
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
		if !*seenSpringBoardCrash && containsSpringBoardCrash(window) {
			*seenSpringBoardCrash = true
		}
	}
	if !*seenFailed && bytes.Contains(data, runnerLaunchFailedBytes) {
		*seenFailed = true
	}
	if !*seenPrevented && bytes.Contains(data, runnerLaunchPreventedBytes) {
		*seenPrevented = true
	}
	if !*seenSpringBoardCrash && containsSpringBoardCrash(data) {
		*seenSpringBoardCrash = true
	}
	if *seenFailed && (*seenPrevented || *seenSpringBoardCrash) {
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
