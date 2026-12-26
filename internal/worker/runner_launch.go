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
	runnerLaunchFailedMarker     = "Failed to install or launch the test runner"
	runnerLaunchPreventedMarker  = `Launch prevented due to "prevent launch" assertion`
	runnerEncounteredErrorSuffix = " encountered an error"
	springBoardCrashPrefix       = "The system shell (SpringBoard:"
	springBoardCrashSuffix       = ") probably crashed"
	systemShellCrashMarker       = "The system shell probably crashed"
	noProcessPrefix              = "Application launch for '"
	noProcessMarker              = "' did not return a process handle nor launch error"
	maxSpringBoardPIDDigits      = 10
	maxSpringBoardCrashLen       = len(springBoardCrashPrefix) + maxSpringBoardPIDDigits + len(springBoardCrashSuffix)
	runnerLaunchOverlap          = max(len(runnerLaunchFailedMarker), len(runnerLaunchPreventedMarker), maxSpringBoardCrashLen, len(systemShellCrashMarker), len(noProcessMarker))
)

var (
	runnerLaunchFailedBytes    = []byte(runnerLaunchFailedMarker)
	runnerLaunchPreventedBytes = []byte(runnerLaunchPreventedMarker)
	systemShellCrashBytes      = []byte(systemShellCrashMarker)
	noProcessBytes             = []byte(noProcessMarker)
)

// hasSpecificLaunchMarker reports whether b names a cause that lies in the
// simulator: a prevent-launch assertion, a crashed SpringBoard (with or without
// its PID) or a launch that returned neither a process nor an error.
func hasSpecificLaunchMarker(b []byte) bool {
	if bytes.Contains(b, runnerLaunchPreventedBytes) || bytes.Contains(b, systemShellCrashBytes) || bytes.Contains(b, noProcessBytes) {
		return true
	}
	_, _, ok := findSpringBoardCrash(b)
	return ok
}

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

func hasPrefixAt[S ~string | ~[]byte](s S, pos int, prefix string) bool {
	if len(s)-pos < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		if s[pos+i] != prefix[i] {
			return false
		}
	}
	return true
}

func matchSpringBoardCrashAt[S ~string | ~[]byte](s S, start int) (end int, ok bool) {
	if !hasPrefixAt(s, start, springBoardCrashPrefix) {
		return 0, false
	}
	pos := start + len(springBoardCrashPrefix)
	digits := 0
	for pos < len(s) && s[pos] >= '0' && s[pos] <= '9' && digits < maxSpringBoardPIDDigits {
		pos++
		digits++
	}
	if digits > 0 && hasPrefixAt(s, pos, springBoardCrashSuffix) {
		return pos + len(springBoardCrashSuffix), true
	}
	return 0, false
}

func findSpringBoardCrash[S ~string | ~[]byte](s S) (start, end int, ok bool) {
	limit := len(s) - (len(springBoardCrashPrefix) + 1 + len(springBoardCrashSuffix))
	for i := 0; i <= limit; i++ {
		if s[i] != springBoardCrashPrefix[0] {
			continue
		}
		if end, ok := matchSpringBoardCrashAt(s, i); ok {
			return i, end, true
		}
	}
	return 0, 0, false
}

func isDiagnosticDelimiter(b byte) bool {
	switch b {
	case ' ', '\t', '\r', '\n', ';', ',', '.', '(', ')', '{', '}', '"', '\'':
		return true
	default:
		return false
	}
}

func trimDiagnosticDelimiters(s string) string {
	i := 0
	for i < len(s) && isDiagnosticDelimiter(s[i]) {
		i++
	}
	return s[i:]
}

func atClauseBoundary(s string, pos int) bool {
	return pos == len(s) || isDiagnosticDelimiter(s[pos])
}

func matchExactClause(s, clause string) (int, bool) {
	if strings.HasPrefix(s, clause) && atClauseBoundary(s, len(clause)) {
		return len(clause), true
	}
	return 0, false
}

func isBundleIDChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '-' || b == '_'
}

func isBundleIDAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func consumeBundleID(s string) (int, bool) {
	i := 0
	for i < len(s) && isBundleIDChar(s[i]) {
		i++
	}
	for i > 0 && s[i-1] == '.' {
		i--
	}
	if i == 0 || !isBundleIDAlnum(s[0]) || !isBundleIDAlnum(s[i-1]) {
		return 0, false
	}
	return i, true
}

func matchSimulatorLaunchFraming(s string) (int, bool) {
	const prefix = "Simulator device failed to launch "
	if !strings.HasPrefix(s, prefix) {
		return 0, false
	}
	n, ok := consumeBundleID(s[len(prefix):])
	if !ok {
		return 0, false
	}
	end := len(prefix) + n
	if !atClauseBoundary(s, end) {
		return 0, false
	}
	return end, true
}

// matchNoProcess matches CoreSimulator's report of a launch that returned
// neither a process nor an error (herdrup j_a4c49fb8).
func matchNoProcess(s string) (int, bool) {
	if !strings.HasPrefix(s, noProcessPrefix) {
		return 0, false
	}
	n, ok := consumeBundleID(s[len(noProcessPrefix):])
	if !ok {
		return 0, false
	}
	pos := len(noProcessPrefix) + n
	if !strings.HasPrefix(s[pos:], noProcessMarker) {
		return 0, false
	}
	end := pos + len(noProcessMarker)
	return end, atClauseBoundary(s, end)
}

func matchRequestToOpenFraming(s string) (int, bool) {
	const prefix = "The request to open "
	if !strings.HasPrefix(s, prefix) {
		return 0, false
	}
	pos := len(prefix)
	quoted := pos < len(s) && s[pos] == '"'
	if quoted {
		pos++
	}
	n, ok := consumeBundleID(s[pos:])
	if !ok {
		return 0, false
	}
	pos += n
	if quoted {
		if pos >= len(s) || s[pos] != '"' {
			return 0, false
		}
		pos++
	}
	const suffix = " failed"
	if !strings.HasPrefix(s[pos:], suffix) {
		return 0, false
	}
	end := pos + len(suffix)
	if !atClauseBoundary(s, end) {
		return 0, false
	}
	return end, true
}

var (
	runnerDiagnosticLabels = []string{
		"Underlying Error:",
		"Failure Reason:",
		"NSLocalizedFailureReason =",
		"NSLocalizedDescription =",
	}
	runnerDiagnosticSupportingClauses = []string{
		runnerLaunchFailedMarker,
		"The request was denied by service delegate (SBMainWorkspace)",
		"The request was denied by service delegate",
		"XPC error received on message reply handler",
		"No such process",
		// NSError framing around the specific marker in the Studio's xcresult
		// messages (j_2b962484, j_5e9143bf; #279). Supporting only: a message
		// still needs a specific marker and nothing unknown.
		"The operation couldn’t be completed",
		"The operation couldn't be completed",
		"The process failed to launch",
		"BSErrorCodeDescription = RequestDenied",
		"BSErrorCodeDescription = InvalidResponse",
		"BSErrorCodeDescription = OperationFailed",
		"Error Domain=FBSOpenApplicationServiceErrorDomain",
		"Domain = FBSOpenApplicationServiceErrorDomain",
		"FBSOpenApplicationServiceErrorDomain",
		"Code = 4",
		"Code = 5",
		"Code=4",
		"Code=5",
	}
)

// inspectRunnerLaunchDiagnostic reports whether msg consists solely of
// complete, known simulator runner-launch diagnostic clauses (never a compound
// message or arbitrary underlying error such as a signing or provisioning
// failure) and whether it carries a specific marker (hasSpecificLaunchMarker).
func inspectRunnerLaunchDiagnostic(msg string) (ok bool, hasSpecific bool) {
	s := msg
	sawClause := false
	expectClause := false
	for {
		s = trimDiagnosticDelimiters(s)
		if s == "" {
			return sawClause && !expectClause, hasSpecific
		}
		if n, matched := matchExactClause(s, runnerLaunchPreventedMarker); matched {
			sawClause = true
			hasSpecific = true
			expectClause = false
			s = s[n:]
			continue
		}
		if n, matched := matchExactClause(s, systemShellCrashMarker); matched {
			sawClause = true
			hasSpecific = true
			expectClause = false
			s = s[n:]
			continue
		}
		if n, matched := matchNoProcess(s); matched {
			sawClause = true
			hasSpecific = true
			expectClause = false
			s = s[n:]
			continue
		}
		if end, matched := matchSpringBoardCrashAt(s, 0); matched && atClauseBoundary(s, end) {
			sawClause = true
			hasSpecific = true
			expectClause = false
			s = s[end:]
			continue
		}
		matchedLabel := false
		for _, label := range runnerDiagnosticLabels {
			if n, matched := matchExactClause(s, label); matched {
				expectClause = true
				s = s[n:]
				matchedLabel = true
				break
			}
		}
		if matchedLabel {
			continue
		}
		if n, matched := matchSimulatorLaunchFraming(s); matched {
			sawClause = true
			expectClause = false
			s = s[n:]
			continue
		}
		if n, matched := matchRequestToOpenFraming(s); matched {
			sawClause = true
			expectClause = false
			s = s[n:]
			continue
		}
		matchedSupporting := false
		for _, clause := range runnerDiagnosticSupportingClauses {
			if n, matched := matchExactClause(s, clause); matched {
				sawClause = true
				expectClause = false
				s = s[n:]
				matchedSupporting = true
				break
			}
		}
		if matchedSupporting {
			continue
		}
		return false, false
	}
}

func isRunnerEncounteredErrorName(name string) bool {
	prefix, ok := strings.CutSuffix(name, runnerEncounteredErrorSuffix)
	return ok && strings.TrimSpace(strings.TrimSuffix(prefix, "-Runner")) != ""
}

func isRunnerLaunchPseudoNode(c evidence.TestCase) bool {
	if !c.Container {
		sawSpecific := false
		switch {
		case strings.Contains(c.Name, runnerLaunchFailedMarker):
			nameOK, nameSpecific := inspectRunnerLaunchDiagnostic(c.Name)
			if !nameOK {
				return false
			}
			sawSpecific = nameSpecific
		case isRunnerEncounteredErrorName(c.Name):
			// xcodebuild reports runner-launch pseudo-nodes as
			// "<Target>-Runner encountered an error", or "<App> encountered an
			// error" for app-hosted tests (herdrup j_9a0f2554), with the diagnostic in
			// Failures (herdrup j_12429891, j_5e9143bf, j_2b962484, j_8da90e7f; #279).
		default:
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
// contained the runner-launch failure heading together with a specific
// simulator failure marker (hasSpecificLaunchMarker).
type runnerLaunchScanner struct {
	mu           sync.Mutex
	seenFailed   bool
	seenSpecific bool
}

func (s *runnerLaunchScanner) wrap(w io.Writer) io.Writer {
	return &runnerLaunchWriter{dst: w, scanner: s}
}

func (s *runnerLaunchScanner) matched() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.seenFailed && s.seenSpecific
}

func (s *runnerLaunchScanner) observe(stream *runnerLaunchStream, data []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	stream.observe(data, &s.seenFailed, &s.seenSpecific)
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

func (s *runnerLaunchStream) observe(data []byte, seenFailed, seenSpecific *bool) {
	if len(data) == 0 || (*seenFailed && *seenSpecific) {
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
		*seenSpecific = *seenSpecific || hasSpecificLaunchMarker(window)
	}
	if !*seenFailed && bytes.Contains(data, runnerLaunchFailedBytes) {
		*seenFailed = true
	}
	*seenSpecific = *seenSpecific || hasSpecificLaunchMarker(data)
	if *seenFailed && *seenSpecific {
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
