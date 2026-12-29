package worker

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode"
)

const (
	// maxScriptErrors and maxScriptErrorBytes bound what a failed script
	// adds to its job's reason: the first error lines, each cut.
	maxScriptErrors     = 5
	maxScriptErrorBytes = 300
	// maxScriptReasonBytes bounds the reason with those lines, leaving room
	// below the controller's 4096 bytes for a later cleanup failure.
	maxScriptReasonBytes = 3072
)

// scriptErrors collects the GitHub error annotations a script job's run
// command prints ("::error::message" or "::error file=…::message" at the
// start of a line), which say what failed when only an exit code would.
type scriptErrors struct {
	writers []*scriptErrorWriter
	mu      sync.Mutex
	lines   []string
	total   int
}

// wrap returns w with every line written to it scanned. Each output stream
// needs its own wrap, as a line's pieces are joined per stream.
func (s *scriptErrors) wrap(w io.Writer) io.Writer {
	writer := &scriptErrorWriter{dst: w, errors: s}
	s.writers = append(s.writers, writer)
	return writer
}

func (s *scriptErrors) add(line []byte) {
	rest, ok := bytes.CutPrefix(line, []byte("::error"))
	if !ok || len(rest) == 0 || rest[0] != ':' && rest[0] != ' ' {
		return
	}
	_, message, ok := bytes.Cut(rest, []byte("::"))
	if !ok {
		return
	}
	text := strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(string(message), "\uFFFD")))
	if text == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	if len(s.lines) < maxScriptErrors {
		s.lines = append(s.lines, clip(text, maxScriptErrorBytes))
	}
}

// appendTo returns reason followed by the collected errors, one per line,
// or reason alone when the script printed none or no room is left. The
// command must have ended: a last line without a newline is scanned here.
func (s *scriptErrors) appendTo(reason string) string {
	for _, w := range s.writers {
		w.flush()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	shown := 0
	for _, line := range s.lines {
		next := reason + "\nscript error: " + line
		if len(next) > maxScriptReasonBytes {
			break
		}
		reason = next
		shown++
	}
	if more := s.total - shown; shown > 0 && more > 0 {
		reason += fmt.Sprintf("\nand %d more script error(s), see the log", more)
	}
	return reason
}

type scriptErrorWriter struct {
	dst    io.Writer
	errors *scriptErrors
	// line is the current line's start; bytes past its capacity are dropped.
	line [4 * maxScriptErrorBytes]byte
	n    int
}

func (w *scriptErrorWriter) Write(p []byte) (int, error) {
	n, err := w.dst.Write(p)
	for data := p[:n]; len(data) > 0; {
		part, rest, ended := bytes.Cut(data, []byte("\n"))
		w.n += copy(w.line[w.n:], part)
		if ended {
			w.flush()
		}
		data = rest
	}
	return n, err
}

// flush scans the current line, which the output may end without a newline.
func (w *scriptErrorWriter) flush() {
	w.errors.add(w.line[:w.n])
	w.n = 0
}
