package worker

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Contamination refusals name the processes they refuse. Before v0.1.15 the
// error said only "processes outside audited GUI baseline", and a field
// failure (an Apple agent whose plist program has a redundant separator)
// could only be diagnosed from the host's unified log. The full list reaches
// only root: the quarantine record, the broker's log and admission status,
// and the stderr of root-run qualification commands. What leaves the host as
// a job's reason is PublicReason.

const (
	contaminationEntries   = 8
	contaminationPathBytes = 160
	contaminationRuleBytes = 200
)

// contamination is ErrContamination observed for specific job processes.
type contamination struct {
	what    string
	entries []string
	total   int
}

func (c *contamination) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s: %d unexpected process(es)", ErrContamination, c.what, c.total)
	for _, e := range c.entries {
		b.WriteString("\n  ")
		b.WriteString(e)
	}
	if more := c.total - len(c.entries); more > 0 {
		fmt.Fprintf(&b, "\n  +%d more", more)
	}
	return b.String()
}

func (c *contamination) Unwrap() error { return ErrContamination }

// contaminated returns ErrContamination for census c's residual processes:
// by PID, at most contaminationEntries of them, each with its kernel parent
// and executable, the launchd target a tolerance rule found and why each rule
// refused it. Every field is bounded, so the error stays a few KiB.
func (s *processScope) contaminated(what string, c processCensus) error {
	residual := slices.SortedFunc(slices.Values(c.residual), func(a, b processSample) int { return a.pid - b.pid })
	err := &contamination{what: what, total: len(residual)}
	for _, p := range residual[:min(len(residual), contaminationEntries)] {
		entry := fmt.Sprintf("pid=%d start=%s", p.pid, p.start)
		if s.agents != nil {
			if k, kerr := s.agents.kernel(p.pid); kerr == nil && k.start == p.start {
				entry += fmt.Sprintf(" ppid=%d exe=%q", k.ppid, clip(k.executable, contaminationPathBytes))
			} else {
				entry += " exe=unavailable"
			}
		}
		r, ok := c.refused[p.pid]
		if r.target != "" {
			entry += fmt.Sprintf(" target=%q", clip(r.target, contaminationPathBytes))
		}
		entry += ": not audited and not a verified launchd relaunch"
		if ok {
			entry += "; apple: " + clip(errorText(r.apple), contaminationRuleBytes) + "; developer-tool: " + clip(errorText(r.developerTool), contaminationRuleBytes)
		} else if s.adopt != nil {
			entry += "; not adoptable during worker-reset"
		}
		err.entries = append(err.entries, entry)
	}
	return err
}

// groupRefusal is the contamination verdict of a protected cleanup listing
// (groupMembers) that found members of the command's process group of
// another UID (foreign) or with a GUI baseline PID (baseline). It names each
// by its kernel identity: PID, UID, parent, process group, start time and
// command name, at most contaminationEntries of them. The command name is
// the kernel's (kernelProcess: the executable's name, 16 bytes at most,
// never an argument or the environment), read when the refusal is made;
// "unavailable" once the PID no longer names the listed process (another
// start time). Until #196 the refusal named no process, and the member a
// herdrup smoke run's clone listing refused on 18 Nov 13:43Z could not be
// identified from the log.
// As for every refusal here, the members reach only root; a job's reason
// (PublicReason) keeps the refusal and their count.
func groupRefusal(foreign, baseline []processSample) error {
	var refusals []error
	if len(foreign) > 0 {
		refusals = append(refusals, errors.New("job group contains a foreign UID"))
	}
	if len(baseline) > 0 {
		refusals = append(refusals, errors.New("refusing to signal a GUI baseline PID"))
	}
	members := &contamination{what: "refused job group members", total: len(foreign) + len(baseline)}
	name := func(refused []processSample, why string) {
		for _, p := range refused[:min(len(refused), contaminationEntries-len(members.entries))] {
			command := "unavailable"
			if k, comm, ok := kernelProcess(p.pid); ok && k.start == p.start {
				command = strconv.Quote(comm)
			}
			members.entries = append(members.entries, fmt.Sprintf("pid=%d uid=%d ppid=%d pgid=%d start=%s command=%s: %s", p.pid, p.uid, p.parent, p.group, p.start, command, why))
		}
	}
	name(foreign, "foreign UID")
	name(baseline, "GUI baseline PID")
	return errors.Join(ErrCleanup, ErrContamination, cleanupFailure("protected cleanup", append(refusals, members)...))
}

// relaunchUnverified is errRelaunchUnverified naming the census it judged:
// the audited GUI-baseline processes that exited without a verified relaunch
// (PID, start, launchd label, executable) and the unattributed processes
// beside them, one of which may be that relaunch (PID, UID, parent, start,
// executable, command name), at most contaminationEntries of each and each
// field bounded. It names executables and kernel command names only, never
// an argument or the environment. Unlike a contamination list it is no
// evidence against the job, and PublicReason keeps it: the job's reason, and
// so the controller's log of a lane admission's refusal, names the relaunching
// agent. Until #206 the error named no process, and the agent whose relaunch
// drained two lane admissions on 20 Nov could not be identified.
type relaunchUnverified struct{ detail string }

func (e *relaunchUnverified) Error() string {
	return errRelaunchUnverified.Error() + " (" + e.detail + ")"
}

func (e *relaunchUnverified) Unwrap() error { return errRelaunchUnverified }

// relaunchDetailBytes bounds relaunchUnverified's names well inside a job
// reason (4 KiB): half for each list, so a long one never hides the other,
// and whatever the other list leaves of its half.
const relaunchDetailBytes = 2048

// relaunchUnverified returns errRelaunchUnverified for census c, naming its
// exited audited processes and its residual ones.
func (s *processScope) relaunchUnverified(c processCensus) error {
	exited, candidates := goneList(c.gone), s.candidateList(c.residual)
	beside := func(other string) int { return max(relaunchDetailBytes/2, relaunchDetailBytes-len(other)) }
	return &relaunchUnverified{detail: "exited audited: " + clip(exited, beside(candidates)) +
		"; unattributed: " + clip(candidates, beside(exited))}
}

// candidateList names unattributed processes by their kernel identity, at
// most contaminationEntries of them, sorted by PID: PID, UID, parent and
// start of the sample, the executable path when the agents' kernel record
// still has the sample's start, and the kernel command name.
func (s *processScope) candidateList(residual []processSample) string {
	residual = slices.SortedFunc(slices.Values(residual), func(a, b processSample) int { return a.pid - b.pid })
	parts := make([]string, 0, min(len(residual), contaminationEntries)+1)
	for _, p := range residual[:min(len(residual), contaminationEntries)] {
		exe, command := "unavailable", "unavailable"
		if s != nil && s.agents != nil {
			if k, err := s.agents.kernel(p.pid); err == nil && k.start == p.start {
				exe = strconv.Quote(clip(k.executable, contaminationPathBytes))
			}
		}
		if k, comm, ok := kernelProcess(p.pid); ok && k.start == p.start {
			command = strconv.Quote(comm)
		}
		parts = append(parts, fmt.Sprintf("pid=%d uid=%d ppid=%d start=%s exe=%s command=%s", p.pid, p.uid, p.parent, p.start, exe, command))
	}
	if more := len(residual) - contaminationEntries; more > 0 {
		parts = append(parts, fmt.Sprintf("+%d more", more))
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "; ")
}

func errorText(err error) string {
	if err == nil {
		return "not evaluated"
	}
	return strings.ReplaceAll(err.Error(), "\n", "; ")
}

// clip returns at most n bytes of s, cut at a UTF-8 boundary, marked when cut.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// PublicReason is err's text for a reason that leaves the host (a job's
// reason sent to the controller and its API clients): each contamination
// refusal, with its process list, is replaced by its count.
func PublicReason(err error) string {
	if err == nil {
		return ""
	}
	return publicError(err).Error()
}

func publicError(err error) error {
	var c *contamination
	if errors.As(err, &c) && err == error(c) {
		return fmt.Errorf("job-user contamination: %d unexpected process(es); see host diagnostics", c.total)
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		var parts []error
		for _, part := range e.Unwrap() {
			if part != nil {
				parts = append(parts, publicError(part))
			}
		}
		if hasContamination(err) {
			return errors.Join(parts...)
		}
	case interface{ Unwrap() error }:
		if inner := e.Unwrap(); hasContamination(inner) {
			// A wrapper's own text embeds the detail; keep only the count.
			return publicError(inner)
		}
	}
	return err
}

func hasContamination(err error) bool {
	var c *contamination
	return errors.As(err, &c)
}
