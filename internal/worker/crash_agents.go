package worker

import (
	"context"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// Crash agents (v0.1.56, #146). When a process of the job account crashes
// (herdrup's crash tests crash their app on purpose; a failing UI test
// crashes too), ReportCrash has launchd start the macOS crash dialog, Problem
// Reporter, in the job's GUI session, and within a third of a second two XPC
// services start beside it: CascadeSets' SetStoreUpdateService and
// SpeechSynthesisServerXPC (Studio, v0.1.55, 2026-11-14). The dialog waits for
// a click that never comes, so it outlives the job. None of the three is an
// Apple-defined launch (Problem Reporter is an application, not a
// LaunchAgent) or a developer-tool launch (the XPC services belong to a pid
// domain whose owner, the dialog, the census never verifies), so each was an
// unattributed process: a lane finalizing beside other jobs deferred its
// verdict and drained the engine, and every lane waited for the slowest job
// and the idle Recover (30-40 minutes of idle lanes per crash).
//
// A crash agent is a process the census leaves residual (crashResidue,
// laneCensus) whose kernel facts prove all of this (appleAgent): the job
// UID, PPID 1 (launchd spawned it), a valid platform binary, an executable
// that is exactly one of crashAgentExecutables (the kernel's
// PROC_PIDPATHINFO path, string equality) and is SIP-restricted, and a start
// inside a running job's crashWindow: after the job began and, once its lane
// quiesce has begun, before the latest one did. The census comes first: an
// instance of one of these executables that is a verified launchd relaunch
// of an audited process or a tolerated Apple-defined or developer-tool launch
// serves every job and is never a crash agent, and without a loaded baseline
// (its launchd domain environment) there is none. Lane attribution treats a
// crash agent as that job's (laneCensus): it is neither residue nor a reason
// to refuse a lane admission. That job's lane quiesce terminates it
// (QuiesceJob), with the same signals, survivor rule and settle bound as the
// job's own processes; a job that ends alone ends with the full quiesce,
// which signals it like any residual process. Each lane quiesce takes only
// the instances started before it began, so a sibling that keeps crashing
// cannot keep it going, and an instance no running job's window covers any
// more is residue.
//
// Terminated, not tolerated. The tolerated sets (appleLaunch,
// developerToolLaunch) admit only launches whose launchd record proves
// Apple's own definition, and they serve every job. The dialog has no such
// record, and tolerating the two XPC services would mean trusting their pid
// domain's owner, the dialog, as a launchd service owner. Terminating all
// three is narrower: nothing joins any tolerated set, the account is left
// with no process of theirs, and nothing is lost: ReportCrash has written
// the crash report before the dialog shows it, and the XPC services are
// stateless on-demand services that launchd starts again on the next lookup.
//
// Everything else stays as before: any other unattributed process, a crash
// agent no running job's window covers (it started before every running
// job, or after the last lane quiesce of every job that began before it),
// or a look-alike that fails any fact (another path, a copy outside SIP, a
// process the job forked itself, a non-platform binary) is residue, which
// defers the verdict and drains the engine, and a full quiesce or admission
// refuses it as before.
var crashAgentExecutables = map[string]bool{
	"/System/Library/CoreServices/Problem Reporter.app/Contents/MacOS/Problem Reporter":                                                                                                                    true,
	"/System/Library/PrivateFrameworks/CascadeSets.framework/Versions/A/XPCServices/SetStoreUpdateService.xpc/Contents/MacOS/SetStoreUpdateService":                                                        true,
	"/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/SpeechSynthesis.framework/Versions/A/XPCServices/SpeechSynthesisServerXPC.xpc/Contents/MacOS/SpeechSynthesisServerXPC": true,
}

// Shared agents (#155, Studio v0.1.58/v0.1.60 worker logs). Three more kinds
// of Apple per-user agent start beside running jobs and outlive them, but
// unlike the crash dialog they serve whichever job needs them, so no
// finalizing job may stop them while another one runs:
//
//   - Spotlight's mdworker, which mds has launchd start as the job UID to
//     index files any job wrote (10:45:41Z: pid 79899 drained the engine 22 s
//     after it started).
//   - WebKit's out-of-process services, which a web view in any job's GUI
//     session starts together: the GPU process alone outlived its client
//     and deferred j_645b8263 at 13:18:15Z (pid 99327, started 13:17:01Z),
//     and the GPU, two WebContent and the Networking process started within
//     80 ms of each other and drained the engine on 2026-11-13 (16:51:39Z).
//     The same pid 99327 is the likely unattributed process beside which an
//     exited audited agent made j_7841d25a's lane admission unverifiable at
//     13:17:13Z (see laneCensus). They are XPC services of the sealed OS
//     cryptex: the kernel's executable path is the
//     /System/Volumes/Preboot/Cryptexes/OS one (the /System path launchd
//     names is a SIP symlink into it), whose files are SF_RESTRICTED like
//     /System's (osCryptex), so the same exact-path and SIP facts apply. A
//     copy in the App cryptex or anywhere else is a look-alike.
//   - The Lighthouse SELF ingestor extensions (ExtensionKit, on the sealed
//     system volume): GMSSELFIngestor, IFTelemetrySELFIngestor,
//     BiomeSELFIngestor and AppleIntelligenceReportingSELFIngestor started
//     within 270 ms of each other at 16:39:00Z on 2026-11-15 as XPC services
//     of the job UID and deferred j_ce4ce15b, j_c5e942db and j_bc451b92
//     (16:40-16:50Z). Which job's activity requested them is not knowable.
//     IFTranscriptSELFIngestor started with the four on 2026-11-30 and
//     2026-12-02 (#227).
//
// A shared agent has a crash agent's kernel facts (appleAgent) with an
// executable that is exactly one of sharedAgentExecutables, and a start in
// the current busy period (laneTracker.busySince): after the first of the
// jobs that have run without a break since the account was last idle. The
// census comes first, as for crash agents. Lane attribution leaves it out
// of the residue (laneCensus): it neither defers a verdict, drains the
// engine nor refuses a lane admission. No lane quiesce signals it: its
// client may be a sibling that still runs (a web view's GPU process, the
// indexing of a sibling's files), and nothing attributes it to the
// finalizing job or proves its client gone. The account is cleaned of it
// at the next idle point: the job that finalizes alone ends with the full
// quiesce, and the idle Recover applies it too, which signal it like any
// residual process. A shared agent started before the busy period began
// and every look-alike is residue as before.
//
// Not tolerated: the tolerated sets serve every job across idle points;
// a shared agent serves only the jobs of its busy period. mdworker runs
// importer plug-ins as the job UID, and the WebKit services' owner is a web
// view's process the census never verifies. All of them are on-demand
// services launchd starts again on the next request, so ending them at idle
// loses nothing.
//
// The worker does not try to keep Spotlight away from the job's files: a
// .metadata_never_index file inside a folder is no longer honoured by
// current macOS (only at a volume root), a .noindex workspace name would
// still leave the simulator data in the job account's home indexed, and
// Spotlight's privacy list is a system setting.
var sharedAgentExecutables = map[string]bool{
	"/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker":                                   true,
	osCryptex + "System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.GPU.xpc/Contents/MacOS/com.apple.WebKit.GPU":               true,
	osCryptex + "System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.WebContent.xpc/Contents/MacOS/com.apple.WebKit.WebContent": true,
	osCryptex + "System/Library/Frameworks/WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking": true,
	"/System/Library/ExtensionKit/Extensions/GMSSELFIngestor.appex/Contents/MacOS/GMSSELFIngestor":                                                             true,
	"/System/Library/ExtensionKit/Extensions/IFTelemetrySELFIngestor.appex/Contents/MacOS/IFTelemetrySELFIngestor":                                             true,
	"/System/Library/ExtensionKit/Extensions/BiomeSELFIngestor.appex/Contents/MacOS/BiomeSELFIngestor":                                                         true,
	"/System/Library/ExtensionKit/Extensions/AppleIntelligenceReportingSELFIngestor.appex/Contents/MacOS/AppleIntelligenceReportingSELFIngestor":               true,
	"/System/Library/ExtensionKit/Extensions/IFTranscriptSELFIngestor.appex/Contents/MacOS/IFTranscriptSELFIngestor":                                           true,
}

// Idle agents (#227, #340). Crash and shared agents, and other Apple helpers,
// also start while no job runs. On 2026-11-30 (18:16Z) and 2026-12-02
// (11:48:20Z, half an hour after the last job ended) a host-wide burst of
// Apple agents started the five SELF ingestor extensions in the job's GUI
// session, and in the owner's; on 2026-12-26 (16:30Z, after the last job
// ended) a host VM install started MobileDeviceUpdater,
// MDRemoteServiceSupport, helpd and DiskUnmountWatcher there too (#340). No
// job's window or busy period covers them, and the idle Recover quiesces the
// account only after a job ended beside others or while draining; otherwise
// it takes only the admission, which observes without signalling. Audited
// GUI processes that an earlier burst ended without a relaunch (most of the
// baseline since 2026-11-30) left the census unresolved, so the admission
// refused the helpers as a possible unverified relaunch: inconclusive, with
// no quarantine and no drain, so nothing ever quiesced them and every poll's
// Recover refused again until a person SIGKILLed them (they ignore SIGTERM):
// 11 hours on 2026-11-30, 49 minutes on 2026-12-02.
//
// An idle agent is a census residual process with a crash agent's kernel
// facts (platformAgent: the job UID, PPID 1, a valid platform binary), a
// SIP-restricted executable that is either on the exact crashAgentExecutables
// or sharedAgentExecutables lists or is a lexically clean path without ".."
// inside idleAgentDirectories (idleAgentExecutable), and a kernel lineage that proves launchd
// forked it: its parent's unique ID at fork (darwin p_puniqueid,
// processLineage), which survives reparenting, is launchd's (idleAgent). The
// PPID alone proves nothing here: a process the job forked becomes launchd's
// child once its parent exits, and the first version of #227 would have
// SIGKILLed such a copy of a genuine allowlisted binary (#230 review F2). No
// start window applies, since no job runs. Without kernel lineage (off
// darwin, or a failed read), kernel facts or a loaded baseline there is none.
//
// An idle Recover whose admission refuses as an unverified relaunch runs
// QuiesceIdleAgents, a quiesce of idle agents alone, and after it settles
// takes the admission once more, which needs its two clean snapshots as
// always (Engine.Recover). The admission's snapshot authorizes nothing:
// each of the cleanup's own snapshots is a fresh census, and if one holds
// any residual process that is not an idle agent, or no audited process is
// gone without a verified relaunch (the refusal it exists for), the cleanup
// stops with errIdleAgentsRefused without signalling that snapshot, and the
// admission's refusal stands, as before. Otherwise it signals those idle
// agents alone, each re-verified for its exact instance (PID and start)
// right before its signal, by quiesce's escalation (SIGTERM, then SIGKILL;
// survivors and the settle bound end it inconclusive, since its census is
// unresolved). It never signals a tolerated launch, which only the drain's
// full quiesce does. The first version applied that full quiesce once the
// admission's snapshot held only idle agents: its own later snapshots
// SIGKILLed an unrelated process that appeared meanwhile and signalled
// tolerated Apple launches that had refused nothing, and Recover admitted
// (#230 review F1). Signalled, never tolerated: nothing joins a tolerated
// set, and an agent launchd starts again is refused and cleaned up again.
// Contamination (every audited process present or verifiably relaunched)
// quarantines from the admission as before.
//
// errIdleAgentsRefused is that refusal: inconclusive, never contamination.
var errIdleAgentsRefused = errors.New("idle agent cleanup refused; the refused snapshot was not signalled")

// QuiesceIdleAgents is the idle Recover's quiesce of idle agents alone (see
// above) over the protected baseline.
func (r *nativeRunner) QuiesceIdleAgents(ctx context.Context) error {
	if r.scope == nil {
		return errors.New("protected job process scope is required")
	}
	if err := r.loadBaseline(); err != nil {
		return err
	}
	return r.scope.quiesceIdleAgents(ctx)
}

// quiesceIdleAgents terminates idle agents (see above) by quiesce's
// escalation while every residual process of each fresh census is an idle
// agent beside an audited process gone without a verified relaunch, and
// ends after two empty snapshots, as quiesce does. It never signals a
// tolerated launch, and a snapshot holding anything else ends it
// (errIdleAgentsRefused) before any signal of that snapshot.
func (s *processScope) quiesceIdleAgents(ctx context.Context) error {
	launchd, err := s.launchdUnique()
	if err != nil {
		return fmt.Errorf("%w: launchd's kernel lineage is unavailable: %w", errIdleAgentsRefused, err)
	}
	e := newEscalation(time.Now(), s.grace)
	empty := false
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(ErrCleanup, err)
		}
		sampled := time.Now()
		samples, err := s.sample(ctx)
		if err != nil {
			return errors.Join(ErrCleanup, err)
		}
		c, err := s.census(ctx, samples)
		if err != nil {
			return errors.Join(ErrCleanup, err)
		}
		if len(c.residual) == 0 {
			// A snapshot whose only refused processes vanished before
			// verification is not settled.
			if empty && len(c.vanished) == 0 {
				return nil
			}
			empty = len(c.vanished) == 0
		} else {
			if !c.unresolved || slices.ContainsFunc(c.residual, func(p processSample) bool { return !s.idleAgent(p, launchd) }) {
				return fmt.Errorf("%w: not every unattributed process is a verified idle agent beside an audited process gone without a verified relaunch (unattributed: %s)", errIdleAgentsRefused, clip(s.candidateList(c.residual), relaunchDetailBytes))
			}
			if e.settled(sampled) || slices.ContainsFunc(c.residual, func(p processSample) bool { return e.survivor(p, sampled) }) {
				return errors.Join(ErrCleanup, s.relaunchUnverified(c))
			}
			empty = false
			for _, p := range c.residual {
				// Verified again for its own instance right before its
				// signal: one that no longer is (it exited, or its PID
				// now names another process) is not signalled, and the
				// next snapshot judges whatever is listed then.
				if !s.idleAgent(p, launchd) {
					continue
				}
				if err := e.send(ctx, s.signal, p); err != nil {
					return errors.Join(ErrCleanup, err)
				}
			}
		}
		timer := time.NewTimer(s.interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(ErrCleanup, ctx.Err())
		case <-timer.C:
		}
	}
}

// launchdUnique returns launchd's kernel unique ID, read for the PID 1
// instance the kernel lists now; unique IDs are never reused within a boot.
// It fails without kernel lineage, kernel facts or a loaded baseline, and
// then no process is an idle agent.
func (s *processScope) launchdUnique() (uint64, error) {
	if s.lineage == nil || s.agents == nil || s.baseline.Launchd == nil {
		return 0, errors.New("kernel lineage, kernel facts or a loaded baseline unavailable")
	}
	facts, err := s.agents.kernel(1)
	if err != nil {
		return 0, err
	}
	unique, _, err := s.lineage(1, facts.start)
	return unique, err
}

// idleAgentDirectories are the Apple private framework and ExtensionKit trees
// whose SIP-protected platform helpers launchd may start in the job's GUI
// session while no job runs (#340). Used only by idleAgent; while a job runs
// the exact crashAgentExecutables and sharedAgentExecutables lists apply.
var idleAgentDirectories = []string{
	"/System/Library/PrivateFrameworks/",
	"/Library/Apple/System/Library/PrivateFrameworks/",
	"/System/Library/ExtensionKit/Extensions/",
}

func idleAgentExecutable(exe string) bool {
	if crashAgentExecutables[exe] || sharedAgentExecutables[exe] {
		return true
	}
	return path.Clean(exe) == exe &&
		slices.ContainsFunc(idleAgentDirectories, func(dir string) bool { return strings.HasPrefix(exe, dir) })
}

// idleAgent reports whether residual process p is an idle agent (see
// above): kernel facts for p's instance that prove a platform binary of the
// job account under launchd (platformAgent) running an executable accepted by
// idleAgentExecutable, SIP-restricted, and a parent at fork whose unique ID
// is launchd's.
func (s *processScope) idleAgent(p processSample, launchd uint64) bool {
	if s.lineage == nil {
		return false
	}
	exe, ok := s.platformAgent(p)
	if !ok || !idleAgentExecutable(exe) || s.agents.restricted(exe) != nil {
		return false
	}
	_, parent, err := s.lineage(p.pid, p.start)
	return err == nil && parent == launchd
}

// crashAgents returns the crash agents (see above) among samples, which the
// caller has taken from the census's residual processes or is about to
// judge with it, that no job labels (labelled) and that started inside one
// of windows. Without kernel facts (no agents seam) or a loaded baseline
// there are none.
func (r *nativeRunner) crashAgents(samples []processSample, labelled map[processInstance]bool, windows []crashWindow) []processSample {
	return r.appleAgents(samples, labelled, windows, crashAgentExecutables)
}

// sharedAgents returns the shared agents (see above) among samples, taken
// from the census's residual processes, that no job labels (labelled) and
// that started in the current busy period; none while no job runs.
func (r *nativeRunner) sharedAgents(samples []processSample, labelled map[processInstance]bool) []processSample {
	since, busy := r.laneTracker().busySince()
	if !busy {
		return nil
	}
	return r.appleAgents(samples, labelled, []crashWindow{{from: since}}, sharedAgentExecutables)
}

// appleAgents returns the instances among samples, unlabelled and started
// inside one of windows, whose kernel facts prove one of executables
// (appleAgent).
func (r *nativeRunner) appleAgents(samples []processSample, labelled map[processInstance]bool, windows []crashWindow, executables map[string]bool) []processSample {
	var out []processSample
	for _, p := range r.agentCandidates(samples, labelled, windows) {
		if r.scope.appleAgent(p, executables) {
			out = append(out, p)
		}
	}
	return out
}

// agentCandidates returns the instances among samples that may be Apple
// agents by their samples alone, before any kernel fact is read: children of
// launchd (launchdChild) that no job labels and that started inside one of
// windows.
func (r *nativeRunner) agentCandidates(samples []processSample, labelled map[processInstance]bool, windows []crashWindow) []processSample {
	if r.scope == nil || r.scope.agents == nil || r.scope.baseline.Launchd == nil {
		return nil
	}
	var out []processSample
	for _, p := range samples {
		if labelled[processInstance{p.pid, p.start}] || !r.scope.launchdChild(p) {
			continue
		}
		started, ok := startTime(p.start)
		if ok && slices.ContainsFunc(windows, func(w crashWindow) bool { return w.covers(started) }) {
			out = append(out, p)
		}
	}
	return out
}

// unreadableExiting returns the agentCandidates that are exiting and whose
// kernel facts can no longer be read: any of them may be a crash agent, which
// crashAgents can then no longer name (#433), or another process.
func (r *nativeRunner) unreadableExiting(samples []processSample, labelled map[processInstance]bool, windows []crashWindow) []processSample {
	return slices.DeleteFunc(r.agentCandidates(samples, labelled, windows), func(p processSample) bool {
		if !p.exiting {
			return true
		}
		_, err := r.scope.agents.kernel(p.pid)
		return err == nil
	})
}

// appleAgent reports whether the kernel's facts for p's instance prove a
// launchd-started Apple process of the job account running exactly one of
// executables, SIP-restricted.
func (s *processScope) appleAgent(p processSample, executables map[string]bool) bool {
	exe, ok := s.platformAgent(p)
	return ok && executables[exe] && s.agents.restricted(exe) == nil
}

// launchdChild reports whether p's sample is a live process of the job
// account whose parent is launchd (PPID 1).
func (s *processScope) launchdChild(p processSample) bool {
	return p.uid == s.uid && !p.zombie && p.parent == 1 && p.pid > 1
}

// platformAgent returns the executable the kernel names for p's instance
// when its facts prove a valid platform binary of the job account whose
// current parent is launchd (PPID 1).
func (s *processScope) platformAgent(p processSample) (string, bool) {
	if !s.launchdChild(p) {
		return "", false
	}
	facts, err := s.agents.kernel(p.pid)
	if err != nil || facts.start != p.start || facts.uid != s.uid || facts.ppid != 1 || !facts.platform {
		return "", false
	}
	return facts.executable, true
}
