package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

func (x *execution) simulator(ctx context.Context) error {
	pin := x.job.Profile.Simulator
	if pin == nil {
		return nil
	}
	data, err := x.capture(ctx, "/usr/bin/xcrun", "simctl", "list", "runtimes", "--json")
	if err != nil {
		return err
	}
	var listing struct {
		Runtimes []struct {
			Identifier string `json:"identifier"`
			Version    string `json:"version"`
			Build      string `json:"buildversion"`
			Available  bool   `json:"isAvailable"`
			Supported  []struct {
				Identifier string `json:"identifier"`
			} `json:"supportedDeviceTypes"`
		} `json:"runtimes"`
	}
	if err := json.Unmarshal(data, &listing); err != nil {
		return fmt.Errorf("runtime listing: %w", err)
	}
	matched := false
	for _, item := range listing.Runtimes {
		if item.Identifier != pin.Runtime {
			continue
		}
		if matched || !item.Available || item.Build != pin.RuntimeBuild {
			return errors.New("pinned simulator runtime unavailable or build mismatch")
		}
		compatible := false
		for _, device := range item.Supported {
			if device.Identifier == pin.DeviceType {
				compatible = true
			}
		}
		if !compatible {
			return errors.New("pinned device type is not supported by runtime")
		}
		matched = true
		x.result.Observation.RuntimeVersion = item.Version
		x.result.Observation.RuntimeBuild = item.Build
	}
	if !matched {
		return errors.New("pinned simulator runtime missing")
	}
	for attempt := 1; ; attempt++ {
		x.result.Observation.SimulatorBootAttempts = attempt
		id, err := x.createDevice(ctx, pin)
		if err != nil {
			return err
		}
		retryable, err := x.bootDevice(ctx, id)
		if err == nil || !retryable || attempt == simulatorBootAttempts {
			return err
		}
		// The one infrastructure retry: discard the device that failed to
		// boot through the teardown path (shutdown and delete the recorded
		// UDID, prove it absent, quiesce the job UID) and create a fresh one.
		// Tests are never retried.
		if stopErr := x.engine.stopWriters(ctx, &x.manifest, x.job.ID); stopErr != nil {
			return errors.Join(err, stopErr)
		}
		x.result.Observation.DeviceUDID = ""
		if _, logErr := fmt.Fprintf(x.stderr, "macserve: simulator boot failed (%v); retrying once on a new device after %s\n", err, simulatorBootRetryPause); logErr != nil {
			return logErr
		}
		if pauseErr := x.engine.pause(ctx, simulatorBootRetryPause); pauseErr != nil {
			return errors.Join(err, pauseErr)
		}
	}
}

// simulatorBootAttempts bounds how many fresh devices a job may create when
// `simctl boot` or `bootstatus` fails: one retry, for infrastructure flakes.
const simulatorBootAttempts = 2

// simulatorBootRetryPause is how long the job waits, after the failed
// device's teardown, before it creates and boots the retry device. A boot
// that failed under load (#155: at six lanes and load 20-35, three boots
// failed on 2026-11-15, and j_a099efdf's retry, started at once, failed its
// data migration 13 s later) meets the same load when retried at once; the
// pause lets the boots and builds of sibling lanes move on first. The
// worker has no load gate of its own to wait for, and the controller's
// simulator start gap (a minute) spaces only job starts.
const simulatorBootRetryPause = 15 * time.Second

// contextPause waits d, or until ctx ends, which it returns.
func contextPause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// createDevice creates the job's own device and records its UDID. The
// inventory is recorded before creation: an interrupted create must never
// infer ownership from a device name or delete an unrecorded UDID.
func (x *execution) createDevice(ctx context.Context, pin *model.Simulator) (string, error) {
	// One creation at a time across lanes: a sibling's device is then
	// either in this snapshot or recorded in its own manifest before this
	// creation starts (see verifyDeviceCreation).
	x.engine.deviceMu.Lock()
	defer x.engine.deviceMu.Unlock()
	before, err := x.engine.deviceInventory(ctx, &x.manifest)
	if err != nil {
		return "", err
	}
	x.manifest.DevicesBefore = before
	x.manifest.DeviceCreatePending = true
	if err := x.engine.saveManifest(x.manifest); err != nil {
		return "", err
	}
	output, err := x.capture(ctx, "/usr/bin/xcrun", "simctl", "create", deviceName(x.job.ID), pin.DeviceType, pin.Runtime)
	id := strings.TrimSpace(string(output))
	if !udidPattern.MatchString(id) {
		return "", errors.Join(err, errors.New("simulator creation did not return a valid owned UDID"))
	}
	x.manifest.DeviceUDID = id
	x.manifest.DeviceCreatePending = false
	x.manifest.DevicesBefore = nil
	x.result.Observation.DeviceUDID = id
	if lanes := x.engine.laneRunner(); lanes != nil && x.engine.laneMode() {
		// Before boot: the device's launchd_sim is the job's from its start.
		lanes.AttachDevice(x.job.ID, id)
	}
	if saveErr := x.engine.saveManifest(x.manifest); saveErr != nil {
		return "", errors.Join(err, saveErr)
	}
	return id, err
}

// bootDevice boots the owned device and waits for it. retryable reports a
// plain boot failure: simctl failed with its processes cleaned up, nothing was
// contaminated and the job itself is still live.
func (x *execution) bootDevice(ctx context.Context, id string) (retryable bool, err error) {
	trimmed := x.job.Profile.TrimmedSimulator()
	if trimmed {
		if err := x.disableServices(ctx, id); err != nil {
			return false, err
		}
	}
	x.engine.noteSimulatorBoot()
	for _, args := range [][]string{{"simctl", "boot", id}, {"simctl", "bootstatus", id, "-b"}} {
		result, err := x.invoke(ctx, x.command("/usr/bin/xcrun", args), x.stdout, x.stderr)
		if err != nil {
			return result.CleanupOK && ctx.Err() == nil && !errors.Is(err, ErrContamination) && !errors.Is(err, ErrRecovery), err
		}
	}
	if trimmed {
		return false, x.reportTrimmedServices(ctx, id)
	}
	return false, nil
}

// trimmedServices are the launchd labels a trimmed simulator
// (model.Template.TrimSimulator) boots without: widgets and wallpaper,
// Spotlight, Screen Time and Family, photo analysis, contact posters and Siri.
// Measured on iOS 27.0 with herdrup's smoke tests: 41 to 43 % less simulator
// CPU, every test passed (#176). gamed, sleepd and nanoregistryd must stay.
var trimmedServices = []string{
	"com.apple.PosterBoard", "com.apple.chronod", "com.apple.liveactivitiesd",
	"com.apple.searchd", "com.apple.corespotlightservice", "com.apple.spotlightknowledged",
	"com.apple.spotlightknowledged.updater", "com.apple.hybridsearchd",
	"com.apple.ScreenTimeAgent", "com.apple.UsageTrackingAgent", "com.apple.FamilyControlsAgent",
	"com.apple.familycircled", "com.apple.familynotification",
	"com.apple.photoanalysisd", "com.apple.cloudphotod", "com.apple.contacts.postersyncd",
	"com.apple.assistantd", "com.apple.assistant_cdmd", "com.apple.siriknowledged",
	"com.apple.siriinferenced", "com.apple.siriactionsd",
}

// simDeviceTempPrefix, followed by its UDID, names the directory a device
// uses in SharedTempDir.
const simDeviceTempPrefix = "com.apple.CoreSimulator.SimDevice."

// disableServices writes, as the job, the disabled-service list the device's
// launchd reads at boot. The device must never have booted: CoreSimulator
// uses this directory, named after the device, from the first boot on.
func (x *execution) disableServices(ctx context.Context, id string) error {
	dir := SharedTempDir + "/" + simDeviceTempPrefix + id
	if _, err := x.capture(ctx, "/bin/mkdir", "-m", "700", dir); err != nil {
		return fmt.Errorf("trim simulator: %w", err)
	}
	var args []string
	for _, label := range trimmedServices {
		args = append(args, "-c", "Add :"+label+" bool true")
	}
	if _, err := x.capture(ctx, "/usr/libexec/PlistBuddy", append(args, dir+"/disabled.plist")...); err != nil {
		return fmt.Errorf("trim simulator: %w", err)
	}
	return nil
}

// trimProbeTimeout bounds the service listing of a booted trimmed simulator.
const trimProbeTimeout = time.Minute

// reportTrimmedServices logs which of trimmedServices the booted device
// loaded anyway, as a runtime that ignores the list would. The tests are
// valid either way, so neither that nor a failed listing fails the job.
func (x *execution) reportTrimmedServices(ctx context.Context, id string) error {
	output, failure, err := x.observationProbe(ctx, trimProbeTimeout, "/usr/bin/xcrun", "simctl", "spawn", id, "launchctl", "list")
	if err != nil {
		return err
	}
	var loaded []string
	listed := false
	for line := range strings.Lines(string(output)) {
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[2] == "Label" { // the header row
			continue
		}
		listed = true
		if slices.Contains(trimmedServices, fields[2]) {
			loaded = append(loaded, fields[2])
		}
	}
	if failure == "" && !listed {
		failure = "the listing names no service"
	}
	if failure != "" {
		_, err = fmt.Fprintf(x.stderr, "macserve: trimmed simulator: services not checked: %s\n", failure)
		return err
	}
	_, err = fmt.Fprintf(x.stderr, "macserve: trimmed simulator: %d of %d services off; still loaded: %q\n", len(trimmedServices)-len(loaded), len(trimmedServices), loaded)
	return err
}

// simulatorBootGap spaces a parallel-testing test run, which boots its
// clones at once, from every other simulator boot burst on the worker: a
// lane's own device boot, and another parallel-testing run
// (spaceSimulatorBoots). The controller's simulator start stagger spaces job
// starts only, while a job's clones boot when its test run starts, after its
// build.
const simulatorBootGap = 30 * time.Second

// noteSimulatorBoot records that a lane boots its own simulator now.
func (e *Engine) noteSimulatorBoot() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.bootsFrom = later(e.bootsFrom, e.options.Now())
}

// spaceSimulatorBoots holds a parallel-testing test run, in lane mode, until
// simulatorBootGap has passed since the latest simulator boot or
// parallel-testing run start of any lane, and records its own start as one.
// bootsFrom only ever holds a boot or a start that happened, never a
// reservation, and the gap is checked again after every wait: a boot during
// the wait restarts it. A run therefore waits as long as other lanes keep
// booting within the gap, within its job's deadline. One lane boots nothing
// beside the job and does not wait.
func (e *Engine) spaceSimulatorBoots(ctx context.Context) error {
	if !e.laneMode() {
		return nil
	}
	for {
		e.mu.Lock()
		now := e.options.Now()
		var wait time.Duration
		if !e.bootsFrom.IsZero() {
			wait = e.bootsFrom.Add(simulatorBootGap).Sub(now)
		}
		if wait <= 0 {
			e.bootsFrom = now
			e.mu.Unlock()
			return nil
		}
		e.mu.Unlock()
		if err := e.pause(ctx, wait); err != nil {
			return err
		}
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// jobHomeDir is the job's home in its workspace: every job command's HOME
// (environment), under which CoreSimulator keeps testingSetPath.
const jobHomeDir = "home"

// environment is the whole environment of every job command. HOME, TMPDIR and
// the caches point into the job workspace. USER and LOGNAME name the job
// account (Options.JobUser, resolved from the configured job UID, never from
// the caller's environment): tools such as XcodeGen refuse to run without USER
// ("Couldn't find current username"). Deliberately absent: SHELL (tools fall
// back to the account's login shell or /bin/sh, and Xcode script phases name
// their own shell), __CF_USER_TEXT_ENCODING (CoreFoundation derives the same
// default without it), SSH_AUTH_SOCK and every other launchd session variable,
// which would hand the job the GUI session's agents.
func environment(workspace, developer, account string) []string {
	return []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "USER=" + account, "LOGNAME=" + account, "DEVELOPER_DIR=" + developer, "HOME=" + filepath.Join(workspace, jobHomeDir), "TMPDIR=" + filepath.Join(workspace, "tmp"), "TMP=" + filepath.Join(workspace, "tmp"), "TEMP=" + filepath.Join(workspace, "tmp"), "CFFIXED_USER_HOME=" + filepath.Join(workspace, jobHomeDir), "XDG_CACHE_HOME=" + filepath.Join(workspace, "caches"), "CLANG_MODULE_CACHE_PATH=" + filepath.Join(workspace, "caches", "clang"), "SWIFT_MODULECACHE_PATH=" + filepath.Join(workspace, "caches", "swift"), "LANG=en_US.UTF-8", "LC_ALL=en_US.UTF-8"}
}

// stopWriters stops m's simulators (its own, those its script created and
// the parallel-testing clones xcodebuild made of its own) and then the job
// processes jobID's cleanup may stop (accountQuiesce); jobID "" is recovery,
// which stops every job process. A concurrent script job's recorded start
// (beginScriptDevices) and a parallel-testing job's recorded test run start
// (beginTestClones) are released only after a second adoption, once those
// processes are stopped, has deleted any device one of them created after
// the first: until then they stay in the manifest for recovery.
func (e *Engine) stopWriters(ctx context.Context, m *manifest, jobID string) error {
	ctx, cancel := context.WithTimeout(ctx, e.options.CleanupTimeout)
	defer cancel()
	var simulatorErr error
	if err := e.verifyDeviceCreation(ctx, m); err != nil {
		return err
	}
	watchErr, err := e.adoptScriptDevices(ctx, m)
	if err != nil {
		return errors.Join(watchErr, err)
	}
	if err := e.adoptTestClones(ctx, m); err != nil {
		return errors.Join(watchErr, err)
	}
	if m.DeviceUDID != "" {
		if err := e.reconcileDevice(ctx, m); err != nil {
			return errors.Join(watchErr, err)
		}
		simulatorErr = e.stopDevice(ctx, m)
	}
	simulatorErr = errors.Join(watchErr, simulatorErr, e.stopScriptDevices(ctx, m), e.stopTestClones(ctx, m))
	quietErr := e.accountQuiesce(ctx, jobID)
	if quietErr != nil {
		return errors.Join(ErrRecovery, simulatorErr, quietErr)
	}
	if simulatorErr != nil || !m.ScriptDevicesPending && !m.TestClonesPending {
		return simulatorErr
	}
	if err := e.retireScriptDevices(ctx, m); err != nil {
		return err
	}
	if err := e.adoptTestClones(ctx, m); err != nil {
		return err
	}
	if err := errors.Join(e.stopScriptDevices(ctx, m), e.stopTestClones(ctx, m)); err != nil {
		return err
	}
	if m.TestClonesPending {
		m.TestClonesPending, m.TestClonesBefore = false, nil
		return e.saveManifest(*m)
	}
	return nil
}

func (e *Engine) stopDevice(ctx context.Context, m *manifest) error {
	if m.DeviceUDID != "" {
		if !udidPattern.MatchString(m.DeviceUDID) {
			return ErrRecovery
		}
		if err := e.removeDevice(ctx, m, "", m.DeviceUDID); err != nil {
			return err
		}
		if err := e.reconcileDevice(ctx, m); err != nil {
			return err
		}
		if m.DeviceUDID != "" {
			return fmt.Errorf("%w: recorded simulator remains after deletion", ErrContamination)
		}
	}
	return nil
}

// removeDevice shuts down and deletes the simulator udid of device set set
// ("" the default set) that m records.
func (e *Engine) removeDevice(ctx context.Context, m *manifest, set, udid string) error {
	command := Command{Executable: "/usr/bin/xcrun", Dir: "/", Env: environment(filepath.Join(e.options.WorkspaceRoot, m.JobID), m.DeveloperDir, e.options.JobUser), JobID: m.JobID}
	var failures []error
	for _, action := range []string{"shutdown", "delete"} {
		command.Args = simctlArgs(set, action, udid)
		output := &boundedBuffer{max: 1 << 20}
		stderr := &boundedBuffer{max: 1 << 20}
		result, err := e.run(ctx, command, output, stderr)
		if !result.CleanupOK {
			return errors.Join(err, ErrRecovery)
		}
		if action == "shutdown" && alreadyShutdown(err, result, output, stderr) {
			// A device that failed to boot may already be shut down; the
			// delete and the absence proof still decide ownership.
			continue
		}
		if err != nil || result.ExitCode != 0 || result.Signal != "" || output.err != nil || stderr.err != nil {
			failures = append(failures, fmt.Errorf("simulator %s failed: %w", action, errors.Join(err, output.err, stderr.err, fmt.Errorf("exit %d signal %s: %s %s", result.ExitCode, result.Signal, output.String(), stderr.String()))))
		}
	}
	return errors.Join(failures...)
}

// beginScriptDevices runs just before a concurrent script job's script
// (model.Profile.Concurrent): it records the simulator inventory the script
// starts from in m, and has the lane attribution give the job the processes
// of simulators no job created through the engine (laneRunner.AdoptDevices).
// The job's cleanup then adopts and deletes the devices its script added
// (adoptScriptDevices, stopScriptDevices). It runs under deviceMu, so no
// engine creation is in flight.
func (e *Engine) beginScriptDevices(ctx context.Context, m *manifest) error {
	e.deviceMu.Lock()
	defer e.deviceMu.Unlock()
	before, err := e.deviceInventory(ctx, m)
	if err != nil {
		return err
	}
	m.ScriptDevicesPending, m.ScriptDevicesBefore = true, before
	if err := e.saveManifest(*m); err != nil {
		return err
	}
	if lanes := e.laneRunner(); lanes != nil && e.laneMode() {
		lanes.AdoptDevices(m.JobID, e.options.Now())
	}
	return nil
}

// deviceNamesJob reports whether a simulator's name carries jobID (such as
// macserve-<jobID>, herdrup's ipad-<jobID>, or tandem's
// tandem-duo-<jobID>-<epoch>).
func deviceNamesJob(name, jobID string) bool {
	return jobID != "" && strings.Contains(name, jobID)
}

// scriptDeviceClass classifies a listed simulator with respect to a single
// script manifest (owner) and all other manifests (others). Both
// selectScriptDevices and verifyDeviceCreation share this classification so
// adoption and interrupted-create verification follow one ownership rule.
type scriptDeviceClass int

const (
	scriptDeviceUnknown  scriptDeviceClass = iota // baseline, recorded elsewhere, peer-named, or owner not pending
	scriptDeviceOwned                             // owned by this script now (named for it, or unambiguous unnamed)
	scriptDeviceDeferred                          // unnamed device absent from this script's baseline, deferred while another pending script could also have created it
)

// peerDevices indexes the simulators other jobs' manifests protect.
type peerDevices struct {
	recorded map[string]bool // upper-case UDIDs of their own and their scripts' devices
	jobIDs   []string
}

func newPeerDevices(others []manifest) peerDevices {
	p := peerDevices{recorded: map[string]bool{}}
	for _, other := range others {
		if other.JobID != "" {
			p.jobIDs = append(p.jobIDs, other.JobID)
		}
		if other.DeviceUDID != "" {
			p.recorded[strings.ToUpper(other.DeviceUDID)] = true
		}
		for _, id := range other.ScriptDevices {
			p.recorded[strings.ToUpper(id)] = true
		}
	}
	return p
}

// owns reports whether a peer recorded d or d's name carries a peer's job ID.
func (p peerDevices) owns(d listedDevice) bool {
	return p.recorded[strings.ToUpper(d.UDID)] ||
		slices.ContainsFunc(p.jobIDs, func(id string) bool { return deviceNamesJob(d.Name, id) })
}

type scriptDeviceClassifier struct {
	owner              *manifest
	before             map[string]bool
	peers              peerDevices
	otherScriptBefores []map[string]bool
}

func newScriptDeviceClassifier(owner *manifest, others []manifest) scriptDeviceClassifier {
	before := make(map[string]bool, len(owner.ScriptDevicesBefore))
	for _, id := range owner.ScriptDevicesBefore {
		before[strings.ToUpper(id)] = true
	}
	var otherScriptBefores []map[string]bool
	for _, other := range others {
		if other.ScriptDevicesPending {
			start := make(map[string]bool, len(other.ScriptDevicesBefore))
			for _, id := range other.ScriptDevicesBefore {
				start[strings.ToUpper(id)] = true
			}
			otherScriptBefores = append(otherScriptBefores, start)
		}
	}
	return scriptDeviceClassifier{
		owner:              owner,
		before:             before,
		peers:              newPeerDevices(others),
		otherScriptBefores: otherScriptBefores,
	}
}

func (c scriptDeviceClassifier) classify(d listedDevice, allowUnnamed bool) scriptDeviceClass {
	if !c.owner.ScriptDevicesPending {
		return scriptDeviceUnknown
	}
	key := strings.ToUpper(d.UDID)
	if c.before[key] || c.peers.owns(d) || key == strings.ToUpper(c.owner.DeviceUDID) || slices.ContainsFunc(c.owner.ScriptDevices, func(own string) bool { return strings.EqualFold(own, d.UDID) }) {
		return scriptDeviceUnknown
	}
	if deviceNamesJob(d.Name, c.owner.JobID) {
		return scriptDeviceOwned
	}
	ambiguous := slices.ContainsFunc(c.otherScriptBefores, func(otherBefore map[string]bool) bool {
		return !otherBefore[key]
	})
	if !allowUnnamed || ambiguous {
		return scriptDeviceDeferred
	}
	return scriptDeviceOwned
}

// selectScriptDevices chooses which listed devices belong to m's script:
//   - never a device in m.ScriptDevicesBefore, m's own DeviceUDID, already in
//     m.ScriptDevices, or recorded by another manifest;
//   - never a device whose name contains another manifest's job ID;
//   - always a device whose name contains m.JobID;
//   - otherwise (a device naming no job), only when allowUnnamed is true and
//     every other manifest with ScriptDevicesPending already had the device in
//     its ScriptDevicesBefore (in particular, whenever no other script job is
//     active/pending, so the last script to finish cleans up unnamed leftovers).
func selectScriptDevices(m *manifest, devices []listedDevice, others []manifest, allowUnnamed bool) []string {
	c := newScriptDeviceClassifier(m, others)
	var owned []string
	for _, d := range devices {
		if c.classify(d, allowUnnamed) == scriptDeviceOwned {
			owned = append(owned, d.UDID)
		}
	}
	return owned
}

// ownScriptDevices adds each of ids not yet m's to m's ScriptDevices, and in
// lane mode gives it to the job for the lane attribution. It reports whether
// m changed.
func (e *Engine) ownScriptDevices(m *manifest, ids []string) (changed bool) {
	for _, id := range ids {
		if slices.ContainsFunc(m.ScriptDevices, func(own string) bool { return strings.EqualFold(own, id) }) {
			continue
		}
		m.ScriptDevices, changed = append(m.ScriptDevices, id), true
		if lanes := e.laneRunner(); lanes != nil && e.laneMode() {
			lanes.AttachDevice(m.JobID, id)
		}
	}
	return changed
}

// adoptScriptDevices adopts from a recorded script start
// (beginScriptDevices): every simulator owned by m's script
// (selectScriptDevices with allowUnnamed=true) becomes one of m's
// ScriptDevices. Every engine creation is recorded in its manifest before
// deviceMu, held here, is released. It also applies after a restart (Recover).
//
// It takes over from m's running watchScriptDevices, if any: the watch stays
// registered while this waits for deviceMu, so censuses keep attributing
// named devices, and the adoption then runs in place of the watch's passes
// before the watch ends, so m has one writer. A refresh that arrives
// meanwhile waits for the adoption but gets no pass of its own: a device
// created after the adoption's listing is left to retireScriptDevices. A pass
// in flight is waited for without deviceMu, and only until ctx ends; the
// watch then still runs and the caller must stop it (stopDeviceWatch).
// watchErr is what the ended watch recorded; err is the adoption's own.
func (e *Engine) adoptScriptDevices(ctx context.Context, m *manifest) (watchErr, err error) {
	if !m.ScriptDevicesPending {
		return nil, nil
	}
	w, err := e.lockDevicesFromWatch(ctx, m.JobID)
	if err != nil {
		return nil, err
	}
	defer e.deviceMu.Unlock()
	err = e.saveScriptDevices(ctx, m, false)
	if w != nil {
		watchErr = w.stop()
	}
	return watchErr, err
}

// retireScriptDevices is the final adoption, once the job's processes are
// stopped and its watch has ended: it also clears ScriptDevicesPending, under
// the same deviceMu hold as the selection, so two simultaneous finalizers
// cannot both see the other pending and drop an unnamed leftover. deviceMu is
// released before stopScriptDevices runs simctl delete.
func (e *Engine) retireScriptDevices(ctx context.Context, m *manifest) error {
	if !m.ScriptDevicesPending {
		return nil
	}
	e.deviceMu.Lock()
	defer e.deviceMu.Unlock()
	return e.saveScriptDevices(ctx, m, true)
}

// saveScriptDevices selects and saves m's script devices under deviceMu.
func (e *Engine) saveScriptDevices(ctx context.Context, m *manifest, retire bool) error {
	devices, err := e.listDevices(ctx, m, "", true)
	if err != nil {
		return err
	}
	others, err := e.otherManifests(m.JobID)
	if err != nil {
		return err
	}
	e.ownScriptDevices(m, selectScriptDevices(m, devices, others, true))
	if retire {
		m.ScriptDevicesPending, m.ScriptDevicesBefore = false, nil
	}
	return e.saveManifest(*m)
}

// scriptDeviceWatchInterval is how often a concurrent script job looks for
// new simulators named with its job ID (watchScriptDevices).
const scriptDeviceWatchInterval = 5 * time.Second

// watchScriptDevices runs while a concurrent script job's script runs. Every
// scriptDeviceWatchInterval, and whenever a lane census is about to judge the
// job account (refreshDevices), it lists the default device set and claims
// every newly listed device whose name contains m.JobID (and no other job's
// ID) via ownScriptDevices, saving m: in lane mode the device's processes are
// attributed to the job by UDID even when two concurrent scripts run, and a
// restart recovers those UDIDs. Unnamed devices are never claimed while
// running (with one script AdoptDevices covers them; with two they stay
// unattributed until the last script finishes). It is m's only writer until
// stop returns (handed off under deviceMu in adoptScriptDevices).
func (e *Engine) watchScriptDevices(ctx context.Context, m *manifest) (stop func() error) {
	return e.watchDevices(ctx, m.JobID, scriptDeviceWatchInterval, func() error {
		devices, err := e.listDevices(ctx, m, "", false)
		if err != nil {
			if safetyFailure(err) {
				return err
			}
			return nil
		}
		others, err := e.otherManifests(m.JobID)
		if err != nil {
			return nil
		}
		if e.ownScriptDevices(m, selectScriptDevices(m, devices, others, false)) {
			return e.saveManifest(*m)
		}
		return nil
	})
}

// stopScriptDevices shuts down and deletes every simulator m's script
// created that is still listed and proves them all absent; m keeps only
// those that remain, which is contamination. Before deleting any recorded
// device, it re-checks current names and peer manifests so a device that
// conflicts with another job's ownership is left untouched and the manifest
// stays unresolved (fail closed).
func (e *Engine) stopScriptDevices(ctx context.Context, m *manifest) error {
	if len(m.ScriptDevices) == 0 {
		return nil
	}
	if slices.ContainsFunc(m.ScriptDevices, func(id string) bool { return !udidPattern.MatchString(id) }) {
		return ErrRecovery
	}
	devices, err := e.listDevices(ctx, m, "", true)
	if err != nil {
		return err
	}
	others, err := e.otherManifests(m.JobID)
	if err != nil {
		return err
	}
	byUDID := make(map[string]listedDevice, len(devices))
	for _, d := range devices {
		byUDID[strings.ToUpper(d.UDID)] = d
	}
	peers := newPeerDevices(others)
	var failures []error
	for _, udid := range m.ScriptDevices {
		d, listed := byUDID[strings.ToUpper(udid)]
		if !listed {
			continue
		}
		if peers.owns(d) {
			failures = append(failures, fmt.Errorf("%w: script simulator %s conflicts with another job's ownership", ErrContamination, udid))
			continue
		}
		failures = append(failures, e.removeDevice(ctx, m, "", udid))
	}
	if err := errors.Join(failures...); err != nil {
		return err
	}
	ids, err := e.deviceInventory(ctx, m)
	if err != nil {
		return err
	}
	m.ScriptDevices = slices.DeleteFunc(m.ScriptDevices, func(id string) bool {
		return !slices.ContainsFunc(ids, func(listed string) bool { return strings.EqualFold(listed, id) })
	})
	if len(m.ScriptDevices) == 0 {
		m.ScriptDevices = nil
	}
	if err := e.saveManifest(*m); err != nil {
		return err
	}
	if len(m.ScriptDevices) != 0 {
		return fmt.Errorf("%w: %d script-created simulator(s) remain after deletion", ErrContamination, len(m.ScriptDevices))
	}
	return nil
}

// testingDeviceSet is XCTest's own device set (`simctl --set testing`):
// xcodebuild parallel testing clones the destination simulator into it,
// names each clone "Clone <n> of <device name>" and deletes them when the
// run ends. CoreSimulator keeps it in the job's home (environment), at
// testingSetPath, and Xcode creates that directory only when it makes its
// first clone; until then `simctl --set testing` exits 1 ("Provided set path
// does not exist").
const testingDeviceSet = "testing"

// testingSetPath is jobID's testingDeviceSet directory, relative to the
// workspace root: XCTestDevices in the job's home (environment).
func testingSetPath(jobID string) string {
	return filepath.Join(jobID, jobHomeDir, "Library", "Developer", "XCTestDevices")
}

// testCloneWatchInterval is how often a parallel-testing job's test run
// looks for new clones of its simulator (watchTestClones).
const testCloneWatchInterval = 5 * time.Second

// deviceName is the name of jobID's own simulator (createDevice).
func deviceName(jobID string) string { return "macserve-" + jobID }

// testClone reports whether name is xcodebuild's name for a parallel-testing
// clone of jobID's simulator: "Clone <n> of macserve-<jobID>".
func testClone(name, jobID string) bool {
	rest, ok := strings.CutPrefix(name, "Clone ")
	if !ok {
		return false
	}
	n, device, ok := strings.Cut(rest, " of ")
	return ok && n != "" && n[0] != '0' && strings.Trim(n, "0123456789") == "" && device == deviceName(jobID)
}

// beginTestClones runs just before a parallel-testing UI test job's test
// run (model.Profile.ParallelTestingWorkers): it records in m the inventory
// of XCTest's device set (testingDeviceSet) the run starts from. The job's
// cleanup then adopts the clones xcodebuild made of its simulator
// (adoptTestClones) and deletes those xcodebuild left (stopTestClones), also
// after a restart (Recover).
func (e *Engine) beginTestClones(ctx context.Context, m *manifest) error {
	before, err := e.cloneInventory(ctx, m)
	if err != nil {
		return err
	}
	m.TestClonesPending, m.TestClonesBefore = true, before
	return e.saveManifest(*m)
}

// testClones lists, from a recorded test run start (beginTestClones), every
// device of XCTest's device set that was not in the inventory the run
// started from and is named as a clone of m's simulator (testClone). Both
// are required: the device set may be shared by every job of the account,
// and only xcodebuild's clones of a job's simulator bear its job ID. record
// records the listing in the job's result (Engine.run).
func (e *Engine) testClones(ctx context.Context, m *manifest, record bool) ([]string, error) {
	devices, err := e.listDevices(ctx, m, testingDeviceSet, record)
	if err != nil {
		return nil, err
	}
	before := make(map[string]bool, len(m.TestClonesBefore))
	for _, id := range m.TestClonesBefore {
		before[strings.ToUpper(id)] = true
	}
	var clones []string
	for _, device := range devices {
		if !before[strings.ToUpper(device.UDID)] && testClone(device.Name, m.JobID) {
			clones = append(clones, device.UDID)
		}
	}
	return clones, nil
}

// adoptTestClones makes every clone of m's simulator listed now (testClones)
// one of m's TestClones (ownTestClones). The start stays recorded
// (stopWriters releases it).
func (e *Engine) adoptTestClones(ctx context.Context, m *manifest) error {
	if !m.TestClonesPending {
		return nil
	}
	clones, err := e.testClones(ctx, m, true)
	if err != nil {
		return err
	}
	e.ownTestClones(m, clones)
	return e.saveManifest(*m)
}

// ownTestClones adds each of clones not yet m's to m's TestClones, and in
// lane mode gives it to the job for the lane attribution. It reports whether
// m changed. Ownership, once recorded, is by UDID: the clone is deleted and
// proved absent whatever it is named later.
func (e *Engine) ownTestClones(m *manifest, clones []string) (changed bool) {
	for _, id := range clones {
		if slices.ContainsFunc(m.TestClones, func(own string) bool { return strings.EqualFold(own, id) }) {
			continue
		}
		m.TestClones, changed = append(m.TestClones, id), true
		if lanes := e.laneRunner(); lanes != nil && e.laneMode() {
			lanes.AttachDevice(m.JobID, id)
		}
	}
	return changed
}

// deviceWatch is a running watchTestClones or watchScriptDevices: refresh
// asks it for a discovery pass now (refreshDevices), done closes when it
// ends, and stop ends it idempotently (stopDeviceWatch). pass holds one token
// while a pass, or an adoption in its place (adoptScriptDevices), runs.
type deviceWatch struct {
	refresh chan chan struct{}
	pass    chan struct{}
	done    chan struct{}
	stop    func() error
}

// errListingCleanup marks a simulator listing whose process cleanup was not
// confirmed.
var errListingCleanup = errors.New("simulator listing: process cleanup was not confirmed")

// safetyFailure reports whether err, from a clone discovery listing, must
// fail the job: its processes' cleanup failed or was not confirmed, or it
// found contamination. Any other listing failure is retried by the next pass.
func safetyFailure(err error) bool {
	return errors.Is(err, ErrCleanup) || errors.Is(err, ErrContamination) || errors.Is(err, ErrRecovery) || errors.Is(err, errListingCleanup)
}

// watchDevices runs pass every interval and whenever refreshDevices asks,
// registering the watch under jobID until stop returns. A pass in flight runs
// to completion without being cancelled by stop (see watchTestClones, #196).
func (e *Engine) watchDevices(ctx context.Context, jobID string, interval time.Duration, pass func() error) (stop func() error) {
	watching, cancel := context.WithCancel(ctx)
	w := &deviceWatch{refresh: make(chan chan struct{}), pass: make(chan struct{}, 1), done: make(chan struct{})}
	tick := make(chan struct{})
	go func() {
		for e.pause(watching, interval) == nil {
			select {
			case tick <- struct{}{}:
			case <-watching.Done():
				return
			}
		}
	}()
	var failure error
	run := func() {
		select {
		case w.pass <- struct{}{}:
			defer func() { <-w.pass }()
		case <-watching.Done():
			return
		}
		if watching.Err() != nil {
			return
		}
		if err := pass(); err != nil {
			failure = errors.Join(failure, err)
		}
	}
	go func() {
		defer close(w.done)
		for {
			select {
			case <-watching.Done():
				return
			case <-tick:
				run()
			case reply := <-w.refresh:
				run()
				close(reply)
			}
		}
	}()
	var stopOnce sync.Once
	var stopErr error
	stop = func() error {
		stopOnce.Do(func() {
			e.mu.Lock()
			if e.deviceWatches[jobID] == w {
				delete(e.deviceWatches, jobID)
			}
			e.mu.Unlock()
			cancel()
			<-w.done
			stopErr = failure
		})
		return stopErr
	}
	w.stop = stop
	e.mu.Lock()
	if e.deviceWatches == nil {
		e.deviceWatches = map[string]*deviceWatch{}
	}
	e.deviceWatches[jobID] = w
	e.mu.Unlock()
	return stop
}

// registeredWatch is jobID's running device watch, or nil.
func (e *Engine) registeredWatch(jobID string) *deviceWatch {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.deviceWatches[jobID]
}

// stopDeviceWatch stops jobID's registered device watch, if any, waiting for
// a pass in flight.
func (e *Engine) stopDeviceWatch(jobID string) error {
	if w := e.registeredWatch(jobID); w != nil {
		return w.stop()
	}
	return nil
}

// lockDevicesFromWatch locks deviceMu at a moment when jobID's watch, if any,
// runs no pass, and keeps it from starting one until its stop. It never waits
// for a pass while holding deviceMu. On an error deviceMu is not held.
func (e *Engine) lockDevicesFromWatch(ctx context.Context, jobID string) (*deviceWatch, error) {
	for {
		e.deviceMu.Lock()
		w := e.registeredWatch(jobID)
		if w == nil {
			return nil, nil
		}
		select {
		case w.pass <- struct{}{}:
			return w, nil
		default:
		}
		e.deviceMu.Unlock()
		select {
		case w.pass <- struct{}{}:
			<-w.pass
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// watchTestClones runs while a parallel-testing job's test run runs. Every
// testCloneWatchInterval, and whenever a lane census is about to judge the
// job account (refreshDevices), it lists the clones xcodebuild made of
// the job's simulator (testClones) and makes each one the job's at once
// (ownTestClones), saving m: a restart recovers and deletes exactly those
// UDIDs, and in lane mode the clones' processes are the job's (its memory
// budget and lane quiesce), not unattributed residue. It is m's only writer
// until stop returns. Its listings run beside the job's own commands, so
// they are not recorded in its result. A listing that failed only is
// retried; one whose process cleanup failed or found contamination
// (safetyFailure), and a failed manifest save, are kept and returned by
// stop; a later successful pass never clears them. stop ends the watch: it
// starts no new pass and waits for the one in flight, which runs under the
// job's context (ctx, and its listing's CleanupTimeout), never cut short by
// the end of the run. Until #196 stop cancelled it: a listing cancelled
// while `launchctl asuser` or `_job-exec` still ran as root under its PID
// had its cleanup refuse that launcher as a foreign UID, the hypothesis for
// the herdrup smoke run whose clone listing quarantined the worker on 18
// Nov 13:43Z.
func (e *Engine) watchTestClones(ctx context.Context, m *manifest) (stop func() error) {
	return e.watchDevices(ctx, m.JobID, testCloneWatchInterval, func() error {
		clones, err := e.testClones(ctx, m, false)
		if err != nil {
			if safetyFailure(err) {
				return err
			}
			return nil
		}
		if e.ownTestClones(m, clones) {
			return e.saveManifest(*m)
		}
		return nil
	})
}

// refreshDevices has every running parallel-testing or concurrent script job's
// watch (watchTestClones, watchScriptDevices) claim the devices listed now
// before it returns: a lane census that follows sees their processes labelled,
// however recently they booted. It waits for each watch's pass, or for ctx. A
// watch that ends meanwhile runs no further pass (see adoptScriptDevices).
func (e *Engine) refreshDevices(ctx context.Context) {
	e.mu.Lock()
	watches := make([]*deviceWatch, 0, len(e.deviceWatches))
	for _, w := range e.deviceWatches {
		watches = append(watches, w)
	}
	e.mu.Unlock()
	for _, w := range watches {
		reply := make(chan struct{})
		select {
		case w.refresh <- reply:
		case <-w.done:
			continue
		case <-ctx.Done():
			return
		}
		select {
		case <-reply:
		case <-w.done:
		case <-ctx.Done():
			return
		}
	}
}

// cloneInventory lists the UDIDs of XCTest's device set (testingDeviceSet).
func (e *Engine) cloneInventory(ctx context.Context, m *manifest) ([]string, error) {
	devices, err := e.listDevices(ctx, m, testingDeviceSet, true)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.UDID)
	}
	return ids, nil
}

// stopTestClones shuts down and deletes every clone of m's simulator still
// listed in XCTest's device set and proves them all absent; m keeps only
// those that remain, which is contamination. xcodebuild deletes its clones
// itself when a run ends, so a clone gone by the second listing is absent
// whatever its own removal reported.
func (e *Engine) stopTestClones(ctx context.Context, m *manifest) error {
	if len(m.TestClones) == 0 {
		return nil
	}
	if slices.ContainsFunc(m.TestClones, func(id string) bool { return !udidPattern.MatchString(id) }) {
		return ErrRecovery
	}
	ids, err := e.cloneInventory(ctx, m)
	if err != nil {
		return err
	}
	var failures []error
	for _, udid := range m.TestClones {
		if !slices.Contains(ids, udid) {
			continue
		}
		if err := e.removeDevice(ctx, m, testingDeviceSet, udid); errors.Is(err, ErrRecovery) {
			return err
		} else if err != nil {
			failures = append(failures, err)
		}
	}
	if ids, err = e.cloneInventory(ctx, m); err != nil {
		return errors.Join(append(failures, err)...)
	}
	m.TestClones = slices.DeleteFunc(m.TestClones, func(id string) bool { return !slices.Contains(ids, id) })
	if len(m.TestClones) == 0 {
		m.TestClones = nil
	}
	if err := e.saveManifest(*m); err != nil {
		return err
	}
	if len(m.TestClones) != 0 {
		if err := errors.Join(failures...); err != nil {
			return err
		}
		return fmt.Errorf("%w: %d parallel-testing simulator clone(s) remain after deletion", ErrContamination, len(m.TestClones))
	}
	return nil
}

// simctlAlreadyShutdown is CoreSimulator's refusal to shut down a device that
// is already in the Shutdown state.
const simctlAlreadyShutdown = "Unable to shutdown device in current state: Shutdown"

// alreadyShutdown reports whether a completed `simctl shutdown <recorded UDID>`
// failed only because the device was already shut down: a plain non-zero
// exit (the runner's error is exactly that exit status, or none), no signal,
// intact output and CoreSimulator's state refusal. Cancellation, output,
// drain and cleanup failures are joined to the runner's error, so they never
// qualify.
func alreadyShutdown(err error, result ProcessResult, output, stderr *boundedBuffer) bool {
	return (err == nil || onlyExitStatus(err, result.ExitCode)) && result.ExitCode > 0 && result.Signal == "" && result.CleanupOK && output.err == nil && stderr.err == nil && strings.Contains(output.String()+stderr.String(), simctlAlreadyShutdown)
}

func (e *Engine) cleanup(ctx context.Context, m *manifest) error {
	ctx, cancel := context.WithTimeout(ctx, e.options.CleanupTimeout)
	defer cancel()
	if m.DeviceCreatePending || m.DeviceUDID != "" || m.ScriptDevicesPending || len(m.ScriptDevices) != 0 || m.TestClonesPending || len(m.TestClones) != 0 {
		return fmt.Errorf("%w: unresolved simulator ownership", ErrRecovery)
	}
	if err := e.unmountMetalToolchain(ctx, m); err != nil {
		return err
	}
	if err := e.workspacePass(ctx, m.JobID, false, true); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := e.workspaces.RemoveAll(m.JobID); err != nil {
		return err
	}
	if err := e.root.RemoveAll("evidence/" + m.JobID); err != nil {
		return err
	}
	if err := e.root.Remove("manifests/" + m.JobID + ".json"); err != nil && !os.IsNotExist(err) {
		return err
	}
	e.sweepStaleDeletingDirs(ctx, false)
	return nil
}

// A prior delete may have succeeded just before a crash or registry write
// failure. Recovery proves that exact UDID absent, without matching device names
// or touching any unrecorded simulator.
func (e *Engine) deviceInventory(ctx context.Context, m *manifest) ([]string, error) {
	devices, err := e.listDevices(ctx, m, "", true)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(devices))
	for _, device := range devices {
		ids = append(ids, device.UDID)
	}
	return ids, nil
}

// listedDevice is one device of a `simctl list devices --json` listing.
type listedDevice struct {
	UDID string `json:"udid"`
	Name string `json:"name"`
}

// listDevices lists the devices of CoreSimulator's device set set (the
// default set when "", else a `simctl --set` value such as testingDeviceSet)
// as m's job, in its environment; record records the listing in the job's
// result (Engine.run), which only the job's own goroutine may do. A
// testingDeviceSet listing that only exited non-zero while the set's
// directory does not exist (Xcode has not made a clone in the job's home
// yet) is an empty set; the directory is never created here.
func (e *Engine) listDevices(ctx context.Context, m *manifest, set string, record bool) ([]listedDevice, error) {
	ctx, cancel := context.WithTimeout(ctx, e.options.CleanupTimeout)
	defer cancel()
	output := &boundedBuffer{max: 16 << 20}
	stderr := &boundedBuffer{max: 1 << 20}
	run := e.options.Runner.Run
	if record {
		run = e.run
	}
	result, err := run(ctx, Command{Executable: "/usr/bin/xcrun", Args: simctlArgs(set, "list", "devices", "--json"), Dir: "/", Env: environment(filepath.Join(e.options.WorkspaceRoot, m.JobID), m.DeveloperDir, e.options.JobUser), JobID: m.JobID}, output, stderr)
	if err != nil || result.ExitCode != 0 || result.Signal != "" || !result.CleanupOK || output.err != nil || stderr.err != nil {
		exitOnly := (err == nil || onlyExitStatus(err, result.ExitCode)) && result.ExitCode > 0 && result.Signal == "" && result.CleanupOK && output.err == nil && stderr.err == nil
		if set == testingDeviceSet && exitOnly {
			_, statErr := e.workspaces.Lstat(testingSetPath(m.JobID))
			if errors.Is(statErr, os.ErrNotExist) {
				return nil, nil
			}
			err = errors.Join(err, statErr)
		}
		if !result.CleanupOK {
			err = errors.Join(err, errListingCleanup)
		}
		return nil, errors.Join(err, output.err, stderr.err, errors.New("cannot verify recorded simulator inventory"))
	}
	var listing struct {
		Devices map[string][]listedDevice `json:"devices"`
	}
	if err := json.Unmarshal(output.Bytes(), &listing); err != nil {
		return nil, err
	}
	if listing.Devices == nil {
		return nil, errors.New("simulator inventory has no devices object")
	}
	var listed []listedDevice
	for _, devices := range listing.Devices {
		for _, device := range devices {
			if !udidPattern.MatchString(device.UDID) {
				return nil, errors.New("simulator inventory contains an invalid UDID")
			}
			listed = append(listed, device)
		}
	}
	return listed, nil
}

// simctlArgs is `simctl <args>` on device set set ("" the default set).
func simctlArgs(set string, args ...string) []string {
	if set == "" {
		return append([]string{"simctl"}, args...)
	}
	return append([]string{"simctl", "--set", set}, args...)
}

func (e *Engine) reconcileDevice(ctx context.Context, m *manifest) error {
	ids, err := e.deviceInventory(ctx, m)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if id == m.DeviceUDID {
			return nil
		}
	}
	m.DeviceUDID = ""
	return e.saveManifest(*m)
}

// verifyDeviceCreation resolves an interrupted creation: every device now
// listed must be in the pre-create snapshot, recorded by another job's
// manifest (a sibling's own device, created after this one's creation
// ended) or classified as owned/deferred by another pending concurrent script
// job under the same ownership rules as selectScriptDevices; anything else is
// an unrecorded device. It runs under deviceMu, so no sibling creation is in
// flight.
func (e *Engine) verifyDeviceCreation(ctx context.Context, m *manifest) error {
	if !m.DeviceCreatePending {
		return nil
	}
	e.deviceMu.Lock()
	defer e.deviceMu.Unlock()
	devices, err := e.listDevices(ctx, m, "", true)
	if err != nil {
		return err
	}
	others, err := e.otherManifests(m.JobID)
	if err != nil {
		return err
	}
	if m.DevicesBefore == nil && len(devices) != 0 {
		return errors.New("interrupted legacy create lacks a protected baseline inventory")
	}
	before := make(map[string]bool, len(m.DevicesBefore))
	for _, id := range m.DevicesBefore {
		before[strings.ToUpper(id)] = true
	}
	recorded := newPeerDevices(others).recorded
	var scriptClassifiers []scriptDeviceClassifier
	for i := range others {
		if !others[i].ScriptDevicesPending {
			continue
		}
		peers := make([]manifest, 0, len(others))
		peers = append(peers, *m)
		for j := range others {
			if j != i {
				peers = append(peers, others[j])
			}
		}
		scriptClassifiers = append(scriptClassifiers, newScriptDeviceClassifier(&others[i], peers))
	}
	for _, d := range devices {
		key := strings.ToUpper(d.UDID)
		if before[key] || recorded[key] {
			continue
		}
		adopted := slices.ContainsFunc(scriptClassifiers, func(c scriptDeviceClassifier) bool {
			class := c.classify(d, true)
			return class == scriptDeviceOwned || class == scriptDeviceDeferred
		})
		if !adopted {
			return fmt.Errorf("%w: unrecorded simulator after interrupted creation: %s; worker-reset required", ErrContamination, d.UDID)
		}
	}
	m.DeviceCreatePending = false
	m.DevicesBefore = nil
	return e.saveManifest(*m)
}

// Reset can remove only exact job-UID inventory additions to the protected
// pre-create snapshot. Ordinary recovery never adopts these identities.
func (e *Engine) resetDeviceCreation(ctx context.Context, m *manifest) error {
	if !m.DeviceCreatePending {
		return nil
	}
	first, err := e.deviceInventory(ctx, m)
	if err != nil {
		return err
	}
	if m.DevicesBefore == nil && len(first) != 0 {
		return errors.New("interrupted legacy create lacks a protected baseline inventory")
	}
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
	}
	second, err := e.deviceInventory(ctx, m)
	if err != nil {
		return err
	}
	slices.Sort(first)
	slices.Sort(second)
	if !slices.Equal(first, second) {
		return errors.New("simulator inventory changed during reset inspection")
	}
	before := make(map[string]bool, len(m.DevicesBefore))
	for _, id := range m.DevicesBefore {
		if !udidPattern.MatchString(id) {
			return errors.New("invalid protected simulator baseline")
		}
		before[id] = true
	}
	recorded, err := e.recordedDevices(m.JobID)
	if err != nil {
		return err
	}
	for _, id := range second {
		if before[id] || recorded[strings.ToUpper(id)] {
			continue
		}
		m.DeviceUDID = id
		if err := e.saveManifest(*m); err != nil {
			return err
		}
		if err := e.stopDevice(ctx, m); err != nil {
			return err
		}
	}
	return e.verifyDeviceCreation(ctx, m)
}

// recordedDevices is the set of device UDIDs (upper case) other jobs'
// manifests record as theirs: their own devices and their scripts' devices.
func (e *Engine) recordedDevices(except string) (map[string]bool, error) {
	others, err := e.otherManifests(except)
	if err != nil {
		return nil, err
	}
	return newPeerDevices(others).recorded, nil
}

// otherManifests reads every resource manifest but except's.
func (e *Engine) otherManifests(except string) ([]manifest, error) {
	names, err := e.registryNames()
	if err != nil {
		return nil, err
	}
	var others []manifest
	for _, name := range names {
		if name == except+".json" || !strings.HasSuffix(name, ".json") {
			continue
		}
		var other manifest
		if err := readJSON(e.root, "manifests/"+name, &other); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		others = append(others, other)
	}
	return others, nil
}
