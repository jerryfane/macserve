package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

const (
	siblingUDID  = "BBBBBBBB-0000-0000-0000-000000000002"
	scriptUDID   = "CCCCCCCC-0000-0000-0000-000000000003"
	baselineUDID = "DDDDDDDD-0000-0000-0000-000000000004"
)

// concurrentScriptJob admits job id of the script template of
// testTemplateJob with "concurrent": true, read from its JSON spelling.
func concurrentScriptJob(t *testing.T, id string) model.Job {
	t.Helper()
	pin, err := json.Marshal(fixtureSimulator)
	if err != nil {
		t.Fatal(err)
	}
	var template model.Template
	if err := json.Unmarshal([]byte(`{"id":"org-script-v1","version":1,"kind":"simulator_script","owners":["example-org"],"xcode":{"version":"16.0","build":"16A242d"},"developer_dir":"/Applications/Xcode.app/Contents/Developer","simulators":[`+string(pin)+`],"concurrent":true}`), &template); err != nil {
		t.Fatal(err)
	}
	job := admitTemplateJob(t, template, scriptShard)
	job.ID, job.LeaseToken = id, "lease-"+id
	return job
}

// deviceSet is CoreSimulator's device set for fakeRunner: simctl create
// adds the creating job's device (job-1 gets ownedUDID, any other job
// siblingUDID), the script command creates scriptUDID as a script's own
// `simctl create` would, and simctl delete removes a device. A job with a
// gate holds its recipe command (a test run or the script) until the gate
// closes, after reporting it on started.
type deviceSet struct {
	mu           sync.Mutex
	devices      []string
	names        map[string]string
	ownUDIDs     map[string]string
	scriptCreate map[string][]listedDevice
	deleted      []string
	gates        map[string]chan struct{}
	started      chan string
}

func (d *deviceSet) list() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Sorted(slices.Values(d.devices))
}

func (d *deviceSet) add(id, name string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.devices = append(d.devices, id)
	if name != "" {
		if d.names == nil {
			d.names = map[string]string{}
		}
		d.names[id] = name
	}
}

func (d *deviceSet) hook(ctx context.Context, c Command, out, _ io.Writer) (bool, ProcessResult, error) {
	args := strings.Join(c.Args, " ")
	d.mu.Lock()
	defer d.mu.Unlock()
	if gate := d.gates[c.JobID]; gate != nil && (c.Executable == "/bin/bash" || len(c.Args) > 0 && c.Args[0] == "test") {
		d.mu.Unlock()
		d.started <- c.JobID
		select {
		case <-gate:
		case <-ctx.Done():
		}
		d.mu.Lock()
	}
	switch {
	case args == "simctl list devices --json":
		entries := make([]string, len(d.devices))
		for i, id := range d.devices {
			if name := d.names[id]; name != "" {
				entries[i] = `{"udid":"` + id + `","name":"` + name + `"}`
			} else {
				entries[i] = `{"udid":"` + id + `"}`
			}
		}
		_, err := io.WriteString(out, `{"devices":{"runtime":[`+strings.Join(entries, ",")+`]}}`)
		return true, ProcessResult{CleanupOK: true}, err
	case strings.HasPrefix(args, "simctl create macserve-"):
		id := d.ownUDIDs[c.JobID]
		if id == "" {
			id = siblingUDID
			if c.JobID == "job-1" {
				id = ownedUDID
			}
		}
		d.devices = append(d.devices, id)
		if d.names == nil {
			d.names = map[string]string{}
		}
		d.names[id] = "macserve-" + c.JobID
		_, err := io.WriteString(out, id+"\n")
		return true, ProcessResult{CleanupOK: true}, err
	case strings.HasPrefix(args, "simctl delete "):
		id := strings.TrimPrefix(args, "simctl delete ")
		d.devices = slices.DeleteFunc(d.devices, func(have string) bool { return have == id })
		delete(d.names, id)
		d.deleted = append(d.deleted, id)
		return true, ProcessResult{CleanupOK: true}, nil
	case c.Executable == "/bin/bash":
		if created, ok := d.scriptCreate[c.JobID]; ok {
			if d.names == nil {
				d.names = map[string]string{}
			}
			for _, dev := range created {
				d.devices = append(d.devices, dev.UDID)
				if dev.Name != "" {
					d.names[dev.UDID] = dev.Name
				}
			}
		} else {
			d.devices = append(d.devices, scriptUDID)
		}
		for _, entry := range c.Env {
			if output, ok := strings.CutPrefix(entry, "MACSERVE_OUTPUT="); ok {
				return true, ProcessResult{CleanupOK: true}, os.WriteFile(filepath.Join(output, "summary.md"), []byte("# script\n"), 0600)
			}
		}
		return true, ProcessResult{ExitCode: 1, CleanupOK: true}, errors.New("script ran without MACSERVE_OUTPUT")
	}
	return false, ProcessResult{}, nil
}

func gatedDevices(devices []string, jobs ...string) *deviceSet {
	set := &deviceSet{devices: devices, gates: map[string]chan struct{}{}, started: make(chan string, len(jobs))}
	for _, job := range jobs {
		set.gates[job] = make(chan struct{})
	}
	return set
}

func (d *deviceSet) closeGate(jobID string) {
	d.mu.Lock()
	gate, ok := d.gates[jobID]
	if ok {
		delete(d.gates, jobID)
	}
	d.mu.Unlock()
	if ok && gate != nil {
		close(gate)
	}
}

func (d *deviceSet) closeAllGates() {
	d.mu.Lock()
	gates := make([]chan struct{}, 0, len(d.gates))
	for id, gate := range d.gates {
		if gate != nil {
			gates = append(gates, gate)
		}
		delete(d.gates, id)
	}
	d.mu.Unlock()
	for _, gate := range gates {
		close(gate)
	}
}

// waitScriptStart waits for jobID's recipe to reach its gate, failing fast if
// its Execute returns early or a bounded deadline expires, and releases all
// remaining gates on failure so sibling goroutines exit cleanly.
func waitScriptStart(t *testing.T, set *deviceSet, jobID string, out <-chan laneOutcome) {
	t.Helper()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	select {
	case got := <-set.started:
		if got != jobID {
			set.closeAllGates()
			t.Fatalf("started %s, want %s", got, jobID)
		}
	case res := <-out:
		set.closeAllGates()
		t.Fatalf("job %s exited before starting recipe: %+v %v", jobID, res.result, res.err)
	case <-timer.C:
		set.closeAllGates()
		t.Fatalf("timed out waiting for job %s to start recipe", jobID)
	}
}

// A script job whose template opts in to concurrency runs beside a UI-test
// job: the simulator its script creates is attributed to it (its processes
// through the lane tracker, the device in its manifest) and shut down and
// deleted at its end, while the sibling's device and a device that existed
// before the script stay.
func TestConcurrentScriptRunsBesideTestAndDeletesItsDevices(t *testing.T) {
	runner := newLaneFake()
	set := gatedDevices([]string{baselineUDID}, "job-a")
	runner.fakeRunner.hook = set.hook
	engine := laneEngine(t, runner, 3)
	t.Cleanup(set.closeAllGates)
	source, data := sourceFixture(t)
	a := runLane(engine, fixtureLaneJob(t, "job-a", model.SimulatorUITest), source, data)
	waitScriptStart(t, set, "job-a", a)
	runner.take()

	script := concurrentScriptJob(t, "job-1")
	scriptSource, scriptData := checkoutFixture(t, scriptCheckout)
	result, err := engine.Execute(context.Background(), script, scriptSource, bytes.NewReader(scriptData), nil, nil)
	if err != nil || result.State != model.Succeeded || !result.CleanupOK {
		t.Fatalf("concurrent script job: %+v %v", result, err)
	}
	if c := result.Concurrency; c.Attribution != AttributionLineage || c.IdleVerdict != IdleNotRequired || len(c.OverlappedJobs) != 1 || c.OverlappedJobs[0].JobID != "job-a" {
		t.Fatalf("script lane record: %+v", c)
	}
	events := runner.take()
	for _, want := range []string{"adopt job-1", "device job-1 " + ownedUDID, "device job-1 " + scriptUDID, "quiesce job-1"} {
		if !contains(events, want) {
			t.Fatalf("missing %q in %v", want, events)
		}
	}
	for _, other := range []string{siblingUDID, baselineUDID} {
		if contains(events, "device job-1 "+other) {
			t.Fatalf("script adopted %s: %v", other, events)
		}
	}
	if contains(events, "quiesce") {
		t.Fatalf("script beside a running job quiesced the whole account: %v", events)
	}
	if got, want := set.list(), []string{siblingUDID, baselineUDID}; !slices.Equal(got, want) {
		t.Fatalf("devices after the script = %v, want %v", got, want)
	}
	if got := shutdowns(runner.fakeRunner); !slices.Contains(got, scriptUDID) || !slices.Contains(got, ownedUDID) || slices.Contains(got, siblingUDID) || slices.Contains(got, baselineUDID) {
		t.Fatalf("shutdowns = %v", got)
	}
	if _, err := engine.root.Stat("manifests/job-1.json"); !os.IsNotExist(err) {
		t.Fatalf("script manifest kept: %v", err)
	}

	set.closeGate("job-a")
	if out := <-a; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("sibling job: %+v %v", out.result, out.err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) {
		t.Fatalf("devices after both jobs = %v", got)
	}
}

func shutdowns(runner *fakeRunner) []string {
	var ids []string
	for _, c := range simctl(runner, "shutdown") {
		ids = append(ids, c.Args[2])
	}
	return ids
}

// Up to model.MaxConcurrentScripts (2) concurrent script jobs run beside each
// other and beside a build job, while a 3rd concurrent script and an exclusive
// script without the opt-in are refused with ErrBusy.
func TestConcurrentScriptAdmitsSecondButRefusesThird(t *testing.T) {
	runner := newLaneFake()
	set := gatedDevices(nil, "job-1", "job-2")
	set.ownUDIDs = map[string]string{
		"job-1": ownedUDID,
		"job-2": siblingUDID,
	}
	set.scriptCreate = map[string][]listedDevice{
		"job-1": {{UDID: "C1000000-0000-0000-0000-000000000001", Name: "ipad-job-1"}},
		"job-2": {{UDID: "C2000000-0000-0000-0000-000000000002", Name: "tandem-duo-job-2-1"}},
	}
	runner.fakeRunner.hook = set.hook
	engine := laneEngine(t, runner, 4)
	t.Cleanup(set.closeAllGates)
	source, data := checkoutFixture(t, scriptCheckout)
	script1 := runLane(engine, concurrentScriptJob(t, "job-1"), source, data)
	waitScriptStart(t, set, "job-1", script1)
	script2 := runLane(engine, concurrentScriptJob(t, "job-2"), source, data)
	waitScriptStart(t, set, "job-2", script2)
	if _, err := engine.Execute(context.Background(), concurrentScriptJob(t, "job-3"), source, bytes.NewReader(data), nil, nil); !errors.Is(err, ErrBusy) {
		t.Fatalf("third concurrent script started: %v", err)
	}
	plain := testTemplateJob(t, model.SimulatorScript, scriptShard)
	plain.ID, plain.LeaseToken = "job-4", "lease-job-4"
	if _, err := engine.Execute(context.Background(), plain, source, bytes.NewReader(data), nil, nil); !errors.Is(err, ErrBusy) {
		t.Fatalf("exclusive script started beside concurrent scripts: %v", err)
	}
	buildSource, buildData := sourceFixture(t)
	if result, err := engine.Execute(context.Background(), fixtureLaneJob(t, "job-b", model.Build), buildSource, bytes.NewReader(buildData), nil, nil); err != nil || !result.CleanupOK {
		t.Fatalf("build beside two concurrent scripts: %+v %v", result, err)
	}
	set.closeGate("job-1")
	if out := <-script1; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("concurrent script 1: %+v %v", out.result, out.err)
	}
	set.closeGate("job-2")
	if out := <-script2; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("concurrent script 2: %+v %v", out.result, out.err)
	}
}

// writeManifest stores a resource manifest in its JSON spelling.
func writeManifest(t *testing.T, engine *Engine, job, spelling string) {
	t.Helper()
	if err := durableFile(engine.root, "manifests/"+job+".json", []byte(spelling)); err != nil {
		t.Fatal(err)
	}
}

// After a restart, Recover adopts and deletes the devices a concurrent
// script created since its recorded start, and keeps the devices that
// existed before it.
func TestRecoverDeletesDevicesOfInterruptedScript(t *testing.T) {
	runner := &fakeRunner{}
	set := &deviceSet{devices: []string{baselineUDID, scriptUDID}}
	runner.hook = set.hook
	engine := engineFixture(t, runner)
	writeManifest(t, engine, "job-z", `{"job_id":"job-z","developer_dir":"/Applications/Xcode.app/Contents/Developer","devices_before":null,"script_devices_pending":true,"script_devices_before":["`+baselineUDID+`"]}`)
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) || !slices.Equal(set.deleted, []string{scriptUDID}) {
		t.Fatalf("devices %v, deleted %v", got, set.deleted)
	}
	if _, err := engine.root.Stat("manifests/job-z.json"); !os.IsNotExist(err) {
		t.Fatalf("recovered manifest kept: %v", err)
	}
}

// A script device that survives its deletion stays recorded and is
// contamination.
func TestScriptDeviceSurvivingDeletionIsContamination(t *testing.T) {
	runner := &fakeRunner{}
	set := &deviceSet{devices: []string{scriptUDID}}
	runner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if strings.HasPrefix(strings.Join(c.Args, " "), "simctl delete ") {
			return true, ProcessResult{CleanupOK: true}, nil
		}
		return set.hook(ctx, c, out, stderr)
	}
	engine := engineFixture(t, runner)
	writeManifest(t, engine, "job-z", `{"job_id":"job-z","developer_dir":"/Applications/Xcode.app/Contents/Developer","devices_before":null,"script_devices":["`+scriptUDID+`"]}`)
	if err := engine.Recover(context.Background()); !errors.Is(err, ErrContamination) {
		t.Fatalf("surviving script device: %v", err)
	}
	data, err := engine.root.ReadFile("manifests/job-z.json")
	if err != nil || !strings.Contains(string(data), scriptUDID) {
		t.Fatalf("surviving device no longer recorded: %s %v", data, err)
	}
}

// A device that appeared after a concurrent script's recorded start is that
// script's to adopt, not an unrecorded device of a sibling's interrupted
// creation; a device that was in the script's start inventory still is.
func TestInterruptedCreateLeavesScriptDevicesToTheScript(t *testing.T) {
	runner := &fakeRunner{}
	set := &deviceSet{devices: []string{baselineUDID, scriptUDID}}
	runner.hook = set.hook
	engine := engineFixture(t, runner)
	writeManifest(t, engine, "job-s", `{"job_id":"job-s","developer_dir":"/Applications/Xcode.app/Contents/Developer","devices_before":null,"script_devices_pending":true,"script_devices_before":["`+baselineUDID+`"]}`)
	pending := manifest{JobID: "job-a", DeveloperDir: "/Applications/Xcode.app/Contents/Developer", DeviceCreatePending: true, DevicesBefore: []string{}}
	if err := engine.saveManifest(pending); err != nil {
		t.Fatal(err)
	}
	if err := engine.verifyDeviceCreation(context.Background(), &pending); !errors.Is(err, ErrContamination) || !strings.Contains(err.Error(), baselineUDID) {
		t.Fatalf("device in the script's start inventory: %v", err)
	}
	set.devices = []string{scriptUDID}
	set.names = map[string]string{scriptUDID: "macserve-job-a"}
	if err := engine.verifyDeviceCreation(context.Background(), &pending); !errors.Is(err, ErrContamination) || !strings.Contains(err.Error(), scriptUDID) {
		t.Fatalf("device named for the interrupted job judged owned by script: %v", err)
	}
	set.names = nil
	if err := engine.verifyDeviceCreation(context.Background(), &pending); err != nil {
		t.Fatalf("script's device judged unrecorded: %v", err)
	}
}

// A device a script process creates after the cleanup's first inventory,
// before the job's processes are stopped, is still adopted and deleted: the
// recorded start is released only after a second inventory once they are
// stopped.
func TestScriptDeviceCreatedDuringFinalizationIsDeleted(t *testing.T) {
	const lateUDID = "EEEEEEEE-0000-0000-0000-000000000005"
	set := &deviceSet{devices: []string{baselineUDID}}
	runner := &fakeRunner{hook: set.hook}
	var mu sync.Mutex
	finalizing := false
	runner.quiesce = func(ctx context.Context) error {
		set.mu.Lock()
		defer set.mu.Unlock()
		mu.Lock()
		defer mu.Unlock()
		// The first quiesce after the script ran is the cleanup's: the late
		// creation completes just before it stops the creator.
		if finalizing && slices.Contains(set.deleted, scriptUDID) && !slices.Contains(set.devices, lateUDID) && !slices.Contains(set.deleted, lateUDID) {
			set.devices = append(set.devices, lateUDID)
		}
		return ctx.Err()
	}
	inner := set.hook
	runner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if c.Executable == "/bin/bash" {
			mu.Lock()
			finalizing = true
			mu.Unlock()
		}
		return inner(ctx, c, out, stderr)
	}
	engine := engineFixture(t, runner)
	source, data := checkoutFixture(t, scriptCheckout)
	result, err := engine.Execute(context.Background(), concurrentScriptJob(t, "job-1"), source, bytes.NewReader(data), nil, nil)
	if err != nil || result.State != model.Succeeded || !result.CleanupOK {
		t.Fatalf("script job: %+v %v", result, err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) || !slices.Contains(set.deleted, lateUDID) {
		t.Fatalf("devices %v, deleted %v", got, set.deleted)
	}
}

// Two concurrent scripts each delete only their own named devices (plus their
// macserve-<jobID> device), leaving the other script's devices and baseline
// untouched.
func TestTwoConcurrentScriptsDeleteOnlyOwnNamedDevices(t *testing.T) {
	const (
		script1Own   = "A1000000-0000-0000-0000-000000000001"
		script2Own   = "A2000000-0000-0000-0000-000000000002"
		script1Extra = "C1000000-0000-0000-0000-000000000001"
		script2Extra = "C2000000-0000-0000-0000-000000000002"
	)
	runner := newLaneFake()
	set := gatedDevices([]string{baselineUDID}, "job-1", "job-2")
	set.ownUDIDs = map[string]string{"job-1": script1Own, "job-2": script2Own}
	set.scriptCreate = map[string][]listedDevice{
		"job-1": {{UDID: script1Extra, Name: "ipad-job-1"}},
		"job-2": {{UDID: script2Extra, Name: "tandem-duo-job-2-1700000000"}},
	}
	runner.fakeRunner.hook = set.hook
	engine := laneEngine(t, runner, 3)
	t.Cleanup(set.closeAllGates)
	source, data := checkoutFixture(t, scriptCheckout)

	s1 := runLane(engine, concurrentScriptJob(t, "job-1"), source, data)
	waitScriptStart(t, set, "job-1", s1)
	s2 := runLane(engine, concurrentScriptJob(t, "job-2"), source, data)
	waitScriptStart(t, set, "job-2", s2)
	// Both scripts are running; simulate job-2 already having created its
	// named device while job-1 finishes first.
	set.add(script2Extra, "tandem-duo-job-2-1700000000")

	set.closeGate("job-1")
	if out := <-s1; out.err != nil || out.result.State != model.Succeeded || !out.result.CleanupOK {
		t.Fatalf("script 1: %+v %v", out.result, out.err)
	}
	// job-1 deleted only its own devices; job-2's devices and baseline remain.
	wantAfter1 := slices.Sorted(slices.Values([]string{baselineUDID, script2Own, script2Extra}))
	if got := set.list(); !slices.Equal(got, wantAfter1) {
		t.Fatalf("devices after script 1 = %v, want %v", got, wantAfter1)
	}

	// Clear scriptCreate for job-2 so its gate release doesn't duplicate script2Extra.
	set.mu.Lock()
	set.scriptCreate["job-2"] = nil
	set.mu.Unlock()
	set.closeGate("job-2")
	if out := <-s2; out.err != nil || out.result.State != model.Succeeded || !out.result.CleanupOK {
		t.Fatalf("script 2: %+v %v", out.result, out.err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) {
		t.Fatalf("devices after both scripts = %v, want [%s]", got, baselineUDID)
	}
}

// An unnamed device created while two concurrent scripts run is ambiguous:
// the first script to finish leaves it alone, and the last script deletes it.
func TestUnnamedLeftoverDeletedOnlyByLastScript(t *testing.T) {
	const (
		script1Own  = "A1000000-0000-0000-0000-000000000001"
		script2Own  = "A2000000-0000-0000-0000-000000000002"
		unnamedUDID = "F1000000-0000-0000-0000-000000000001"
	)
	runner := newLaneFake()
	set := gatedDevices([]string{baselineUDID}, "job-1", "job-2")
	set.ownUDIDs = map[string]string{"job-1": script1Own, "job-2": script2Own}
	set.scriptCreate = map[string][]listedDevice{
		"job-1": nil,
		"job-2": nil,
	}
	runner.fakeRunner.hook = set.hook
	engine := laneEngine(t, runner, 3)
	t.Cleanup(set.closeAllGates)
	source, data := checkoutFixture(t, scriptCheckout)

	s1 := runLane(engine, concurrentScriptJob(t, "job-1"), source, data)
	waitScriptStart(t, set, "job-1", s1)
	s2 := runLane(engine, concurrentScriptJob(t, "job-2"), source, data)
	waitScriptStart(t, set, "job-2", s2)

	// Unnamed device appears after both scripts have started.
	set.add(unnamedUDID, "iPhone 16")

	set.closeGate("job-1")
	if out := <-s1; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("script 1: %+v %v", out.result, out.err)
	}
	wantAfter1 := slices.Sorted(slices.Values([]string{baselineUDID, script2Own, unnamedUDID}))
	if got := set.list(); !slices.Equal(got, wantAfter1) {
		t.Fatalf("devices after first script = %v, want %v (unnamed must stay for last script)", got, wantAfter1)
	}

	set.closeGate("job-2")
	if out := <-s2; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("script 2: %+v %v", out.result, out.err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) {
		t.Fatalf("devices after last script = %v, want [%s]", got, baselineUDID)
	}
}

// A device whose name contains another job's ID is never adopted or deleted
// by a script job, even when no other script job is active.
func TestDeviceNamedWithOtherJobIDNeverDeleted(t *testing.T) {
	const otherNamedUDID = "F2000000-0000-0000-0000-000000000002"
	runner := &fakeRunner{}
	set := &deviceSet{
		devices: []string{baselineUDID, otherNamedUDID},
		names:   map[string]string{otherNamedUDID: "ipad-job-other"},
	}
	runner.hook = set.hook
	engine := engineFixture(t, runner)
	writeManifest(t, engine, "job-other", `{"job_id":"job-other","developer_dir":"/Applications/Xcode.app/Contents/Developer","devices_before":null}`)
	m := manifest{
		JobID:                "job-1",
		DeveloperDir:         "/Applications/Xcode.app/Contents/Developer",
		ScriptDevicesPending: true,
		ScriptDevicesBefore:  []string{baselineUDID},
	}
	if err := engine.saveManifest(m); err != nil {
		t.Fatal(err)
	}
	if watchErr, err := engine.adoptScriptDevices(context.Background(), &m); watchErr != nil || err != nil {
		t.Fatal(watchErr, err)
	}
	if len(m.ScriptDevices) != 0 {
		t.Fatalf("adopted device naming another job: %v", m.ScriptDevices)
	}
}

// After a crash with two concurrent scripts running, Recover cleans up both
// scripts' named devices and any unnamed leftover, preserving baseline devices.
func TestRecoverTwoCrashedScriptsCleansBothAndUnnamedLeftover(t *testing.T) {
	const (
		script1Extra = "C1000000-0000-0000-0000-000000000001"
		script2Extra = "C2000000-0000-0000-0000-000000000002"
		unnamedUDID  = "F3000000-0000-0000-0000-000000000003"
	)
	runner := &fakeRunner{}
	set := &deviceSet{
		devices: []string{baselineUDID, script1Extra, script2Extra, unnamedUDID},
		names: map[string]string{
			script1Extra: "ipad-job-1",
			script2Extra: "tandem-duo-job-2-1700000000",
			unnamedUDID:  "iPhone 16",
		},
	}
	runner.hook = set.hook
	engine := engineFixture(t, runner)
	writeManifest(t, engine, "job-1", `{"job_id":"job-1","developer_dir":"/Applications/Xcode.app/Contents/Developer","devices_before":null,"script_devices_pending":true,"script_devices_before":["`+baselineUDID+`"]}`)
	writeManifest(t, engine, "job-2", `{"job_id":"job-2","developer_dir":"/Applications/Xcode.app/Contents/Developer","devices_before":null,"script_devices_pending":true,"script_devices_before":["`+baselineUDID+`"]}`)
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) {
		t.Fatalf("devices after recover = %v, want [%s]", got, baselineUDID)
	}
	for _, wantDeleted := range []string{script1Extra, script2Extra, unnamedUDID} {
		if !slices.Contains(set.deleted, wantDeleted) {
			t.Fatalf("missing deleted device %s in %v", wantDeleted, set.deleted)
		}
	}
}

// While two concurrent scripts run, refreshDevices (called by every lane
// census) attaches each script's named devices to its own job by UDID and
// leaves unnamed devices unattached.
func TestTwoConcurrentScriptsRefreshDevicesByNameForAttribution(t *testing.T) {
	const (
		script1Own   = "A1000000-0000-0000-0000-000000000001"
		script2Own   = "A2000000-0000-0000-0000-000000000002"
		script1Extra = "C1000000-0000-0000-0000-000000000001"
		script2Extra = "C2000000-0000-0000-0000-000000000002"
		unnamedUDID  = "F4000000-0000-0000-0000-000000000004"
	)
	runner := newLaneFake()
	set := gatedDevices([]string{baselineUDID}, "job-1", "job-2")
	set.ownUDIDs = map[string]string{"job-1": script1Own, "job-2": script2Own}
	set.scriptCreate = map[string][]listedDevice{"job-1": nil, "job-2": nil}
	runner.fakeRunner.hook = set.hook
	engine := laneEngine(t, runner, 3)
	t.Cleanup(set.closeAllGates)
	source, data := checkoutFixture(t, scriptCheckout)

	s1 := runLane(engine, concurrentScriptJob(t, "job-1"), source, data)
	waitScriptStart(t, set, "job-1", s1)
	s2 := runLane(engine, concurrentScriptJob(t, "job-2"), source, data)
	waitScriptStart(t, set, "job-2", s2)
	runner.take()

	set.add(script1Extra, "ipad-job-1")
	set.add(script2Extra, "tandem-duo-job-2-1700000000")
	set.add(unnamedUDID, "iPhone 16")

	// Trigger the census refresh: each script's watch claims only its own named device.
	engine.refreshDevices(context.Background())
	events := runner.take()
	if !contains(events, "device job-1 "+script1Extra) {
		t.Fatalf("job-1 did not attach its named device: %v", events)
	}
	if !contains(events, "device job-2 "+script2Extra) {
		t.Fatalf("job-2 did not attach its named device: %v", events)
	}
	for _, forbidden := range []string{
		"device job-1 " + script2Extra,
		"device job-2 " + script1Extra,
		"device job-1 " + unnamedUDID,
		"device job-2 " + unnamedUDID,
	} {
		if contains(events, forbidden) {
			t.Fatalf("unexpected attachment %q in %v", forbidden, events)
		}
	}

	set.closeGate("job-1")
	if out := <-s1; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("script 1: %+v %v", out.result, out.err)
	}
	set.closeGate("job-2")
	if out := <-s2; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("script 2: %+v %v", out.result, out.err)
	}
}

// P2-1 regression: a previously recorded script device whose current name
// contains another job's ID (even alongside its own) must not be deleted;
// stopWriters fails closed with ErrContamination and keeps the unresolved
// manifest on disk.
func TestRecordedScriptDeviceNamedWithPeerIDNotDeleted(t *testing.T) {
	runner := &fakeRunner{}
	set := &deviceSet{
		devices: []string{scriptUDID},
		names:   map[string]string{scriptUDID: "ipad-job-1-job-2"},
	}
	runner.hook = set.hook
	engine := engineFixture(t, runner)
	writeManifest(t, engine, "job-2", `{"job_id":"job-2","developer_dir":"/Applications/Xcode.app/Contents/Developer","devices_before":null}`)
	m := manifest{
		JobID:         "job-1",
		DeveloperDir:  "/Applications/Xcode.app/Contents/Developer",
		ScriptDevices: []string{scriptUDID},
	}
	if err := engine.saveManifest(m); err != nil {
		t.Fatal(err)
	}
	err := engine.stopWriters(context.Background(), &m, "job-1")
	if !errors.Is(err, ErrContamination) {
		t.Fatalf("stopWriters with peer-conflicting recorded script device = %v, want ErrContamination", err)
	}
	if slices.Contains(set.deleted, scriptUDID) || !slices.Contains(set.list(), scriptUDID) {
		t.Fatalf("conflicting recorded script device was deleted: devices=%v deleted=%v", set.list(), set.deleted)
	}
	if !slices.Contains(m.ScriptDevices, scriptUDID) {
		t.Fatalf("conflicting device dropped from manifest: %v", m.ScriptDevices)
	}
	if cleanupErr := engine.cleanup(context.Background(), &m); !errors.Is(cleanupErr, ErrRecovery) {
		t.Fatalf("cleanup on unresolved manifest = %v, want ErrRecovery", cleanupErr)
	}
	data, readErr := engine.root.ReadFile("manifests/job-1.json")
	if readErr != nil || !strings.Contains(string(data), scriptUDID) {
		t.Fatalf("unresolved manifest not kept: %s %v", data, readErr)
	}
}

// P2-2 regression: two simultaneous finalizers must never both skip an unnamed
// leftover and both retire their pending ownership; the finalizer that runs
// second under deviceMu sees the first already retired and deletes the
// leftover.
func TestSimultaneousFinalizersDoNotDropUnnamedLeftover(t *testing.T) {
	const (
		unnamedUDID = "F5000000-0000-0000-0000-000000000005"
		lateUDID    = "E5000000-0000-0000-0000-000000000005"
	)
	set := &deviceSet{
		devices: []string{baselineUDID, unnamedUDID},
		names:   map[string]string{unnamedUDID: "iPhone 16"},
	}
	job1StoppingLate := make(chan struct{})
	job2Done := make(chan struct{})
	var lateOnce sync.Once
	base := &fakeRunner{}
	var qMu sync.Mutex
	quiesced := 0
	job1EnteredQuiesce := make(chan struct{})
	base.quiesce = func(ctx context.Context) error {
		qMu.Lock()
		quiesced++
		n := quiesced
		qMu.Unlock()
		if n == 1 {
			// First caller (job-1): inject a late named device so job-1's
			// post-quiesce stopScriptDevices runs simctl shutdown lateUDID
			// before job-1 finishes stopWriters.
			set.add(lateUDID, "ipad-job-1")
			close(job1EnteredQuiesce)
			return nil
		}
		// Second caller (job-2): wait until job-1 has already completed its
		// post-quiesce adoptScriptDevices and entered simctl shutdown lateUDID.
		select {
		case <-job1StoppingLate:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	}
	base.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if strings.Join(c.Args, " ") == "simctl shutdown "+lateUDID {
			// job-1 has released deviceMu from its final adoption; let job-2
			// run its final adoption now while job-1 is still inside
			// stopScriptDevices (before job-1 would have retired pending on the
			// buggy code).
			lateOnce.Do(func() { close(job1StoppingLate) })
			select {
			case <-job2Done:
			case <-ctx.Done():
			}
		}
		return set.hook(ctx, c, out, stderr)
	}
	engine := engineFixture(t, base)
	m1 := manifest{
		JobID:                "job-1",
		DeveloperDir:         "/Applications/Xcode.app/Contents/Developer",
		ScriptDevicesPending: true,
		ScriptDevicesBefore:  []string{baselineUDID},
	}
	m2 := manifest{
		JobID:                "job-2",
		DeveloperDir:         "/Applications/Xcode.app/Contents/Developer",
		ScriptDevicesPending: true,
		ScriptDevicesBefore:  []string{baselineUDID},
	}
	if err := engine.saveManifest(m1); err != nil {
		t.Fatal(err)
	}
	if err := engine.saveManifest(m2); err != nil {
		t.Fatal(err)
	}

	err1Ch := make(chan error, 1)
	go func() {
		err1Ch <- engine.stopWriters(context.Background(), &m1, "job-1")
	}()
	select {
	case <-job1EnteredQuiesce:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for job-1 to reach quiesce")
	}

	err2Ch := make(chan error, 1)
	go func() {
		defer close(job2Done)
		err2Ch <- engine.stopWriters(context.Background(), &m2, "job-2")
	}()

	var err1, err2 error
	select {
	case err2 = <-err2Ch:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for job-2 stopWriters")
	}
	select {
	case err1 = <-err1Ch:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for job-1 stopWriters")
	}
	if err1 != nil || err2 != nil {
		t.Fatalf("stopWriters errors: job-1=%v job-2=%v", err1, err2)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) {
		t.Fatalf("unnamed leftover dropped by simultaneous finalizers: remaining devices=%v, deleted=%v", got, set.deleted)
	}
	if !slices.Contains(set.deleted, unnamedUDID) {
		t.Fatalf("unnamed leftover %s was not deleted: deleted=%v", unnamedUDID, set.deleted)
	}
}

type finalizingSink struct {
	once    sync.Once
	entered chan struct{}
}

func (s *finalizingSink) Log(string, string) error { return nil }
func (s *finalizingSink) Stage(state model.State) error {
	if state == model.Finalizing {
		s.once.Do(func() { close(s.entered) })
	}
	return nil
}

// P2-3 regression: a named device booted just before a concurrent script
// returns must still be discovered and attributed by census refreshes while
// the ending script's finalization waits on deviceMu held by another lane's
// simulator creation.
func TestFinalizingScriptNamedDeviceAttributedWhileBlockedOnDeviceMu(t *testing.T) {
	const (
		script1Own    = "A1000000-0000-0000-0000-000000000001"
		script2Own    = "A2000000-0000-0000-0000-000000000002"
		uiOwn         = "A3000000-0000-0000-0000-000000000003"
		lateNamedUDID = "C9000000-0000-0000-0000-000000000009"
	)
	runner := newLaneFake()
	set := gatedDevices([]string{baselineUDID}, "job-1", "job-2")
	set.ownUDIDs = map[string]string{
		"job-1": script1Own,
		"job-2": script2Own,
		"job-u": uiOwn,
	}
	// job-1 creates lateNamedUDID right after its gate closes, immediately
	// before its script command returns.
	set.scriptCreate = map[string][]listedDevice{
		"job-1": {{UDID: lateNamedUDID, Name: "ipad-job-1"}},
		"job-2": nil,
	}
	createEntered := make(chan struct{})
	createRelease := make(chan struct{})
	var createOnce, releaseOnce sync.Once
	releaseCreate := func() { releaseOnce.Do(func() { close(createRelease) }) }
	runner.fakeRunner.hook = func(ctx context.Context, c Command, out, stderr io.Writer) (bool, ProcessResult, error) {
		if c.JobID == "job-u" && strings.HasPrefix(strings.Join(c.Args, " "), "simctl create macserve-") {
			createOnce.Do(func() { close(createEntered) })
			select {
			case <-createRelease:
			case <-ctx.Done():
			}
		}
		return set.hook(ctx, c, out, stderr)
	}
	engine := laneEngine(t, runner, 3)
	// Disable periodic watch ticks so only census refreshDevices drives discovery.
	engine.pause = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	t.Cleanup(func() {
		releaseCreate()
		set.closeAllGates()
	})
	scriptSource, scriptData := checkoutFixture(t, scriptCheckout)
	uiSource, uiData := sourceFixture(t)

	sink1 := &finalizingSink{entered: make(chan struct{})}
	s1 := make(chan laneOutcome, 1)
	go func() {
		res, err := engine.Execute(context.Background(), concurrentScriptJob(t, "job-1"), scriptSource, bytes.NewReader(scriptData), nil, sink1)
		s1 <- laneOutcome{res, err}
	}()
	waitScriptStart(t, set, "job-1", s1)

	s2 := runLane(engine, concurrentScriptJob(t, "job-2"), scriptSource, scriptData)
	waitScriptStart(t, set, "job-2", s2)

	// Start a third lane whose simctl create holds engine.deviceMu.
	u := runLane(engine, fixtureLaneJob(t, "job-u", model.SimulatorUITest), uiSource, uiData)
	select {
	case <-createEntered:
	case out := <-u:
		t.Fatalf("job-u exited before holding deviceMu: %+v %v", out.result, out.err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for job-u to hold deviceMu")
	}
	runner.take()

	// Release job-1: its script creates lateNamedUDID and returns, then enters
	// Finalizing and blocks on deviceMu inside adoptScriptDevices.
	set.closeGate("job-1")
	select {
	case <-sink1.entered:
	case out := <-s1:
		t.Fatalf("job-1 exited unexpectedly while deviceMu was held: %+v %v", out.result, out.err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for job-1 to enter Finalizing")
	}

	// A census runs while job-1 waits on deviceMu: refreshDevices must still
	// attribute lateNamedUDID to job-1 so LaneReady does not drain.
	engine.refreshDevices(context.Background())
	events := runner.take()
	if !contains(events, "device job-1 "+lateNamedUDID) {
		t.Fatalf("named device booted before script return was not attributed during finalization: %v", events)
	}

	releaseCreate()
	if out := <-s1; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("script 1: %+v %v", out.result, out.err)
	}
	set.closeGate("job-2")
	if out := <-s2; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("script 2: %+v %v", out.result, out.err)
	}
	if out := <-u; out.err != nil || !out.result.CleanupOK {
		t.Fatalf("ui job: %+v %v", out.result, out.err)
	}
	if got := set.list(); !slices.Equal(got, []string{baselineUDID}) {
		t.Fatalf("devices after all jobs = %v, want [%s]", got, baselineUDID)
	}
}
