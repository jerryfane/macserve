package worker

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// laneFixture is a sanitized live process capture of the Studio's job
// account (testdata/lanes): the job UID's process table, sampled one or more
// times while jobs ran, with each process's executable (arguments dropped,
// except launchd_sim's device path).
type laneFixture struct {
	UID      int   `json:"uid"`
	Broker   int   `json:"broker"`
	JobStart int64 `json:"job_start"`
	Jobs     []struct {
		ID    string   `json:"id"`
		Roots []int    `json:"roots"`
		UDIDs []string `json:"udids"`
	} `json:"jobs"`
	samples [][]processSample
	exe     map[processInstance]processDescription
	// current is the sample being replayed, which describe reads.
	current []processSample
}

func loadLaneFixture(t *testing.T, name string) *laneFixture {
	t.Helper()
	meta, err := os.ReadFile(filepath.Join("testdata", "lanes", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	f := &laneFixture{exe: map[processInstance]processDescription{}}
	if err := json.Unmarshal(meta, f); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(filepath.Join("testdata", "lanes", name+".tsv.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	zr, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(zr)
	scanner.Buffer(make([]byte, 1<<20), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "# sample ") {
			f.samples = append(f.samples, nil)
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 6 || len(f.samples) == 0 {
			t.Fatalf("bad fixture line %q", line)
		}
		var n [4]int
		for i := range n {
			if n[i], err = strconv.Atoi(fields[i]); err != nil {
				t.Fatal(err)
			}
		}
		p := processSample{pid: n[0], parent: n[1], uid: n[2], start: strconv.Itoa(n[3]) + ":0", footprintKiB: 1024}
		last := len(f.samples) - 1
		f.samples[last] = append(f.samples[last], p)
		f.exe[processInstance{p.pid, p.start}] = processDescription{executable: fields[4], args: fields[5]}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *laneFixture) tracker() *laneTracker {
	t := newLaneTracker(f.Broker, f.UID, "/Library/macserve/var/workspaces", func(pid int, wantArgs bool) (processDescription, error) {
		for _, p := range f.current {
			if p.pid == pid {
				d := f.exe[processInstance{p.pid, p.start}]
				if !wantArgs {
					d.args = ""
				}
				return d, nil
			}
		}
		return processDescription{}, syscall.ESRCH
	})
	for _, job := range f.Jobs {
		t.begin(job.ID, time.Unix(f.JobStart, 0))
		for _, root := range job.Roots {
			t.addRoot(job.ID, root)
		}
		for _, udid := range job.UDIDs {
			t.addDevice(job.ID, udid)
		}
	}
	return t
}

// sharedService is the trial prototype's rule for per-user services
// launchd starts for every job (CoreSimulatorService, testmanagerd, ...),
// which the broker's census tolerates.
func sharedService(p processSample, d processDescription) bool {
	if p.parent != 1 {
		return false
	}
	for _, root := range []string{"/Library/Developer/PrivateFrameworks/", "/System/", "/Library/Apple/System/Library/", "/usr/libexec/", "/usr/sbin/"} {
		if strings.HasPrefix(d.executable, root) {
			return true
		}
	}
	return false
}

// TestLaneAttributionSplitsLiveCaptures replays the live captures through the
// tracker: every job-UID process that started while the jobs ran is the
// lineage of exactly one job's command roots or devices, a launchd-started
// shared service, or the broker's own helper; none is unattributed, and no
// device subtree is attributed to another device's job.
func TestLaneAttributionSplitsLiveCaptures(t *testing.T) {
	for _, tc := range []struct {
		name string
		want map[string]int // labelled instances per job in the last sample
	}{
		// PARALLEL-DESIGN.md §2: device subtree 317 + command tree 3.
		{"attr-validate", map[string]int{"j_unit": 320}},
		// The trial's three lane devices (311, 170, 170) and the script's
		// tree (14 live in the last sample) in the first lane.
		{"three-lanes", map[string]int{"j_lane1": 311 + 14, "j_lane2": 170, "j_lane3": 170}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := loadLaneFixture(t, tc.name)
			tracker := f.tracker()
			for _, sample := range f.samples {
				f.current = sample
				tracker.update(sample)
			}
			last := f.samples[len(f.samples)-1]
			got := map[string]int{}
			var unattributed []string
			for _, p := range last {
				if p.uid != f.UID {
					continue
				}
				key := processInstance{p.pid, p.start}
				if label, ok := tracker.labels[key]; ok {
					got[label]++
					continue
				}
				started, _ := strconv.ParseInt(strings.TrimSuffix(p.start, ":0"), 10, 64)
				if started < f.JobStart || p.parent == f.Broker || sharedService(p, f.exe[key]) {
					continue
				}
				unattributed = append(unattributed, strconv.Itoa(p.pid)+" "+f.exe[key].executable)
			}
			if len(unattributed) != 0 {
				t.Fatalf("unattributed processes: %v", unattributed)
			}
			if len(tracker.conflicts) != 0 {
				t.Fatalf("conflicting seeds: %v", tracker.conflicts)
			}
			for job, n := range tc.want {
				if got[job] != n {
					t.Errorf("job %s has %d labelled processes, want %d (all: %v)", job, got[job], n, got)
				}
			}
			// Every labelled device process belongs to the job whose UDID its
			// lineage starts from: a launchd_sim names exactly its job's device.
			for _, p := range last {
				label, ok := tracker.labels[processInstance{p.pid, p.start}]
				d := f.exe[processInstance{p.pid, p.start}]
				if !ok || d.executable != "launchd_sim" {
					continue
				}
				for _, job := range f.Jobs {
					for _, udid := range job.UDIDs {
						if strings.Contains(d.args, udid) && label != job.ID {
							t.Errorf("launchd_sim %d of %s labelled %s", p.pid, job.ID, label)
						}
					}
				}
			}
		})
	}
}

// trackerFor is a tracker over in-memory processes with describe from exe.
func trackerFor(broker, uid int, exe map[int]processDescription) *laneTracker {
	return newLaneTracker(broker, uid, "/ws", func(pid int, wantArgs bool) (processDescription, error) {
		d, ok := exe[pid]
		if !ok {
			return d, syscall.ESRCH
		}
		if !wantArgs {
			d.args = ""
		}
		return d, nil
	})
}

func laneSample(pid, parent, uid int, start int64) processSample {
	return processSample{pid: pid, parent: parent, uid: uid, start: strconv.FormatInt(start, 10) + ":0", footprintKiB: 1024}
}

// A child reparented to launchd after its parent exits keeps its job: the
// label belongs to the instance, not to its current parent.
func TestLaneLabelSurvivesReparenting(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	tracker := trackerFor(broker, uid, map[int]processDescription{})
	tracker.begin("a", time.Unix(now-10, 0))
	tracker.begin("b", time.Unix(now-10, 0))
	tracker.addRoot("a", 200)
	tracker.addRoot("b", 300)
	tracker.update([]processSample{laneSample(200, broker, uid, now), laneSample(201, 200, uid, now), laneSample(202, 201, uid, now), laneSample(300, broker, uid, now)})
	// 201 exits; its child 202 is reparented to launchd; the root is reaped.
	tracker.removeRoot("a", 200)
	tracker.update([]processSample{laneSample(202, 1, uid, now), laneSample(300, broker, uid, now), laneSample(301, 300, uid, now+1)})
	if got := tracker.labels[processInstance{202, strconv.FormatInt(now, 10) + ":0"}]; got != "a" {
		t.Fatalf("reparented child label %q, want a", got)
	}
	if got := tracker.labels[processInstance{301, strconv.FormatInt(now+1, 10) + ":0"}]; got != "b" {
		t.Fatalf("sibling child label %q, want b", got)
	}
	mine, _, _ := tracker.classify([]processSample{laneSample(202, 1, uid, now), laneSample(300, broker, uid, now), laneSample(301, 300, uid, now+1)}, "a")
	if len(mine) != 1 || mine[0].pid != 202 {
		t.Fatalf("job a's processes %v, want only the reparented 202", mine)
	}
}

// A reused PID never passes a label on: a process that started before the
// instance now holding its parent's PID is not that instance's child, and a
// reaped command root's PID seeds nothing.
func TestLaneLabelRefusesReusedIdentity(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	tracker := trackerFor(broker, uid, map[int]processDescription{})
	tracker.begin("a", time.Unix(now-10, 0))
	tracker.addRoot("a", 200)
	tracker.update([]processSample{laneSample(200, broker, uid, now+5), laneSample(250, 200, uid, now+3)})
	if got := tracker.labels[processInstance{200, strconv.FormatInt(now+5, 10) + ":0"}]; got != "a" {
		t.Fatalf("root label %q, want a", got)
	}
	if label, ok := tracker.labels[processInstance{250, strconv.FormatInt(now+3, 10) + ":0"}]; ok {
		t.Fatalf("older process inherited %q from a reused parent PID", label)
	}
	tracker.removeRoot("a", 200)
	tracker.update([]processSample{laneSample(200, broker, uid, now+9)})
	if label, ok := tracker.labels[processInstance{200, strconv.FormatInt(now+9, 10) + ":0"}]; ok {
		t.Fatalf("reaped root PID seeded %q", label)
	}
}

// Seeds of two jobs claiming one process make it neither job's.
func TestLaneConflictingSeedsAttributeToNoJob(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	udidA, udidB := "AAAAAAAA-0000-0000-0000-000000000001", "BBBBBBBB-0000-0000-0000-000000000002"
	exe := map[int]processDescription{
		400: {executable: "launchd_sim", args: "launchd_sim /Users/u/Library/Developer/CoreSimulator/Devices/" + udidA + "/data/var/run/launchd_bootstrap.plist"},
		// A process of A's device whose executable lies in B's device.
		401: {executable: "/Users/u/Library/Developer/CoreSimulator/Devices/" + udidB + "/data/x"},
	}
	tracker := trackerFor(broker, uid, exe)
	tracker.begin("a", time.Unix(now-10, 0))
	tracker.begin("b", time.Unix(now-10, 0))
	tracker.addDevice("a", udidA)
	tracker.addDevice("b", udidB)
	tracker.update([]processSample{laneSample(400, 1, uid, now), laneSample(401, 400, uid, now)})
	if tracker.labels[processInstance{400, strconv.FormatInt(now, 10) + ":0"}] != "a" {
		t.Fatal("device seed did not label its launchd_sim")
	}
	if _, ok := tracker.labels[processInstance{401, strconv.FormatInt(now, 10) + ":0"}]; ok || len(tracker.conflicts) != 1 {
		t.Fatalf("conflict attributed: labels=%v conflicts=%v", tracker.labels, tracker.conflicts)
	}
}

// The one job adopting devices (a concurrent script) gets the launchd_sim,
// and so the processes, of a simulator no running job created, started
// since it adopts; never a device another job created, an older instance,
// or anything while two jobs adopt.
func TestLaneAdopterClaimsUncreatedDevices(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	script, sibling := "CCCCCCCC-0000-0000-0000-000000000003", "BBBBBBBB-0000-0000-0000-000000000002"
	sim := func(udid string) processDescription {
		return processDescription{executable: "launchd_sim", args: "launchd_sim /Users/u/Library/Developer/CoreSimulator/Devices/" + udid + "/data/var/run/launchd_bootstrap.plist"}
	}
	exe := map[int]processDescription{400: sim(script), 401: {executable: "/Users/u/Library/Developer/CoreSimulator/Devices/" + script + "/data/Containers/Bundle/Application/X/Herdr.app/Herdr"}, 500: sim(sibling), 600: sim(script)}
	key := func(pid int, start int64) processInstance {
		return processInstance{pid, strconv.FormatInt(start, 10) + ":0"}
	}
	// Reached through an interface, so the test also builds, and fails,
	// against a tracker without device adoption.
	adopt := func(tracker any, job string, from time.Time) {
		adopter, ok := tracker.(interface{ adoptDevices(string, time.Time) })
		if !ok {
			t.Fatal("tracker cannot adopt devices")
		}
		adopter.adoptDevices(job, from)
	}
	tracker := trackerFor(broker, uid, exe)
	tracker.begin("script", time.Unix(now-100, 0))
	tracker.begin("ui", time.Unix(now-100, 0))
	tracker.addDevice("ui", sibling)
	// Before adoption the script's device processes are nobody's.
	tracker.update([]processSample{laneSample(600, 1, uid, now-50)})
	if label, ok := tracker.labels[key(600, now-50)]; ok {
		t.Fatalf("device process labelled %q without an adopter", label)
	}
	adopt(tracker, "script", time.Unix(now-10, 0))
	tracker.update([]processSample{laneSample(400, 1, uid, now), laneSample(401, 1, uid, now), laneSample(500, 1, uid, now), laneSample(600, 1, uid, now-50)})
	for pid, want := range map[int]string{400: "script", 401: "script", 500: "ui"} {
		if got := tracker.labels[key(pid, now)]; got != want {
			t.Fatalf("process %d labelled %q, want %q", pid, got, want)
		}
	}
	if label, ok := tracker.labels[key(600, now-50)]; ok {
		t.Fatalf("instance started before adoption labelled %q", label)
	}
	// Two adopters: an uncreated device is ambiguous, so nobody's.
	adopt(tracker, "ui", time.Unix(now-10, 0))
	exe[402] = sim(script)
	tracker.update([]processSample{laneSample(400, 1, uid, now), laneSample(402, 1, uid, now+1)})
	if label, ok := tracker.labels[key(402, now+1)]; ok {
		t.Fatalf("device process labelled %q while two jobs adopt", label)
	}
}

// With two concurrent scripts running (both adopting), devices attached to
// each script by UDID (via watchScriptDevices) attribute their launchd_sim
// and children to the owning script, while an unattached (unnamed) device
// stays unlabelled (fail closed).
func TestLaneTwoScriptsAttributeAttachedDevicesByUDID(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	udid1 := "C1000000-0000-0000-0000-000000000001"
	udid2 := "C2000000-0000-0000-0000-000000000002"
	unnamed := "C3000000-0000-0000-0000-000000000003"
	sim := func(udid string) processDescription {
		return processDescription{executable: "launchd_sim", args: "launchd_sim /Users/u/Library/Developer/CoreSimulator/Devices/" + udid + "/data/var/run/launchd_bootstrap.plist"}
	}
	exe := map[int]processDescription{
		400: sim(udid1),
		401: {executable: "/usr/bin/helper"},
		500: sim(udid2),
		501: {executable: "/Users/u/Library/Developer/CoreSimulator/Devices/" + udid2 + "/data/Containers/Bundle/Application/X/App.app/App"},
		600: sim(unnamed),
	}
	key := func(pid int) processInstance { return processInstance{pid, strconv.FormatInt(now, 10) + ":0"} }
	tracker := trackerFor(broker, uid, exe)
	tracker.begin("script-1", time.Unix(now-100, 0))
	tracker.begin("script-2", time.Unix(now-100, 0))
	tracker.adoptDevices("script-1", time.Unix(now-50, 0))
	tracker.adoptDevices("script-2", time.Unix(now-50, 0))
	tracker.addDevice("script-1", udid1)
	tracker.addDevice("script-2", udid2)
	tracker.update([]processSample{
		laneSample(400, 1, uid, now),
		laneSample(401, 400, uid, now),
		laneSample(500, 1, uid, now),
		laneSample(501, 1, uid, now),
		laneSample(600, 1, uid, now),
	})
	for pid, want := range map[int]string{400: "script-1", 401: "script-1", 500: "script-2", 501: "script-2"} {
		if got := tracker.labels[key(pid)]; got != want {
			t.Fatalf("process %d labelled %q, want %q", pid, got, want)
		}
	}
	if label, ok := tracker.labels[key(600)]; ok {
		t.Fatalf("unattached device process labelled %q while two scripts run", label)
	}
}

// A parallel-testing clone of a job's simulator lives in XCTest's device set
// (~/Library/Developer/XCTestDevices/<UDID>/): once the job records it, the
// clone's launchd_sim, and so its children, are the job's. The one adopting
// job (a concurrent script) never claims a clone no job recorded.
func TestLaneClaimsRecordedTestClones(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	clone, unrecorded := "C1000000-0000-0000-0000-000000000001", "C3000000-0000-0000-0000-000000000003"
	sim := func(udid string) processDescription {
		return processDescription{executable: "launchd_sim", args: "launchd_sim /Users/u/Library/Developer/XCTestDevices/" + udid + "/data/var/run/launchd_bootstrap.plist"}
	}
	exe := map[int]processDescription{400: sim(clone), 401: {executable: "/Users/u/Library/Developer/XCTestDevices/" + clone + "/data/Containers/Bundle/Application/X/Herdr.app/Herdr"}, 500: sim(unrecorded)}
	key := func(pid int) processInstance { return processInstance{pid, strconv.FormatInt(now, 10) + ":0"} }
	tracker := trackerFor(broker, uid, exe)
	tracker.begin("ui", time.Unix(now-100, 0))
	tracker.begin("script", time.Unix(now-100, 0))
	tracker.adoptDevices("script", time.Unix(now-100, 0))
	tracker.addDevice("ui", clone)
	samples := []processSample{laneSample(400, 1, uid, now), laneSample(401, 1, uid, now), laneSample(500, 1, uid, now)}
	tracker.update(samples)
	for _, pid := range []int{400, 401} {
		if got := tracker.labels[key(pid)]; got != "ui" {
			t.Fatalf("clone process %d labelled %q, want ui", pid, got)
		}
	}
	if label, ok := tracker.labels[key(500)]; ok {
		t.Fatalf("unrecorded clone labelled %q", label)
	}
	// The clone's processes are charged to the job's memory budget.
	if mine, total, err := tracker.footprint(samples, "ui"); err != nil || mine != 2048 || total != 3072 {
		t.Fatalf("footprint: job %d KiB of %d KiB, %v", mine, total, err)
	}
}

// update holds the tracker every lane's census, quiesce and memory charge
// share while it reads unlabelled instances from the kernel. A booting
// parallel-testing clone is unlabelled until its UDID is the job's
// (watchTestClones): each of its instances is read once per pass, not once
// per descendant (its launchd_sim's arguments once per simulator process).
func TestLaneUpdateDescribesEachInstanceOncePerPass(t *testing.T) {
	const broker, uid, sim = 100, 600, 400
	now := time.Now().Unix()
	device := "/Users/u/Library/Developer/XCTestDevices/C1000000-0000-0000-0000-000000000001/data/"
	reads := map[int]int{}
	tracker := newLaneTracker(broker, uid, "/ws", func(pid int, wantArgs bool) (processDescription, error) {
		reads[pid]++
		if pid == sim {
			return processDescription{executable: "launchd_sim", args: "launchd_sim " + device + "var/run/launchd_bootstrap.plist"}, nil
		}
		return processDescription{executable: device + "usr/libexec/daemon"}, nil
	})
	tracker.begin("ui", time.Unix(now-100, 0))
	samples := []processSample{laneSample(sim, 1, uid, now)}
	for pid := sim + 1; pid <= sim+50; pid++ {
		samples = append(samples, laneSample(pid, sim, uid, now))
	}
	tracker.update(samples)
	for _, p := range samples {
		// launchd_sim: its executable, then its arguments.
		want := 1
		if p.pid == sim {
			want = 2
		}
		if reads[p.pid] != want {
			t.Fatalf("pid %d read %d times in one pass, want %d", p.pid, reads[p.pid], want)
		}
	}
}

// QuiesceJob signals only the job's own labelled processes: never its
// sibling's, a shared service, the baseline or an unattributed process.
// A labelled survivor is contamination.
func TestQuiesceJobLeavesSiblingUntouched(t *testing.T) {
	const uid = 600
	broker := syscall.Getpid()
	now := time.Now().Unix()
	baseline := laneSample(50, 1, uid, now-1000)
	var mu sync.Mutex
	live := map[int]processSample{}
	for _, p := range []processSample{baseline, laneSample(200, broker, uid, now), laneSample(201, 200, uid, now), laneSample(202, 1, uid, now), laneSample(300, broker, uid, now), laneSample(301, 300, uid, now), laneSample(900, 1, uid, now)} {
		live[p.pid] = p
	}
	var signalled []int
	stubborn := false
	runner := newProcessRunner()
	runner.uid = uid
	runner.scope = &processScope{uid: uid, baseline: GUIBaseline{Processes: []ProcessIdentity{{PID: 50, Start: baseline.start}}}, interval: time.Millisecond, grace: 20 * time.Millisecond,
		sample: func(context.Context) ([]processSample, error) {
			mu.Lock()
			defer mu.Unlock()
			out := make([]processSample, 0, len(live))
			for _, p := range live {
				out = append(out, p)
			}
			return out, nil
		},
		signal: func(_ context.Context, p processSample, _ syscall.Signal) error {
			mu.Lock()
			defer mu.Unlock()
			signalled = append(signalled, p.pid)
			if !stubborn || p.pid != 201 {
				delete(live, p.pid)
			}
			return nil
		}}
	runner.lanes = trackerFor(broker, uid, map[int]processDescription{})
	runner.lanes.begin("a", time.Unix(now-10, 0))
	runner.lanes.begin("b", time.Unix(now-10, 0))
	runner.lanes.addRoot("a", 200)
	runner.lanes.addRoot("b", 300)
	runner.lanes.update(must(runner.scope.sample(context.Background())))
	// 202 was reparented before labelling: it is unattributed, not a's.
	if err := runner.QuiesceJob(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	for _, pid := range signalled {
		if pid != 200 && pid != 201 {
			t.Fatalf("QuiesceJob(a) signalled %d (signalled %v)", pid, signalled)
		}
	}
	for _, pid := range []int{50, 202, 300, 301, 900} {
		if _, ok := live[pid]; !ok {
			t.Fatalf("process %d was stopped", pid)
		}
	}
	// A labelled process that ignores every signal is a survivor.
	stubborn = true
	live[301] = laneSample(301, 300, uid, now)
	runner.lanes.update(must(runner.scope.sample(context.Background())))
	live[201] = laneSample(201, 300, uid, now+1)
	runner.lanes.update(must(runner.scope.sample(context.Background())))
	err := runner.QuiesceJob(context.Background(), "b")
	if !errors.Is(err, ErrContamination) {
		t.Fatalf("survivor of b not contamination: %v", err)
	}
}

// #195 review F2: the lane quiesce judges a survivor by completed escalation.
// SIGTERM helper runs take three graces (a WaitDelay failure and its retry);
// the job's processes ignore SIGTERM and die of SIGKILL, so the quiesce ends
// clean.
func TestQuiesceJobSlowSIGTERMIsNotASurvivor(t *testing.T) {
	const uid = 600
	broker := syscall.Getpid()
	now := time.Now().Unix()
	var mu sync.Mutex
	live := map[int]processSample{}
	for _, p := range []processSample{laneSample(200, broker, uid, now), laneSample(201, 200, uid, now)} {
		live[p.pid] = p
	}
	var sent []syscall.Signal
	runner := newProcessRunner()
	runner.uid = uid
	runner.scope = &processScope{uid: uid, interval: time.Millisecond, grace: 20 * time.Millisecond,
		sample: func(context.Context) ([]processSample, error) {
			mu.Lock()
			defer mu.Unlock()
			out := make([]processSample, 0, len(live))
			for _, p := range live {
				out = append(out, p)
			}
			return out, nil
		},
		signal: func(_ context.Context, p processSample, sig syscall.Signal) error {
			mu.Lock()
			sent = append(sent, sig)
			mu.Unlock()
			if sig == syscall.SIGTERM {
				time.Sleep(60 * time.Millisecond)
				return nil
			}
			mu.Lock()
			delete(live, p.pid)
			mu.Unlock()
			return nil
		}}
	runner.lanes = trackerFor(broker, uid, map[int]processDescription{})
	runner.lanes.begin("a", time.Unix(now-10, 0))
	runner.lanes.addRoot("a", 200)
	runner.lanes.update(must(runner.scope.sample(context.Background())))
	if err := runner.QuiesceJob(context.Background(), "a"); err != nil {
		t.Fatalf("slow SIGTERM judged a survivor before SIGKILL (sent %v): %v", sent, err)
	}
	if len(live) != 0 {
		t.Fatalf("processes left: %v", live)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// A process outside any job's lineage (reparented before it was first seen)
// whose executable lies in a job's workspace is that job's; a path in a
// sibling's workspace with the same prefix is not.
func TestLaneWorkspaceExecutableSeeds(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	tracker := trackerFor(broker, uid, map[int]processDescription{
		500: {executable: "/ws/job-a/derived-data/Build/App"},
		501: {executable: "/ws/job-ab/derived-data/Build/App"},
	})
	tracker.begin("job-a", time.Unix(now-10, 0))
	tracker.update([]processSample{laneSample(500, 1, uid, now), laneSample(501, 1, uid, now)})
	if got := tracker.labels[processInstance{500, strconv.FormatInt(now, 10) + ":0"}]; got != "job-a" {
		t.Fatalf("workspace binary label %q", got)
	}
	if label, ok := tracker.labels[processInstance{501, strconv.FormatInt(now, 10) + ":0"}]; ok {
		t.Fatalf("prefix-sharing workspace labelled %q", label)
	}
}

// A process whose parent exited before any sample, and which was reparented
// to launchd, keeps its job through the kernel's parent unique ID at fork,
// also after the labelled ancestor itself exited; an unrelated reparented
// process does not.
func TestLaneLabelFollowsKernelParentAcrossExit(t *testing.T) {
	const broker, uid = 100, 600
	now := time.Now().Unix()
	ids := map[int][2]uint64{200: {1000, 1}, 201: {1001, 1000}, 202: {1002, 1001}, 300: {2000, 1}, 301: {2001, 9999}}
	tracker := trackerFor(broker, uid, map[int]processDescription{})
	tracker.lineage = func(pid int, _ string) (uint64, uint64, error) {
		v, ok := ids[pid]
		if !ok {
			return 0, 0, syscall.ESRCH
		}
		return v[0], v[1], nil
	}
	tracker.begin("a", time.Unix(now-10, 0))
	tracker.addRoot("a", 200)
	tracker.update([]processSample{laneSample(200, broker, uid, now), laneSample(201, 200, uid, now)})
	// 200 and 201 exit; 202 (forked by 201, never seen with it) is reparented.
	tracker.removeRoot("a", 200)
	tracker.update([]processSample{laneSample(202, 1, uid, now+1), laneSample(301, 1, uid, now+1)})
	if got := tracker.labels[processInstance{202, strconv.FormatInt(now+1, 10) + ":0"}]; got != "a" {
		t.Fatalf("orphan of an exited labelled parent labelled %q, want a", got)
	}
	if label, ok := tracker.labels[processInstance{301, strconv.FormatInt(now+1, 10) + ":0"}]; ok {
		t.Fatalf("unrelated reparented process labelled %q", label)
	}
	tracker.end("a")
	if len(tracker.uniqueLabel) != 0 {
		t.Fatal("unique-ID labels kept after every job ended")
	}
}

// A short-lived unattributed process seen in one snapshot is not residue;
// one still running residueSettle later is, and an unresolved census counts.
func TestResidueCountsOnlyPersistingProcesses(t *testing.T) {
	residueSettle = time.Millisecond
	t.Cleanup(func() { residueSettle = time.Second })
	a, b, c := processSample{pid: 10, start: "1:0"}, processSample{pid: 11, start: "1:0"}, processSample{pid: 12, start: "2:0"}
	snapshot := func(samples ...processSample) map[processInstance]processSample {
		out := map[processInstance]processSample{}
		for _, p := range samples {
			out[processInstance{p.pid, p.start}] = p
		}
		return out
	}
	for name, tc := range map[string]struct {
		snapshots      []map[processInstance]processSample
		unresolved     bool
		want           []processSample
		wantUnresolved bool
	}{
		"transient":  {[]map[processInstance]processSample{snapshot(a, b), snapshot(c)}, false, nil, false},
		"persisting": {[]map[processInstance]processSample{snapshot(a, b), snapshot(b, c)}, false, []processSample{b}, false},
		"none":       {[]map[processInstance]processSample{snapshot(), snapshot(a)}, false, nil, false},
		// An audited agent that exited with nothing unattributed beside it
		// is not residue (Studio v0.1.44-v0.1.46: every lane drain).
		"audited exit alone":      {[]map[processInstance]processSample{snapshot(), snapshot()}, true, nil, false},
		"audited exit, transient": {[]map[processInstance]processSample{snapshot(a), snapshot()}, true, nil, false},
		"audited exit beside new": {[]map[processInstance]processSample{snapshot(a), snapshot(c)}, true, nil, true},
	} {
		calls := 0
		got, unresolved, err := settledResidue(context.Background(), func() (map[processInstance]processSample, bool, error) {
			snapshot := tc.snapshots[calls]
			calls++
			return snapshot, tc.unresolved, nil
		})
		if err != nil || !slices.Equal(got, tc.want) || unresolved != tc.wantUnresolved {
			t.Errorf("%s: residue %v unresolved=%t %v, want %v unresolved=%t", name, got, unresolved, err, tc.want, tc.wantUnresolved)
		}
	}
}
