package worker

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

const ownedUDID = "12345678-1234-1234-1234-123456789ABC"
const passedTests = `{"testPlanConfigurations":[],"devices":[],"testNodes":[{"nodeType":"Test Case","name":"testExample()","nodeIdentifier":"ExampleTests/testExample()","result":"Passed","durationInSeconds":0.25}]}`

type fakeRunner struct {
	mu           sync.Mutex
	commands     []Command
	hook         func(context.Context, Command, io.Writer, io.Writer) (bool, ProcessResult, error)
	xcode        string
	runtimeBuild string
	tests        string
	quiesce      func(context.Context) error
	deviceExists bool
}

func (f *fakeRunner) Quiesce(ctx context.Context) error {
	if f.quiesce != nil {
		return f.quiesce(ctx)
	}
	return ctx.Err()
}

func (f *fakeRunner) Run(ctx context.Context, c Command, out, stderr io.Writer) (ProcessResult, error) {
	f.mu.Lock()
	f.commands = append(f.commands, c)
	f.mu.Unlock()
	if f.hook != nil {
		handled, result, err := f.hook(ctx, c, out, stderr)
		if handled {
			return result, err
		}
	}
	result := ProcessResult{CleanupOK: true, PeakMemoryMiB: 123}
	if err := ctx.Err(); err != nil {
		result.ExitCode = -1
		return result, err
	}
	args := strings.Join(c.Args, " ")
	var text string
	switch {
	case c.Executable == "/usr/bin/xcodebuild" && args == "-version":
		text = f.xcode
		if text == "" {
			text = "Xcode 16.0\nBuild version 16A242d\n"
		}
	case args == "--sdk iphonesimulator --show-sdk-version" || args == "--sdk macosx --show-sdk-version":
		text = "18.0\n"
	case strings.Contains(args, "--show-sdk-build-version"):
		text = "22A3362\n"
	case args == "swift --version":
		text = "Apple Swift version 6.0\nTarget: arm64-apple-macosx\n"
	case c.Executable == "/usr/bin/sw_vers" && args == "-productVersion":
		text = "15.0\n"
	case c.Executable == "/usr/bin/sw_vers":
		text = "24A335\n"
	case args == "simctl list runtimes --json":
		build := f.runtimeBuild
		if build == "" {
			build = "22A3351"
		}
		text = fmt.Sprintf(`{"runtimes":[{"identifier":"com.apple.CoreSimulator.SimRuntime.iOS-18-0","version":"18.0","buildversion":%q,"isAvailable":true,"supportedDeviceTypes":[{"identifier":"com.apple.CoreSimulator.SimDeviceType.iPhone-16"}]}]}`, build)
	case args == "simctl list devices --json":
		f.mu.Lock()
		text = `{"devices":{"runtime":[]}}`
		if f.deviceExists {
			text = `{"devices":{"runtime":[{"udid":"` + ownedUDID + `","state":"Shutdown"}]}}`
		}
		f.mu.Unlock()
	case strings.HasPrefix(args, "simctl create "):
		f.mu.Lock()
		f.deviceExists = true
		f.mu.Unlock()
		text = ownedUDID + "\n"
	case args == "simctl delete "+ownedUDID:
		f.mu.Lock()
		f.deviceExists = false
		f.mu.Unlock()
	case strings.HasPrefix(args, "simctl "):
	case filepath.Base(c.Executable) == "xcresulttool":
		text = f.tests
		if text == "" {
			text = passedTests
		}
	default:
		for _, arg := range c.Args {
			if strings.HasSuffix(arg, "results.xcresult") {
				if err := os.MkdirAll(arg, 0700); err != nil {
					return result, err
				}
				if err := os.WriteFile(filepath.Join(arg, "Info.plist"), []byte("fixture result bundle"), 0600); err != nil {
					return result, err
				}
			}
		}
		text = "recipe output\n"
	}
	_, err := io.WriteString(out, text)
	return result, err
}

func fixtureJob(t *testing.T, kind model.Kind) model.Job {
	t.Helper()
	profile := model.Profile{ID: "example", Version: 1, Repo: "example-org/example-app", Kind: kind, Xcode: model.Xcode{Version: "16.0", Build: "16A242d"}, DeveloperDir: "/Applications/Xcode.app/Contents/Developer", WorkDir: ".", Run: model.Command{Executable: "/usr/bin/xcodebuild", Args: []string{"build", "-derivedDataPath", "${DERIVED_DATA}"}}}
	if kind != model.Build {
		profile.Simulator = &model.Simulator{Runtime: "com.apple.CoreSimulator.SimRuntime.iOS-18-0", RuntimeBuild: "22A3351", DeviceType: "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}
		profile.RequiredTests = []string{"ExampleTests/testExample()"}
		profile.Run.Args = []string{"test", "-resultBundlePath", "${RESULT_BUNDLE}"}
	}
	registry, err := profiles.New([]model.Profile{profile}, nil)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := registry.Resolve(model.Request{Repo: profile.Repo, SHA: strings.Repeat("a", 40), Kind: kind, Profile: profile.ID, Xcode: profile.Xcode, Simulator: profile.Simulator})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(admission.Request)
	digest := sha256.Sum256(data)
	return model.Job{ID: "job-1", LeaseToken: "lease-1", WorkerEpoch: "epoch-1", State: model.Preparing, Request: admission.Request, Profile: admission.Profile, ProfileDigest: admission.ProfileDigest, RequestDigest: hex.EncodeToString(digest[:])}
}

func resignJob(t *testing.T, job *model.Job) {
	t.Helper()
	registry, err := profiles.ForSnapshot(job.Profile)
	if err != nil {
		t.Fatal(err)
	}
	admission, err := registry.Resolve(job.Request)
	if err != nil {
		t.Fatal(err)
	}
	job.Profile = admission.Profile
	job.ProfileDigest = admission.ProfileDigest
}

func sourceFixture(t *testing.T) (Source, []byte) {
	t.Helper()
	content := []byte("hello\n")
	var stream bytes.Buffer
	writer := tar.NewWriter(&stream)
	if err := writer.WriteHeader(&tar.Header{Name: "README.txt", Typeflag: tar.TypeReg, Mode: 0644, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	blob := sha1.Sum(append([]byte("blob 6\x00"), content...))
	treeBody := append([]byte("100644 README.txt\x00"), blob[:]...)
	tree := sha1.Sum(append([]byte(fmt.Sprintf("tree %d\x00", len(treeBody))), treeBody...))
	digest := sha256.Sum256(stream.Bytes())
	return Source{Commit: strings.Repeat("a", 40), Tree: hex.EncodeToString(tree[:]), SHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(stream.Len())}, stream.Bytes()
}

func engineFixture(t *testing.T, runner Runner) *Engine {
	t.Helper()
	base := t.TempDir()
	engine, err := New(Options{Root: filepath.Join(base, "worker"), ExportRoot: filepath.Join(base, "exports"), WorkspaceRoot: filepath.Join(base, "workspaces"), Runner: runner})
	if err != nil {
		t.Fatal(err)
	}
	// Fake time: a simulator boot retry's pause returns at once.
	engine.pause = func(ctx context.Context, _ time.Duration) error { return ctx.Err() }
	t.Cleanup(func() {
		if err := engine.Close(); err != nil {
			t.Error(err)
		}
	})
	return engine
}

// v0.1.13 field failure: XcodeGen exits 1 ("Couldn't find current username")
// without USER. Every job command names the job account as USER and LOGNAME,
// never the caller's; with an injected runner that account is the current
// user (see jobAccountName).
func TestJobCommandsNameTheJobAccount(t *testing.T) {
	account, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	runner := &fakeRunner{}
	engine := engineFixture(t, runner)
	t.Setenv("USER", "caller")
	t.Setenv("LOGNAME", "caller")
	job := fixtureJob(t, model.Build)
	source, data := sourceFixture(t)
	if result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil); err != nil || result.State != model.Succeeded {
		t.Fatalf("%+v %v", result, err)
	}
	if len(runner.commands) == 0 {
		t.Fatal("no job commands ran")
	}
	for _, command := range runner.commands {
		users := map[string]int{}
		for _, variable := range command.Env {
			if name, value, _ := strings.Cut(variable, "="); name == "USER" || name == "LOGNAME" {
				if value != account.Username {
					t.Fatalf("%s %v: %s", command.Executable, command.Args, variable)
				}
				users[name]++
			}
		}
		if users["USER"] != 1 || users["LOGNAME"] != 1 {
			t.Fatalf("%s %v lacks USER/LOGNAME: %v", command.Executable, command.Args, command.Env)
		}
	}
}

func TestJobAccountNameRefusesUnsafeOrMismatchedNames(t *testing.T) {
	if name, err := jobAccountName("macservejob", 0, false); err != nil || name != "macservejob" {
		t.Fatalf("configured name = %q, %v", name, err)
	}
	if _, err := jobAccountName("bad\nname", 0, false); err == nil {
		t.Fatal("unsafe configured name accepted")
	}
	if _, err := jobAccountName("", 0, false); err != nil {
		t.Fatalf("current account name unavailable: %v", err)
	}
	if _, err := jobAccountName("not-the-owner-of-uid", uint32(os.Geteuid()), true); err == nil {
		t.Fatal("native name disagreeing with the job UID accepted")
	}
}

func TestBuildExportsSurviveCleanupUntilAcknowledged(t *testing.T) {
	runner := &fakeRunner{}
	engine := engineFixture(t, runner)
	job := fixtureJob(t, model.Build)
	source, data := sourceFixture(t)
	t.Setenv("CONTROLLER_TOKEN", "must-not-leak")
	result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
	if err != nil || result.State != model.Succeeded || !result.CleanupOK || result.Summary != nil || result.ExitCode == nil || *result.ExitCode != 0 || result.PeakMemoryMiB != 123 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	for _, c := range runner.commands {
		if c.MemoryBaseline != runner.commands[0].MemoryBaseline || c.MemoryBaseline == nil {
			t.Fatalf("job command %s %v does not share the job's memory baseline", c.Executable, c.Args)
		}
	}
	if _, err := os.Stat(filepath.Join(engine.options.WorkspaceRoot, job.ID)); !os.IsNotExist(err) {
		t.Fatalf("workspace remains: %v", err)
	}
	var logID string
	for _, artifact := range result.Artifacts {
		if artifact.Name == "evidence/stdout.log" {
			logID = artifact.ID
		}
	}
	if logID == "" {
		t.Fatal("stdout evidence missing")
	}
	filename, err := engine.ArtifactPath(job.ID, logID)
	if err != nil {
		t.Fatal(err)
	}
	contents, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "recipe output") {
		t.Fatal("raw recipe output was not retained")
	}
	for _, command := range runner.commands {
		for _, variable := range command.Env {
			if strings.Contains(variable, "CONTROLLER_TOKEN") {
				t.Fatal("inherited secret")
			}
		}
	}
	if err := engine.RemoveExport(job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ArtifactPath(job.ID, logID); !os.IsNotExist(err) {
		t.Fatalf("acknowledged export readable: %v", err)
	}
}

func TestTestJobSealsEvidenceAndDeletesOnlyOwnedDevice(t *testing.T) {
	runner := &fakeRunner{}
	engine := engineFixture(t, runner)
	job := fixtureJob(t, model.UnitTest)
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
	if err != nil || result.State != model.Succeeded || result.Summary == nil || result.Summary.Passed != 1 || result.Summary.XCResultSHA256 == "" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	names := map[string]bool{}
	for _, artifact := range result.Artifacts {
		names[artifact.Name] = true
		if artifact.Name == "results.xcresult.tar.gz" && artifact.SHA256 != result.Summary.XCResultSHA256 {
			t.Fatal("xcresult digest not linked")
		}
	}
	for _, name := range []string{"results.xcresult.tar.gz", "evidence/tests.json", "evidence/summary.json", "evidence/junit.xml", "evidence/stdout.log", "evidence/stderr.log"} {
		if !names[name] {
			t.Errorf("missing %s", name)
		}
	}
	assertExactCleanup(t, runner, true)
}

func assertExactCleanup(t *testing.T, runner *fakeRunner, want bool) {
	t.Helper()
	shutdown, deleted := false, false
	for _, command := range runner.commands {
		if len(command.Args) < 2 || command.Args[0] != "simctl" {
			continue
		}
		if command.Args[1] == "shutdown" || command.Args[1] == "delete" {
			if len(command.Args) != 3 || command.Args[2] != ownedUDID {
				t.Fatalf("unowned device cleanup: %v", command.Args)
			}
			shutdown = shutdown || command.Args[1] == "shutdown"
			deleted = deleted || command.Args[1] == "delete"
		}
	}
	if shutdown != want || deleted != want {
		t.Fatalf("shutdown=%v delete=%v expected %v", shutdown, deleted, want)
	}
}

func TestPinnedObservationsRejectMismatchesBeforeCreatingDevice(t *testing.T) {
	for _, scenario := range []struct{ name, xcode, build string }{{name: "xcode", xcode: "Xcode 16.1\nBuild version 16B40\n"}, {name: "runtime", build: "22B100"}} {
		t.Run(scenario.name, func(t *testing.T) {
			runner := &fakeRunner{xcode: scenario.xcode, runtimeBuild: scenario.build}
			engine := engineFixture(t, runner)
			source, data := sourceFixture(t)
			result, err := engine.Execute(context.Background(), fixtureJob(t, model.UnitTest), source, bytes.NewReader(data), nil, nil)
			if err == nil || result.State != model.Failed || !result.CleanupOK {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			for _, command := range runner.commands {
				if len(command.Args) > 1 && command.Args[0] == "simctl" && command.Args[1] == "create" {
					t.Fatal("device created despite pin mismatch")
				}
			}
			assertExactCleanup(t, runner, false)
		})
	}
}

func TestRecipeFailuresAlwaysCleanOwnedSimulator(t *testing.T) {
	for _, stage := range []string{"generate", "prepare", "run", "boot"} {
		t.Run(stage, func(t *testing.T) {
			runner := &fakeRunner{}
			job := fixtureJob(t, model.UnitTest)
			if stage == "generate" {
				job.Profile.GeneratedFiles = []model.GeneratedFile{{Path: "README.txt", Content: "overwrite"}}
			}
			if stage == "prepare" {
				job.Profile.Prepare = []model.Command{{Executable: "/usr/bin/false"}}
			}
			resignJob(t, &job)
			runner.hook = func(_ context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
				fail := stage == "prepare" && c.Executable == "/usr/bin/false" || stage == "run" && len(c.Args) > 0 && c.Args[0] == "test" || stage == "boot" && len(c.Args) > 1 && c.Args[1] == "boot"
				if fail {
					return true, ProcessResult{ExitCode: 7, CleanupOK: true}, nil
				}
				return false, ProcessResult{}, nil
			}
			engine := engineFixture(t, runner)
			source, data := sourceFixture(t)
			result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
			if err == nil || result.State != model.Failed || !result.CleanupOK {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			assertExactCleanup(t, runner, stage != "generate")
		})
	}
}

func TestIncompleteTestEvidenceCannotSucceed(t *testing.T) {
	reports := map[string]string{"zero": `{"testPlanConfigurations":[],"devices":[],"testNodes":[]}`, "missing-required": strings.ReplaceAll(passedTests, "ExampleTests/testExample()", "OtherTests/testOther()"), "unparseable": "{", "failed": strings.ReplaceAll(passedTests, "Passed", "Failed")}
	for name, report := range reports {
		t.Run(name, func(t *testing.T) {
			runner := &fakeRunner{tests: report}
			engine := engineFixture(t, runner)
			source, data := sourceFixture(t)
			result, err := engine.Execute(context.Background(), fixtureJob(t, model.UnitTest), source, bytes.NewReader(data), nil, nil)
			if err == nil || result.State != model.Failed || !result.CleanupOK {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			assertExactCleanup(t, runner, true)
		})
	}
}

func TestCleanupFailureRetainsOwnershipAndBlocksNextJob(t *testing.T) {
	runner := &fakeRunner{hook: func(_ context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
		if len(c.Args) > 1 && c.Args[1] == "delete" {
			return true, ProcessResult{ExitCode: 1, CleanupOK: true}, errors.New("device busy")
		}
		return false, ProcessResult{}, nil
	}}
	engine := engineFixture(t, runner)
	source, data := sourceFixture(t)
	job := fixtureJob(t, model.UnitTest)
	result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
	if err == nil || result.State != model.Failed || result.CleanupOK {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	var m manifest
	if err := readJSON(engine.root, "manifests/"+job.ID+".json", &m); err != nil {
		t.Fatal(err)
	}
	if m.DeviceUDID != ownedUDID {
		t.Fatal("owned UDID was lost")
	}
	if _, err := os.Stat(filepath.Join(engine.options.WorkspaceRoot, job.ID)); err != nil {
		t.Fatal("uncertain workspace removed", err)
	}
	job.ID = "job-2"
	if _, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil); !errors.Is(err, ErrRecovery) {
		t.Fatalf("next job admitted: %v", err)
	}
	runner.hook = nil
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(engine.options.WorkspaceRoot, "job-1")); !os.IsNotExist(err) {
		t.Fatal("recovered workspace remains")
	}
}

func TestCancellationDeadlineAndConcurrentRefusal(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprintf("deadline-%v", deadline), func(t *testing.T) {
			entered := make(chan struct{})
			runner := &fakeRunner{hook: func(ctx context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
				if len(c.Args) > 0 && c.Args[0] == "test" {
					close(entered)
					<-ctx.Done()
					return true, ProcessResult{ExitCode: -1, Signal: "terminated", CleanupOK: true}, ctx.Err()
				}
				return false, ProcessResult{}, nil
			}}
			engine := engineFixture(t, runner)
			job := fixtureJob(t, model.UnitTest)
			source, data := sourceFixture(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if deadline {
				end := time.Now().Add(500 * time.Millisecond)
				job.Deadline = &end
			}
			done := make(chan Result, 1)
			go func() { result, _ := engine.Execute(ctx, job, source, bytes.NewReader(data), nil, nil); done <- result }()
			select {
			case <-entered:
			case result := <-done:
				// The real deadline may expire during preparation on a slow host.
				// No recipe means no subprocess termination signal is expected.
				if !deadline || result.State != model.TimedOut {
					t.Fatalf("execution ended before recipe entry: %+v", result)
				}
				if err := engine.Recover(context.Background()); err != nil {
					t.Fatalf("deadline cleanup did not recover: %v", err)
				}
				return
			case <-time.After(5 * time.Second):
				t.Fatal("execution neither entered the recipe nor completed")
			}
			if _, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil); !errors.Is(err, ErrBusy) {
				t.Fatalf("concurrent Execute: %v", err)
			}
			if !deadline {
				cancel()
			}
			var result Result
			select {
			case result = <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("execution did not finish after cancellation/deadline")
			}
			want := model.Cancelled
			if deadline {
				want = model.TimedOut
			}
			if result.State != want || !result.CleanupOK || result.Signal != "terminated" {
				t.Fatalf("result=%+v", result)
			}
			assertExactCleanup(t, runner, true)
		})
	}
}

func TestWorkerLockAndTransientRecovery(t *testing.T) {
	failure := errors.New("process census temporarily unavailable")
	runner := &fakeRunner{quiesce: func(context.Context) error { return failure }}
	engine := engineFixture(t, runner)
	if other, err := New(engine.options); err == nil {
		other.Close()
		t.Fatal("second worker acquired root")
	}
	if err := engine.saveManifest(manifest{JobID: "old-job", DeveloperDir: "/Applications/Xcode.app/Contents/Developer"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.Recover(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("recovery accepted unknown cleanup: %v", err)
	}
	if _, err := engine.root.Stat(quarantineRecord); !os.IsNotExist(err) {
		t.Fatalf("transient failure persisted quarantine: %v", err)
	}
	runner.quiesce = nil
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("transient recovery did not retry: %v", err)
	}
	if names, err := engine.registryNames(); err != nil || len(names) != 0 {
		t.Fatalf("cleanup ledger remains: %v %v", names, err)
	}
}

func TestImmutableJobSnapshotRejected(t *testing.T) {
	for _, change := range []func(*model.Job){func(j *model.Job) { j.ID = "../escape" }, func(j *model.Job) { j.LeaseToken = "bad/token" }, func(j *model.Job) { j.Profile.Xcode.Build = "16B40" }, func(j *model.Job) { j.Request.TimeoutSeconds++ }, func(j *model.Job) { j.Profile.Run.Args = append(j.Profile.Run.Args, "unexpected") }} {
		runner := &fakeRunner{}
		engine := engineFixture(t, runner)
		job := fixtureJob(t, model.Build)
		change(&job)
		source, data := sourceFixture(t)
		if _, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil); err == nil {
			t.Fatal("mutated job admitted")
		}
		if len(runner.commands) != 0 {
			t.Fatal("invalid job executed commands")
		}
	}
}

type failingSink struct {
	stage model.State
	log   bool
}

func (s failingSink) Log(_, _ string) error {
	if s.log {
		return errors.New("controller log upload failed")
	}
	return nil
}
func (s failingSink) Stage(stage model.State) error {
	if stage == s.stage {
		return errors.New("controller stage upload failed")
	}
	return nil
}

func TestSinkFailureCannotReportSuccess(t *testing.T) {
	for _, sink := range []failingSink{{stage: model.Running}, {stage: model.Finalizing}, {log: true}} {
		runner := &fakeRunner{}
		engine := engineFixture(t, runner)
		source, data := sourceFixture(t)
		result, err := engine.Execute(context.Background(), fixtureJob(t, model.UnitTest), source, bytes.NewReader(data), nil, sink)
		if err == nil || result.State != model.Failed || !result.CleanupOK {
			t.Fatalf("result=%+v err=%v", result, err)
		}
		assertExactCleanup(t, runner, !sink.log)
	}
}

func TestGeneratedDigestsAndTrackedLockfileMutation(t *testing.T) {
	for _, mutate := range []bool{false, true} {
		t.Run(fmt.Sprint(mutate), func(t *testing.T) {
			runner := &fakeRunner{}
			job := fixtureJob(t, model.Build)
			job.Profile.GeneratedFiles = []model.GeneratedFile{{Path: "generated.conf", Content: "safe configuration\n"}}
			resignJob(t, &job)
			source, data := sourceFixture(t)
			// Rename the fixture source file to a tracked lockfile, preserving blob data.
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			if err := tw.WriteHeader(&tar.Header{Name: "Package.resolved", Typeflag: tar.TypeReg, Mode: 0644, Size: 6}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte("hello\n")); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			data = buf.Bytes()
			digest := sha256.Sum256(data)
			source.SHA256 = hex.EncodeToString(digest[:])
			source.SizeBytes = int64(len(data))
			blob := sha1.Sum([]byte("blob 6\x00hello\n"))
			body := append([]byte("100644 Package.resolved\x00"), blob[:]...)
			tree := sha1.Sum(append([]byte(fmt.Sprintf("tree %d\x00", len(body))), body...))
			source.Tree = hex.EncodeToString(tree[:])
			if mutate {
				runner.hook = func(_ context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
					if len(c.Args) > 0 && c.Args[0] == "build" {
						err := os.WriteFile(filepath.Join(c.Dir, "Package.resolved"), []byte("changed"), 0600)
						return true, ProcessResult{CleanupOK: true}, err
					}
					return false, ProcessResult{}, nil
				}
			}
			engine := engineFixture(t, runner)
			result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
			generated := sha256.Sum256([]byte("safe configuration\n"))
			original := sha256.Sum256([]byte("hello\n"))
			if result.Observation.GeneratedDigests["generated.conf"] != hex.EncodeToString(generated[:]) || result.Observation.LockfileDigests["Package.resolved"] != hex.EncodeToString(original[:]) {
				t.Fatalf("missing provenance: %+v", result.Observation)
			}
			if mutate {
				if err == nil || result.State != model.Failed || !strings.Contains(err.Error(), "lockfile mutated") {
					t.Fatalf("mutation accepted: %+v %v", result, err)
				}
			} else if err != nil || result.State != model.Succeeded {
				t.Fatalf("valid generation failed: %+v %v", result, err)
			}
		})
	}
}

func TestWorkspaceBudgetAndBadArchivePreventSuccess(t *testing.T) {
	runner := &fakeRunner{}
	engine := engineFixture(t, runner)
	source, data := sourceFixture(t)
	source.SHA256 = strings.Repeat("0", 64)
	result, err := engine.Execute(context.Background(), fixtureJob(t, model.Build), source, bytes.NewReader(data), nil, nil)
	if err == nil || result.State != model.Failed || !result.CleanupOK || len(runner.commands) != 0 {
		t.Fatalf("unverified source executed: %+v %v", result, err)
	}
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("oversize", bytes.Repeat([]byte("12345"), 4096), 0600); err != nil {
		t.Fatal(err)
	}
	charged := allocatedBytes(t, root, "oversize")
	if _, err := workspaceBudget(root, charged-1, nil); err == nil {
		t.Fatal("workspace oversize not detected")
	}
	if total, err := workspaceBudget(root, charged, nil); err != nil || total != charged {
		t.Fatalf("workspace budget = %d, %v; want %d", total, err, charged)
	}
}

func allocatedBytes(t *testing.T, root *os.Root, name string) int64 {
	t.Helper()
	info, err := root.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Blocks <= 0 {
		t.Fatalf("no allocation for %s: %+v", name, info.Sys())
	}
	return stat.Blocks * 512
}

func TestVerifiedLiveProcessCleanupIsQuarantined(t *testing.T) {
	live := false
	runner := &fakeRunner{hook: func(_ context.Context, c Command, _, _ io.Writer) (bool, ProcessResult, error) {
		if len(c.Args) > 0 && c.Args[0] == "build" {
			live = true
			return true, ProcessResult{ExitCode: -1, CleanupOK: false}, errors.New("process remains live")
		}
		return false, ProcessResult{}, nil
	}}
	runner.quiesce = func(context.Context) error {
		if live {
			return ErrContamination
		}
		return nil
	}
	engine := engineFixture(t, runner)
	source, data := sourceFixture(t)
	result, err := engine.Execute(context.Background(), fixtureJob(t, model.Build), source, bytes.NewReader(data), nil, nil)
	if err == nil || result.CleanupOK || result.State != model.Failed {
		t.Fatalf("uncertain process succeeded: %+v %v", result, err)
	}
	if err := engine.Recover(context.Background()); !errors.Is(err, ErrRecovery) {
		t.Fatalf("uncertain process recovered unsafely: %v", err)
	}
}

func TestRawLogBoundaryCancelsWithoutWritingBeyondLimit(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "log")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	state := &logState{size: maxLogBytes - 1}
	writer := &logWriter{state: state, file: file, cancel: cancel}
	if n, err := writer.Write([]byte("ab")); n != 0 || err == nil {
		t.Fatalf("unbounded log write n=%d err=%v", n, err)
	}
	if ctx.Err() != context.Canceled || !state.truncated {
		t.Fatal("log truncation did not cancel the job")
	}
	info, err := file.Stat()
	if err != nil || info.Size() != 0 {
		t.Fatalf("oversized bytes reached log file: %v %v", info, err)
	}
}

func TestUnregisteredWorkspaceIsNeverDeleted(t *testing.T) {
	engine := engineFixture(t, &fakeRunner{})
	job := fixtureJob(t, model.Build)
	if err := engine.workspaces.MkdirAll(job.ID, 0700); err != nil {
		t.Fatal(err)
	}
	if err := engine.workspaces.WriteFile(job.ID+"/owner-data", []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	source, data := sourceFixture(t)
	if _, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil); err == nil {
		t.Fatal("existing workspace claimed")
	}
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	contents, err := engine.workspaces.ReadFile(job.ID + "/owner-data")
	if err != nil || string(contents) != "preserve" {
		t.Fatalf("unregistered data changed: %q %v", contents, err)
	}
	if err := engine.RemoveExport("missing-job"); err != nil {
		t.Fatalf("absent export acknowledgement: %v", err)
	}
}

// A worker that ended after exporting a job's evidence but before saving its
// completion leaves an export nobody acknowledges.
func TestRemoveOrphanExports(t *testing.T) {
	engine := engineFixture(t, &fakeRunner{})
	for _, name := range []string{"lost-1", "lost-2"} {
		if err := engine.exports.MkdirAll(name+"/nested", 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := engine.exports.WriteFile(".foreign", []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	engine.running["busy"] = nil
	if err := engine.RemoveOrphanExports(); !errors.Is(err, ErrBusy) {
		t.Fatalf("removal beside a running job: %v", err)
	}
	if _, err := engine.exports.Lstat("lost-1"); err != nil {
		t.Fatalf("export removed beside a running job: %v", err)
	}
	delete(engine.running, "busy")
	if err := engine.RemoveOrphanExports(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lost-1", "lost-2"} {
		if _, err := engine.exports.Lstat(name); !os.IsNotExist(err) {
			t.Fatalf("orphaned export %s remains: %v", name, err)
		}
	}
	if _, err := engine.exports.Lstat(".foreign"); err != nil {
		t.Fatalf("a name that is no job ID was removed: %v", err)
	}
}

func TestInterruptedSimulatorCreationNeverAdoptsInventory(t *testing.T) {
	for _, dirty := range []bool{false, true} {
		t.Run(fmt.Sprint(dirty), func(t *testing.T) {
			runner := &fakeRunner{deviceExists: dirty}
			engine := engineFixture(t, runner)
			m := manifest{JobID: "interrupted", DeveloperDir: "/Applications/Xcode.app/Contents/Developer", DeviceCreatePending: true, DevicesBefore: []string{}}
			if err := engine.saveManifest(m); err != nil {
				t.Fatal(err)
			}
			err := engine.Recover(context.Background())
			if dirty {
				if !errors.Is(err, ErrContamination) {
					t.Fatalf("unrecorded device was accepted: %v", err)
				}
				if _, err := engine.root.Stat(quarantineRecord); err != nil {
					t.Fatalf("positive residual not quarantined: %v", err)
				}
			} else if err != nil {
				t.Fatalf("unchanged inventory did not recover: %v", err)
			}
			assertExactCleanup(t, runner, false)
		})
	}
}

func TestRecordedSimulatorInspectionRetriesWithoutQuarantine(t *testing.T) {
	failure := errors.New("simulator inspection unavailable")
	runner := &fakeRunner{deviceExists: true}
	runner.hook = func(_ context.Context, command Command, _, _ io.Writer) (bool, ProcessResult, error) {
		if strings.Join(command.Args, " ") == "simctl list devices --json" {
			return true, ProcessResult{CleanupOK: true}, failure
		}
		return false, ProcessResult{}, nil
	}
	engine := engineFixture(t, runner)
	m := manifest{JobID: "recorded", DeveloperDir: "/Applications/Xcode.app/Contents/Developer", DeviceUDID: ownedUDID}
	if err := engine.saveManifest(m); err != nil {
		t.Fatal(err)
	}
	if err := engine.Recover(context.Background()); !errors.Is(err, failure) {
		t.Fatalf("unknown device cleanup accepted: %v", err)
	}
	if _, err := engine.root.Stat(quarantineRecord); !os.IsNotExist(err) {
		t.Fatalf("inspection failure persisted quarantine: %v", err)
	}
	var retained manifest
	if err := readJSON(engine.root, "manifests/recorded.json", &retained); err != nil || retained.DeviceUDID != ownedUDID {
		t.Fatalf("lost exact ownership: %+v %v", retained, err)
	}
	runner.hook = nil
	if err := engine.Recover(context.Background()); err != nil {
		t.Fatalf("inventory retry failed: %v", err)
	}
	assertExactCleanup(t, runner, true)
}

func TestDurableFileReplacesAbandonedTempWithoutChangingOtherFiles(t *testing.T) {
	engine := engineFixture(t, &fakeRunner{})
	outside := filepath.Join(t.TempDir(), "keep")
	if err := os.WriteFile(outside, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(engine.options.Root, quarantineRecord+".new")); err != nil {
		t.Fatal(err)
	}
	if err := durableFile(engine.root, quarantineRecord, []byte("committed")); err != nil {
		t.Fatal(err)
	}
	data, err := engine.root.ReadFile(quarantineRecord)
	if err != nil || string(data) != "committed" {
		t.Fatalf("atomic replacement failed: %q %v", data, err)
	}
	data, err = os.ReadFile(outside)
	if err != nil || string(data) != "unchanged" {
		t.Fatalf("stale temp followed external link: %q %v", data, err)
	}
}

func TestResetInterruptedCreationPreservesBaselineDevices(t *testing.T) {
	const baseline = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
	added := true
	runner := &fakeRunner{}
	runner.hook = func(_ context.Context, command Command, out, _ io.Writer) (bool, ProcessResult, error) {
		args := strings.Join(command.Args, " ")
		switch {
		case args == "simctl list devices --json":
			devices := []map[string]string{{"udid": baseline}}
			if added {
				devices = append(devices, map[string]string{"udid": ownedUDID})
			}
			data, err := json.Marshal(map[string]any{"devices": map[string]any{"runtime": devices}})
			if err != nil {
				t.Fatal(err)
			}
			_, err = out.Write(data)
			return true, ProcessResult{CleanupOK: true}, err
		case args == "simctl delete "+ownedUDID:
			added = false
			return true, ProcessResult{CleanupOK: true}, nil
		case strings.Contains(args, baseline):
			t.Fatalf("reset touched baseline device: %s", args)
		}
		return false, ProcessResult{}, nil
	}
	engine := engineFixture(t, runner)
	m := manifest{JobID: "interrupted", DeveloperDir: "/Applications/Xcode.app/Contents/Developer", DeviceCreatePending: true, DevicesBefore: []string{baseline}}
	if err := engine.saveManifest(m); err != nil {
		t.Fatal(err)
	}
	if err := engine.Recover(context.Background()); !errors.Is(err, ErrContamination) {
		t.Fatalf("ordinary recovery adopted extra device: %v", err)
	}
	if !added {
		t.Fatal("ordinary recovery deleted unrecorded device")
	}
	if err := engine.recoverOwned(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if added {
		t.Fatal("administrator reset left exact added device")
	}
	if _, err := engine.root.Stat(quarantineRecord); err != nil {
		t.Fatalf("resource cleanup cleared marker without full reset recheck: %v", err)
	}
}

func TestLegacyUnknownInventoryIsTransientAndNeverDeleted(t *testing.T) {
	runner := &fakeRunner{deviceExists: true}
	engine := engineFixture(t, runner)
	if err := durableFile(engine.root, "manifests/legacy.json", []byte(`{"job_id":"legacy","developer_dir":"/Applications/Xcode.app/Contents/Developer","active":true,"process_uncertain":true}`)); err != nil {
		t.Fatal(err)
	}
	for _, reset := range []bool{false, true} {
		if err := engine.recoverOwned(context.Background(), reset); err == nil || errors.Is(err, ErrContamination) {
			t.Fatalf("unknown legacy ownership treated as confirmed: %v", err)
		}
	}
	assertExactCleanup(t, runner, false)
	if _, err := engine.root.Stat(quarantineRecord); !os.IsNotExist(err) {
		t.Fatalf("legacy inspection uncertainty persisted quarantine: %v", err)
	}
	runner.deviceExists = false
	if err := engine.recoverOwned(context.Background(), true); err != nil {
		t.Fatalf("empty legacy inventory failed clean reset: %v", err)
	}
}
