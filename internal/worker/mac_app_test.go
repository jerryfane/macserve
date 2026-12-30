package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

const macAppConfig = `{"version":1,"work_dir":".","script":{"shards":{"mac-build":{"run":"scripts/mac-build.sh","prebuild":false}}}}`

func macAppJob(t *testing.T) model.Job {
	t.Helper()
	template := model.Template{ID: "org-mac-app-v1", Version: 1, Kind: model.MacApp, Owners: []string{"example-org"}, Xcode: model.Xcode{Version: "16.0", Build: "16A242d"}, DeveloperDir: "/Applications/Xcode.app/Contents/Developer"}
	registry, err := profiles.New(nil, []model.Template{template})
	if err != nil {
		t.Fatal(err)
	}
	admission, err := registry.Resolve(model.Request{Repo: "example-org/new-app", SHA: strings.Repeat("a", 40), Kind: template.Kind, Profile: template.ID, Xcode: template.Xcode, Shard: "mac-build", Release: &model.ReleaseRequest{BuildName: "1.4.0", BuildNumber: "42"}})
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(admission.Request)
	digest := sha256.Sum256(data)
	return model.Job{ID: "job-1", LeaseToken: "lease-1", WorkerEpoch: "epoch-1", State: model.Preparing, Request: admission.Request, Profile: admission.Profile, ProfileDigest: admission.ProfileDigest, RequestDigest: hex.EncodeToString(digest[:])}
}

func runMacAppJob(t *testing.T, runner *fakeRunner) (*Engine, model.Job, Result, error) {
	t.Helper()
	engine := engineFixture(t, runner)
	source, data := checkoutFixture(t, map[string]string{".macserve.json": macAppConfig, "scripts/mac-build.sh": "#!/bin/bash\n"})
	job := macAppJob(t)
	result, err := engine.Execute(context.Background(), job, source, bytes.NewReader(data), nil, nil)
	return engine, job, result, err
}

// A sealed file that was not written completely is removed and never
// becomes the job's artifact.
func TestSealEvidenceRemovesAPartialFile(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	x := &execution{evidenceRoot: root}
	broken := errors.New("write failed")
	err = x.sealEvidence(profiles.MacAppArtifact, func(out io.Writer) error {
		if _, err := out.Write([]byte("PK part")); err != nil {
			t.Fatal(err)
		}
		return broken
	})
	if !errors.Is(err, broken) || x.sealed != "" {
		t.Fatalf("partial file: %v, sealed %q", err, x.sealed)
	}
	if _, err := root.Lstat(profiles.MacAppArtifact); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial file kept: %v", err)
	}
}

// A mac_app job runs only its script, without a simulator and with the
// release version, and exports exactly the one ZIP the script left, under a
// fixed name.
func TestMacAppJobExportsOnlyTheZip(t *testing.T) {
	const app = "PK app bytes"
	var script Command
	runner := &fakeRunner{}
	runner.hook = scriptHook(t, map[string]string{"universal/App-darwin-universal.zip": app, "universal/App-darwin-universal.dmg": "dmg"}, &script)
	engine, job, result, err := runMacAppJob(t, runner)
	if err != nil || result.State != model.Succeeded || !result.CleanupOK {
		t.Fatalf("mac app job failed: %+v %v", result, err)
	}
	if commands := checkoutCommands(runner); len(commands) != 1 || commands[0].Executable != "/bin/bash" {
		t.Fatalf("recipe commands: %+v", commands)
	}
	for _, verb := range []string{"create", "boot"} {
		if got := simctl(runner, verb); len(got) != 0 {
			t.Fatalf("simulator used: %+v", got)
		}
	}
	added := slices.DeleteFunc(slices.Clone(script.Env), func(entry string) bool { return !strings.HasPrefix(entry, "MACSERVE_") })
	want := []string{"MACSERVE_OUTPUT=" + filepath.Join(filepath.Dir(script.Dir), "output"), "MACSERVE_JOB_ID=" + job.ID, "MACSERVE_BUILD_NAME=1.4.0", "MACSERVE_BUILD_NUMBER=42"}
	if !slices.Equal(added, want) {
		t.Fatalf("script variables %q, want %q", added, want)
	}
	found := 0
	for _, artifact := range result.Artifacts {
		if strings.HasSuffix(artifact.Name, ".log") {
			continue
		}
		found++
		name, err := engine.ArtifactPath(job.ID, artifact.ID)
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(name)
		sum := sha256.Sum256([]byte(app))
		if err != nil || artifact.Name != profiles.MacAppArtifact || string(data) != app || artifact.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("artifact %+v holds %q, %v", artifact, data, err)
		}
	}
	if found != 1 {
		t.Fatalf("%d artifacts besides the logs: %+v", found, result.Artifacts)
	}
}

// Without exactly one real, non-empty ZIP the job fails and exports nothing
// the script left.
func TestMacAppJobRefusesAmbiguousOutput(t *testing.T) {
	for name, tc := range map[string]struct {
		files map[string]string
		link  bool
	}{
		"no zip":         {files: map[string]string{"App.dmg": "dmg"}},
		"two zips":       {files: map[string]string{"a/App.zip": "one", "b/App.ZIP": "two"}},
		"empty zip":      {files: map[string]string{"App.zip": ""}},
		"symlinked zip":  {files: map[string]string{"App.dmg": "dmg"}, link: true},
		"zip and a link": {files: map[string]string{"real.zip": "app"}, link: true},
	} {
		t.Run(name, func(t *testing.T) {
			var script Command
			runner := &fakeRunner{}
			write := scriptHook(t, tc.files, &script)
			runner.hook = func(ctx context.Context, c Command, stdout, stderr io.Writer) (bool, ProcessResult, error) {
				handled, result, err := write(ctx, c, stdout, stderr)
				if handled && tc.link {
					if linkErr := os.Symlink("/etc/hosts", filepath.Join(filepath.Dir(c.Dir), "output", "link.zip")); linkErr != nil {
						t.Error(linkErr)
					}
				}
				return handled, result, err
			}
			_, _, result, err := runMacAppJob(t, runner)
			if script.Executable == "" {
				t.Fatalf("the script never ran: %+v %v", result, err)
			}
			if err == nil || result.State == model.Succeeded || !strings.Contains(err.Error(), "mac app: ") {
				t.Fatalf("accepted: %+v %v", result, err)
			}
			for _, artifact := range result.Artifacts {
				if !strings.HasSuffix(artifact.Name, ".log") {
					t.Fatalf("exported %+v", artifact)
				}
			}
		})
	}
}
