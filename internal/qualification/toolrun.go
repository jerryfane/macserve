package qualification

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/hostguard"
	"github.com/jerryfane/macserve/internal/maintenance"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/worker"
	"github.com/jerryfane/macserve/internal/workerclient"
)

// Tool evidence (v0.1.13) replaces the owner-attested tool_profiles artifact.
// Root runs every enabled profile's real recipe through the production worker
// engine (admission, workspace, launchctl asuser + _job-exec, taskpolicy,
// cleanup, quarantine) on root-protected source archives pinned by hash. The
// only input is the session ID; the binary, recipes, sources and credential
// are all root-protected and bound to the challenge.

const (
	sourcesPinsPath  = "/Library/macserve/config/qualification-sources.json"
	sourcesDir       = "/Library/macserve/qualification-sources"
	toolEvidenceFile = "tool-evidence.json"
	toolReserve      = 15 * time.Minute
)

var (
	sha40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type SourcePins struct {
	Schema  int         `json:"schema"`
	Sources []SourcePin `json:"sources"`
}

// SourcePin pins one profile's or template's source: a git archive stored
// root-owned at sourcesDir/<sha256>.tar. A template pin also names the
// repository the archive came from (its owner must be a template owner); the
// archive must contain a valid .macserve.json. A test or script template pin
// (mac_app included) also names the .macserve.json shard the run executes;
// other pins must not. A release template pin names the release the app is
// built at; other pins must not.
type SourcePin struct {
	Profile   string `json:"profile"`
	Repo      string `json:"repo,omitempty"`
	Shard     string `json:"shard,omitempty"`
	Commit    string `json:"commit"`
	Tree      string `json:"tree"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
	// Release is a release template pin's build name, build number and,
	// for a Flutter template, Dart defines.
	Release *model.ReleaseRequest `json:"release,omitempty"`
}

type ToolRun struct {
	Profile       string         `json:"profile"`
	ProfileDigest string         `json:"profile_digest"`
	Result        worker.Result  `json:"result"`
	Failure       *RecipeFailure `json:"failure,omitempty"`
	Error         string         `json:"error,omitempty"`
}

// stderrTailBytes bounds RecipeFailure.StderrTail.
const stderrTailBytes = 4096

// RecipeFailure names the command that failed a recipe run: its index in
// Result.Commands (observe, simulator and recipe commands in run order), its
// argv and status, and the last stderrTailBytes of the run's root-captured
// stderr log (evidence/stderr.log) when the engine exported one. It is what an
// operator needs from tool-evidence.json without the export, which the run
// removes.
type RecipeFailure struct {
	CommandIndex int      `json:"command_index"`
	Executable   string   `json:"executable"`
	Args         []string `json:"args"`
	ExitCode     int      `json:"exit_code"`
	Signal       string   `json:"signal,omitempty"`
	StderrTail   string   `json:"stderr_tail,omitempty"`
}

func (f *RecipeFailure) String() string {
	if f == nil {
		return ""
	}
	return fmt.Sprintf("failed command %d: %s %q exit %d %s; stderr tail: %q", f.CommandIndex, f.Executable, f.Args, f.ExitCode, f.Signal, f.StderrTail)
}

// recipeFailure returns the last command of result that exited non-zero or by
// signal, with the stderr tail read through stderr (nil when not exported).
func recipeFailure(result worker.Result, stderr func(artifactID string) (string, error)) *RecipeFailure {
	for i := len(result.Commands) - 1; i >= 0; i-- {
		c := result.Commands[i]
		if c.ExitCode == 0 && c.Signal == "" {
			continue
		}
		f := &RecipeFailure{CommandIndex: i, Executable: c.Executable, Args: c.Args, ExitCode: c.ExitCode, Signal: c.Signal}
		for _, a := range result.Artifacts {
			if a.Name == "evidence/stderr.log" {
				if tail, err := stderr(a.ID); err == nil {
					f.StderrTail = tail
				} else {
					f.StderrTail = "(stderr unavailable: " + err.Error() + ")"
				}
			}
		}
		return f
	}
	return nil
}

// fileTail reads at most n final bytes of path as valid UTF-8.
func fileTail(path string, n int64) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("stderr log is not a regular file")
	}
	offset := max(info.Size()-n, 0)
	b, err := io.ReadAll(io.NewSectionReader(f, offset, info.Size()-offset))
	if err != nil {
		return "", err
	}
	return strings.ToValidUTF8(string(b), "\uFFFD"), nil
}

type ToolEvidence struct {
	Schema          int       `json:"schema"`
	Session         string    `json:"session"`
	ChallengeSHA256 string    `json:"challenge_sha256"`
	SourcesSHA256   string    `json:"sources_sha256"`
	Started         time.Time `json:"started"`
	Finished        time.Time `json:"finished"`
	Runs            []ToolRun `json:"runs"`
	// ExecutableSHA256 is the running bin/macserve, recorded for carry
	// sittings only (see Challenge.CarryBinarySHA256).
	ExecutableSHA256 string `json:"executable_sha256,omitempty"`
}

// loadSourcePins reads the protected pins and checks them (checkSourcePins).
func loadSourcePins(list []model.Profile) (SourcePins, string, error) {
	var pins SourcePins
	b, err := protectedRead(sourcesPinsPath)
	if err != nil {
		return pins, "", err
	}
	if err = decode(b, &pins); err != nil {
		return pins, "", err
	}
	if err = checkSourcePins(pins, list); err != nil {
		return pins, "", err
	}
	return pins, digest(b), nil
}

// checkSourcePins requires one pin per profile or template; a template pin
// must admit (a repository of one of its owners, a shard exactly for a test
// or script template and a release exactly for a release template), and
// a profile pin names neither shard nor release.
func checkSourcePins(pins SourcePins, list []model.Profile) error {
	if pins.Schema != 1 {
		return errors.New("unsupported qualification source pins")
	}
	for _, p := range list {
		pin, ok := sourcePin(pins, p.ID)
		if !ok || !sha40.MatchString(pin.Commit) || !sha40.MatchString(pin.Tree) || !sha64.MatchString(pin.SHA256) || pin.SizeBytes <= 0 {
			return fmt.Errorf("qualification source pin missing or invalid for profile %s", p.ID)
		}
		if p.Template != nil {
			if _, err := pinRequest(p, pin, 0); err != nil {
				return fmt.Errorf("qualification source pin for template %s must name a repository of a template owner, a shard exactly when it is a test or script template and a release exactly when it is an ios_archive or mac_app template: %w", p.ID, err)
			}
		} else if pin.Shard != "" || pin.Release != nil {
			return fmt.Errorf("qualification source pin for profile %s must not name a shard or release", p.ID)
		}
	}
	return nil
}

// pinRequest is the admission request that runs a recipe on its pinned source.
// A test or script template runs the pin's shard on the template's first
// simulator.
func pinRequest(p model.Profile, pin SourcePin, timeoutSeconds int) (model.Admission, error) {
	registry, err := profiles.ForSnapshot(p)
	if err != nil {
		return model.Admission{}, err
	}
	repo := p.Repo
	if p.Template != nil {
		repo = pin.Repo
	}
	return registry.Resolve(model.Request{Repo: repo, SHA: pin.Commit, Kind: p.Kind, Profile: p.ID, Xcode: p.Xcode, Simulator: p.Simulator, Shard: pin.Shard, Flutter: profiles.RequestFlutter(p), Release: pin.Release, TimeoutSeconds: timeoutSeconds})
}

func sourcePin(pins SourcePins, profile string) (SourcePin, bool) {
	for _, pin := range pins.Sources {
		if pin.Profile == profile {
			return pin, true
		}
	}
	return SourcePin{}, false
}

type discardSink struct{}

func (discardSink) Log(string, string) error { return nil }
func (discardSink) Stage(model.State) error  { return nil }

// RunToolEvidence is root-only; its only input is the session ID. The broker
// must be stopped (exclusive worker lock). One run per session.
func RunToolEvidence(ctx context.Context, id string) error {
	if err := rootOnly(); err != nil {
		return err
	}
	dir, err := SessionDirectory(id)
	if err != nil {
		return err
	}
	_, envRaw, err := installedDeployment()
	if err != nil {
		return err
	}
	unlock, err := sessionLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	c, raw, err := loadChallenge(dir)
	if err != nil {
		return err
	}
	if err = fresh(c, time.Now().UTC()); err != nil {
		return err
	}
	if c.EnvironmentSHA256 != digest(envRaw) {
		return errors.New("installed deployment environment differs from the session challenge")
	}
	if _, err := os.Lstat(filepath.Join(dir, "candidate.json")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("session already collected; begin a new session")
	}
	if len(c.recipes()) == 0 {
		return errors.New("no enabled profiles: tool evidence is not applicable")
	}
	pins, pinsDigest, err := loadSourcePins(c.recipes())
	if err != nil {
		return err
	}
	if c.SourcesSHA256 == "" || pinsDigest != c.SourcesSHA256 {
		return errors.New("qualification source pins differ from the session challenge")
	}
	mc, err := maintenance.LoadConfig(maintenancePath)
	if err != nil {
		return err
	}
	if err = hostguard.Worker(mc.WorkerConfig); err != nil {
		return err
	}
	wc, err := workerclient.LoadConfig(mc.WorkerConfig)
	if err != nil {
		return err
	}
	engine, err := worker.New(wc.EngineOptions())
	if err != nil {
		return fmt.Errorf("stop the broker before tool evidence: %w", err)
	}
	defer engine.Close()
	if err = engine.Recover(ctx); err != nil {
		return err
	}
	evidence := ToolEvidence{Schema: schema, Session: id, ChallengeSHA256: digest(raw), SourcesSHA256: pinsDigest, Started: time.Now().UTC()}
	if c.Carry {
		// A carry re-measures recipes with the carried binary only.
		if evidence.ExecutableSHA256, err = carryBinary(c); err != nil {
			return err
		}
	}
	if err = saveJSON(filepath.Join(dir, "tool-evidence-attempt.json"), evidence, 0600); err != nil {
		return fmt.Errorf("one tool evidence run per session; begin a new session: %w", err)
	}
	list := c.recipes()
	slices.SortFunc(list, func(a, b model.Profile) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	var failures []error
	for i, p := range list {
		pin, _ := sourcePin(pins, p.ID)
		run, err := runProfile(ctx, engine, c, p, pin, i)
		if err != nil {
			run.Error = err.Error()
			failures = append(failures, fmt.Errorf("%s: %w %s", p.ID, err, run.Failure))
		} else if run.Result.State != model.Succeeded {
			failures = append(failures, fmt.Errorf("%s: %s %s %s", p.ID, run.Result.State, run.Result.Reason, run.Failure))
		}
		evidence.Runs = append(evidence.Runs, run)
	}
	evidence.Finished = time.Now().UTC()
	return errors.Join(append(failures, saveJSON(filepath.Join(dir, toolEvidenceFile), evidence, 0600))...)
}

func runProfile(ctx context.Context, engine *worker.Engine, c Challenge, p model.Profile, pin SourcePin, index int) (ToolRun, error) {
	run := ToolRun{Profile: p.ID}
	deadline := c.Expires.Add(-toolReserve)
	remaining := time.Until(deadline)
	if remaining < 5*time.Minute {
		return run, errors.New("not enough challenge lifetime left for a recipe run; begin a new session")
	}
	timeout := min(time.Duration(p.DefaultTimeoutSeconds)*time.Second, remaining)
	admission, err := pinRequest(p, pin, int(timeout/time.Second))
	if err != nil {
		return run, err
	}
	run.ProfileDigest = admission.ProfileDigest
	if admission.ProfileDigest != c.Observation.Profiles[p.ID] {
		return run, errors.New("profile digest differs from the session observation")
	}
	request, err := json.Marshal(admission.Request)
	if err != nil {
		return run, err
	}
	requestDigest := sha256.Sum256(request)
	token := make([]byte, 16)
	if _, err = rand.Read(token); err != nil {
		return run, err
	}
	now := time.Now().UTC()
	job := model.Job{ID: fmt.Sprintf("qualify-%s-%d", c.ID[:16], index), Principal: "qualification", Request: admission.Request, Profile: admission.Profile, ProfileDigest: admission.ProfileDigest, RequestDigest: hex.EncodeToString(requestDigest[:]), State: model.Preparing, CreatedAt: now, UpdatedAt: now, Deadline: &deadline, WorkerEpoch: "qualify-" + c.ID[:16], LeaseToken: hex.EncodeToString(token)}
	if p.Kind.Releases() {
		// The pinned source stands in for the default-branch head the GitHub
		// App resolves at admission; a qualification run seals no receipt.
		job.ReleaseProvenance = &model.ReleaseProvenance{HeadSHA: pin.Commit, ResolvedAt: now, Source: model.ProvenanceQualification}
	}
	archive := filepath.Join(sourcesDir, pin.SHA256+".tar")
	if err = hostguard.RootConfig(archive); err != nil {
		return run, err
	}
	f, err := os.Open(archive)
	if err != nil {
		return run, err
	}
	defer f.Close()
	result, err := engine.Execute(ctx, job, worker.Source{Commit: pin.Commit, Tree: pin.Tree, SHA256: pin.SHA256, SizeBytes: pin.SizeBytes}, f, nil, discardSink{})
	run.Result = result
	if result.State != model.Succeeded {
		run.Failure = recipeFailure(result, func(id string) (string, error) {
			path, err := engine.ArtifactPath(job.ID, id)
			if err != nil {
				return "", err
			}
			return fileTail(path, stderrTailBytes)
		})
	}
	if err == nil && result.State == model.Succeeded && p.Kind == model.SimulatorScript {
		err = scriptOutput(result, func(id string) (string, error) { return engine.ArtifactPath(job.ID, id) })
	}
	if err == nil && result.State == model.Succeeded && p.Kind == model.IOSArchive {
		err = archiveOutput(result, *admission.Request.Release, func(id string) (string, error) { return engine.ArtifactPath(job.ID, id) })
	}
	return run, errors.Join(err, engine.RemoveExport(job.ID))
}

// scriptOutputArchive is the export of a script job's output directory.
const scriptOutputArchive = "output.tar.gz"

// scriptOutput requires a script run's output archive to contain at least
// one regular file; artifactPath locates an exported artifact by ID.
func scriptOutput(result worker.Result, artifactPath func(string) (string, error)) error {
	for _, artifact := range result.Artifacts {
		if artifact.Name != scriptOutputArchive {
			continue
		}
		name, err := artifactPath(artifact.ID)
		if err != nil {
			return err
		}
		f, err := os.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		archive := tar.NewReader(gz)
		for {
			header, err := archive.Next()
			if err == io.EOF {
				return errors.New("script run wrote no output files")
			}
			if err != nil {
				return err
			}
			if header.Typeflag == tar.TypeReg {
				return nil
			}
		}
	}
	return errors.New("script run exported no output archive")
}

// scriptRunPasses is the script-template part of a run's tool evidence: the
// script exited 0 and exported a non-empty output archive; no xcresult is
// required. Other recipes pass trivially.
func scriptRunPasses(p model.Profile, r worker.Result) bool {
	if p.Kind != model.SimulatorScript {
		return true
	}
	return r.ExitCode != nil && *r.ExitCode == 0 && r.Signal == "" && slices.ContainsFunc(r.Artifacts, func(a evidence.Artifact) bool { return a.Name == scriptOutputArchive && a.SizeBytes > 0 })
}

// maxSigningManifestRead bounds the signing manifest bytes a run reads; the
// manifest parser refuses anything larger.
const maxSigningManifestRead = 4 << 20

// archiveOutput requires a succeeded archive run to export exactly one
// sealed archive tar and one signing manifest whose bytes are the artifact's
// (SHA-256 and size), parse as a canonical manifest of the pinned release,
// and name exactly the exported tar's SHA-256 and size; artifactPath locates
// an exported artifact by ID.
func archiveOutput(result worker.Result, release model.ReleaseRequest, artifactPath func(string) (string, error)) error {
	archive, manifest, ok := archiveArtifacts(result)
	if !ok {
		return fmt.Errorf("archive run must export exactly one %s and one %s", profiles.ArchiveArtifact, profiles.SigningManifestArtifact)
	}
	name, err := artifactPath(manifest.ID)
	if err != nil {
		return err
	}
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxSigningManifestRead+1))
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if int64(len(raw)) != manifest.SizeBytes || hex.EncodeToString(sum[:]) != manifest.SHA256 {
		return errors.New("exported signing manifest bytes differ from its artifact record")
	}
	m, err := worker.ParseSigningManifest(raw, release)
	if err != nil {
		return err
	}
	if m.Archive.SHA256 != archive.SHA256 || m.Archive.SizeBytes != archive.SizeBytes {
		return errors.New("signing manifest does not name the exported archive")
	}
	return nil
}

// archiveArtifacts returns a result's single sealed archive tar and single
// signing manifest artifacts, both non-empty.
func archiveArtifacts(r worker.Result) (archive, manifest evidence.Artifact, ok bool) {
	archives, manifests := 0, 0
	for _, a := range r.Artifacts {
		switch a.Name {
		case profiles.ArchiveArtifact:
			archive = a
			archives++
		case profiles.SigningManifestArtifact:
			manifest = a
			manifests++
		}
	}
	return archive, manifest, archives == 1 && manifests == 1 && archive.SizeBytes > 0 && manifest.SizeBytes > 0
}

// archiveRunPasses is the ios_archive part of a run's tool evidence: the
// archive exited 0 and exported exactly one sealed archive tar and one
// signing manifest (whose content archiveOutput checked during the run).
// Other recipes pass trivially.
func archiveRunPasses(p model.Profile, r worker.Result) bool {
	if p.Kind != model.IOSArchive {
		return true
	}
	_, _, ok := archiveArtifacts(r)
	return ok && r.ExitCode != nil && *r.ExitCode == 0 && r.Signal == ""
}

// macAppRunPasses is the mac_app part of a run's tool evidence: the script
// exited 0 and exported exactly one app ZIP, not empty. Other recipes pass
// trivially.
func macAppRunPasses(p model.Profile, r worker.Result) bool {
	if p.Kind != model.MacApp {
		return true
	}
	apps := 0
	for _, a := range r.Artifacts {
		if a.Name == profiles.MacAppArtifact && a.SizeBytes > 0 {
			apps++
		}
	}
	return apps == 1 && r.ExitCode != nil && *r.ExitCode == 0 && r.Signal == ""
}

// toolEvidencePasses checks the root-written evidence for every profile.
func toolEvidencePasses(dir string, c Challenge, raw []byte) ([]byte, bool, string) {
	b, err := protectedRead(filepath.Join(dir, toolEvidenceFile))
	if err != nil {
		return nil, false, "root tool evidence missing: run the tool evidence verb before collect"
	}
	var t ToolEvidence
	if err = decode(b, &t); err != nil {
		return b, false, "tool evidence is not a valid document"
	}
	recipes := c.recipes()
	if t.Schema != schema || t.Session != filepath.Base(dir) || t.ChallengeSHA256 != digest(raw) || t.SourcesSHA256 != c.SourcesSHA256 || t.Started.Before(c.Created) || t.Finished.Before(t.Started) || t.Finished.After(c.Expires) || len(t.Runs) != len(recipes) {
		return b, false, "tool evidence does not bind this session"
	}
	for _, p := range recipes {
		ok := false
		for _, run := range t.Runs {
			// A template run must also report the recipe it derived from the
			// pinned source's .macserve.json, and a Flutter template run the
			// pinned Flutter and CocoaPods it observed.
			if run.Profile == p.ID && run.Error == "" && run.ProfileDigest == c.Observation.Profiles[p.ID] && run.Result.State == model.Succeeded && run.Result.CleanupOK && run.Result.Observation.Xcode == p.Xcode && (p.Template == nil) == (run.Result.Observation.Recipe == nil) && scriptRunPasses(p, run.Result) && macAppRunPasses(p, run.Result) && flutterRunPasses(p, run.Result) && archiveRunPasses(p, run.Result) {
				ok = true
			}
		}
		if !ok {
			return b, false, "recipe run failed or missing for profile " + p.ID
		}
	}
	return b, true, "root-run production recipes succeeded for every enabled profile on pinned sources"
}
