package receipt

import (
	"encoding/json"
	"fmt"
	"math"
	"path"
	"reflect"
	"slices"
	"strings"

	"github.com/jerryfane/macserve/internal/evidence"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/worker"
)

func sameSimulator(a, b *model.Simulator) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}
func sameStrings(a, b []string) bool { return slices.Equal(a, b) }
func expectedFor(p Payload) Expected {
	return Expected{RepositoryID: p.Repository.ID, Repo: p.Request.Repo, SHA: p.Request.SHA, Profile: p.Request.Profile, ProfileDigest: p.ProfileDigest, Kind: p.Request.Kind, Xcode: p.Request.Xcode, Simulator: p.Request.Simulator, RequiredTests: p.Tests.Required, Release: p.Request.Release, BuildForTesting: p.Request.BuildForTesting, Products: p.Request.Products, Only: p.Request.Only, RetryIterations: p.Tests.RetryIterations}
}

func sameProductsRef(a, b *model.ProductsRef) bool {
	return a == nil && b == nil || a != nil && b != nil && *a == *b
}

// ValidateSuccess must only be called on the Payload returned by Verify. A
// signature authenticates evidence; it does not by itself establish success.
func ValidateSuccess(p Payload, e Expected) error {
	if e.RepositoryID <= 0 || e.Repo == "" || !validSHA(e.SHA) || e.Profile == "" || !validDigest(e.ProfileDigest) || e.Xcode.Version == "" || e.Xcode.Build == "" {
		return fmt.Errorf("%w: incomplete expected policy", ErrInvalid)
	}
	if p.Repository.ID != e.RepositoryID || p.Repository.Name != e.Repo || p.Request.Repo != e.Repo || p.Request.SHA != e.SHA || p.Source.Commit != e.SHA || p.Request.Profile != e.Profile || p.ProfileDigest != e.ProfileDigest || p.Request.Kind != e.Kind || p.Request.Xcode != e.Xcode || !sameSimulator(p.Request.Simulator, e.Simulator) || !sameStrings(p.Tests.Required, e.RequiredTests) || !profiles.SameRelease(p.Request.Release, e.Release) || p.Request.BuildForTesting != e.BuildForTesting || !sameProductsRef(p.Request.Products, e.Products) || !sameStrings(p.Request.Only, e.Only) || p.Tests.RetryIterations != e.RetryIterations {
		return fmt.Errorf("%w: expected policy mismatch", ErrInvalid)
	}
	if p.State != model.Succeeded || !p.Complete || len(p.Missing) != 0 {
		return fmt.Errorf("%w: evidence does not prove success", ErrInvalid)
	}
	if missing := incomplete(p); len(missing) != 0 {
		return fmt.Errorf("%w: %s", ErrInvalid, strings.Join(missing, "; "))
	}
	return nil
}

// ValidateRelease must only be called on the Payload returned by Verify. It
// accepts a receipt only as complete evidence of a succeeded ios_archive job:
// ValidateSuccess against the receipt's own identity (the signer has no
// independent job record), which for this kind requires the admitted
// release, its GitHub App default-branch provenance consistent with the
// repository and commit, and the signing manifest digest.
func ValidateRelease(p Payload) error {
	if p.Request.Kind != model.IOSArchive || p.Release == nil || p.ReleaseProvenance == nil {
		return fmt.Errorf("%w: not an ios_archive release receipt", ErrInvalid)
	}
	return ValidateSuccess(p, expectedFor(p))
}

// ValidateMacRelease is ValidateRelease for a succeeded mac_app job, whose
// receipt names the SHA-256 of the unsigned app ZIP instead of a signing
// manifest.
func ValidateMacRelease(p Payload) error {
	if p.Request.Kind != model.MacApp || p.Release == nil || p.ReleaseProvenance == nil {
		return fmt.Errorf("%w: not a mac_app release receipt", ErrInvalid)
	}
	return ValidateSuccess(p, expectedFor(p))
}

// validSupersession checks a provenance whose commit was replaced as the
// default-branch head before sealing: it names another commit as the new
// head and a time within model.ReleaseHeadGrace before the check. A commit
// that still was the head names neither.
func validSupersession(v model.ReleaseProvenance) bool {
	if v.SupersededBy == "" && v.SupersededAt.IsZero() {
		return true
	}
	return validSHA(v.SupersededBy) && v.SupersededBy != v.HeadSHA && !v.SupersededAt.IsZero() && !v.SupersededAt.After(v.ResolvedAt) && v.ResolvedAt.Sub(v.SupersededAt) <= model.ReleaseHeadGrace
}

func incomplete(p Payload) []string {
	missing := []string{}
	require := func(ok bool, field string) {
		if !ok && !slices.Contains(missing, field) {
			missing = append(missing, field)
		}
	}
	require(schemaShape(p) && validJobID(p.JobID) && p.AttemptID != "" && p.AttemptID == p.Approval.AttemptID && validDigest(p.InputDigest), "receipt identity")
	require(p.Service.ID != "" && p.Service.HostID != "" && p.Service.Version != "" && validDigest(p.Service.BinarySHA256), "service identity")
	require(p.Repository.ID > 0 && p.Repository.Name == p.Request.Repo && p.Request.Repo != "" && p.Approval.Intake != "" && p.Approval.Identity != "", "repository approval")
	request, requestErr := json.Marshal(p.Request)
	require(requestErr == nil && hashBytes(request) == p.RequestDigest, "request digest")
	require(validSHA(p.Request.SHA) && p.Source.Commit == p.Request.SHA && validSHA(p.Source.Tree) && validDigest(p.Source.SHA256) && p.Source.SizeBytes > 0, "source export")
	require(p.Request.Profile != "" && p.ProfileVersion > 0 && validDigest(p.ProfileDigest), "recipe identity")
	require(p.Request.Kind.Known(), "job kind")
	require(p.ExitCode != nil && *p.ExitCode == 0 && p.Signal == "", "successful exit")
	require(!p.CreatedAt.IsZero() && !p.StartedAt.IsZero() && !p.FinishedAt.IsZero() && !p.SealedAt.IsZero() && !p.StartedAt.Before(p.CreatedAt) && !p.FinishedAt.Before(p.StartedAt) && !p.SealedAt.Before(p.FinishedAt) && p.Deadline != nil && !p.Deadline.Before(p.StartedAt) && p.WorkerEpoch != "", "execution timing")
	if len(p.PausedIntervals) > 0 {
		validIntervals := true
		for _, iv := range p.PausedIntervals {
			if iv.PausedAt.IsZero() || iv.ResumedAt.IsZero() || iv.ResumedAt.Before(iv.PausedAt) {
				validIntervals = false
				break
			}
		}
		require(validIntervals, "paused intervals")
	}
	// Final evidence extraction and cleanup may finish after the execution deadline.
	require(p.Resources.TimeoutSeconds > 0 && p.Resources.TimeoutSeconds == p.Request.TimeoutSeconds && p.Resources.MemoryLimitMiB > 0 && p.Resources.PeakMemoryMiB >= 0 && p.Resources.CleanupRequired && p.Resources.CleanupOK, "resource and cleanup policy")
	// Success needs a well-formed lane record whose cleanup reached a verdict:
	// the full idle quiesce (clean) or a lane quiesce that left no
	// unattributed process (not_required), never one deferred to a later idle.
	// Residue observed and removed before that verdict is not a failure.
	if c := p.Concurrency; c != nil {
		require(validLanes(p), "lane record")
		require(c.IdleVerdict == worker.IdleClean || c.IdleVerdict == worker.IdleNotRequired, "idle cleanup verdict")
	}
	o := p.Observation
	require(p.Request.Xcode.Version != "" && p.Request.Xcode.Build != "" && o.Xcode == p.Request.Xcode && o.SDKVersion != "" && o.SDKBuild != "" && o.SwiftVersion != "" && o.OSVersion != "" && o.OSBuild != "" && o.Architecture == "arm64", "toolchain observation")
	if sim := p.Request.Simulator; sim != nil {
		identifier := sim.Runtime[strings.LastIndex(sim.Runtime, ".")+1:]
		_, version, _ := strings.Cut(identifier, "-")
		require(sim.Runtime != "" && sim.RuntimeBuild != "" && sim.DeviceType != "" && o.RuntimeBuild == sim.RuntimeBuild && o.RuntimeVersion == strings.ReplaceAll(version, "-", ".") && o.DeviceUDID != "", "simulator observation")
	} else {
		require(p.Request.Kind != model.SimulatorUITest && p.Request.Kind != model.SimulatorScript, "simulator pin")
	}
	// A release receipt binds its admitted release, the default-branch
	// head its commit equals or recently was (resolved through the GitHub App, never a
	// qualification pin; since the keyholder, by the keyholder's own check
	// before sealing, earlier receipts at admission) and what it built: an
	// archive its signing manifest, a macOS app its ZIP. No other receipt
	// carries any of them.
	if p.Request.Kind.Releases() {
		require(p.Request.Simulator == nil, "simulator pin")
		require(p.Release != nil && profiles.SameRelease(p.Release, p.Request.Release) && profiles.ValidateRelease(*p.Release, p.Request.Flutter != nil) == nil, "release")
		v := p.ReleaseProvenance
		require(v != nil && v.Source == model.ProvenanceGitHubApp && v.RepositoryID > 0 && v.RepositoryID == p.Repository.ID && v.HeadSHA == p.Request.SHA && v.HeadSHA == p.Source.Commit && model.ValidBranch(v.DefaultBranch) && !v.ResolvedAt.IsZero() && !v.ResolvedAt.After(p.SealedAt) && validSupersession(*v), "release provenance")
		if p.Request.Kind == model.IOSArchive {
			require(validDigest(p.SigningManifestSHA256) && p.AppSHA256 == "", "signing manifest digest")
		} else {
			require(validDigest(p.AppSHA256) && p.SigningManifestSHA256 == "", "app digest")
		}
	} else {
		require(p.Request.Release == nil && p.Release == nil && p.ReleaseProvenance == nil && p.SigningManifestSHA256 == "" && p.AppSHA256 == "", "release evidence")
	}
	// Only a build job is a build-for-testing producer.
	require(!p.Request.BuildForTesting || p.Request.Kind == model.Build, "build-for-testing request")
	// A consumer ran a producer's sealed test products: its receipt binds
	// that producer, the source tree both computed and the products it
	// verified, exactly as it requested them; no other receipt binds any.
	if ref := p.Request.Products; ref != nil {
		b := p.Products
		require(p.Request.Kind.Tests() && !p.Request.BuildForTesting && b != nil && b.ProducerJobID == ref.ProducerJobID && b.ProductsSHA256 == ref.SHA256 && b.Xctestrun == ref.Xctestrun && profiles.ValidProductsRef(*ref) && validDigest(b.ProducerSealSHA256) && validDigest(b.ProducerRecipeDigest) && validSHA(b.SourceTree) && b.SourceTree == p.Source.Tree && b.SelectorsSource == SelectorsSource(p.Request), "test products binding")
	} else {
		require(p.Products == nil, "test products binding")
	}
	require(!p.LogsTruncated && validLogs(p.Logs), "raw logs")
	require(p.CommandCount > 0 && p.ArtifactCount >= len(p.Logs) && validDigest(p.Digests.Commands) && validDigest(p.Digests.Artifacts) && validDigest(p.Digests.Generated) && validDigest(p.Digests.Lockfiles) && validDigest(p.Digests.TestCases), "evidence digests")
	t := p.Tests
	if !p.Request.Kind.Tests() {
		scope := "build-only test scope"
		switch p.Request.Kind {
		case model.SimulatorScript:
			scope = "script test scope"
		case model.IOSArchive:
			scope = "archive test scope"
		case model.MacApp:
			scope = "app test scope"
		}
		require(t.Status == "tests_not_run" && t.Tests == 0 && t.Passed == 0 && t.Failed == 0 && t.Skipped == 0 && t.ExpectedFailures == 0 && len(t.Required) == 0 && len(t.ExecutedRequired) == 0 && t.RetryIterations == 0 && t.Retried == 0 && t.Superseded == 0 && len(t.RetriedTests) == 0, scope)
	} else {
		require(t.Status == "parsed" && t.ParserVersion == "xcresult-tests-0.4.0" && t.Tests > 0 && t.Passed >= 0 && t.Failed == 0 && t.Skipped >= 0 && t.ExpectedFailures >= 0 && t.Passed+t.ExpectedFailures > 0 && t.Tests == t.Passed+t.Failed+t.Skipped+t.ExpectedFailures+t.Superseded && validDigest(t.XCResultSHA256) && sameStrings(t.Required, t.ExecutedRequired), "parsed tests and required scope")
		seen := map[string]bool{}
		for _, name := range t.Required {
			require(name != "" && !seen[name], "required test identity")
			seen[name] = true
		}
		require(validRetries(p.Request.Kind, t), "test retries")
	}
	require((p.Details == nil) != (p.Manifest == nil), "full or compact evidence")
	if p.Manifest != nil {
		require(validDigest(p.Manifest.SHA256) && p.Manifest.SizeBytes > 0 && p.Manifest.SizeBytes <= maxManifestBytes && p.Manifest.URL == manifestURL(p.JobID, p.Manifest.SHA256), "full manifest reference")
	}
	if p.Details != nil {
		validateDetails(p, require)
	}
	return missing
}

func validArtifact(a evidence.Artifact) bool {
	return a.ID != "" && a.Name != "" && path.IsAbs(a.Name) == false && path.Clean(a.Name) == a.Name && a.Name != "." && a.Name != ".." && !strings.HasPrefix(a.Name, "../") && a.SizeBytes >= 0 && validDigest(a.SHA256) && a.MediaType != "" && !a.ExpiresAt.IsZero()
}
func validLogs(logs []evidence.Artifact) bool {
	if len(logs) != 2 {
		return false
	}
	found := map[string]bool{}
	for _, a := range logs {
		if !validArtifact(a) || found[a.Name] {
			return false
		}
		found[a.Name] = true
	}
	return found["evidence/stdout.log"] && found["evidence/stderr.log"]
}

// validLanes reports whether p's lane record is well formed: lane 1 to
// max_lanes of at most model.MaxConcurrentJobs; a known attribution, the
// account-wide rule only for a job no other job overlapped; overlapped jobs,
// none on a single-lane worker, with distinct valid IDs other than the
// receipt's own and nonnegative overlap; nonnegative unattributed residue; a
// known idle verdict. The job account's peak footprint, when sampled, is at
// least the job's own charge.
func validLanes(p Payload) bool {
	c, host := p.Concurrency, p.Resources.HostPeakMemoryMiB
	if c == nil || c.Lane < 1 || c.Lane > c.MaxLanes || c.MaxLanes > model.MaxConcurrentJobs || c.UnattributedResidue < 0 {
		return false
	}
	alone := c.OverlapCount == 0
	if c.OverlapCount < 0 || len(c.OverlappedJobs) != min(c.OverlapCount, PublishedOverlaps) || !validDigest(c.OverlapsSHA256) || !validOverlaps(p.JobID, c.OverlappedJobs) {
		return false
	}
	switch {
	case c.Attribution != worker.AttributionLineage && c.Attribution != worker.AttributionAccount,
		c.Attribution == worker.AttributionAccount && !alone,
		c.MaxLanes == 1 && !alone:
		return false
	}
	if c.IdleVerdict != worker.IdleClean && c.IdleVerdict != worker.IdleNotRequired && c.IdleVerdict != worker.IdleDeferred {
		return false
	}
	// A command can end before its first memory sample: an unsampled host
	// peak is 0 with any lane count.
	return host == 0 || host > 0 && host >= p.Resources.PeakMemoryMiB
}

// validOverlaps reports whether overlaps name distinct valid jobs other than
// jobID with nonnegative overlap.
func validOverlaps(jobID string, overlaps []Overlap) bool {
	seen := make(map[string]bool, len(overlaps))
	for _, o := range overlaps {
		if !validJobID(o.JobID) || o.JobID == jobID || seen[o.JobID] || o.Seconds < 0 {
			return false
		}
		seen[o.JobID] = true
	}
	return true
}

// sameLanes compares lane records; an empty overlap list equals a null one.
func sameLanes(a, b *Concurrency) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Lane == b.Lane && a.MaxLanes == b.MaxLanes && a.OverlapCount == b.OverlapCount && slices.Equal(a.OverlappedJobs, b.OverlappedJobs) && a.OverlapsSHA256 == b.OverlapsSHA256 && a.Attribution == b.Attribution && a.UnattributedResidue == b.UnattributedResidue && a.IdleVerdict == b.IdleVerdict
}

// validRetries reports whether t's retry record is well formed: retries
// only on a UI-test job whose template sets retry_failed_tests (its
// iterations, profiles.RetryTestIterations); cases that passed on retry
// among the passed and expected failures, each with from one to
// iterations-1 superseded failed attempts; and up to PublishedRetried
// distinct, bounded names, at least one when any case was retried.
func validRetries(kind model.Kind, t TestEvidence) bool {
	if t.RetryIterations == 0 {
		return t.Retried == 0 && t.Superseded == 0 && len(t.RetriedTests) == 0
	}
	if kind != model.SimulatorUITest || t.RetryIterations != profiles.RetryTestIterations {
		return false
	}
	if t.Retried < 0 || t.Retried > t.Passed+t.ExpectedFailures || t.Superseded < t.Retried || t.Superseded > t.Retried*(t.RetryIterations-1) {
		return false
	}
	if len(t.RetriedTests) > min(t.Retried, PublishedRetried) || t.Retried > 0 && len(t.RetriedTests) == 0 {
		return false
	}
	for i, name := range t.RetriedTests {
		if name == "" || len(name) > MaxRetriedTestName || slices.Contains(t.RetriedTests[:i], name) {
			return false
		}
	}
	return true
}

// requiredExecuted applies the parser's required-test rule (evidence.RequiredMatch,
// including bundle-relative Target/Class[/method] selectors) to a recorded
// case, and also accepts the case name; only passed or expected-failure
// outcomes count.
func requiredExecuted(c evidence.TestCase, name string) bool {
	return !c.Container && (c.Outcome == "passed" || c.Outcome == "expected-failure") && (c.Name == name || evidence.RequiredMatch(c, name))
}

// testEvidence is the payload's test record of a job of kind with required
// tests and retryIterations (model.Profile.RetryIterations) whose parsed
// summary is s.
func testEvidence(kind model.Kind, required []string, retryIterations int, s *evidence.Summary) TestEvidence {
	t := TestEvidence{Status: "missing", Required: append([]string(nil), required...)}
	if !kind.Tests() {
		t.Status = "tests_not_run"
		return t
	}
	t.RetryIterations = retryIterations
	if s == nil {
		return t
	}
	t.Status = s.ParseStatus
	t.ParserVersion = s.ParserVersion
	t.Tests = s.Tests
	t.Passed = s.Passed
	t.Failed = s.Failed
	t.Skipped = s.Skipped
	t.ExpectedFailures = s.ExpectedFailures
	t.XCResultSHA256 = s.XCResultSHA256
	t.Retried = s.Retried
	t.Superseded = s.Superseded
	for _, c := range s.Cases {
		if len(t.RetriedTests) == PublishedRetried {
			break
		}
		name := c.ID
		if len(name) > MaxRetriedTestName {
			name = strings.ToValidUTF8(name[:MaxRetriedTestName], "")
		}
		if c.Retried && !slices.Contains(t.RetriedTests, name) {
			t.RetriedTests = append(t.RetriedTests, name)
		}
	}
	for _, name := range required {
		for _, c := range s.Cases {
			if name != "" && requiredExecuted(c, name) {
				t.ExecutedRequired = append(t.ExecutedRequired, name)
				break
			}
		}
	}
	return t
}
func validateDetails(p Payload, require func(bool, string)) {
	d := p.Details
	r := d.Result
	snapshot := d.Profile
	snapshotDigest, err := snapshot.SnapshotDigest()
	require(err == nil && snapshotDigest == p.ProfileDigest && snapshot.ID == p.Request.Profile && snapshot.Version == p.ProfileVersion && snapshot.Repo == p.Request.Repo && snapshot.Kind == p.Request.Kind && snapshot.Xcode == p.Request.Xcode && sameSimulator(snapshot.Simulator, p.Request.Simulator) && profiles.SameRelease(snapshot.Release, p.Request.Release) && snapshot.BuildForTesting == p.Request.BuildForTesting && sameProductsRef(snapshot.Products, p.Request.Products) && sameStrings(snapshot.Only, p.Request.Only) && snapshot.MemoryLimitMiB == p.Resources.MemoryLimitMiB, "recipe manifest")
	// A template job's snapshot has no recipe; the executed recipe, and a test
	// template's required tests (its shard's selectors; a script template has
	// none), are the derivation from its reported repository configuration.
	// A Flutter template job names its pinned Flutter version and observed
	// exactly the pinned Flutter and CocoaPods; any other job neither.
	if snapshot.Template != nil && snapshot.Template.Flutter != nil {
		pin, o := snapshot.Template.Flutter, p.Observation.Flutter
		require(p.Request.Flutter != nil && p.Request.Flutter.Version == pin.Version && o.FrameworkVersion == pin.Version && o.DartSDKVersion != "" && o.Ruby != "" && o.CocoaPods == pin.CocoaPodsVersion, "flutter observation")
	} else {
		require(p.Request.Flutter == nil && r.Observation.Flutter == nil && p.Observation.Flutter == observed(r.Observation).Flutter, "flutter observation")
	}
	profile, err := profiles.Effective(snapshot, r.Observation.Recipe)
	if err != nil {
		require(false, "template recipe manifest")
		profile = snapshot
	}
	require(sameStrings(profile.RequiredTests, p.Tests.Required), "recipe manifest")
	require(r.State == p.State && r.Source == p.Source && r.StartedAt.Equal(p.StartedAt) && r.FinishedAt.Equal(p.FinishedAt) && r.CleanupOK == p.Resources.CleanupOK && reflect.DeepEqual(r.ExitCode, p.ExitCode) && r.Signal == p.Signal && r.Reason == p.Reason && r.LogsTruncated == p.LogsTruncated && r.PeakMemoryMiB == p.Resources.PeakMemoryMiB && observed(r.Observation) == p.Observation, "execution manifest")
	// A schema-1 manifest's result predates lanes; a schema-2 receipt's lane
	// record and host peak are exactly those of its manifest's result.
	if p.Schema == legacyPayloadSchema {
		require(r.Concurrency == nil && r.HostPeakMemoryMiB == 0, "execution manifest")
	} else {
		require(sameLanes(lanes(r), p.Concurrency) && r.HostPeakMemoryMiB == p.Resources.HostPeakMemoryMiB, "execution manifest")
		// The complete list, of which the payload publishes a bounded part.
		require(r.Concurrency == nil || validOverlaps(p.JobID, fullOverlaps(r.Concurrency)), "lane record")
	}
	require(len(r.Commands) == p.CommandCount && len(r.Artifacts) == p.ArtifactCount, "manifest counts")
	for _, item := range []struct {
		value  any
		digest string
	}{{r.Commands, p.Digests.Commands}, {r.Artifacts, p.Digests.Artifacts}, {manifestMap(r.Observation.GeneratedDigests), p.Digests.Generated}, {manifestMap(r.Observation.LockfileDigests), p.Digests.Lockfiles}, {cases(r.Summary), p.Digests.TestCases}} {
		digest, err := valueDigest(item.value)
		require(err == nil && digest == item.digest, "manifest digest")
	}
	ran := false
	for _, c := range r.Commands {
		require(c.Executable != "" && !c.StartedAt.IsZero() && !c.FinishedAt.Before(c.StartedAt) && !c.StartedAt.Before(p.StartedAt) && !c.FinishedAt.After(p.FinishedAt), "command record")
		if c.Executable == profile.Run.Executable && c.ExitCode == 0 && c.Signal == "" {
			ran = true
		}
	}
	require(ran, "executed recipe")
	names := map[string]evidence.Artifact{}
	ids := map[string]bool{}
	for _, a := range r.Artifacts {
		_, exists := names[a.Name]
		require(validArtifact(a) && !exists && !ids[a.ID], "artifact manifest")
		names[a.Name] = a
		ids[a.ID] = true
	}
	for _, log := range p.Logs {
		require(names[log.Name] == log, "log manifest")
	}
	for _, rule := range profile.Artifacts {
		if !rule.Required {
			continue
		}
		found := false
		for name := range names {
			match, _ := path.Match(rule.Path, name)
			directory, _ := path.Match(rule.Path, strings.TrimSuffix(name, ".tar.gz"))
			found = found || match || directory
		}
		require(found, "required artifact")
	}
	// An archive's evidence is its sealed tar and the signing manifest whose
	// SHA-256 the receipt names, both by their exact artifact names.
	if p.Request.Kind == model.IOSArchive {
		archive, archiveFound := names[profiles.ArchiveArtifact]
		manifest, manifestFound := names[profiles.SigningManifestArtifact]
		require(archiveFound && manifestFound && archive.SizeBytes > 0 && manifest.SizeBytes > 0 && manifest.SHA256 == p.SigningManifestSHA256, "archive artifacts")
	}
	if p.Request.Kind == model.MacApp {
		app, found := names[profiles.MacAppArtifact]
		require(found && app.SizeBytes > 0 && app.SHA256 == p.AppSHA256, "app artifact")
	}
	require(len(r.Observation.GeneratedDigests) == len(profile.GeneratedFiles), "generated file count")
	for _, f := range profile.GeneratedFiles {
		require(r.Observation.GeneratedDigests[f.Path] == hashBytes([]byte(f.Content)), "generated file digest")
	}
	for name, digest := range r.Observation.LockfileDigests {
		require(name != "" && validDigest(digest), "lockfile digest")
	}
	require(reflect.DeepEqual(testEvidence(p.Request.Kind, profile.RequiredTests, snapshot.RetryIterations(), r.Summary), p.Tests), "test predicate")
	if !p.Request.Kind.Tests() {
		ran := "build tests not run"
		switch p.Request.Kind {
		case model.SimulatorScript:
			ran = "script tests not run"
		case model.IOSArchive:
			ran = "archive tests not run"
		case model.MacApp:
			ran = "app tests not run"
		}
		require(r.Summary == nil, ran)
		return
	}
	s := r.Summary
	if s == nil {
		require(false, "test summary")
		return
	}
	archive, found := names["results.xcresult.tar.gz"]
	_, testsFound := names["evidence/tests.json"]
	require(found && testsFound && archive.SHA256 == s.XCResultSHA256, "test artifacts")
	require(s.SchemaVersion == 1 && sameStrings(s.RequiredTests, profile.RequiredTests) && len(s.Cases) == s.Tests, "test schema")
	passed, failed, skipped, expected, retried, superseded := 0, 0, 0, 0, 0, 0
	duration := 0.0
	attempts := map[string]int{}
	for _, c := range s.Cases {
		require(c.ID != "" && c.Name != "" && c.Attempt > 0 && c.DurationSeconds >= 0 && !math.IsNaN(c.DurationSeconds) && !math.IsInf(c.DurationSeconds, 0), "test case")
		require(!c.Container, "aggregate test diagnostic")
		attempts[c.ID]++
		require(c.Attempt == attempts[c.ID], "test attempt")
		duration += c.DurationSeconds
		if c.Retried {
			retried++
		}
		switch {
		case c.Superseded:
			superseded++
		case c.Outcome == "passed":
			passed++
		case c.Outcome == "failed":
			failed++
		case c.Outcome == "skipped":
			skipped++
		case c.Outcome == "expected-failure":
			expected++
		}
		switch c.Outcome {
		case "passed":
			require(len(c.Failures) == 0, "passing test failures")
		case "failed", "skipped", "expected-failure":
		default:
			require(false, "test outcome")
		}
		// A case's own diagnostics keep its last attempt failed and are
		// among its failures; a passing, expected-failure or superseded
		// attempt has none.
		for _, message := range c.CaseFailures {
			require(c.Outcome == "failed" && !c.Superseded && slices.Contains(c.Failures, message), "case diagnostics")
		}
	}
	require(passed == s.Passed && failed == s.Failed && skipped == s.Skipped && expected == s.ExpectedFailures && retried == s.Retried && superseded == s.Superseded && duration == s.DurationSeconds, "test counts")
	// A pass on retry is the parser's verdict on the recorded attempts, and
	// only under the snapshot's (signed) retry opt-in: reapplied to the
	// cases stripped of their retry marks, it must give exactly the marks
	// recorded, so every retried case shows its failed attempts and its
	// passing last one, all with xcodebuild's retry labels and an identity
	// no other attempt shares. Without the opt-in no attempt has a label.
	recomputed := make([]evidence.TestCase, len(s.Cases))
	labelled := false
	for i, c := range s.Cases {
		labelled = labelled || c.Repetition != ""
		c.Retried, c.FailedAttempts, c.Superseded = false, 0, false
		recomputed[i] = c
	}
	require(evidence.MarkRetries(recomputed, snapshot.RetryIterations()) == nil && reflect.DeepEqual(recomputed, s.Cases) && (snapshot.RetryIterations() > 0 || !labelled), "test retries")
}
func cases(s *evidence.Summary) []evidence.TestCase {
	if s == nil {
		return nil
	}
	return s.Cases
}

// Empty omitempty maps disappear in the full JSON manifest. Commit to the
// same absence before and after serialization rather than to Go allocation.
func manifestMap(value map[string]string) map[string]string {
	if len(value) == 0 {
		return nil
	}
	return value
}
