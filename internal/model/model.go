// Package model defines the persisted job and controller-owned recipe contracts.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

type Kind string

const (
	Build           Kind = "build"
	UnitTest        Kind = "unit_test"
	SimulatorUITest Kind = "simulator_ui_test"
	// SimulatorScript builds the scheme for the job's simulator and runs one
	// repository script on it; the files it writes under the job's output
	// directory are its artifacts. It has no test evidence.
	SimulatorScript Kind = "simulator_script"
	// IOSArchive archives the scheme unsigned for iOS devices (Release,
	// CODE_SIGNING_ALLOWED=NO) at the request's release version. A trusted
	// worker step seals the .xcarchive and its signing manifest as the job's
	// artifacts; signing and upload are not part of the job. It has no
	// simulator and no test evidence.
	IOSArchive Kind = "ios_archive"
	// MacApp runs one repository script that builds a macOS app at the
	// request's release version, without a simulator. A trusted worker step
	// seals the one app ZIP the script leaves; signing and notarization are
	// not part of the job. It has no test evidence.
	MacApp Kind = "mac_app"
)

// Known reports whether k is one of the six job kinds.
func (k Kind) Known() bool {
	return k == Build || k.Releases() || k.UsesSimulator()
}

// Releases reports whether jobs of kind k build a release: they carry a
// release version and are admitted only at the default-branch head.
func (k Kind) Releases() bool {
	return k == IOSArchive || k == MacApp
}

// RunsScript reports whether jobs of kind k run a script of the repository.
func (k Kind) RunsScript() bool {
	return k == SimulatorScript || k == MacApp
}

// TakesShard reports whether a request of kind k names a shard of the
// repository's .macserve.json.
func (k Kind) TakesShard() bool {
	return k.Tests() || k.RunsScript()
}

// Tests reports whether jobs of kind k run xcodebuild tests: they carry
// xcresult test evidence and required tests.
func (k Kind) Tests() bool {
	return k == UnitTest || k == SimulatorUITest
}

// UsesSimulator reports whether jobs of kind k run on a pinned simulator.
func (k Kind) UsesSimulator() bool {
	return k.Tests() || k == SimulatorScript
}

// Exclusive reports whether a job of kind k runs only while no other job
// is active, and keeps every other job from starting while it runs: a
// simulator_script or mac_app job runs arbitrary repository shell in the
// shared job account, and a release job's evidence requires the job account
// stopped. A simulator_script job whose template opts in
// (Template.Concurrent) is not exclusive; Job.Exclusive decides for a job.
func (k Kind) Exclusive() bool {
	return k.RunsScript() || k.Releases()
}

// MaxConcurrentJobs bounds the max_concurrent_jobs setting of the worker
// and the controller; 1 is the single-job service.
const MaxConcurrentJobs = 6

// MaxConcurrentScripts bounds how many concurrent simulator_script jobs
// (Profile.Concurrent) may run at once.
const MaxConcurrentScripts = 2

// MaxTimeoutSeconds is the largest job timeout a recipe of kind k may allow.
func (k Kind) MaxTimeoutSeconds() int {
	switch k {
	case SimulatorScript, SimulatorUITest:
		return 7200
	case IOSArchive, MacApp:
		return 5400
	}
	return 3600
}

type State string

const (
	Queued      State = "queued"
	Preparing   State = "preparing"
	Running     State = "running"
	Cancelling  State = "cancelling"
	Finalizing  State = "finalizing"
	Succeeded   State = "succeeded"
	Failed      State = "failed"
	TimedOut    State = "timed_out"
	Cancelled   State = "cancelled"
	Interrupted State = "interrupted"
	Expired     State = "expired"
)

func (s State) Terminal() bool {
	switch s {
	case Succeeded, Failed, TimedOut, Cancelled, Interrupted, Expired:
		return true
	default:
		return false
	}
}

func (s State) CanTransition(to State) bool {
	switch s {
	case Queued:
		return to == Preparing || to == Cancelled || to == Expired
	case Preparing:
		return to == Running || to == Cancelling || to == Finalizing
	case Running:
		return to == Cancelling || to == Finalizing
	case Cancelling:
		return to == Finalizing
	case Finalizing:
		return to == Succeeded || to == Failed || to == TimedOut || to == Cancelled || to == Interrupted
	default:
		return false
	}
}

type Xcode struct {
	Version string `json:"version"`
	Build   string `json:"build"`
}

type Simulator struct {
	Runtime      string `json:"runtime"`
	RuntimeBuild string `json:"runtime_build"`
	DeviceType   string `json:"device_type"`
}

type RequestContext struct {
	PullRequest int    `json:"pull_request,omitempty"`
	GateRef     string `json:"gate_ref,omitempty"`
}

type Request struct {
	Repo      string     `json:"repo"`
	SHA       string     `json:"sha"`
	Kind      Kind       `json:"kind"`
	Profile   string     `json:"profile"`
	Xcode     Xcode      `json:"xcode"`
	Simulator *Simulator `json:"simulator,omitempty"`
	Shard     string     `json:"shard,omitempty"` // test and script templates only: the .macserve.json shard to run
	// Flutter names a Flutter template job's Flutter version: it must equal
	// the template's pin exactly and is refused for any other recipe.
	Flutter *FlutterRequest `json:"flutter,omitempty"`
	// Release is a release job's version and Dart defines; it is required
	// for the release kinds and refused for every other.
	Release *ReleaseRequest `json:"release,omitempty"`
	// BuildForTesting makes a build template job a build-for-testing
	// producer: it builds the scheme's tests for arm64 simulators, and a
	// trusted worker step seals the products as its test-products.tar
	// artifact. It is refused for every other recipe, Flutter templates
	// included. It is omitted when false, so other requests keep their
	// digest.
	BuildForTesting bool `json:"build_for_testing,omitempty"`
	// Products makes a test template job a consumer of a build-for-testing
	// producer's sealed test products: it runs test-without-building from
	// them, with no build of its own. It is refused for every other recipe
	// and omitted when nil, so other requests keep their digest.
	Products *ProductsRef `json:"products,omitempty"`
	// Only runs a test template job on these selectors in place of its
	// shard's: Target/Class or Target/Class/method, within a shard's bounds,
	// each naming a test target the section's shards use. It is refused for
	// every other recipe and when empty, and omitted when nil, so other
	// requests keep their digest.
	Only           []string       `json:"only,omitempty"`
	TimeoutSeconds int            `json:"timeout_seconds,omitempty"`
	Context        RequestContext `json:"context,omitempty"`
}

// ProductsRef names the sealed test products a consumer job runs: the
// build-for-testing producer job, the SHA-256 of its test-products.tar
// artifact and the name of the one .xctestrun file the tar holds.
type ProductsRef struct {
	ProducerJobID string `json:"producer_job_id"`
	SHA256        string `json:"sha256"`
	Xctestrun     string `json:"xctestrun"`
}

// ReleaseRequest is a release job's release: the marketing version
// (CFBundleShortVersionString) and build number (CFBundleVersion) requested
// for the app and bound by its receipt, and, for a Flutter template only, the
// --dart-define values the release is compiled with. Dart defines are
// non-secret app configuration by contract: they are stored in the job
// record and the signed receipt. The worker checks an ios_archive against the
// version before sealing it; a mac_app ZIP is not opened there, so its
// receipt says only what was requested and the code signer checks the app.
type ReleaseRequest struct {
	BuildName   string            `json:"build_name"`
	BuildNumber string            `json:"build_number"`
	DartDefines map[string]string `json:"dart_defines,omitempty"`
}

// ReleaseProvenance is the server-derived default-branch binding of a
// release job: the numeric repository ID, its default branch and that
// branch's head, which the job's commit equals, resolved at admission
// through the controller's GitHub App (Source ProvenanceGitHubApp). A
// qualification tool run records its pinned source instead (Source
// ProvenanceQualification); no receipt carries that. In a receipt the
// keyholder resolves it anew before sealing: when the branch moved on while
// the job waited or ran, SupersededBy is the head it saw then and
// SupersededAt when the job's commit stopped being the head; both are empty
// otherwise, and always at admission.
type ReleaseProvenance struct {
	RepositoryID  int64     `json:"repository_id"`
	DefaultBranch string    `json:"default_branch"`
	HeadSHA       string    `json:"head_sha"`
	ResolvedAt    time.Time `json:"resolved_at"`
	Source        string    `json:"source"`
	SupersededBy  string    `json:"superseded_by,omitempty"`
	SupersededAt  time.Time `json:"superseded_at,omitzero"`
}

// ReleaseHeadGrace is how long after its commit stopped being the
// default-branch head an archive may still get a release receipt.
const ReleaseHeadGrace = 24 * time.Hour

const (
	ProvenanceGitHubApp     = "github_app"
	ProvenanceQualification = "qualification"
)

var canonicalRepository = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*/[a-z0-9_.-]+$`)

// CanonicalRepository reports whether name is a repository in the lowercase
// owner/name form that configuration pins and receipts carry.
func CanonicalRepository(name string) bool {
	return canonicalRepository.MatchString(name)
}

// ValidBranch reports whether name is a default-branch name a release is
// bound to: 1 to 255 bytes of ASCII letters, digits, '.', '_', '-' and '/'
// within git's check-ref-format rules (no empty or '.'-leading component, no
// "..", no component ending ".lock", no trailing '.').
func ValidBranch(name string) bool {
	if len(name) == 0 || len(name) > 255 || strings.HasSuffix(name, ".") || strings.Contains(name, "..") {
		return false
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == '/') {
			return false
		}
	}
	for part := range strings.SplitSeq(name, "/") {
		if part == "" || part[0] == '.' || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

// Command is trusted configuration, never a client-supplied command or shell string.
// Arguments may reference documented worker placeholders such as ${CHECKOUT}.
type Command struct {
	Executable string   `json:"executable"`
	Args       []string `json:"args"`
}

type GeneratedFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

type ArtifactRule struct {
	Path     string `json:"path"`
	Required bool   `json:"required"`
}

type Profile struct {
	ID                    string          `json:"id"`
	Version               int             `json:"version"`
	Repo                  string          `json:"repo"`
	Kind                  Kind            `json:"kind"`
	Xcode                 Xcode           `json:"xcode"`
	DeveloperDir          string          `json:"developer_dir"`
	Simulator             *Simulator      `json:"simulator,omitempty"`
	WorkDir               string          `json:"work_dir"`
	Prepare               []Command       `json:"prepare,omitempty"`
	Run                   Command         `json:"run"`
	GeneratedFiles        []GeneratedFile `json:"generated_files,omitempty"`
	Artifacts             []ArtifactRule  `json:"artifacts,omitempty"`
	RequiredTests         []string        `json:"required_tests,omitempty"`
	DefaultTimeoutSeconds int             `json:"default_timeout_seconds"`
	MaxTimeoutSeconds     int             `json:"max_timeout_seconds"`
	MemoryLimitMiB        int             `json:"memory_limit_mib"`
	// Template is set only on the admitted snapshot of a template job. Its
	// work_dir, prepare, run and required tests are derived by the worker from
	// the template and the repository's .macserve.json; configured profiles
	// never carry it.
	Template *Template `json:"template,omitempty"`
	// Shard is the admitted request's shard on a test or script template job
	// snapshot; configured profiles never carry it.
	Shard string `json:"shard,omitempty"`
	// Release is the admitted request's release on a release template job
	// snapshot; configured profiles never carry it.
	Release *ReleaseRequest `json:"release,omitempty"`
	// BuildForTesting is the admitted request's BuildForTesting on a build
	// template job snapshot, from which its build-for-testing recipe
	// derives; configured profiles never carry it.
	BuildForTesting bool `json:"build_for_testing,omitempty"`
	// Products is the admitted request's Products on a test template job
	// snapshot, from which its test-without-building recipe derives;
	// configured profiles never carry it.
	Products *ProductsRef `json:"products,omitempty"`
	// Only is the admitted request's Only on a test template job snapshot,
	// from which its recipe and required tests derive; configured profiles
	// never carry it.
	Only []string `json:"only,omitempty"`
}

// Concurrent reports whether p is the snapshot of a simulator_script
// template job whose template opts in to running beside other jobs.
func (p Profile) Concurrent() bool {
	return p.Kind == SimulatorScript && p.Template != nil && p.Template.Concurrent
}

// ParallelTestingWorkers is the number of xcodebuild parallel-testing
// workers (clones of the job's simulator) of a simulator_ui_test template
// job snapshot whose template opts in (Template.ParallelTesting); 0 when it
// does not.
func (p Profile) ParallelTestingWorkers() int {
	if p.Kind != SimulatorUITest || p.Template == nil || p.Template.ParallelTesting == nil {
		return 0
	}
	return p.Template.ParallelTesting.Workers
}

// RetryIterations is the most attempts xcodebuild gives each test of a
// simulator_ui_test template job snapshot whose template opts in to retrying
// failed tests (Template.RetryFailedTests); 0 when it does not.
func (p Profile) RetryIterations() int {
	if p.Kind != SimulatorUITest || p.Template == nil || p.Template.RetryFailedTests == nil {
		return 0
	}
	return p.Template.RetryFailedTests.Iterations
}

// TrimmedSimulator reports whether p is the snapshot of a simulator_ui_test
// template job whose template opts in to a trimmed simulator
// (Template.TrimSimulator).
func (p Profile) TrimmedSimulator() bool {
	return p.Kind == SimulatorUITest && p.Template != nil && p.Template.TrimSimulator
}

// DefaultStallSeconds is a simulator_script template's stall limit when it
// sets none (Template.StallSeconds): ten minutes without job output.
const DefaultStallSeconds = 600

// StallTimeout is how long the run command of a template job snapshot p may
// go without output before the worker ends the job as stalled: the
// template's stall_seconds, DefaultStallSeconds for a simulator_script
// template without it, and 0 (no limit) for any other job.
func (p Profile) StallTimeout() time.Duration {
	if p.Template == nil {
		return 0
	}
	seconds := p.Template.StallSeconds
	if seconds == 0 && p.Kind == SimulatorScript {
		seconds = DefaultStallSeconds
	}
	return time.Duration(seconds) * time.Second
}

// Template is a controller-owned, owner-scoped recipe. Every repository of a
// listed GitHub account may use it by declaring its Xcode project or workspace
// and scheme, and for a test or script template its shards, in .macserve.json;
// the command line is fixed in code. A test or script template pins one to
// four simulators; a build or release template pins none. A template with
// a Flutter pin serves only repositories with a flutter section, and only
// those.
type Template struct {
	ID                    string      `json:"id"`
	Version               int         `json:"version"`
	Kind                  Kind        `json:"kind"`
	Owners                []string    `json:"owners"`
	Xcode                 Xcode       `json:"xcode"`
	DeveloperDir          string      `json:"developer_dir"`
	Simulators            []Simulator `json:"simulators,omitempty"`
	DefaultTimeoutSeconds int         `json:"default_timeout_seconds"`
	MaxTimeoutSeconds     int         `json:"max_timeout_seconds"`
	MemoryLimitMiB        int         `json:"memory_limit_mib"`
	Flutter               *FlutterPin `json:"flutter,omitempty"`
	// Concurrent lets a simulator_script template's jobs run beside other
	// jobs, as test jobs do, instead of alone (Job.Exclusive), up to
	// MaxConcurrentScripts at once. Only script templates may set it. It is
	// omitted when false, so a template without it keeps its digest.
	Concurrent bool `json:"concurrent,omitempty"`
	// ParallelTesting opts a simulator_ui_test template's jobs in to
	// xcodebuild parallel testing on clones of the job's simulator. It is
	// omitted when absent, so a template without it keeps its digest.
	ParallelTesting *ParallelTesting `json:"parallel_testing,omitempty"`
	// RetryFailedTests opts a simulator_ui_test template's jobs in to
	// xcodebuild retrying a failed test. It is omitted when absent, so a
	// template without it keeps its digest.
	RetryFailedTests *RetryFailedTests `json:"retry_failed_tests,omitempty"`
	// TrimSimulator lets a simulator_ui_test template's jobs boot their
	// simulator without the background services UI tests do not need (the
	// worker's trimmedServices). It excludes ParallelTesting, whose clones
	// would boot with every service. It is omitted when false, so a
	// template without it keeps its digest.
	TrimSimulator bool `json:"trim_simulator,omitempty"`
	// StallSeconds is how long the run command of a job of this template
	// may go without a byte of output before the worker ends the job as
	// stalled (Profile.StallTimeout). A simulator_script template defaults to
	// DefaultStallSeconds when it is omitted; a unit_test or
	// simulator_ui_test template opts in by setting it. It is omitted when
	// absent, so a template without it keeps its digest.
	StallSeconds int `json:"stall_seconds,omitempty"`
}

// ParallelTesting is a UI-test template's parallel-testing opt-in: the
// worker runs its tests with -parallel-testing-enabled YES and
// -parallel-testing-worker-count Workers (1 to 4), each worker on a clone
// of the job's simulator that xcodebuild creates in XCTest's own device set.
type ParallelTesting struct {
	Workers int `json:"workers"`
}

// RetryFailedTests is a UI-test template's retry opt-in: the worker runs its
// tests with -retry-tests-on-failure -test-iterations Iterations (2: one
// retry), and a test whose last attempt passed passes on retry
// (evidence.ParseTests).
type RetryFailedTests struct {
	Iterations int `json:"iterations"`
}

// FlutterPin is a Flutter template's exact tool identity: the Flutter SDK
// version and its release archive's sha256, the portable Ruby archive's
// sha256, the CocoaPods version every Podfile.lock must name and the sha256
// of the gem lockfile its gem tree was installed from. The root-owned tool
// paths derive from it (profiles.FlutterToolPaths).
type FlutterPin struct {
	Version          string `json:"version"`
	SDKSHA256        string `json:"sdk_sha256"`
	RubySHA256       string `json:"ruby_sha256"`
	CocoaPodsVersion string `json:"cocoapods_version"`
	GemsSHA256       string `json:"gems_sha256"`
}

// FlutterRequest is a job request's Flutter selection.
type FlutterRequest struct {
	Version string `json:"version"`
}

// RepoConfig is the parsed repository-root .macserve.json. It may only name
// the work directory, project or workspace, scheme, two fixed steps, the test
// shards of the test templates, the script shards of script templates and
// the Flutter app of Flutter templates. A script-only file names no project,
// workspace or scheme.
type RepoConfig struct {
	Version         int            `json:"version"`
	WorkDir         string         `json:"work_dir"`
	Project         string         `json:"project,omitempty"`
	Workspace       string         `json:"workspace,omitempty"`
	Scheme          string         `json:"scheme,omitempty"`
	XcodeGen        bool           `json:"xcodegen,omitempty"`
	ResolvePackages bool           `json:"resolve_packages,omitempty"`
	UITest          *TestShards    `json:"ui_test,omitempty"`
	UnitTest        *TestShards    `json:"unit_test,omitempty"`
	Script          *ScriptShards  `json:"script,omitempty"`
	Flutter         *FlutterConfig `json:"flutter,omitempty"`
}

// FlutterConfig names a Flutter repository's app directory, relative to the
// checkout root, whose ios/ directory is the work directory, and up to eight
// Ruby scripts, relative to the checkout root, that prepare runs with the
// pinned Ruby after the Flutter iOS configuration.
type FlutterConfig struct {
	AppDir      string   `json:"app_dir"`
	PrepareRuby []string `json:"prepare_ruby,omitempty"`
}

// TestShards maps each shard name to its -only-testing selectors,
// Target/Class or Target/Class/method. Build derivation ignores them.
// WarmUp maps a unit_test shard to one Target/Class/method that runs in a
// test process of its own before the shard.
type TestShards struct {
	Shards map[string][]string `json:"shards"`
	WarmUp map[string]string   `json:"warm_up,omitempty"`
}

// ScriptShards maps each shard name of a script template to the script it
// runs. Other kinds ignore them.
type ScriptShards struct {
	Shards map[string]ScriptShard `json:"shards"`
}

// ScriptShard names a script by its path relative to the work directory; the
// worker runs it with /bin/bash. Prebuild false skips the template's Debug
// simulator build before the script; absent or true keeps it.
type ScriptShard struct {
	Run      string `json:"run"`
	Prebuild *bool  `json:"prebuild,omitempty"`
}

// RepoRecipe is the worker's evidence of what a template job ran: the digest of
// the exact .macserve.json bytes, their parsed form, the derived commands and,
// for a test or script template, the shard (and a test template's required
// tests).
type RepoRecipe struct {
	ConfigSHA256  string     `json:"config_sha256"`
	Config        RepoConfig `json:"config"`
	WorkDir       string     `json:"work_dir"`
	Prepare       []Command  `json:"prepare"`
	Run           Command    `json:"run"`
	Shard         string     `json:"shard,omitempty"`
	RequiredTests []string   `json:"required_tests,omitempty"`
}

func digestJSON(value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Digest is the qualified identity of a template: sha256 of its canonical JSON.
func (t Template) Digest() (string, error) { return digestJSON(t) }

// SnapshotDigest is the qualified identity bound to an admitted recipe snapshot:
// the profile's canonical JSON digest, or its template's digest for a template job.
func (p Profile) SnapshotDigest() (string, error) {
	if p.Template != nil {
		return p.Template.Digest()
	}
	return digestJSON(p)
}

type Admission struct {
	Request       Request `json:"request"`
	Profile       Profile `json:"profile"`
	ProfileDigest string  `json:"profile_digest"`
	// ReleaseProvenance is set by the admitting controller, never by a
	// client, for a release job only.
	ReleaseProvenance *ReleaseProvenance `json:"release_provenance,omitempty"`
}

type Job struct {
	ID              string          `json:"id"`
	Principal       string          `json:"principal"`
	Request         Request         `json:"request"`
	Profile         Profile         `json:"profile"`
	ProfileDigest   string          `json:"profile_digest"`
	RequestDigest   string          `json:"request_digest"`
	State           State           `json:"state"`
	Reason          string          `json:"reason,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
	Deadline        *time.Time      `json:"deadline,omitempty"`
	WorkerEpoch     string          `json:"worker_epoch,omitempty"`
	LeaseToken      string          `json:"-"`
	CancelRequested bool            `json:"cancel_requested"`
	Result          json.RawMessage `json:"result,omitempty"`
	CleanupOK       bool            `json:"cleanup_ok"`
	// Lane is the 1-based concurrency lane the controller assigned when it
	// claimed the job; 0 for a job never claimed, or claimed before lanes.
	Lane int `json:"lane,omitempty"`
	// ReleaseProvenance is a release job's admission-time
	// default-branch binding; other jobs have none.
	ReleaseProvenance *ReleaseProvenance `json:"release_provenance,omitempty"`
	// CancelReason is why cancellation was first requested, recorded with
	// the request. Jobs never cancelled, and jobs cancelled before schema
	// version 6, have none. It is job-record metadata only: receipts never
	// carry it.
	CancelReason *CancelReason `json:"cancel_reason,omitempty"`
	// InfraRetry is a read-only infrastructure retry hint persisted with a
	// terminal failed job (for example, "runner_launch_refused"). It never
	// alters the job's state, exit code, reason, logs or signed receipt; pull
	// mode uses it to start at most one automatic rerun when eligible.
	InfraRetry InfraRetry `json:"infra_retry,omitempty"`
	// PeakWorkspaceBytes is the peak charged bytes observed across the job's
	// workspace during execution; 0 when not recorded or before schema version
	// 11. It is job-record metadata only: receipts never carry it.
	PeakWorkspaceBytes int64 `json:"peak_workspace_bytes,omitempty"`
	// PausedIntervals records administrative pause intervals of a build job
	// whose deadline was extended on resume; omitted when never paused.
	PausedIntervals []PauseInterval `json:"paused_intervals,omitempty"`
}

// PauseInterval records one administrative pause of a running build job.
type PauseInterval struct {
	PausedAt  time.Time `json:"paused_at"`
	ResumedAt time.Time `json:"resumed_at"`
}

// InfraRetry names an infrastructure retry hint recorded with a failed job.
type InfraRetry string

const (
	// InfraRetryRunnerLaunchRefused records that a simulator_ui_test job's
	// XCTest runner launch was refused by the simulator with a "prevent
	// launch" assertion and no other failure was observed.
	InfraRetryRunnerLaunchRefused InfraRetry = "runner_launch_refused"
)

// Valid reports whether r is empty or a known infrastructure retry hint.
func (r InfraRetry) Valid() bool {
	return r == "" || r == InfraRetryRunnerLaunchRefused
}

// Exclusive reports whether job runs only while no other job is active and
// keeps every other job from starting while it runs: a job of an exclusive
// kind (Kind.Exclusive), unless it is a simulator_script job whose template
// opts in to concurrency (Profile.Concurrent).
func (j Job) Exclusive() bool {
	return j.Request.Kind.Exclusive() && !(j.Request.Kind == SimulatorScript && j.Profile.Concurrent())
}

// CancelSource names what requested a job's cancellation.
type CancelSource string

const (
	// CancelClient is POST /v1/jobs/<id>/cancel by an API principal.
	CancelClient CancelSource = "client"
	// CancelAdminPause is PUT /v1/admin/pause with mode cancel_active.
	CancelAdminPause CancelSource = "admin_pause"
	// CancelDeadline is the controller enforcing the job's deadline.
	CancelDeadline CancelSource = "deadline"
	// CancelHostReadiness is the readiness gate requiring cancellation; its
	// blockers are recorded.
	CancelHostReadiness CancelSource = "host_readiness"
	// CancelGateError is the readiness gate failing to evaluate.
	CancelGateError CancelSource = "gate_error"
	// CancelLogLimit is the job exceeding its log evidence limit.
	CancelLogLimit CancelSource = "log_limit"
	// CancelShutdown is the controller stopping with the job active.
	CancelShutdown CancelSource = "controller_shutdown"
	// CancelGitHub is GitHub intake superseding or blocking the job's run.
	CancelGitHub CancelSource = "github"
	// CancelWorkerAdmission is the worker refusing the job before it ran for
	// a cause of the service's own (protocol.AdmissionRefusal), recorded by
	// the controller when that completion arrives.
	CancelWorkerAdmission CancelSource = "worker_admission"
	// CancelStalled is the worker ending a job whose run command's output
	// stopped for its stall limit (Profile.StallTimeout; worker.ErrStalled),
	// recorded by the controller when that completion arrives
	// (protocol.Completion.Stalled).
	CancelStalled CancelSource = "stalled"
)

func (s CancelSource) Valid() bool {
	switch s {
	case CancelClient, CancelAdminPause, CancelDeadline, CancelHostReadiness, CancelGateError, CancelLogLimit, CancelShutdown, CancelGitHub, CancelWorkerAdmission, CancelStalled:
		return true
	}
	return false
}

// CancelReason is the machine-readable cause of a cancellation request.
// Principal is set for client and admin_pause requests, Blockers for
// host_readiness; Detail is bounded free text. At is when the request was
// recorded.
type CancelReason struct {
	Source    CancelSource `json:"source"`
	Principal string       `json:"principal,omitempty"`
	Blockers  []string     `json:"blockers,omitempty"`
	At        time.Time    `json:"at"`
	Detail    string       `json:"detail,omitempty"`
}

type ServiceState struct {
	Paused           bool   `json:"paused"`
	PauseReason      string `json:"pause_reason,omitempty"`
	PauseMode        string `json:"pause_mode,omitempty"`
	Generation       int64  `json:"generation"`
	Quarantined      bool   `json:"quarantined"`
	QuarantineReason string `json:"quarantine_reason,omitempty"`
}

type LogRecord struct {
	Seq    int64     `json:"seq"`
	Time   time.Time `json:"time"`
	Stream string    `json:"stream"`
	Text   string    `json:"text"`
}
