// Package githubpull reconciles GitHub PR heads into the controller's existing
// durable queue. GitHub publication is an outbox, never an execution path.
package githubpull

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jerryfane/macserve/internal/controllerconfig"
	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/receipt"
)

type Options struct {
	Store    *store.Store
	Profiles *profiles.Registry
	Client   *githubapi.Client
	Policies []githubwire.Policy
	// VerifyReceipt checks a job's signed receipt against the run's
	// repository ID, the store-bound identity its check is published for.
	VerifyReceipt func(job model.Job, repositoryID int64, receipt json.RawMessage) error
	Now           func() time.Time
	PollInterval  time.Duration
}

var shaPattern = regexp.MustCompile(`^[0-9a-f]{40}$`)
var profilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
var ErrIneligible = errors.New("GitHub head is superseded or no longer eligible")

// ErrNoProducts refuses an owner rerun of a matrix run whose entry has a
// build while that build has no retained test products to run from.
var ErrNoProducts = errors.New("the run's build has no retained test products to run from; rerun the build")

// commentLookupError is remote lookup failure, never durable admission failure.
type commentLookupError struct{ err error }

func (e *commentLookupError) Error() string { return e.err.Error() }
func (e *commentLookupError) Unwrap() error { return e.err }

// Poller polls repository-form policies by name and owner-form policies by
// the App installation's repository listing of each owner. An owner-form
// policy is expanded per poll cycle into an effective policy per listed
// repository (target): its numeric repository ID, current name and allowed
// bases, carrying the owner identity that binds its runs.
type Poller struct {
	options  Options
	policies map[string]githubwire.Policy
	owners   map[string]githubwire.Policy
	pinned   map[int64]bool
	recipes  map[string]model.Profile
	tmpls    map[string]model.Template
	mu       sync.Mutex
	// Guarded by mu (held by Poll): the current name of each repository ID
	// the owner listings cover (replaced by every complete cycle), and each
	// head's parsed .macserve.json (key: repository ID, SHA; nil when missing
	// or invalid) and changed files against its base, for the matrix skip
	// paths, kept while the head is still observed. An owner-form template
	// is selected from the file against the governing policy on every use.
	discovered map[int64]string
	configs    map[string]headConfig
	scopes     map[string]matrixScope
	// When each owner-form repository was last polled without an open pull
	// request (see quiet).
	idle map[int64]time.Time
	// When publish last ended (see publishInterval).
	published time.Time
	// When the first Poll ended its walk over the repositories (see publish).
	walked time.Time
	// When handoff last looked, and the build job (by run key) of each run it
	// found waiting then.
	handedOffAt time.Time
	handedOff   map[string]string

	statusMu sync.Mutex // never held during a poll
	status   PollStatus
}

const (
	// An owner-form repository without an open pull request that nobody
	// pushed to for quietAfter is polled once in every quietInterval only: an
	// owner listing of 300 repositories, listed one by one every pass, made a
	// pass take minutes (#328).
	quietAfter    = time.Hour
	quietInterval = 10 * time.Minute
)

// quiet reports whether this pass can leave repository out. A pull request
// opened from a branch pushed longer than quietAfter ago is seen within
// quietInterval. A listing without push times leaves nothing out.
func (p *Poller) quiet(repository githubapi.Repository, now time.Time) bool {
	idle, ok := p.idle[repository.ID]
	return ok && quietTurn(repository.ID, idle) == quietTurn(repository.ID, now) && !repository.PushedAt.IsZero() && now.Sub(repository.PushedAt) >= quietAfter
}

// quietTurn numbers the quietIntervals of a repository. They begin at a second
// of its own, so that every pass has a few quiet repositories to poll instead
// of one pass all of them (#330).
func quietTurn(repositoryID int64, at time.Time) int64 {
	const interval = int64(quietInterval / time.Second)
	return (at.Unix() + repositoryID%interval) / interval
}

// matrixScope is a head's comparison with its base commit, which both the
// policy's matrix_skip_paths and its entries' skip_paths decide from:
// complete reports a comparison that lists every changed file (files), false
// for a failed or possibly truncated one, which runs the matrix.
type matrixScope struct {
	files    []githubapi.ChangedFile
	complete bool
	failed   bool // GitHub did not answer
}

func New(options Options) (*Poller, error) {
	if options.Store == nil || options.Profiles == nil || options.Client == nil || options.Client.AppID() <= 0 || options.VerifyReceipt == nil || options.PollInterval < 0 {
		return nil, errors.New("invalid GitHub pull configuration")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.PollInterval == 0 {
		options.PollInterval = 45 * time.Second
	}
	p := &Poller{options: options, policies: make(map[string]githubwire.Policy), owners: make(map[string]githubwire.Policy), pinned: make(map[int64]bool), recipes: make(map[string]model.Profile), tmpls: make(map[string]model.Template), discovered: make(map[int64]string), configs: make(map[string]headConfig), scopes: make(map[string]matrixScope), idle: make(map[int64]time.Time)}
	for _, profile := range options.Profiles.List() {
		p.recipes[profile.ID] = profile
	}
	for _, template := range options.Profiles.Templates() {
		p.tmpls[template.ID] = template
	}
	for _, original := range options.Policies {
		if err := original.CheckForm(); err != nil {
			return nil, err
		}
		if err := original.CheckMatrix(); err != nil {
			return nil, err
		}
		policy := original
		policy.Repository = strings.ToLower(policy.Repository)
		if policy.PolicyRevision <= 0 || len(policy.AuthorIDs) == 0 || len(policy.Profiles) == 0 || policy.ActionsBotID < 0 || policy.ActionsAppID < 0 || policy.ActionsBotID == 0 && policy.ActionsAppID != 0 {
			return nil, errors.New("invalid GitHub repository policy")
		}
		for _, id := range policy.AuthorIDs {
			if id <= 0 {
				return nil, errors.New("invalid PR author identity")
			}
		}
		for _, branch := range policy.BaseBranches {
			if strings.TrimSpace(branch) != branch || branch == "" || strings.ContainsAny(branch, "\x00\r\n") {
				return nil, errors.New("invalid base branch policy")
			}
		}
		policy.AuthorIDs = slices.Clone(policy.AuthorIDs)
		policy.BaseBranches = slices.Clone(policy.BaseBranches)
		policy.Profiles = slices.Clone(policy.Profiles)
		policy.Matrix = slices.Clone(policy.Matrix)
		for i, entry := range policy.Matrix {
			if s := entry.SkipPaths; s != nil {
				policy.Matrix[i].SkipPaths = &githubwire.SkipPaths{Include: slices.Clone(s.Include), Exclude: slices.Clone(s.Exclude)}
			}
		}
		if s := policy.MatrixSkipPaths; s != nil {
			policy.MatrixSkipPaths = &githubwire.SkipPaths{Include: slices.Clone(s.Include), Exclude: slices.Clone(s.Exclude)}
		}
		if policy.OwnerScoped() {
			if err := p.ownerPolicy(policy); err != nil {
				return nil, err
			}
			p.owners[policy.Owner] = policy
			continue
		}
		if policy.RepositoryID <= 0 || p.pinned[policy.RepositoryID] || len(policy.BaseBranches) == 0 {
			return nil, errors.New("invalid GitHub repository policy")
		}
		if _, ok := p.policies[policy.Repository]; ok {
			return nil, errors.New("duplicate GitHub repository policy")
		}
		seen := make(map[string]bool)
		for _, id := range policy.Profiles {
			snapshot, ok := p.recipe(policy, id)
			if !ok || !profilePattern.MatchString(id) || seen[id] {
				return nil, errors.New("invalid GitHub profile policy")
			}
			seen[id] = true
			// A simulator test or script template runs only as matrix
			// entries, which name nothing else.
			if matrixTemplate(snapshot) != slices.ContainsFunc(policy.Matrix, func(entry githubwire.MatrixEntry) bool { return entry.Profile == id }) {
				return nil, errors.New("invalid GitHub policy matrix: each simulator test or script template profile needs matrix entries, and only those profiles have them")
			}
		}
		for _, entry := range policy.Matrix {
			snapshot, _ := p.recipe(policy, entry.Profile)
			if !slices.Contains(snapshot.Template.Simulators, entry.Simulator) {
				return nil, fmt.Errorf("invalid GitHub policy matrix: template %s pins no simulator %+v", entry.Profile, entry.Simulator)
			}
			if entry.TimeoutSeconds > snapshot.MaxTimeoutSeconds {
				return nil, fmt.Errorf("invalid GitHub policy matrix: entry %s shard %s timeout_seconds %d exceeds template %s max_timeout_seconds %d", entry.Profile, entry.Shard, entry.TimeoutSeconds, entry.Profile, snapshot.MaxTimeoutSeconds)
			}
			// A producer is a build template without a Flutter pin (the
			// only recipe build_for_testing admits), and only entries of a
			// test template without a Flutter pin consume products: a script
			// shard owns its xcodebuild calls and keeps its own build. Both
			// pin the same Xcode: the keyholder signs a consumer's receipt
			// only for products its own Xcode built.
			if entry.Build == "" {
				continue
			}
			build, ok := p.recipe(policy, entry.Build)
			if !snapshot.Kind.Tests() || snapshot.Template.Flutter != nil || !ok || build.Template == nil || build.Kind != model.Build || build.Template.Flutter != nil {
				return nil, fmt.Errorf("invalid GitHub policy matrix: entry %s shard %s names build %s, but only a test template entry consumes test products, from a build template, neither with a Flutter pin", entry.Profile, entry.Shard, entry.Build)
			}
			if build.Xcode != snapshot.Xcode {
				return nil, fmt.Errorf("invalid GitHub policy matrix: entry %s shard %s pins Xcode %s (%s), but its build %s pins Xcode %s (%s)", entry.Profile, entry.Shard, snapshot.Xcode.Version, snapshot.Xcode.Build, entry.Build, build.Xcode.Version, build.Xcode.Build)
			}
		}
		p.policies[policy.Repository] = policy
		p.pinned[policy.RepositoryID] = true
	}
	if err := options.Store.InitializeGitHub(context.Background()); err != nil {
		return nil, err
	}
	options.Store.SetRunTiers(p.runTier)
	return p, nil
}

// runTier is the tier a queued GitHub job's run is claimed in
// (store.SetRunTiers) under the policy it was admitted by: a matrix run's
// entry tier (githubwire.Policy.Tier), and githubwire.TierFast for a build
// of a tiered policy (a build-for-testing producer or not), which every head
// of it runs; "" for a run of an untiered or no configured policy, or of an
// entry the policy no longer has. It reads only the policies New fixed, so
// the store may call it from any claim.
func (p *Poller) runTier(query store.TierQuery) string {
	policy, ok := p.runPolicy(store.GitHubRun{RepositoryID: query.RepositoryID, Repository: query.Repository})
	if !ok || len(policy.Matrix) == 0 || policy.Matrix[0].Tier == "" {
		return ""
	}
	if query.Shard == "" {
		return githubwire.TierFast
	}
	return policy.Tier(query.Profile, query.Shard)
}

// ownerPolicy validates an owner-form policy: a canonical owner login and its
// numeric account ID, allowed bases, no Actions comment intake (pull mode
// only) and profiles that are distinct org templates of that owner which a
// pull request can run without a shard (no simulator test or archive kinds).
func (p *Poller) ownerPolicy(policy githubwire.Policy) error {
	if !githubapi.ValidOwner(policy.Owner) || policy.OwnerID <= 0 || policy.OwnerID > 9007199254740991 {
		return errors.New("invalid GitHub owner policy")
	}
	if _, ok := p.owners[policy.Owner]; ok {
		return errors.New("duplicate GitHub owner policy")
	}
	if len(policy.BaseBranches) == 0 && !policy.DefaultBranch || policy.ActionsBotID != 0 || policy.ActionsAppID != 0 {
		return errors.New("invalid GitHub owner policy")
	}
	seen := make(map[string]bool)
	for _, id := range policy.Profiles {
		template, ok := p.tmpls[id]
		if !ok || !profilePattern.MatchString(id) || seen[id] || template.Kind == model.IOSArchive || template.Kind.UsesSimulator() || !slices.Contains(template.Owners, policy.Owner) {
			return errors.New("invalid GitHub profile policy")
		}
		seen[id] = true
	}
	return nil
}

// target is the effective policy configured for repository, or false when
// the configured policy does not govern it. A repository-form policy governs
// only its pinned ID under its configured name. An owner-form policy governs
// a repository whose owner is its login and pinned account ID and which no
// repository-form policy pins, under the repository's current name; the
// repository's default branch is an allowed base when DefaultBranch is set.
func (p *Poller) target(policy githubwire.Policy, repository githubapi.Repository) (githubwire.Policy, bool) {
	name := strings.ToLower(repository.FullName)
	if !policy.OwnerScoped() {
		return policy, repository.ID == policy.RepositoryID && name == policy.Repository
	}
	owner, _, _ := strings.Cut(name, "/")
	if repository.ID <= 0 || p.pinned[repository.ID] || owner != policy.Owner || !strings.EqualFold(repository.Owner.Login, policy.Owner) || repository.Owner.ID != policy.OwnerID || !controllerconfig.ValidRepository(name) {
		return githubwire.Policy{}, false
	}
	if _, ok := p.policies[name]; ok {
		return githubwire.Policy{}, false
	}
	effective := policy
	effective.RepositoryID, effective.Repository = repository.ID, name
	effective.BaseBranches = slices.Clone(policy.BaseBranches)
	if policy.DefaultBranch && model.ValidBranch(repository.DefaultBranch) && !slices.Contains(effective.BaseBranches, repository.DefaultBranch) {
		effective.BaseBranches = append(effective.BaseBranches, repository.DefaultBranch)
	}
	return effective, true
}

// runPolicy is the configured policy a stored run was admitted under, with
// the run's repository identity: a repository-form policy of its name and
// ID, else the owner-form policy of its name's owner. Allowed bases are not
// known without a repository read (verifyRepository).
func (p *Poller) runPolicy(run store.GitHubRun) (githubwire.Policy, bool) {
	if policy, ok := p.policies[run.Repository]; ok {
		return policy, policy.RepositoryID == run.RepositoryID
	}
	owner, _, _ := strings.Cut(run.Repository, "/")
	policy, ok := p.owners[owner]
	if !ok {
		return githubwire.Policy{}, false
	}
	policy.RepositoryID, policy.Repository = run.RepositoryID, run.Repository
	return policy, true
}

// Run polls until ctx ends. Every failure of a cycle is logged, one line
// each: the poller retries on the next cycle, so the log is the only record
// of a head the cycle left unadmitted (a full queue, a failed GitHub read).
func (p *Poller) Run(ctx context.Context) error {
	for {
		delay := p.cycle(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := p.wait(ctx, delay); err != nil {
			return err
		}
	}
}

// cycle polls once, records the cycle for Status and returns the wait until
// the next one: the poll interval, or longer when GitHub asked for it.
func (p *Poller) cycle(ctx context.Context) time.Duration {
	started := p.options.Now().UTC()
	p.statusMu.Lock()
	p.status.RunningSince = &started
	p.statusMu.Unlock()
	err := p.Poll(ctx)
	if ctx.Err() != nil {
		return 0
	}
	failures := leaves(err)
	for _, failure := range failures {
		log.Printf("GitHub poll: %v", failure)
	}
	ended, delay := p.options.Now().UTC(), p.options.PollInterval
	last := &PollCycle{StartedAt: started, EndedAt: ended, Failures: len(failures), WaitReason: WaitPollInterval}
	limit := longestLimit(failures)
	if limit != nil && limit.RetryAfter > delay {
		delay, last.WaitReason = limit.RetryAfter, WaitRateLimit
	}
	last.NextAt = ended.Add(delay)
	p.statusMu.Lock()
	defer p.statusMu.Unlock()
	p.status.RunningSince, p.status.Last = nil, last
	if limit != nil {
		at, until, status := p.options.Client.RateLimit()
		p.status.LastRateLimit = &RateLimit{At: at.UTC(), HTTPStatus: status, RetryAt: until.UTC()}
	}
	return delay
}

// longestLimit is the failure with the longest wait GitHub asked for; nil
// when none is a rate limit.
func longestLimit(failures []error) *githubapi.Error {
	var longest *githubapi.Error
	for _, failure := range failures {
		var remote *githubapi.Error
		if errors.As(failure, &remote) && remote.RetryAfter > 0 && (longest == nil || remote.RetryAfter > longest.RetryAfter) {
			longest = remote
		}
	}
	return longest
}

// leaves is err's individual failures, errors.Join trees flattened; nil for
// nil.
func leaves(err error) []error {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		if err == nil {
			return nil
		}
		return []error{err}
	}
	var all []error
	for _, e := range joined.Unwrap() {
		all = append(all, leaves(e)...)
	}
	return all
}

// inRepository prefixes each of a repository poll's failures with the
// repository.
func inRepository(repository string, err error) []error {
	var failures []error
	for _, failure := range leaves(err) {
		failures = append(failures, fmt.Errorf("GitHub repository %s: %w", repository, failure))
	}
	return failures
}

// atHead attributes a failure to one run of pull's head: entry's profile and,
// for a matrix entry, its tier and shard; the zero entry for the head itself.
func atHead(pull githubapi.PullRequest, entry githubwire.MatrixEntry, err error) error {
	if entry.Profile == "" {
		return fmt.Errorf("pull=%d head=%s: %w", pull.Number, pull.HeadSHA, err)
	}
	return fmt.Errorf("pull=%d head=%s check=%s: %w", pull.Number, pull.HeadSHA, githubwire.CheckName(entry.Profile, entry.Tier, entry.Shard), err)
}

// Poll serializes this handle while SQLite serializes admissions/publications
// across reopened or independently running handles.
func (p *Poller) Poll(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var failures []error
	// Heads whose parsed .macserve.json this cycle used (key: repository ID,
	// SHA); pollOwners drops the others from the cache.
	observed := make(map[string]bool)
	for _, policy := range p.policies {
		if err := p.pollRepository(ctx, policy, observed); err != nil {
			failures = append(failures, inRepository(policy.Repository, err)...)
		}
	}
	failures = append(failures, p.pollOwners(ctx, observed)...)
	if p.walked.IsZero() {
		p.walked = p.options.Now()
	}
	if err := p.heal(ctx); err != nil {
		failures = append(failures, err)
	}
	if err := p.publish(ctx); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// rateLimited reports a GitHub refusal that asks the client to wait; the
// client then refuses further calls locally until the delay passes.
func rateLimited(err error) bool {
	return longestLimit(leaves(err)) != nil
}

// pollOwners lists each owner-form policy owner's installation repositories
// once per cycle and polls every repository the policy governs. A rate limit
// ends the cycle. When every listing completed (or there is no owner-form
// policy), repositories that left the listings (transferred to an unlisted
// owner, uninstalled, deleted) lose their current runs and any unfinished
// job, and parsed .macserve.json files of heads not observed in the cycle are
// dropped.
func (p *Poller) pollOwners(ctx context.Context, observed map[string]bool) []error {
	if len(p.owners) == 0 {
		p.pruneConfigs(observed)
		return nil
	}
	var failures []error
	seen := make(map[int64]string)
	type target struct {
		repository githubapi.Repository
		policy     githubwire.Policy
	}
	var targets []target
	complete := true
	for _, owner := range slices.Sorted(maps.Keys(p.owners)) {
		policy := p.owners[owner]
		repositories, err := p.options.Client.InstallationRepositories(ctx, owner)
		if err == nil && len(repositories) > githubapi.MaxInstallationRepositories {
			err = errors.New("GitHub owner listing exceeds its bound")
		}
		if err != nil {
			failures = append(failures, fmt.Errorf("GitHub owner %s: %w", owner, err))
			if rateLimited(err) {
				return failures
			}
			complete = false
			continue
		}
		for _, repository := range repositories {
			effective, ok := p.target(policy, repository)
			if _, dup := seen[effective.RepositoryID]; !ok || dup {
				continue
			}
			seen[effective.RepositoryID] = effective.Repository
			targets = append(targets, target{repository, effective})
		}
	}
	// Before any publication of this cycle: the publisher drops the check of
	// a repository that discovered does not have under the run's name.
	if complete {
		p.discovered = seen
	} else {
		maps.Copy(p.discovered, seen)
	}
	for _, t := range targets {
		if p.quiet(t.repository, p.options.Now()) {
			continue
		}
		if err := p.pollOwnerRepository(ctx, t.policy, observed); err != nil {
			failures = append(failures, inRepository(t.policy.Repository, err)...)
			if rateLimited(err) {
				return failures
			}
		}
		if p.options.Now().Sub(p.published) >= publishInterval {
			if err := p.publishNext(ctx, p.options.Store.NextGitHubPublicationHoldingReruns); err != nil {
				failures = append(failures, err)
				if rateLimited(err) {
					return failures
				}
			}
		}
		if p.options.Now().Sub(p.handedOffAt) >= handoffInterval {
			if err := p.handoff(ctx, observed); err != nil {
				failures = append(failures, leaves(err)...)
				if rateLimited(err) {
					return failures
				}
			}
		}
	}
	if !complete {
		return failures
	}
	p.pruneConfigs(observed)
	// Departures are reconciled from durable runs, not from this process's
	// memory: a restart between a repository's admission and its departure
	// must still end its jobs.
	tracked, err := p.options.Store.GitHubTrackedRepositories(ctx)
	if err != nil {
		failures = append(failures, err)
	}
	for id, names := range tracked {
		if _, ok := seen[id]; ok || !p.ownerGoverned(id, names) {
			continue
		}
		if err := p.retire(ctx, id); err != nil {
			failures = append(failures, err)
		}
	}
	return failures
}

// pruneConfigs drops the parsed .macserve.json files and skip paths
// comparisons of heads not observed.
func (p *Poller) pruneConfigs(observed map[string]bool) {
	for key := range p.configs {
		if !observed[key] {
			delete(p.configs, key)
		}
	}
	for key := range p.scopes {
		if !observed[key] {
			delete(p.scopes, key)
		}
	}
}

// ownerGoverned reports whether stored runs of repository ID id, admitted
// under names, belong to an owner-form policy's reconciliation: the ID is not
// pinned by a repository-form policy and some name is of an owner-form owner
// and not a repository-form policy's name.
func (p *Poller) ownerGoverned(id int64, names []string) bool {
	if p.pinned[id] {
		return false
	}
	for _, name := range names {
		owner, _, _ := strings.Cut(name, "/")
		if _, ok := p.owners[owner]; !ok {
			continue
		}
		if _, ok := p.policies[name]; !ok {
			return true
		}
	}
	return false
}

// retire ends a departed owner-form repository's current runs: its unfinished
// jobs are cancelled and its run snapshot is emptied for retention.
func (p *Poller) retire(ctx context.Context, repositoryID int64) error {
	now := p.options.Now().UTC()
	runs, err := p.options.Store.GitHubActiveRuns(ctx, repositoryID)
	if err != nil {
		return err
	}
	for _, run := range runs {
		if run.JobID == "" {
			continue
		}
		job, err := p.options.Store.Get(ctx, run.JobID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		if job.State.Terminal() {
			continue
		}
		if _, err = p.options.Store.Cancel(ctx, job.ID, "GitHub repository left its owner policy", model.CancelReason{Source: model.CancelGitHub, Detail: ErrIneligible.Error()}, now); err != nil {
			return err
		}
	}
	return p.options.Store.MaintainGitHub(ctx, repositoryID, map[string]bool{}, now)
}

func eligible(policy githubwire.Policy, pull githubapi.PullRequest) bool {
	return pull.Number > 0 && pull.State == "open" && shaPattern.MatchString(pull.HeadSHA) && pull.HeadRepositoryID == policy.RepositoryID && slices.Contains(policy.AuthorIDs, pull.AuthorID) && slices.Contains(policy.BaseBranches, pull.BaseRef)
}

// recipe returns the admitted recipe snapshot that profile id names for the
// policy repository: an explicit profile of that repository, or a template
// whose owners include the repository owner while the repository has no
// explicit profile of the template's kind. A pull request never selects an
// ios_archive template: a release archive is admitted only at the default
// branch's head through the private API.
func (p *Poller) recipe(policy githubwire.Policy, id string) (model.Profile, bool) {
	if profile, ok := p.recipes[id]; ok {
		return profile, !policy.OwnerScoped() && profile.Repo == policy.Repository
	}
	template, ok := p.tmpls[id]
	if !ok || template.Kind == model.IOSArchive {
		return model.Profile{}, false
	}
	owner, _, _ := strings.Cut(policy.Repository, "/")
	if !slices.Contains(template.Owners, owner) {
		return model.Profile{}, false
	}
	for _, explicit := range p.recipes {
		if explicit.Repo == policy.Repository && explicit.Kind == template.Kind {
			return model.Profile{}, false
		}
	}
	return profiles.TemplateSnapshot(template, policy.Repository), true
}

// headConfig is what a head's .macserve.json says: config is nil when the
// file is missing or invalid, and problem is the check text that says why an
// existing file is invalid.
type headConfig struct {
	config  *model.RepoConfig
	problem string
}

// maxConfigProblem bounds the part of a check's text that a head's file
// determines, well within store.MaxReasonBytes.
const maxConfigProblem = 1024

// repoConfig is the head's parsed .macserve.json. A head's file is immutable
// within its repository, so the result is cached while the head is observed.
func (p *Poller) repoConfig(ctx context.Context, policy githubwire.Policy, sha string, observed map[string]bool) (headConfig, error) {
	key := strconv.FormatInt(policy.RepositoryID, 10) + "/" + sha
	observed[key] = true
	config, cached := p.configs[key]
	if !cached {
		var err error
		if config, err = p.readRepoConfig(ctx, policy, sha); err != nil {
			return headConfig{}, err
		}
		p.configs[key] = config
	}
	return config, nil
}

// readRepoConfig is repoConfig without the cache, for callers that do not
// hold mu.
func (p *Poller) readRepoConfig(ctx context.Context, policy githubwire.Policy, sha string) (config headConfig, err error) {
	data, found, err := p.options.Client.RegularFile(ctx, policy.Repository, sha, profiles.RepoConfigFile, profiles.MaxRepoConfigBytes)
	if err != nil && !errors.Is(err, githubapi.ErrUnusableFile) {
		return headConfig{}, err
	}
	if found {
		var parsed model.RepoConfig
		if parsed, err = profiles.ParseRepoConfig(data); err == nil {
			config.config = &parsed
		}
	}
	if err != nil {
		problem := strings.TrimPrefix(err.Error(), profiles.ErrRepoConfig.Error()+": ")
		config.problem = "PR head's .macserve.json is invalid: " + store.BoundUTF8(strings.ToValidUTF8(problem, "\uFFFD"), maxConfigProblem)
	}
	return config, nil
}

// selectProfile is the first owner-form policy template whose snapshot the
// head's .macserve.json derives a recipe for, exactly as the worker will; ""
// when the file is missing or admits none. For an invalid file it is the first
// template the repository may use, and problem says what is wrong: the head
// gets that template's check, blocked, and no job. The selection always uses
// the governing policy, which a transfer or rename may change.
func (p *Poller) selectProfile(ctx context.Context, policy githubwire.Policy, sha string, observed map[string]bool) (profile, problem string, err error) {
	head, err := p.repoConfig(ctx, policy, sha, observed)
	if err != nil || head.config == nil && head.problem == "" {
		return "", "", err
	}
	for _, id := range policy.Profiles {
		snapshot, ok := p.recipe(policy, id)
		if !ok {
			continue
		}
		if head.config == nil {
			return id, head.problem, nil
		}
		if _, err := profiles.Derive(snapshot, *head.config); err == nil {
			return id, "", nil
		}
	}
	return "", "", nil
}

// matrixTemplate reports a recipe that runs only as policy matrix entries: a
// simulator test or script template, which needs a shard and a simulator.
func matrixTemplate(recipe model.Profile) bool {
	return recipe.Template != nil && recipe.Kind.UsesSimulator()
}

// admission is the run of profileID and shard at pull's head: shard "" for a
// profile that is not a matrix template, else the shard of one of the
// policy's matrix entries for it, whose simulator the job runs on. Any other
// combination is ErrIneligible. A matrix run's job gets the entry's
// timeout_seconds or else the template's maximum timeout, the owner-approved
// bound, not its default: one shard of UI tests or a script runs far longer
// than a build. A profile some matrix entry names as its build
// (Policy.Producer) is admitted as a build-for-testing producer. products is
// the test products the job of an entry with a build runs from (nil for any
// other run, and to compute only the run): the run is the same whichever
// producer attempt's products its job names, so its key binds the entry's
// build but not the products.
func (p *Poller) admission(policy githubwire.Policy, pull githubapi.PullRequest, profileID, shard string, products *model.ProductsRef) (store.GitHubAdmission, error) {
	profile, ok := p.recipe(policy, profileID)
	if !ok || !slices.Contains(policy.Profiles, profileID) || matrixTemplate(profile) != (shard != "") {
		return store.GitHubAdmission{}, ErrIneligible
	}
	request := model.Request{Repo: policy.Repository, SHA: pull.HeadSHA, Kind: profile.Kind, Profile: profile.ID, Xcode: profile.Xcode, Simulator: profile.Simulator, Flutter: profiles.RequestFlutter(profile), Context: model.RequestContext{PullRequest: pull.Number}}
	var entry githubwire.MatrixEntry
	if shard != "" {
		i := slices.IndexFunc(policy.Matrix, func(e githubwire.MatrixEntry) bool { return e.Profile == profileID && e.Shard == shard })
		if i < 0 {
			return store.GitHubAdmission{}, ErrIneligible
		}
		entry = policy.Matrix[i]
		request.Shard, request.Simulator = shard, &entry.Simulator
		request.TimeoutSeconds = profile.MaxTimeoutSeconds
		if entry.TimeoutSeconds > 0 {
			request.TimeoutSeconds = entry.TimeoutSeconds
		}
	} else {
		request.BuildForTesting = policy.Producer(profileID)
	}
	if products != nil && entry.Build == "" {
		return store.GitHubAdmission{}, ErrIneligible
	}
	admission, err := p.options.Profiles.Resolve(request)
	if err != nil {
		return store.GitHubAdmission{}, err
	}
	runtime := ""
	if profile.Simulator != nil {
		runtime = profile.Simulator.RuntimeBuild
	}
	// JSON length-prefixing prevents ambiguity between arbitrary configured pins.
	fields := []any{policy.RepositoryID, pull.HeadSHA, profile.ID, admission.ProfileDigest, profile.Xcode.Build, runtime, policy.PolicyRevision}
	if policy.OwnerScoped() {
		// An owner-form run binds its policy identity (owner login and
		// account ID) and the repository name its job fetches: a transfer
		// or rename admits a new run instead of continuing a stale one.
		fields = append(fields, "owner", policy.Owner, policy.OwnerID, policy.Repository)
	}
	if request.BuildForTesting {
		// A producer is another run than the plain build of the profile:
		// naming a build in the matrix (or no longer) admits it afresh.
		fields = append(fields, "build_for_testing")
	}
	if shard != "" {
		// A matrix run binds its entry: another shard or simulator is
		// another run with its own check. It binds its job's timeout too, so
		// a job admitted with another timeout (before matrix runs got the
		// template's maximum) is superseded and the run admitted afresh.
		fields = append(fields, "matrix", shard, entry.Simulator.Runtime, entry.Simulator.RuntimeBuild, entry.Simulator.DeviceType, admission.Request.TimeoutSeconds)
		if entry.Tier != "" {
			// A tiered run binds its tier, which names its check: an entry
			// moved to the other tier is another run, never a renamed one.
			fields = append(fields, "tier", entry.Tier)
		}
		if entry.Build != "" {
			// A consumer binds its producer's logical run (its key: the
			// build profile, its recipe digest and pins at this head), not
			// an attempt or its products: a rerun of the same build keeps
			// the consumer's run, while an entry that starts or stops
			// consuming test products, or a change of the producer's recipe
			// (a new template version, say), is another run, and the
			// consumer jobs of the old recipe stop being current.
			producer, err := p.admission(policy, pull, entry.Build, "", nil)
			if err != nil {
				return store.GitHubAdmission{}, err
			}
			fields = append(fields, "build", entry.Build, producer.Run.Key)
		}
	}
	data, err := json.Marshal(fields)
	if err != nil {
		return store.GitHubAdmission{}, err
	}
	digest := sha256.Sum256(data)
	if products != nil {
		// The job runs from the products: its recipe and digests are those
		// of the request naming them.
		request.Products = products
		if admission, err = p.options.Profiles.Resolve(request); err != nil {
			return store.GitHubAdmission{}, err
		}
	}
	input := store.GitHubAdmission{Run: store.GitHubRun{Key: hex.EncodeToString(digest[:]), RepositoryID: policy.RepositoryID, Repository: policy.Repository, SHA: pull.HeadSHA, Profile: profile.ID, Shard: shard, PolicyRevision: policy.PolicyRevision}, Admission: admission, PullRequest: pull.Number, Mode: "ensure"}
	if request.BuildForTesting {
		// The run may take over an equivalent build that already succeeded
		// (under an earlier policy revision, say), but only one whose signed
		// receipt publishes as this run's success.
		input.Reusable = func(job model.Job, attemptID string) bool {
			raw, _, err := publicReceipt(job)
			if err != nil {
				return false
			}
			_, ok := p.signedSuccess(job, policy.RepositoryID, attemptID, raw)
			return ok
		}
	}
	return input, nil
}

// verifyRepository reads the policy repository by name and returns its
// current effective policy, ErrIneligible when the configured policy no
// longer governs it under that name and ID.
func (p *Poller) verifyRepository(ctx context.Context, policy githubwire.Policy) (githubwire.Policy, error) {
	repository, err := p.options.Client.Repository(ctx, policy.Repository)
	if err != nil {
		return githubwire.Policy{}, err
	}
	configured := policy
	if policy.OwnerScoped() {
		configured = p.owners[policy.Owner]
	}
	current, ok := p.target(configured, repository)
	if !ok || current.RepositoryID != policy.RepositoryID || current.Repository != policy.Repository {
		return githubwire.Policy{}, ErrIneligible
	}
	return current, nil
}

// pollOwnerRepository enrolls the eligible heads of one owner-form
// repository. Pull mode only: no machine comments are read, and heads that
// are ineligible or that no template admits get no run and no check. A head
// whose .macserve.json is invalid gets a blocked run whose check says why.
func (p *Poller) pollOwnerRepository(ctx context.Context, policy githubwire.Policy, observed map[string]bool) error {
	delete(p.idle, policy.RepositoryID)
	cursor, pulls, reconcile, now, err := p.pulls(ctx, policy)
	if err != nil {
		return err
	}
	var failures []error
	currentKeys := make(map[string]bool)
	for _, pull := range pulls {
		if !shaPattern.MatchString(pull.HeadSHA) {
			continue
		}
		allowed := eligible(policy, pull)
		if err = p.options.Store.ObserveGitHubHead(ctx, policy.RepositoryID, pull.Number, pull.HeadSHA, allowed, now); err != nil {
			return atHead(pull, githubwire.MatrixEntry{}, err)
		}
		if !allowed {
			continue
		}
		profile, problem, err := p.selectProfile(ctx, policy, pull.HeadSHA, observed)
		if err != nil {
			return atHead(pull, githubwire.MatrixEntry{}, err)
		}
		if profile == "" {
			continue
		}
		input, err := p.admission(policy, pull, profile, "", nil)
		if err != nil {
			return atHead(pull, githubwire.MatrixEntry{Profile: profile}, err)
		}
		currentKeys[input.Run.Key] = problem == ""
		if problem != "" {
			err = p.options.Store.BlockGitHub(ctx, input.Run, problem, now)
		} else {
			_, err = p.options.Store.AdmitGitHub(ctx, input, now)
		}
		if err != nil {
			failures = append(failures, atHead(pull, githubwire.MatrixEntry{Profile: profile}, err))
		}
	}
	more, err := p.maintain(ctx, policy, reconcile, currentKeys, now)
	if err != nil {
		return err
	}
	failures = append(failures, more...)
	if err = p.options.Store.SaveGitHubCursor(ctx, policy.RepositoryID, cursor); err != nil {
		failures = append(failures, err)
	}
	// Jobs of closed pull requests were cancelled above unless that failed.
	if len(pulls) == 0 && len(failures) == 0 {
		p.idle[policy.RepositoryID] = now
	}
	return errors.Join(failures...)
}

// pulls returns the repository's open pull requests, from a conditional list
// (the durable snapshot on 304) or a full list every 15 minutes; the cursor
// recording the list's ETag and full time; and whether the list was full and
// fresh, which reconciles current publications.
func (p *Poller) pulls(ctx context.Context, policy githubwire.Policy) (store.GitHubCursor, []githubapi.PullRequest, bool, time.Time, error) {
	cursor, err := p.options.Store.GitHubCursor(ctx, policy.RepositoryID)
	if err != nil {
		return cursor, nil, false, time.Time{}, err
	}
	now := p.options.Now().UTC()
	etag := cursor.ETag
	full := cursor.FullAt.IsZero() || now.Sub(cursor.FullAt) >= 15*time.Minute
	if full {
		etag = ""
	}
	pulls, next, unchanged, err := p.options.Client.ListPulls(ctx, policy.Repository, etag)
	if err != nil {
		return cursor, nil, false, now, err
	}
	if unchanged {
		if len(cursor.Pulls) == 0 {
			return cursor, nil, false, now, errors.New("GitHub conditional response has no durable snapshot")
		}
		if err = json.Unmarshal(cursor.Pulls, &pulls); err != nil {
			return cursor, nil, false, now, err
		}
	} else {
		cursor.Pulls, err = json.Marshal(pulls)
		if err != nil {
			return cursor, nil, false, now, err
		}
		cursor.ETag = next
	}
	if full && !unchanged {
		cursor.FullAt = now
	}
	return cursor, pulls, full && !unchanged, now, nil
}

// maintain replaces the repository's current-run snapshot, repairs current
// publications after a full list and revalidates active jobs even after a
// 304: list caching must not prolong execution of a closed, forked or
// superseded head. err is a store failure that ends the repository's poll.
func (p *Poller) maintain(ctx context.Context, policy githubwire.Policy, reconcile bool, currentKeys map[string]bool, now time.Time) (failures []error, err error) {
	if err = p.options.Store.MaintainGitHub(ctx, policy.RepositoryID, currentKeys, now); err != nil {
		return nil, err
	}
	if reconcile {
		if err = p.options.Store.ReconcileGitHubPublications(ctx, policy.RepositoryID, now); err != nil {
			failures = append(failures, err)
		}
	}
	runs, err := p.options.Store.GitHubActiveRuns(ctx, policy.RepositoryID)
	if err != nil {
		return nil, err
	}
	for _, run := range runs {
		if run.JobID == "" {
			continue
		}
		job, err := p.options.Store.Get(ctx, run.JobID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if job.State.Terminal() {
			continue
		}
		// A run admitted under another name of this repository ID (renamed or
		// transferred since) fetches a name that no longer governs it.
		err = ErrIneligible
		if run.Repository == policy.Repository {
			err = p.checkDispatch(ctx, job)
		}
		if errors.Is(err, ErrIneligible) {
			_, err = p.options.Store.Cancel(ctx, job.ID, "GitHub head superseded or ineligible", model.CancelReason{Source: model.CancelGitHub, Detail: err.Error()}, now)
		}
		if err != nil {
			failures = append(failures, err)
		}
	}
	return failures, nil
}

func (p *Poller) pollRepository(ctx context.Context, policy githubwire.Policy, observed map[string]bool) error {
	if _, err := p.verifyRepository(ctx, policy); err != nil {
		return err
	}
	cursor, pulls, reconcile, now, err := p.pulls(ctx, policy)
	if err != nil {
		return err
	}
	var failures []error
	eligibleHeads := make(map[string]bool)
	currentKeys := make(map[string]bool)
	holdbacks := make(map[string]holdbackOutcome)
	var held []heldEntry
	for _, pull := range pulls {
		if eligible(policy, pull) {
			eligibleHeads[pull.HeadSHA] = true
		}
	}
	for _, pull := range pulls {
		allowed := eligible(policy, pull)
		if !shaPattern.MatchString(pull.HeadSHA) {
			continue
		}
		if err = p.options.Store.ObserveGitHubHead(ctx, policy.RepositoryID, pull.Number, pull.HeadSHA, allowed, now); err != nil {
			return atHead(pull, githubwire.MatrixEntry{}, err)
		}
		if !allowed && eligibleHeads[pull.HeadSHA] {
			continue
		}
		for _, run := range policyRuns(policy) {
			input, err := p.admission(policy, pull, run.Profile, run.Shard, nil)
			if err != nil {
				return atHead(pull, run, err)
			}
			if run.Shard != "" && allowed {
				if policy.HoldsBack(run.Tier, pull.Draft, pull.Labels) {
					recordHoldback(holdbacks, input.Run.Key, holdbackHeld)
					held = append(held, heldEntry{pull: pull, entry: run, input: input})
					continue
				}
				failure, err := p.admitMatrix(ctx, policy, pull, run, input, observed, currentKeys, holdbacks, now)
				if err != nil {
					return atHead(pull, run, err)
				}
				if failure != nil {
					failures = append(failures, atHead(pull, run, failure))
				}
				continue
			}
			if allowed && policy.ProfileSkipPaths {
				skipped, failure, err := p.skipRun(ctx, policy, pull, run, input, observed, currentKeys, now)
				if err != nil {
					return atHead(pull, run, err)
				}
				if skipped {
					if failure != nil {
						failures = append(failures, atHead(pull, run, failure))
					}
					continue
				}
			}
			if !allowed && run.Shard != "" && policy.HoldsBack(run.Tier, pull.Draft, pull.Labels) {
				// A draft gets no check of a held-back entry, so no refusal
				// either: it would outlive a retarget to an allowed base. A
				// check the head already has, whichever policy revision or
				// pins its run had, is still replaced by the refusal. Not so
				// after the entry moved to another tier: its check has another
				// name then, and the old one is no longer a policy check.
				runs, err := p.options.Store.GitHubRunsByHead(ctx, policy.RepositoryID, "", pull.HeadSHA, run.Profile, run.Shard)
				if err != nil {
					return atHead(pull, run, err)
				}
				if len(runs) == 0 {
					continue
				}
			}
			problem := "PR head does not satisfy repository admission policy"
			if allowed {
				if problem, err = p.templateProblem(ctx, policy, input, observed); err != nil {
					return atHead(pull, run, err)
				}
			}
			currentKeys[input.Run.Key] = problem == ""
			if problem == "" {
				_, err = p.options.Store.AdmitGitHub(ctx, input, now)
			} else {
				err = p.options.Store.BlockGitHub(ctx, input.Run, problem, now)
			}
			if err != nil {
				failures = append(failures, atHead(pull, run, err))
			}
		}
	}
	more, err := p.holdBack(ctx, policy, held, observed, currentKeys, holdbacks, now)
	if err != nil {
		return err
	}
	failures = append(failures, more...)
	for key, outcome := range holdbacks {
		if outcome != holdbackHeld {
			continue
		}
		if _, err := p.options.Store.DeclineGitHubInfraRetry(ctx, key); err != nil {
			return err
		}
	}
	more, err = p.maintain(ctx, policy, reconcile, currentKeys, now)
	if err != nil {
		return err
	}
	failures = append(failures, more...)
	// Bootstrap deliberately excludes old machine requests. Persist the lower
	// bound before fetching so failures/restarts cannot slide it past requests.
	if cursor.CommentsSince.IsZero() {
		cursor.CommentsSince = now.Add(-24 * time.Hour)
	}
	if cursor.CommentsPage == 0 {
		cursor.CommentsPage = 1
		cursor.CommentsScanAt = now
		// Complete pages, not a bounded aggregate scan, are checkpointed. Only
		// finishing the scan advances its fixed time watermark; ongoing arrivals
		// are then covered by the next scan and its overlap.
	}
	if err = p.options.Store.SaveGitHubCursor(ctx, policy.RepositoryID, cursor); err != nil {
		return err
	}
	comments, nextPage, err := p.options.Client.CommentsPage(ctx, policy.Repository, cursor.CommentsSince.Add(-2*time.Minute), cursor.CommentsPage)
	if err != nil {
		return errors.Join(append(failures, err)...)
	}
	commentsOK := true
	// Deterministic oldest-first admission also makes bounded reruns fair when
	// API pagination or timestamps put the same overlap window in another order.
	slices.SortFunc(comments, func(a, b githubapi.Comment) int {
		if a.ID < b.ID {
			return -1
		}
		if a.ID > b.ID {
			return 1
		}
		return 0
	})
	for _, comment := range comments {
		if err = p.acceptComment(ctx, policy, comment, observed, now); err != nil {
			var lookup *commentLookupError
			if errors.As(err, &lookup) {
				// Skip even transient lookup failures: one bad issue/PR must not
				// pin intake. The normal overlap may revisit it; no retry is owed.
				log.Printf("GitHub comment skipped: repository=%s comment=%d pull=%d lookup: %v", policy.Repository, comment.ID, comment.PullRequest, lookup)
				failures = append(failures, err)
				continue
			}
			if errors.Is(err, store.ErrConflict) || errors.Is(err, store.ErrCorrelationLimit) || errors.Is(err, store.ErrRerunLimit) || errors.Is(err, ErrIneligible) {
				continue
			}
			commentsOK = false
			failures = append(failures, err)
			break
		}
	}
	if commentsOK {
		cursor.CommentsPage = nextPage
		if nextPage == 0 {
			cursor.CommentsSince = cursor.CommentsScanAt
			cursor.CommentsScanAt = time.Time{}
		}
	}
	// Failed comment admissions retain their cursor; previously accepted requests
	// remain idempotent when the overlap window is retried.
	if err = p.options.Store.SaveGitHubCursor(ctx, policy.RepositoryID, cursor); err != nil {
		failures = append(failures, err)
	}
	return errors.Join(failures...)
}

// policyRuns is the runs each head of a repository-form policy gets: one per
// profile that is not a matrix template (shard ""), in profile order, then
// one per matrix entry, in matrix order.
func policyRuns(policy githubwire.Policy) []githubwire.MatrixEntry {
	runs := make([]githubwire.MatrixEntry, 0, len(policy.Profiles)+len(policy.Matrix))
	for _, id := range policy.Profiles {
		if !slices.ContainsFunc(policy.Matrix, func(entry githubwire.MatrixEntry) bool { return entry.Profile == id }) {
			runs = append(runs, githubwire.MatrixEntry{Profile: id})
		}
	}
	return append(runs, policy.Matrix...)
}

// admitMatrix admits one matrix entry's run at an eligible head that
// matrix_skip_drafts does not hold back from it (holdBack has those).
// A head the policy's matrix_skip_paths or the entry's skip_paths skips gets
// the run skipped, a neutral check and no job, unless the run already has a
// job (admitted before, or by an owner rerun), which it keeps. The skip comes
// first: a skipped run starts no job, so it needs no shard, and a skip-only
// head stays mergeable when the policy gains an entry its .macserve.json
// predates. Otherwise a head whose .macserve.json
// does not declare the entry's shard for the template's kind, or from which
// the worker could not derive the entry's recipe, gets the run blocked: an
// action_required check and no job (a job already started is cancelled).
// An entry with a build is admitted from its producer's test products
// (admitConsumer).
// failure is a store refusal the poll reports and continues past; err ends
// the repository's poll.
// holdbackOutcome tracks a run key's matrix holdback state across all eligible
// PRs sharing that run key in a poll cycle. Precedence is ordered so any
// permitting PR overrides a held-back sibling: permitted > held > none.
type holdbackOutcome uint8

const (
	holdbackNone holdbackOutcome = iota
	holdbackHeld
	holdbackPermitted
)

func recordHoldback(outcomes map[string]holdbackOutcome, key string, outcome holdbackOutcome) {
	if outcome > outcomes[key] {
		outcomes[key] = outcome
	}
}

func (p *Poller) admitMatrix(ctx context.Context, policy githubwire.Policy, pull githubapi.PullRequest, entry githubwire.MatrixEntry, input store.GitHubAdmission, observed map[string]bool, currentKeys map[string]bool, holdbacks map[string]holdbackOutcome, now time.Time) (failure, err error) {
	key := input.Run.Key
	recordHoldback(holdbacks, key, holdbackPermitted)
	config, err := p.repoConfig(ctx, policy, pull.HeadSHA, observed)
	if err != nil {
		return nil, err
	}
	if skipped, failure, err := p.skipRun(ctx, policy, pull, entry, input, observed, currentKeys, now); skipped || err != nil {
		return failure, err
	}
	if reason := configProblem(config, input.Admission.Profile); reason != "" {
		currentKeys[key] = false
		return p.options.Store.BlockGitHub(ctx, input.Run, reason, now), nil
	}
	currentKeys[key] = true
	if entry.Build != "" {
		return p.admitConsumer(ctx, policy, pull, entry, input, now)
	}
	_, failure = p.options.Store.AdmitGitHub(ctx, input, now)
	return failure, nil
}

// heldEntry is a matrix entry that matrix_skip_drafts holds pull's head back
// from (Policy.HoldsBack: an untiered or full entry of a draft without the
// full-tier label).
type heldEntry struct {
	pull  githubapi.PullRequest
	entry githubwire.MatrixEntry
	input store.GitHubAdmission
}

// holdBack handles the held entries once every pull request of the cycle was
// seen. It starts no job. A run that a pull request which is not held back
// shares is that one's alone. Otherwise a run every holding pull request skips
// is skipped at once (it needs no job), and any other run the head already has
// stays current, except a skipped one that is no longer skipped (its base
// changed): its neutral check would pass branch protection, so it is blocked
// until a trigger admits it. A run blocked for any reason stays blocked, but
// says that the draft holds it back. A failed comparison says nothing about
// the files: it unskips no run and is asked again next cycle.
func (p *Poller) holdBack(ctx context.Context, policy githubwire.Policy, held []heldEntry, observed, currentKeys map[string]bool, holdbacks map[string]holdbackOutcome, now time.Time) (failures []error, err error) {
	unskipped, unknown := make(map[string]bool), make(map[string]bool)
	for _, h := range held {
		key := h.input.Run.Key
		if holdbacks[key] != holdbackHeld || p.skipSummary(ctx, policy, h.pull, h.entry, observed) != "" {
			continue
		}
		if p.scopes[scopeKey(policy, h.pull)].failed {
			unknown[key] = true
		} else {
			unskipped[key] = true
		}
	}
	for _, h := range held {
		scope := scopeKey(policy, h.pull)
		if unknown[h.input.Run.Key] && p.scopes[scope].failed {
			delete(p.scopes, scope)
		}
	}
	for _, h := range held {
		key := h.input.Run.Key
		if holdbacks[key] != holdbackHeld {
			continue
		}
		var failure error
		if !unskipped[key] && !unknown[key] {
			var skipped bool
			if skipped, failure, err = p.skipRun(ctx, policy, h.pull, h.entry, h.input, observed, currentKeys, now); err != nil {
				return failures, atHead(h.pull, h.entry, err)
			}
			if skipped {
				if failure != nil {
					failures = append(failures, atHead(h.pull, h.entry, failure))
				}
				continue
			}
		}
		existing, err := p.options.Store.GitHubRun(ctx, key)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return failures, atHead(h.pull, h.entry, err)
		}
		if existing.Blocked != "" || existing.Skipped != "" && unskipped[key] {
			currentKeys[key] = false
			if err = p.options.Store.BlockGitHub(ctx, h.input.Run, "This check does not run while the pull request is a draft.", now); err != nil {
				failures = append(failures, atHead(h.pull, h.entry, err))
			}
			continue
		}
		currentKeys[key] = true
	}
	return failures, nil
}

// supply is a consumer entry's view of its build-for-testing producer run
// at a head. Exactly one holds: products is the retained test products of
// the run's succeeded current job, ready to run from; evicted, that job
// succeeded but the products pool no longer holds its products, or
// retention pruned the job; blocked, why its consumers cannot run (the job
// failed, timed out, was cancelled or expired, or succeeded without sealed
// products, or the run is blocked); otherwise the consumers wait for the
// producer (no run or job yet, or an unfinished job).
type supply struct {
	producer store.GitHubAdmission
	run      store.GitHubRun
	products *model.ProductsRef
	evicted  bool
	blocked  string
}

// supply reads the producer run of build at pull's head.
func (p *Poller) supply(ctx context.Context, policy githubwire.Policy, pull githubapi.PullRequest, build string) (supply, error) {
	producer, err := p.admission(policy, pull, build, "", nil)
	if err != nil {
		return supply{}, err
	}
	s := supply{producer: producer, run: producer.Run}
	run, err := p.options.Store.GitHubRun(ctx, producer.Run.Key)
	if errors.Is(err, store.ErrNotFound) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	s.run = run
	name := githubwire.CheckName(build, "", "")
	if run.Blocked != "" {
		s.blocked = fmt.Sprintf("Build %s is blocked (%s), so there are no test products to run this shard from.", name, run.Blocked)
		return s, nil
	}
	if run.JobID == "" {
		return s, nil
	}
	job, err := p.options.Store.Get(ctx, run.JobID)
	if errors.Is(err, store.ErrNotFound) {
		// Retention pruned its ended job, and with it the products'
		// provenance (a draft held at one head past the metadata window):
		// like evicted products, a due consumer rebuilds the producer.
		s.evicted = true
		return s, nil
	}
	if err != nil {
		return s, err
	}
	switch {
	case !job.State.Terminal():
	case job.State != model.Succeeded:
		s.blocked = fmt.Sprintf("Build job %s %s (%s); no test products to run this shard from. A successful rerun of the build unblocks it.", job.ID, job.State, name)
	default:
		ref, err := store.ProducerProducts(job)
		if err != nil {
			s.blocked = fmt.Sprintf("Build job %s (%s) succeeded without sealed test products; no test products to run this shard from.", job.ID, name)
			return s, nil
		}
		product, err := p.options.Store.GetProduct(ctx, ref.SHA256)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return s, err
		}
		if err != nil || product.EvictedAt != nil {
			s.evicted = true
			return s, nil
		}
		s.products = &ref
	}
	return s, nil
}

// admitConsumer admits the run (input) of a matrix entry with a build from
// its producer's test products. With the products ready the run is admitted
// with them, which starts its first attempt or an automatic rerun. Without
// them a run that has an attempt keeps it; one that has none waits for the
// producer (a queued "Waiting for build" check and no job) or, when the
// producer failed, is blocked (action_required); every poll re-evaluates,
// so a successful build rerun unblocks it. When products a due run
// (GitHubRunDue) needs were evicted, the producer is rebuilt (bounded at two
// rebuilds per run in any hour); at the bound a jobless run is blocked until
// a rebuild is allowed again or the owner reruns the build.
func (p *Poller) admitConsumer(ctx context.Context, policy githubwire.Policy, pull githubapi.PullRequest, entry githubwire.MatrixEntry, input store.GitHubAdmission, now time.Time) (failure, err error) {
	s, err := p.supply(ctx, policy, pull, entry.Build)
	if err != nil {
		return nil, err
	}
	if s.products != nil {
		input, err = p.admission(policy, pull, entry.Profile, entry.Shard, s.products)
		if err != nil {
			return nil, err
		}
		_, failure = p.options.Store.AdmitGitHub(ctx, input, now)
		return failure, nil
	}
	due, err := p.options.Store.GitHubRunDue(ctx, input.Run.Key)
	if err != nil || !due {
		return nil, err
	}
	if s.evicted {
		rebuild := s.producer
		rebuild.Mode = "rebuild"
		if _, err := p.options.Store.AdmitGitHub(ctx, rebuild, now); errors.Is(err, store.ErrRerunLimit) {
			s.blocked = fmt.Sprintf("Build job %s's test products were evicted from the products pool and its automatic rebuilds reached their limit of two per hour; a later poll rebuilds it, or rerun the build.", s.run.JobID)
		} else if err != nil && !errors.Is(err, store.ErrFull) {
			failure = err
		}
	}
	existing, err := p.options.Store.GitHubRun(ctx, input.Run.Key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err == nil && existing.JobID != "" {
		// An ended attempt awaiting automatic rerun stays current (with any
		// pending infra-retry decision intact) until products are ready, when
		// an ensure admission reruns it.
		return failure, nil
	}
	if s.blocked != "" {
		return errors.Join(failure, p.options.Store.BlockGitHub(ctx, input.Run, s.blocked, now)), nil
	}
	return errors.Join(failure, p.options.Store.AwaitGitHub(ctx, input.Run, s.producer.Run.Key, pull.Number, now)), nil
}

// skipRun skips entry's run at pull's head when skipSummary selects every
// changed file and the run has no job yet (admitted before, or by an owner
// rerun). skipped reports that the run was skipped so the caller does not
// admit it; failure is a store refusal the poll reports and continues past;
// err ends the repository's poll.
func (p *Poller) skipRun(ctx context.Context, policy githubwire.Policy, pull githubapi.PullRequest, entry githubwire.MatrixEntry, input store.GitHubAdmission, observed map[string]bool, currentKeys map[string]bool, now time.Time) (skipped bool, failure, err error) {
	summary := p.skipSummary(ctx, policy, pull, entry, observed)
	if summary == "" {
		return false, nil, nil
	}
	existing, err := p.options.Store.GitHubRun(ctx, input.Run.Key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return false, nil, err
	}
	if err == nil && existing.JobID != "" {
		return false, nil, nil
	}
	currentKeys[input.Run.Key] = true
	return true, p.options.Store.SkipGitHub(ctx, input.Run, pull.Number, summary, now), nil
}

// skipSummary is why the policy's matrix_skip_paths, or else entry's own
// skip_paths, skips entry at pull's head, "" to run it. Both decide from
// GitHub's comparison of the head with its base commit, read once per head
// and base and cached while the head is observed (a failed one of a held-back
// head only for the cycle, holdBack). Any doubt runs the entry:
// no base commit, a failed comparison (logged), and every case scopeSummary
// refuses.
func (p *Poller) skipSummary(ctx context.Context, policy githubwire.Policy, pull githubapi.PullRequest, entry githubwire.MatrixEntry, observed map[string]bool) string {
	if policy.MatrixSkipPaths == nil && entry.SkipPaths == nil {
		return ""
	}
	key := scopeKey(policy, pull)
	observed[key] = true
	scope, ok := p.scopes[key]
	if !ok {
		files, complete, err := p.options.Client.CompareFiles(ctx, policy.Repository, pull.BaseSHA, pull.HeadSHA)
		if err != nil {
			scope.failed = true
			log.Printf("GitHub matrix skip paths comparison failed, skipping nothing: repository=%s pull=%d head=%s: %v", policy.Repository, pull.Number, pull.HeadSHA, err)
		} else {
			scope.files, scope.complete = files, complete
		}
		p.scopes[key] = scope
	}
	if !scope.complete {
		return ""
	}
	if policy.MatrixSkipPaths != nil {
		if summary := scopeSummary(*policy.MatrixSkipPaths, "the policy's matrix_skip_paths", scope.files); summary != "" {
			return summary
		}
	}
	if entry.SkipPaths != nil {
		return scopeSummary(*entry.SkipPaths, "the matrix entry's skip_paths", scope.files)
	}
	return ""
}

// scopeKey is the key of pull's head and base in p.scopes and among the
// observed heads: pull requests sharing a head may have different bases.
func scopeKey(policy githubwire.Policy, pull githubapi.PullRequest) string {
	return strconv.FormatInt(policy.RepositoryID, 10) + "/" + pull.HeadSHA + "/" + pull.BaseSHA
}

// scopeSummary is the neutral check summary of a complete comparison whose
// every file is selected by paths (named by field), "" otherwise. An added,
// modified or removed file is selected when paths matches its path; a renamed
// file only when paths matches both its previous and its new path. No changed
// file, a rename without its previous path, a previous path on any other
// status, and any copied, mode-changed, unchanged, unknown or unselected file
// run the matrix.
func scopeSummary(paths githubwire.SkipPaths, field string, files []githubapi.ChangedFile) string {
	if len(files) == 0 {
		return ""
	}
	var matched []string
	selected := func(name string) bool {
		glob, ok := paths.Match(name)
		if ok && !slices.Contains(matched, glob) {
			matched = append(matched, glob)
		}
		return ok
	}
	for _, file := range files {
		switch file.Status {
		case "added", "modified", "removed":
			if file.PreviousFilename != "" || !selected(file.Filename) {
				return ""
			}
		case "renamed":
			if file.PreviousFilename == "" || !selected(file.PreviousFilename) || !selected(file.Filename) {
				return ""
			}
		default:
			return ""
		}
	}
	return fmt.Sprintf("Not run: all %d changed files match %s (%s). No job ran, so this check is not test evidence.", len(files), field, strings.Join(matched, ", "))
}

// templateProblem is the check text of a run that is not a matrix entry's when
// its recipe is a template and the head's .macserve.json is invalid, else "".
func (p *Poller) templateProblem(ctx context.Context, policy githubwire.Policy, input store.GitHubAdmission, observed map[string]bool) (string, error) {
	if input.Admission.Profile.Template == nil {
		return "", nil
	}
	head, err := p.repoConfig(ctx, policy, input.Run.SHA, observed)
	if err != nil {
		return "", err
	}
	return configProblem(head, input.Admission.Profile), nil
}

// configProblem is why an admitted snapshot cannot run at a head whose
// .macserve.json is head (problem set: invalid; no config and no problem:
// missing), "" when it can. Only templates read the file, and only a matrix
// entry's shard needs one that declares it: profiles.Derive, which the worker
// repeats, is the one authority on which shards a file declares.
func configProblem(head headConfig, snapshot model.Profile) string {
	if snapshot.Template == nil {
		return ""
	}
	if head.problem != "" || snapshot.Shard == "" {
		return head.problem
	}
	if head.config == nil {
		return fmt.Sprintf("PR head has no .macserve.json, so template %s cannot run shard %q", snapshot.ID, snapshot.Shard)
	}
	if _, err := profiles.Derive(snapshot, *head.config); err != nil {
		return fmt.Sprintf("PR head's .macserve.json does not admit template %s shard %q: %v", snapshot.ID, snapshot.Shard, err)
	}
	return ""
}

func (p *Poller) acceptComment(ctx context.Context, policy githubwire.Policy, comment githubapi.Comment, observed map[string]bool, now time.Time) error {
	if policy.ActionsBotID == 0 || comment.AuthorID != policy.ActionsBotID || comment.AppID != 0 && (policy.ActionsAppID == 0 || comment.AppID != policy.ActionsAppID) || comment.ID <= 0 || comment.PullRequest <= 0 || comment.CreatedAt.IsZero() || !comment.CreatedAt.Equal(comment.UpdatedAt) {
		return nil
	}
	request, err := githubwire.ParseRequest(comment.Body)
	if err != nil {
		return nil
	}
	if !slices.Contains(policy.Profiles, request.Profile) {
		return nil
	}
	pull, err := p.options.Client.Pull(ctx, policy.Repository, comment.PullRequest)
	if err != nil {
		return &commentLookupError{err: err}
	}
	if !eligible(policy, pull) || pull.Number != comment.PullRequest || pull.HeadSHA != request.SHA {
		return ErrIneligible
	}
	input, err := p.admission(policy, pull, request.Profile, "", nil)
	if err != nil {
		return err
	}
	if problem, err := p.templateProblem(ctx, policy, input, observed); err != nil {
		return err
	} else if problem != "" {
		return ErrIneligible
	}
	digest := sha256.Sum256([]byte(comment.Body))
	input.Mode = request.Mode
	input.Request = &store.GitHubRequest{CommentID: comment.ID, RequestID: request.RequestID, BodySHA256: hex.EncodeToString(digest[:])}
	_, err = p.options.Store.AdmitGitHub(ctx, input, now)
	return err
}

// Rerun is the owner API's requested rerun (POST /v1/admin/github/rerun) of
// one run, named by repository (ID and/or name), head SHA, profile and, for a
// policy matrix entry's run, shard, with the comment mode=rerun rules: the
// head must still be an eligible open pull request head whose current
// admission is that run, the run's latest attempt must be terminal, and
// requested reruns are bounded at two per run in any hour. A matrix run that
// matrix_skip_drafts holds back at its draft head (Policy.HoldsBack) gets no
// new attempt (its current attempt is left alone). A skipped matrix run
// (matrix_skip_paths or its entry's skip_paths) starts its first attempt. A
// template's run at a head whose .macserve.json cannot run it gets none.
// The new attempt publishes to the run's check name. It returns the run and
// whether a new attempt started (false: the latest attempt is still queued or
// active). An unknown run is store.ErrNotFound, a head no longer eligible (or
// a draft or .macserve.json, as above) ErrIneligible, the bound
// store.ErrRerunLimit. A matrix run whose entry
// has a build reruns from its producer's retained test products:
// ErrNoProducts while the producer has none (unfinished, failed or evicted).
func (p *Poller) Rerun(ctx context.Context, repositoryID int64, repository, sha, profile, shard string, now time.Time) (store.GitHubRun, bool, error) {
	runs, err := p.options.Store.GitHubRunsByHead(ctx, repositoryID, repository, sha, profile, shard)
	if err != nil {
		return store.GitHubRun{}, false, err
	}
	if len(runs) == 0 {
		return store.GitHubRun{}, false, store.ErrNotFound
	}
	for _, run := range runs {
		policy, ok := p.runPolicy(run)
		if !ok || policy.PolicyRevision != run.PolicyRevision || !slices.Contains(policy.Profiles, run.Profile) {
			continue
		}
		if policy, err = p.verifyRepository(ctx, policy); errors.Is(err, ErrIneligible) {
			continue
		} else if err != nil {
			return store.GitHubRun{}, false, err
		}
		for _, number := range run.PullRequests {
			pull, err := p.options.Client.Pull(ctx, run.Repository, number)
			if err != nil {
				return store.GitHubRun{}, false, err
			}
			if !eligible(policy, pull) || pull.Number != number || pull.HeadSHA != run.SHA || run.Shard != "" && policy.HoldsBack(policy.Tier(run.Profile, run.Shard), pull.Draft, pull.Labels) {
				continue
			}
			input, err := p.admission(policy, pull, run.Profile, run.Shard, nil)
			if errors.Is(err, ErrIneligible) {
				continue
			} else if err != nil {
				return store.GitHubRun{}, false, err
			}
			if input.Run.Key != run.Key {
				continue
			}
			// The file before the products: a build that the file refuses
			// has none, and rerunning it would not help.
			if snapshot := input.Admission.Profile; snapshot.Template != nil {
				head, err := p.readRepoConfig(ctx, policy, run.SHA)
				if err != nil {
					return store.GitHubRun{}, false, err
				}
				if configProblem(head, snapshot) != "" {
					return store.GitHubRun{}, false, ErrIneligible
				}
			}
			if build := policy.Build(run.Profile, run.Shard); build != "" {
				s, err := p.supply(ctx, policy, pull, build)
				if err != nil {
					return store.GitHubRun{}, false, err
				}
				if s.products == nil {
					return store.GitHubRun{}, false, ErrNoProducts
				}
				if input, err = p.admission(policy, pull, run.Profile, run.Shard, s.products); err != nil {
					return store.GitHubRun{}, false, err
				}
			}
			input.Mode = "rerun"
			admitted, err := p.options.Store.AdmitGitHub(ctx, input, now)
			if err != nil {
				return store.GitHubRun{}, false, err
			}
			return admitted, admitted.JobID != run.JobID, nil
		}
	}
	return store.GitHubRun{}, false, ErrIneligible
}

func (p *Poller) BeforeDispatch(ctx context.Context, job model.Job) error {
	// Preparation has a finite budget. A transient API outage must not turn an
	// eligible queued head into a permanent authorization rejection.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := p.checkDispatch(ctx, job)
		if err == nil || errors.Is(err, ErrIneligible) {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		delay := p.options.PollInterval
		var remote *githubapi.Error
		if errors.As(err, &remote) {
			if remote.Status < 500 && remote.Status != 403 && remote.Status != 429 && remote.RetryAfter <= 0 {
				return err
			}
			delay = max(delay, remote.RetryAfter)
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// checkDispatch is deliberately one-shot: active-job polling must never wait
// on the preparation retry loop.
func (p *Poller) checkDispatch(ctx context.Context, job model.Job) error {
	run, err := p.options.Store.GitHubByJob(ctx, job.ID)
	if errors.Is(err, store.ErrNotFound) && !strings.HasPrefix(job.Principal, "github:") {
		return nil
	}
	if err != nil {
		return fmt.Errorf("GitHub provenance unavailable: %w", err)
	}
	policy, ok := p.runPolicy(run)
	if !ok || run.PolicyRevision != policy.PolicyRevision || run.Blocked != "" || !slices.Contains(policy.Profiles, run.Profile) {
		return ErrIneligible
	}
	if policy, err = p.verifyRepository(ctx, policy); err != nil {
		return err
	}
	for _, number := range run.PullRequests {
		pull, err := p.options.Client.Pull(ctx, run.Repository, number)
		if err != nil {
			return err
		}
		if eligible(policy, pull) && pull.Number == number && pull.HeadSHA == job.Request.SHA {
			// A consumer's recipe and digests are those of the products
			// its request names; the run is the same with any products.
			input, err := p.admission(policy, pull, job.Request.Profile, job.Request.Shard, job.Request.Products)
			if err != nil {
				return err
			}
			if input.Run.Key == run.Key && input.Admission.ProfileDigest == job.ProfileDigest {
				return nil
			}
		}
	}
	return ErrIneligible
}

func (p *Poller) Approval(ctx context.Context, job model.Job) (receipt.Approval, error) {
	run, err := p.options.Store.GitHubByJob(ctx, job.ID)
	if errors.Is(err, store.ErrNotFound) && !strings.HasPrefix(job.Principal, "github:") {
		return receipt.Approval{Intake: "private_api", Identity: job.Principal, AttemptID: job.ID}, nil
	}
	if err != nil {
		return receipt.Approval{}, err
	}
	return receipt.Approval{Intake: "github_pull", Identity: fmt.Sprintf("repository:%d/policy:%d/run:%s", run.RepositoryID, run.PolicyRevision, run.Key), AttemptID: run.AttemptID}, nil
}
