package githubpull

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

const (
	ownerAuthor   = int64(38183696)
	ownerBot      = int64(41000001)
	martianID     = int64(900)
	jerryID       = int64(38183696)
	nativeBuild   = "org-build-v1"
	flutterBuild  = "org-flutter-build-v1"
	nativeConfig  = `{"version":1,"work_dir":".","project":"App.xcodeproj","scheme":"App"}`
	flutterConfig = `{"version":1,"work_dir":"apps/mobile/ios","workspace":"Runner.xcworkspace","scheme":"Runner","flutter":{"app_dir":"apps/mobile"}}`
)

func headSHA(c byte) string { return strings.Repeat(string(c), 40) }

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// orgGitHub is a GitHub of several accounts: the keyholder side (installation
// listings and token mints) and the REST endpoints the poller reads.
type orgGitHub struct {
	mu       sync.Mutex
	server   *httptest.Server
	now      time.Time
	repos    map[string]githubapi.Repository // by lowercase full name
	listing  map[string][]string             // owner → full names
	pulls    map[string][]githubapi.PullRequest
	files    map[string]string // full name + "@" + sha → .macserve.json
	checks   map[int64]githubapi.Check
	comments map[string][]githubapi.Comment // full name → one page of PR comments
	// changed lists a comparison's files by full name + "@" + base + "..." +
	// head; a comparison not listed fails with 502.
	changed  map[string][]githubapi.ChangedFile
	compares int
	fileGets int
	listings int
	lists    map[string]int // full name → pull request lists read
	listTook time.Duration  // what one pull request list adds to now
	// published is, for each check created, the pull request lists read by then.
	published []int
	noChecks  string // full name whose check creation is refused with 403
	loseReply bool   // check creations are stored but answered with 502
	listLags  bool   // check lists show no check, reads by ID do
	listFails string // full name whose next pull request list fails with 502
	listLimit string // full name whose next pull request list is refused for two minutes
	// onRequest, set before the first poll, sees each request's path before it
	// is served, without mu held.
	onRequest func(path string)
}

func (g *orgGitHub) token(_ context.Context, repo string) (githubapi.InstallationToken, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	r, ok := g.repos[repo]
	if !ok {
		return githubapi.InstallationToken{}, errors.New("repository is not installed")
	}
	return githubapi.InstallationToken{Token: "tok-" + strconv.FormatInt(r.ID, 10), ExpiresAt: g.now.Add(time.Hour), RepositoryID: r.ID, OwnerID: r.Owner.ID}, nil
}

func (g *orgGitHub) list(_ context.Context, owner string) ([]githubapi.Repository, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.listings++
	var repos []githubapi.Repository
	for _, name := range g.listing[owner] {
		repos = append(repos, g.repos[name])
	}
	return repos, nil
}

func (g *orgGitHub) serve(w http.ResponseWriter, r *http.Request) {
	if g.onRequest != nil {
		g.onRequest(r.URL.Path)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	encode := func(value any) {
		if err := json.NewEncoder(w).Encode(value); err != nil {
			panic(err)
		}
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/repos/"), "/", 3)
	if !strings.HasPrefix(r.URL.Path, "/repos/") || len(parts) < 2 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	name := strings.ToLower(parts[0] + "/" + parts[1])
	repo, ok := g.repos[name]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	rest := ""
	if len(parts) == 3 {
		rest = parts[2]
	}
	pullJSON := func(p githubapi.PullRequest) any {
		labels := []any{}
		for _, name := range p.Labels {
			labels = append(labels, map[string]any{"name": name})
		}
		return map[string]any{"number": p.Number, "state": p.State, "draft": p.Draft, "head": map[string]any{"sha": p.HeadSHA, "repo": map[string]any{"id": p.HeadRepositoryID}}, "user": map[string]any{"id": p.AuthorID}, "base": map[string]any{"ref": p.BaseRef, "sha": p.BaseSHA}, "labels": labels, "updated_at": g.now.Format(time.RFC3339)}
	}
	checkJSON := func(c githubapi.Check) any {
		return map[string]any{"id": c.ID, "name": c.Name, "head_sha": c.HeadSHA, "external_id": c.ExternalID, "status": c.Status, "conclusion": c.Conclusion, "app": map[string]any{"id": c.AppID}, "completed_at": c.CompletedAt, "output": c.Output}
	}
	switch {
	case rest == "":
		encode(map[string]any{"id": repo.ID, "full_name": repo.FullName, "default_branch": repo.DefaultBranch, "owner": map[string]any{"login": repo.Owner.Login, "id": repo.Owner.ID}})
	case rest == "pulls":
		g.lists[name]++
		g.now = g.now.Add(g.listTook)
		if g.listLimit == name {
			g.listLimit = ""
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if g.listFails == name {
			g.listFails = ""
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		items := make([]any, 0)
		for _, p := range g.pulls[name] {
			items = append(items, pullJSON(p))
		}
		encode(items)
	case strings.HasPrefix(rest, "pulls/"):
		number, _ := strconv.Atoi(strings.TrimPrefix(rest, "pulls/"))
		for _, p := range g.pulls[name] {
			if p.Number == number {
				encode(pullJSON(p))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
	case rest == "issues/comments":
		items := make([]any, 0)
		if r.URL.Query().Get("page") == "1" {
			for _, c := range g.comments[name] {
				items = append(items, map[string]any{"id": c.ID, "body": c.Body, "user": map[string]any{"id": c.AuthorID}, "issue_url": g.server.URL + "/repos/" + name + "/issues/" + strconv.Itoa(c.PullRequest), "created_at": c.CreatedAt.Format(time.RFC3339), "updated_at": c.UpdatedAt.Format(time.RFC3339)})
			}
		}
		encode(items)
	case strings.HasPrefix(rest, "compare/"):
		g.compares++
		files, ok := g.changed[name+"@"+strings.TrimPrefix(rest, "compare/")]
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		items := make([]any, 0, len(files))
		for _, f := range files {
			item := map[string]any{"filename": f.Filename, "status": f.Status}
			if f.PreviousFilename != "" {
				item["previous_filename"] = f.PreviousFilename
			}
			items = append(items, item)
		}
		encode(map[string]any{"status": "ahead", "files": items})
	case rest == "contents/.macserve.json":
		g.fileGets++
		content, ok := g.files[name+"@"+r.URL.Query().Get("ref")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		sha := githubapi.BlobSHA([]byte(content))
		if content == symlinkConfig {
			sha = githubapi.BlobSHA([]byte("other.json"))
		}
		encode(map[string]any{"type": "file", "sha": sha, "size": len(content), "encoding": "base64", "content": base64Std(content)})
	case strings.HasPrefix(rest, "commits/") && strings.HasSuffix(rest, "/check-runs"):
		sha := strings.TrimSuffix(strings.TrimPrefix(rest, "commits/"), "/check-runs")
		runs := make([]any, 0)
		for _, c := range g.checks {
			if c.HeadSHA == sha && !g.listLags {
				runs = append(runs, checkJSON(c))
			}
		}
		encode(map[string]any{"total_count": len(runs), "check_runs": runs})
	case rest == "check-runs" && r.Method == http.MethodPost && name == g.noChecks:
		w.WriteHeader(http.StatusForbidden)
		encode(map[string]any{"message": "Resource not accessible by integration"})
	case rest == "check-runs" && r.Method == http.MethodPost:
		var input githubapi.CheckInput
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		id := int64(len(g.checks) + 1)
		g.checks[id] = githubapi.Check{ID: id, Name: input.Name, HeadSHA: input.HeadSHA, ExternalID: input.ExternalID, Status: input.Status, Conclusion: input.Conclusion, AppID: 11, CompletedAt: input.CompletedAt, Output: input.Output}
		lists := 0
		for _, n := range g.lists {
			lists += n
		}
		g.published = append(g.published, lists)
		if g.loseReply {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusCreated)
		encode(checkJSON(g.checks[id]))
	case strings.HasPrefix(rest, "check-runs/"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(rest, "check-runs/"), 10, 64)
		c, ok := g.checks[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method == http.MethodPatch {
			var input githubapi.CheckInput
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			// GitHub never moves a completed check back (#198).
			if c.Status != "completed" {
				c.Status, c.Conclusion = input.Status, input.Conclusion
			}
			if input.CompletedAt != nil {
				c.CompletedAt = input.CompletedAt
			}
			c.ExternalID, c.Output = input.ExternalID, input.Output
			g.checks[id] = c
		}
		encode(checkJSON(c))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// install adds (or moves) a repository, replacing any repository of that ID
// or name: name now has id under owner login and account ID, listed by the
// installation of listedBy ("" lists it nowhere).
func (g *orgGitHub) install(name string, id int64, ownerID int64, listedBy string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for old, r := range g.repos {
		if r.ID != id && old != name {
			continue
		}
		delete(g.repos, old)
		for owner, names := range g.listing {
			var kept []string
			for _, n := range names {
				if n != old {
					kept = append(kept, n)
				}
			}
			g.listing[owner] = kept
		}
	}
	login, _, _ := strings.Cut(name, "/")
	g.repos[name] = githubapi.Repository{ID: id, FullName: name, DefaultBranch: "main", Owner: githubapi.RepositoryOwner{Login: login, ID: ownerID}}
	if listedBy != "" {
		g.listing[listedBy] = append(g.listing[listedBy], name)
	}
}

type ownerFixture struct {
	p       *Poller
	s       *store.Store
	path    string // of s
	remote  *orgGitHub
	options Options
}

// restart replaces the poller with a new one over the same store and GitHub,
// as a controller restart does: no in-memory poll state survives.
func (f *ownerFixture) restart(t *testing.T) {
	t.Helper()
	p, err := New(f.options)
	if err != nil {
		t.Fatal(err)
	}
	f.p = p
}

func orgTemplates() []model.Template {
	pin := model.FlutterPin{Version: "3.41.9", SDKSHA256: strings.Repeat("1", 64), RubySHA256: strings.Repeat("2", 64), CocoaPodsVersion: "1.16.2", GemsSHA256: strings.Repeat("3", 64)}
	native := model.Template{ID: nativeBuild, Version: 1, Kind: model.Build, Owners: []string{"jerryfane", "themartianapp"}, Xcode: model.Xcode{Version: "26.0", Build: "17A100"}, DeveloperDir: "/Applications/ExampleToolchain.app/Contents/Developer", DefaultTimeoutSeconds: 60, MaxTimeoutSeconds: 600, MemoryLimitMiB: 512}
	flutter := native
	flutter.ID, flutter.Flutter = flutterBuild, &pin
	return []model.Template{native, flutter}
}

func ownerPolicy(owner string, id int64) githubwire.Policy {
	return githubwire.Policy{Owner: owner, OwnerID: id, AuthorIDs: []int64{ownerAuthor, ownerBot}, DefaultBranch: true, Profiles: []string{flutterBuild, nativeBuild}, PolicyRevision: 1}
}

func newOwnerFixture(t *testing.T, policies ...githubwire.Policy) (*ownerFixture, error) {
	t.Helper()
	return newOrgFixture(t, orgTemplates(), policies...)
}

// newOrgFixture is an org GitHub and a poller over a registry of templates.
func newOrgFixture(t *testing.T, templates []model.Template, policies ...githubwire.Policy) (*ownerFixture, error) {
	t.Helper()
	remote := &orgGitHub{now: time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC), repos: make(map[string]githubapi.Repository), listing: make(map[string][]string), pulls: make(map[string][]githubapi.PullRequest), files: make(map[string]string), checks: make(map[int64]githubapi.Check), comments: make(map[string][]githubapi.Comment), changed: make(map[string][]githubapi.ChangedFile), lists: make(map[string]int)}
	remote.server = httptest.NewServer(http.HandlerFunc(remote.serve))
	t.Cleanup(remote.server.Close)
	now := func() time.Time { remote.mu.Lock(); defer remote.mu.Unlock(); return remote.now }
	client, err := githubapi.NewBrokered(githubapi.BrokeredOptions{AppID: 11, Tokens: remote.token, Listing: remote.list, Repositories: map[string]int64{"themartianapp/tandem": 1447740988}, Owners: []string{"jerryfane", "themartianapp"}, HTTP: githubapi.HTTPOptions{BaseURL: remote.server.URL, Client: remote.server.Client(), Now: now}})
	if err != nil {
		t.Fatal(err)
	}
	registry, err := profiles.New(nil, templates)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private", "queue.sqlite")
	s, err := store.Open(path, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	options := Options{Store: s, Profiles: registry, Client: client, Policies: policies, VerifyReceipt: func(model.Job, int64, json.RawMessage) error {
		return errors.New("no test receipt is cryptographically trusted")
	}, Now: now}
	p, err := New(options)
	if err != nil {
		return nil, err
	}
	return &ownerFixture{p: p, s: s, path: path, remote: remote, options: options}, nil
}

// symlinkConfig as a head's config makes its .macserve.json a symlink to a
// file with this content: GitHub returns the content, but the link's object ID.
const symlinkConfig = " " + nativeConfig

func (f *ownerFixture) pull(repo string, pr githubapi.PullRequest, config string) {
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	pr.State = "open"
	f.remote.pulls[repo] = append(f.remote.pulls[repo], pr)
	if config != "" {
		f.remote.files[repo+"@"+pr.HeadSHA] = config
	}
}

func (f *ownerFixture) poll(t *testing.T) {
	t.Helper()
	if err := f.p.Poll(context.Background()); err != nil {
		t.Fatalf("poll: %v", err)
	}
}

func (f *ownerFixture) active(t *testing.T, repositoryID int64) []store.GitHubRun {
	t.Helper()
	runs, err := f.s.GitHubActiveRuns(context.Background(), repositoryID)
	if err != nil {
		t.Fatal(err)
	}
	return runs
}

func (f *ownerFixture) job(t *testing.T, id string) model.Job {
	t.Helper()
	job, err := f.s.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

// An owner policy builds only same-repository PRs by a listed author into an
// allowed base of a repository its owner account's installation lists, with
// the first template the head's .macserve.json admits. Other authors, forks,
// other bases, other owners and heads without an admitting .macserve.json
// (missing, or script-only) get no run and no check.
func TestOwnerPolicyAdmitsOnlyListedAuthorsSameRepositoryPullsIntoMain(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app, other = "themartianapp/app", "someone-else/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.remote.install(other, 601, 1234, "themartianapp")
	f.remote.install("jerryfane/tool", 701, jerryID, "jerryfane")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.pull(app, githubapi.PullRequest{Number: 2, HeadSHA: headSHA('2'), HeadRepositoryID: 501, AuthorID: 999, BaseRef: "main"}, nativeConfig)
	f.pull(app, githubapi.PullRequest{Number: 3, HeadSHA: headSHA('3'), HeadRepositoryID: 9999, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.pull(app, githubapi.PullRequest{Number: 4, HeadSHA: headSHA('4'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "develop"}, nativeConfig)
	f.pull(app, githubapi.PullRequest{Number: 5, HeadSHA: headSHA('5'), HeadRepositoryID: 501, AuthorID: ownerBot, BaseRef: "main"}, flutterConfig)
	f.pull(app, githubapi.PullRequest{Number: 6, HeadSHA: headSHA('6'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, "")
	f.pull(app, githubapi.PullRequest{Number: 7, HeadSHA: headSHA('9'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"},
		`{"version":1,"work_dir":".","script":{"shards":{"check":{"run":"check.sh","prebuild":false}}}}`)
	f.pull(other, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('7'), HeadRepositoryID: 601, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.pull("jerryfane/tool", githubapi.PullRequest{Number: 1, HeadSHA: headSHA('8'), HeadRepositoryID: 701, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, 501)
	got := map[string]string{}
	for _, run := range runs {
		got[run.SHA] = run.Profile
		job := f.job(t, run.JobID)
		if job.Principal != "github:501" || job.Request.Repo != app || job.Request.Context.PullRequest == 0 {
			t.Fatalf("job identity: %+v", job)
		}
		if err := f.p.checkDispatch(context.Background(), job); err != nil {
			t.Fatalf("admitted head %s refused at dispatch: %v", run.SHA, err)
		}
	}
	// The first template the file admits: a native file skips the Flutter
	// template listed first; a Flutter file selects it.
	if len(got) != 2 || got[headSHA('1')] != nativeBuild || got[headSHA('5')] != flutterBuild {
		t.Fatalf("admitted heads: %v", got)
	}
	if len(f.active(t, 601)) != 0 || len(f.active(t, 701)) != 0 {
		t.Fatal("a repository of another owner was admitted")
	}
	f.remote.mu.Lock()
	for _, check := range f.remote.checks {
		if check.HeadSHA != headSHA('1') && check.HeadSHA != headSHA('5') {
			t.Errorf("check published for an ineligible head: %+v", check)
		}
	}
	reads := f.remote.fileGets
	f.remote.mu.Unlock()
	// An unchanged head's selection is not re-read.
	f.poll(t)
	f.remote.mu.Lock()
	if f.remote.fileGets != reads {
		t.Errorf(".macserve.json re-read for unchanged heads: %d then %d", reads, f.remote.fileGets)
	}
	f.remote.mu.Unlock()
	run, err := f.s.GitHubByJob(context.Background(), runs[0].JobID)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := f.p.Approval(context.Background(), f.job(t, runs[0].JobID))
	if err != nil || approval.Intake != "github_pull" || !strings.HasPrefix(approval.Identity, "repository:501/policy:1/run:"+run.Key) {
		t.Fatalf("approval: %+v %v", approval, err)
	}
}

// In a repository of an owner policy, a head whose .macserve.json is invalid
// gets one check that says what is wrong and no job; a corrected head builds.
func TestOwnerPolicyReportsInvalidConfig(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	pull := githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}
	f.pull(app, pull, `{"version":2}`)
	pull.Number, pull.HeadSHA = 2, headSHA('2')
	f.pull(app, pull, `{"`+strings.Repeat("é", 4000)+`":1}`)
	pull.Number, pull.HeadSHA = 4, headSHA('4')
	f.pull(app, pull, nativeConfig+strings.Repeat(" ", profiles.MaxRepoConfigBytes))
	f.poll(t)
	for sha, want := range map[string]string{headSHA('1'): "version must be 1", headSHA('2'): "unknown field", headSHA('4'): "too large"} {
		checks := f.checksOf(sha)
		if len(checks) != 1 {
			t.Fatalf("head %s: checks %v", sha, checks)
		}
		for name, check := range checks {
			if check.Conclusion != "action_required" || !strings.Contains(check.Output.Summary, want) {
				t.Fatalf("%s: %+v", name, check)
			}
		}
	}
	if runs := f.active(t, 501); len(runs) != 0 {
		t.Fatalf("invalid heads run: %+v", runs)
	}
	pull.Number, pull.HeadSHA = 3, headSHA('3')
	f.pull(app, pull, nativeConfig)
	f.poll(t)
	if runs := f.active(t, 501); len(runs) != 1 || runs[0].SHA != headSHA('3') || runs[0].JobID == "" {
		t.Fatalf("corrected head: %+v", runs)
	}
}

// Owner identity is the pinned account ID, not the login: after the login is
// renamed and re-registered by another account, its repositories are no
// longer governed, unfinished jobs are cancelled and nothing new is admitted.
func TestOwnerPolicyRefusesOwnerIDMismatchAfterLoginRename(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, 501)
	if len(runs) != 1 {
		t.Fatalf("runs: %+v", runs)
	}
	job := f.job(t, runs[0].JobID)
	// Another account (ID 901) now holds the login and a repository of the
	// same name; it is a new repository ID.
	f.remote.install(app, 502, 901, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 2, HeadSHA: headSHA('2'), HeadRepositoryID: 502, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	if len(f.active(t, 502)) != 0 {
		t.Fatal("repository of a re-registered login admitted")
	}
	if job = f.job(t, job.ID); !job.State.Terminal() && !job.CancelRequested {
		t.Fatalf("job of the departed repository still runs: %s", job.State)
	}
	// The same repository ID under an owner account ID that changed is refused
	// at dispatch too.
	g, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	g.remote.install(app, 501, martianID, "themartianapp")
	g.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	g.poll(t)
	runs = g.active(t, 501)
	if len(runs) != 1 {
		t.Fatalf("runs: %+v", runs)
	}
	g.remote.mu.Lock()
	r := g.remote.repos[app]
	r.Owner.ID = 901
	g.remote.repos[app] = r
	g.remote.mu.Unlock()
	if err := g.p.checkDispatch(context.Background(), g.job(t, runs[0].JobID)); !errors.Is(err, ErrIneligible) {
		t.Fatalf("owner ID mismatch dispatched: %v", err)
	}
}

// #328: one request for each of 300 repositories made every pass take minutes.
func TestOwnerPolicyPollsQuietRepositoriesLessOften(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const quiet, open, fresh, unknown = "themartianapp/quiet", "themartianapp/open", "themartianapp/fresh", "themartianapp/unknown"
	start := f.options.Now()
	for i, name := range []string{quiet, open, fresh, unknown} {
		f.remote.install(name, int64(501+i), martianID, "themartianapp")
	}
	pushed := func(name string, at time.Time) {
		f.remote.mu.Lock()
		defer f.remote.mu.Unlock()
		r := f.remote.repos[name]
		r.PushedAt = at
		f.remote.repos[name] = r
	}
	pushed(quiet, start.Add(-2*time.Hour))
	pushed(open, start.Add(-2*time.Hour))
	pushed(fresh, start.Add(-10*time.Minute))
	f.pull(open, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 502, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	want := func(step string, counts map[string]int) {
		t.Helper()
		f.poll(t)
		f.remote.mu.Lock()
		defer f.remote.mu.Unlock()
		for name, n := range counts {
			if f.remote.lists[name] != n {
				t.Fatalf("%s: %s listed %d times, want %d", step, name, f.remote.lists[name], n)
			}
		}
	}
	want("first pass", map[string]int{quiet: 1, open: 1, fresh: 1, unknown: 1})
	f.advance(time.Minute)
	want("second pass", map[string]int{quiet: 1, open: 2, fresh: 2, unknown: 2})

	// A push makes it polled at once, and so does the open pull request after it.
	pushed(quiet, f.options.Now())
	want("pushed", map[string]int{quiet: 2})
	f.pull(quiet, githubapi.PullRequest{Number: 7, HeadSHA: headSHA('7'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.advance(2 * time.Hour)
	want("pull request opened", map[string]int{quiet: 3})
	runs := f.active(t, 501)
	if len(runs) != 1 {
		t.Fatalf("runs of the new pull request = %+v, want 1", runs)
	}

	// Its job done and the pull request closed, the repository is quiet again.
	if _, err := f.s.Cancel(context.Background(), runs[0].JobID, "client", model.CancelReason{Source: model.CancelGitHub}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.remote.mu.Lock()
	f.remote.pulls[quiet] = nil
	f.remote.mu.Unlock()
	want("closed", map[string]int{quiet: 4})
	f.advance(30 * time.Second)
	want("quiet again", map[string]int{quiet: 4})
	// The turns of repository 501 begin 99 s after every tenth minute.
	f.advance(time.Minute)
	want("next turn", map[string]int{quiet: 5})
}

// #328: a pass over many repositories takes minutes; a check must not wait for
// its end. Also in a process's first pass, whose publisher would drop, for
// good, the check of a repository it does not know yet.
func TestOwnerPolicyPublishesDuringAPass(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const repositories = 60
	name := func(i int) string { return "themartianapp/app-" + strconv.Itoa(i) }
	for i := range repositories {
		f.remote.install(name(i), int64(1000+i), martianID, "themartianapp")
	}
	// The first publish comes after repository 0, so an early check needs the
	// second one.
	for repo, c := range map[int]byte{5: '1', repositories - 1: '2'} {
		f.pull(name(repo), githubapi.PullRequest{Number: 1, HeadSHA: headSHA(c), HeadRepositoryID: int64(1000 + repo), AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	}
	f.remote.listTook = 2 * time.Second
	f.poll(t)
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	if len(f.remote.published) != 2 {
		t.Fatalf("published after %v lists, want both checks", f.remote.published)
	}
	if first := f.remote.published[0]; first > 20 {
		t.Fatalf("the check of repository 5 came after %d of %d repositories", first, repositories)
	}
}

// #345: a refused check of one repository ended the pass for all others.
func TestOwnerPolicyRefusedCheckDoesNotEndThePass(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const repositories = 10
	name := func(i int) string { return "themartianapp/app-" + strconv.Itoa(i) }
	for i := range repositories {
		f.remote.install(name(i), int64(1000+i), martianID, "themartianapp")
	}
	f.remote.noChecks = name(0)
	f.pull(name(0), githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 1000, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	var refused *githubapi.Error
	if err := f.p.Poll(context.Background()); !errors.As(err, &refused) || refused.Status != http.StatusForbidden {
		t.Fatalf("poll = %v, want the refused check", err)
	}
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	if len(f.remote.lists) != repositories {
		t.Fatalf("polled %d of %d repositories", len(f.remote.lists), repositories)
	}
}

// #330: quiet repositories that all come due together make that pass slow.
func TestOwnerPolicySpreadsQuietRepositoriesOverPasses(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const repositories = 60
	for i := range repositories {
		name := "themartianapp/quiet-" + strconv.Itoa(i)
		f.remote.install(name, int64(1000+10*i), martianID, "themartianapp")
		r := f.remote.repos[name]
		r.PushedAt = f.options.Now().Add(-48 * time.Hour)
		f.remote.repos[name] = r
	}
	f.poll(t)
	listed := func() (total int) {
		for _, n := range f.remote.lists {
			total += n
		}
		return total
	}
	before := listed()
	for pass := range 30 {
		f.advance(time.Minute)
		f.poll(t)
		if n := listed() - before; n > repositories/10 {
			t.Fatalf("pass %d listed %d of %d quiet repositories", pass+1, n, repositories)
		}
		before = listed()
	}
	// Each at the start and once in each of the three intervals after it.
	for name, n := range f.remote.lists {
		if n != 4 {
			t.Errorf("%s listed %d times in 30 minutes, want 4", name, n)
		}
	}
}

// Runs are keyed by repository ID and owner identity: a transfer to another
// owner-policy owner keeps building under the new name and ends the old
// name's job; a transfer to an unlisted owner ends the repository's jobs.
func TestOwnerPolicyTransfers(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("jerryfane", jerryID), ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install("jerryfane/app", 501, jerryID, "jerryfane")
	f.pull("jerryfane/app", githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	before := f.active(t, 501)
	if len(before) != 1 || before[0].Repository != "jerryfane/app" {
		t.Fatalf("runs before transfer: %+v", before)
	}
	f.remote.install("themartianapp/app", 501, martianID, "themartianapp")
	f.remote.mu.Lock()
	f.remote.pulls["themartianapp/app"] = f.remote.pulls["jerryfane/app"]
	f.remote.files["themartianapp/app@"+headSHA('1')] = nativeConfig
	f.remote.mu.Unlock()
	f.poll(t)
	after := f.active(t, 501)
	if len(after) != 1 || after[0].Repository != "themartianapp/app" || after[0].Key == before[0].Key {
		t.Fatalf("runs after transfer: %+v", after)
	}
	if old := f.job(t, before[0].JobID); !old.State.Terminal() && !old.CancelRequested {
		t.Fatalf("old-name job still runs: %s", old.State)
	}
	if err := f.p.checkDispatch(context.Background(), f.job(t, after[0].JobID)); err != nil {
		t.Fatalf("transferred repository refused: %v", err)
	}
	f.remote.install("outsider/app", 501, 4242, "")
	f.poll(t)
	if left := f.job(t, after[0].JobID); !left.State.Terminal() && !left.CancelRequested {
		t.Fatalf("job of a repository transferred out still runs: %s", left.State)
	}
	if len(f.active(t, 501)) != 0 {
		t.Fatal("repository transferred out still has active runs")
	}
}

// A repository a repository-form policy pins is governed by that policy
// alone, never by the owner policy of its owner.
func TestOwnerPolicyLeavesPinnedRepositories(t *testing.T) {
	pinned := githubwire.Policy{RepositoryID: 1447740988, Repository: "themartianapp/tandem", AuthorIDs: []int64{ownerAuthor}, BaseBranches: []string{"release"}, Profiles: []string{nativeBuild}, PolicyRevision: 2}
	f, err := newOwnerFixture(t, pinned, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install("themartianapp/tandem", 1447740988, martianID, "themartianapp")
	f.pull("themartianapp/tandem", githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 1447740988, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	f.remote.mu.Lock()
	reads := f.remote.fileGets
	f.remote.mu.Unlock()
	if reads != 0 {
		t.Fatalf("owner policy read a pinned repository's .macserve.json %d times", reads)
	}
	for _, run := range f.active(t, 1447740988) {
		t.Fatalf("PR into a base the pinned policy disallows ran: %+v", run)
	}
}

// New refuses a policy naming both forms and owner policies the pull mode
// cannot serve.
func TestOwnerPolicyValidation(t *testing.T) {
	both := ownerPolicy("themartianapp", martianID)
	both.Repository, both.RepositoryID = "themartianapp/app", 501
	if _, err := newOwnerFixture(t, both); !errors.Is(err, githubwire.ErrPolicyForm) {
		t.Fatalf("both-forms policy: %v", err)
	}
	for name, edit := range map[string]func(*githubwire.Policy){
		"no owner id":         func(p *githubwire.Policy) { p.OwnerID = 0 },
		"non-canonical owner": func(p *githubwire.Policy) { p.Owner = "TheMartianApp" },
		"no base":             func(p *githubwire.Policy) { p.DefaultBranch, p.BaseBranches = false, nil },
		"comment intake":      func(p *githubwire.Policy) { p.ActionsBotID = 55 },
		"unknown template":    func(p *githubwire.Policy) { p.Profiles = []string{"org-unknown-v1"} },
		"other owner":         func(p *githubwire.Policy) { p.Owner = "someone-else" },
		"duplicate profile":   func(p *githubwire.Policy) { p.Profiles = []string{nativeBuild, nativeBuild} },
		"no author":           func(p *githubwire.Policy) { p.AuthorIDs = nil },
	} {
		policy := ownerPolicy("themartianapp", martianID)
		edit(&policy)
		if _, err := newOwnerFixture(t, policy); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID), ownerPolicy("themartianapp", martianID)); err == nil {
		t.Error("duplicate owner policy accepted")
	}
}

// Departures are reconciled from durable runs: a repository admitted before
// a controller restart and gone from a complete listing after it still loses
// its unfinished job and current runs.
func TestOwnerPolicyDepartureAfterRestart(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	const app = "themartianapp/app"
	f.remote.install(app, 501, martianID, "themartianapp")
	f.pull(app, githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	runs := f.active(t, 501)
	if len(runs) != 1 {
		t.Fatalf("runs: %+v", runs)
	}
	f.restart(t)
	f.remote.install("outsider/app", 501, 4242, "")
	f.poll(t)
	if job := f.job(t, runs[0].JobID); !job.State.Terminal() && !job.CancelRequested {
		t.Fatalf("job of a repository that left the listing across a restart: state=%s", job.State)
	}
	if active := f.active(t, 501); len(active) != 0 {
		t.Fatalf("active runs after departure: %+v", active)
	}
	tracked, err := f.s.GitHubTrackedRepositories(context.Background())
	if err != nil || len(tracked) != 0 {
		t.Fatalf("tracked after retirement: %v %v", tracked, err)
	}
	// A repository-form policy's pinned repository is never retired by an
	// owner policy's listing, also after a restart.
	pinned := githubwire.Policy{RepositoryID: 1447740988, Repository: "themartianapp/tandem", AuthorIDs: []int64{ownerAuthor}, BaseBranches: []string{"main"}, Profiles: []string{nativeBuild}, PolicyRevision: 2}
	g, err := newOwnerFixture(t, pinned, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	g.remote.install("themartianapp/tandem", 1447740988, martianID, "")
	g.pull("themartianapp/tandem", githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 1447740988, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	g.poll(t)
	pinnedRuns := g.active(t, 1447740988)
	if len(pinnedRuns) != 1 {
		t.Fatalf("pinned runs: %+v", pinnedRuns)
	}
	g.restart(t)
	g.poll(t)
	if job := g.job(t, pinnedRuns[0].JobID); job.State.Terminal() || job.CancelRequested {
		t.Fatalf("pinned repository job retired by an owner listing: %s", job.State)
	}
}

// The template is selected against the policy governing the repository now:
// a transfer between owners with different template lists re-evaluates a
// head the old owner's templates did not admit.
func TestOwnerPolicyTransferReevaluatesTemplateSelection(t *testing.T) {
	flutterOnly := ownerPolicy("jerryfane", jerryID)
	flutterOnly.Profiles = []string{flutterBuild}
	f, err := newOwnerFixture(t, flutterOnly, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install("jerryfane/app", 501, jerryID, "jerryfane")
	f.pull("jerryfane/app", githubapi.PullRequest{Number: 1, HeadSHA: headSHA('1'), HeadRepositoryID: 501, AuthorID: ownerAuthor, BaseRef: "main"}, nativeConfig)
	f.poll(t)
	if runs := f.active(t, 501); len(runs) != 0 {
		t.Fatalf("native head admitted by a Flutter-only policy: %+v", runs)
	}
	f.remote.install("themartianapp/app", 501, martianID, "themartianapp")
	f.remote.mu.Lock()
	f.remote.pulls["themartianapp/app"] = f.remote.pulls["jerryfane/app"]
	f.remote.files["themartianapp/app@"+headSHA('1')] = nativeConfig
	reads := f.remote.fileGets
	f.remote.mu.Unlock()
	f.poll(t)
	runs := f.active(t, 501)
	if len(runs) != 1 || runs[0].Profile != nativeBuild || runs[0].Repository != "themartianapp/app" {
		t.Fatalf("transferred head not re-evaluated: %+v", runs)
	}
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	if f.remote.fileGets != reads {
		t.Fatalf("immutable .macserve.json re-read after transfer: %d then %d", reads, f.remote.fileGets)
	}
}
