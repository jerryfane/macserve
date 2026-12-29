package githubpull

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/model"
)

func (f *ownerFixture) handoff(t *testing.T) {
	t.Helper()
	if err := f.p.handoff(context.Background(), make(map[string]bool)); err != nil {
		t.Fatalf("handoff: %v", err)
	}
}

// A rate limit counts wherever it stands among joined failures (#381).
func TestRateLimitedReadsJoinedErrors(t *testing.T) {
	missing := &githubapi.Error{Status: 404}
	limit := &githubapi.Error{Status: 429, RetryAfter: time.Minute}
	for name, c := range map[string]struct {
		err  error
		want bool
	}{
		"none":              {nil, false},
		"no limit":          {errors.Join(missing, errors.New("other")), false},
		"alone":             {limit, true},
		"after another":     {errors.Join(missing, limit), true},
		"in a nested join":  {errors.Join(missing, errors.Join(missing, limit)), true},
		"before the others": {errors.Join(limit, missing), true},
	} {
		if got := rateLimited(c.err); got != c.want {
			t.Errorf("%s: rateLimited = %t, want %t", name, got, c.want)
		}
	}
}

// lists is how often the matrix repository was polled.
func (f *ownerFixture) lists() int {
	f.remote.mu.Lock()
	defer f.remote.mu.Unlock()
	return f.remote.lists[matrixRepo]
}

// #328: shards start from their build's products without another cycle, and the
// next cycle keeps the jobs they got. GitHub is read only for an ended build.
func TestHandoffAdmitsShardsWithoutACycle(t *testing.T) {
	f := newMatrixFixture(t, buildOncePolicy())
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	waiting := f.runsByCheck(t, sha)
	f.handoff(t)
	if n := f.lists(); n != 1 {
		t.Fatalf("polled %d times before the build ended, want 1", n)
	}

	producer := waiting[buildCheck].JobID
	digest := f.succeedProducer(t, producer, "products")
	f.handoff(t)
	admitted := f.runsByCheck(t, sha)
	want := model.ProductsRef{ProducerJobID: producer, SHA256: digest, Xctestrun: xctestrun}
	for _, name := range shardChecks {
		run := admitted[name]
		if run.Key != waiting[name].Key || run.JobID == "" {
			t.Fatalf("%s not admitted: %+v", name, run)
		}
		if got := f.job(t, run.JobID).Request.Products; got == nil || *got != want {
			t.Fatalf("%s runs from %+v, want %+v", name, got, want)
		}
	}
	f.handoff(t)
	if n := f.lists(); n != 2 {
		t.Fatalf("polled %d times, want one poll for the ended build", n)
	}
	f.poll(t)
	for _, name := range shardChecks {
		if run := f.runsByCheck(t, sha)[name]; run.JobID != admitted[name].JobID {
			t.Fatalf("%s: the cycle replaced job %s by %s", name, admitted[name].JobID, run.JobID)
		}
	}
}

// The handoff reads the pull requests again: one whose head moved on, or that
// was closed or became a held-back draft, since the last cycle starts no
// shard. A later cycle admits what is eligible again.
func TestHandoffRefusesAHeadNoLongerAdmitted(t *testing.T) {
	for name, change := range map[string]func(*githubapi.PullRequest){
		"moved":  func(p *githubapi.PullRequest) { p.HeadSHA = headSHA('2') },
		"closed": func(p *githubapi.PullRequest) { p.State = "closed" },
		"draft":  func(p *githubapi.PullRequest) { p.Draft = true },
	} {
		t.Run(name, func(t *testing.T) {
			policy := buildOncePolicy()
			policy.MatrixSkipDrafts = true
			f := newMatrixFixture(t, policy)
			sha := headSHA('1')
			f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
			f.poll(t)
			f.succeedProducer(t, f.runsByCheck(t, sha)[buildCheck].JobID, "products")
			f.setPull(matrixRepo, change)
			f.handoff(t)
			polled := f.lists()
			f.handoff(t)
			if n := f.lists(); n != polled {
				t.Fatalf("polled again for the same build: %d, then %d", polled, n)
			}
			for _, name := range shardChecks {
				if run := f.runsByCheck(t, sha)[name]; run.JobID != "" {
					t.Fatalf("%s admitted: %+v", name, run)
				}
			}
			f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.HeadSHA, p.State, p.Draft = sha, "open", false })
			f.poll(t)
			for _, name := range shardChecks {
				if run := f.runsByCheck(t, sha)[name]; run.JobID == "" {
					t.Fatalf("%s not admitted by the next cycle: %+v", name, run)
				}
			}
		})
	}
}

// #375: a shard that waited, and that the skip paths now select, is skipped.
func TestHandoffAppliesSkipPaths(t *testing.T) {
	policy := buildOncePolicy()
	policy.MatrixSkipPaths = herdrupSkipPaths()
	f := newMatrixFixture(t, policy)
	sha, base := headSHA('1'), headSHA('b')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig) // no base: runs the matrix
	f.poll(t)
	f.succeedProducer(t, f.runsByCheck(t, sha)[buildCheck].JobID, "products")
	f.remote.mu.Lock()
	f.remote.changed[matrixRepo+"@"+base+"..."+sha] = modified("README.md")
	f.remote.mu.Unlock()
	f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.BaseSHA = base })
	f.handoff(t)
	for _, name := range shardChecks {
		if run := f.runsByCheck(t, sha)[name]; run.JobID != "" || run.Skipped == "" {
			t.Fatalf("%s not skipped: %+v", name, run)
		}
	}
}

// #376: the slot a build frees goes to the first waiting run in pull request
// order, not to that build's own shards.
func TestHandoffKeepsTheQueueOrder(t *testing.T) {
	f := newMatrixFixture(t, buildOncePolicy())
	for i, c := range []byte("12345") {
		f.pull(matrixRepo, matrixPull(i+1, headSHA(c)), matrixConfig)
	}
	poll := func() {
		t.Helper()
		if err := f.p.Poll(context.Background()); err != nil && !errors.Is(err, store.ErrFull) {
			t.Fatal(err)
		}
	}
	poll()
	// Ten jobs fill the queue: two builds, the shards of heads 1 and 2, and
	// two of head 3.
	for _, c := range []byte("123") {
		f.succeedProducer(t, f.runsByCheck(t, headSHA(c))[buildCheck].JobID, "products "+string(c))
		poll()
	}
	last := shardChecks[len(shardChecks)-1]
	if run := f.runsByCheck(t, headSHA('3'))[last]; run.JobID != "" {
		t.Fatalf("the queue is not full: %+v", run)
	}
	f.succeedProducer(t, f.runsByCheck(t, headSHA('4'))[buildCheck].JobID, "products 4")
	if err := f.p.handoff(context.Background(), make(map[string]bool)); !errors.Is(err, store.ErrFull) {
		t.Fatalf("handoff = %v, want a full queue", err)
	}
	if run := f.runsByCheck(t, headSHA('3'))[last]; run.JobID == "" {
		t.Fatalf("the older head did not get the free slot: %+v", run)
	}
	for _, name := range shardChecks {
		if run := f.runsByCheck(t, headSHA('4'))[name]; run.JobID != "" {
			t.Fatalf("the newer head took the slot: %s %+v", name, run)
		}
	}
}

// A build that ends while a cycle walks an owner's repositories is handed over
// in that cycle.
func TestHandoffDuringACycle(t *testing.T) {
	f, err := newOrgFixture(t, matrixTemplates(), buildOncePolicy(), ownerPolicy("jerryfane", ownerAuthor))
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install(matrixRepo, matrixRepoID, martianID, "")
	const repositories = 10
	name := func(i int) string { return "jerryfane/app-" + strconv.Itoa(i) }
	for i := range repositories {
		f.remote.install(name(i), int64(1000+i), ownerAuthor, "jerryfane")
	}
	f.remote.listTook = 2 * time.Second
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	var producer string
	f.remote.onRequest = func(path string) {
		if path == "/repos/"+name(3)+"/pulls" && producer != "" {
			f.succeedProducer(t, producer, "products")
			producer = ""
		}
	}
	f.poll(t)
	producer = f.runsByCheck(t, sha)[buildCheck].JobID
	f.poll(t)
	if producer != "" {
		t.Fatal("the build did not end during the cycle")
	}
	for _, name := range shardChecks {
		if run := f.runsByCheck(t, sha)[name]; run.JobID == "" {
			t.Fatalf("%s waits for the next cycle: %+v", name, run)
		}
	}
}

// A rate limit met by the handoff ends the cycle, and the build is handed over
// once the limit has passed (#379).
func TestHandoffRateLimitedDuringACycle(t *testing.T) {
	f, err := newOrgFixture(t, matrixTemplates(), buildOncePolicy(), ownerPolicy("jerryfane", ownerAuthor))
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install(matrixRepo, matrixRepoID, martianID, "")
	const repositories = 10
	name := func(i int) string { return "jerryfane/app-" + strconv.Itoa(i) }
	for i := range repositories {
		f.remote.install(name(i), int64(1000+i), ownerAuthor, "jerryfane")
	}
	f.remote.listTook = 2 * time.Second
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	var producer string
	f.remote.onRequest = func(path string) {
		if path == "/repos/"+name(3)+"/pulls" && producer != "" {
			f.succeedProducer(t, producer, "products")
			producer = ""
			f.remote.mu.Lock()
			f.remote.listLimit = matrixRepo
			f.remote.mu.Unlock()
		}
	}
	f.poll(t)
	producer = f.runsByCheck(t, sha)[buildCheck].JobID
	err = f.p.Poll(context.Background())
	if !rateLimited(err) {
		t.Fatalf("poll = %v, want the handoff's rate limit", err)
	}
	// The client refuses calls locally during the limit, so a walk that went on
	// shows as a failure of the next repository and not as a request.
	if strings.Contains(err.Error(), "jerryfane/app-") {
		t.Fatalf("the walk went on after the rate limit: %v", err)
	}
	// Until the limit has passed nothing is asked and the build is not given up.
	f.handoff(t)
	if run := f.runsByCheck(t, sha)[shardChecks[0]]; run.JobID != "" {
		t.Fatalf("admitted during the rate limit: %+v", run)
	}
	f.remote.mu.Lock()
	f.remote.now = f.remote.now.Add(2*time.Minute + time.Second)
	f.remote.mu.Unlock()
	f.handoff(t)
	for _, name := range shardChecks {
		if run := f.runsByCheck(t, sha)[name]; run.JobID == "" {
			t.Fatalf("%s is not handed over after the rate limit: %+v", name, run)
		}
	}
}

// A rate limit the cycle's own poll met holds the handoff back too.
func TestHandoffWaitsForTheCyclesRateLimit(t *testing.T) {
	f := newMatrixFixture(t, buildOncePolicy())
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	f.succeedProducer(t, f.runsByCheck(t, sha)[buildCheck].JobID, "products")
	f.remote.mu.Lock()
	f.remote.listLimit = matrixRepo
	f.remote.mu.Unlock()
	if err := f.p.Poll(context.Background()); !rateLimited(err) {
		t.Fatalf("poll = %v, want a rate limit", err)
	}
	f.handoff(t) // Fails when it polls: the client refuses the call.
	f.remote.mu.Lock()
	f.remote.now = f.remote.now.Add(2*time.Minute + time.Second)
	f.remote.mu.Unlock()
	f.handoff(t)
	if run := f.runsByCheck(t, sha)[shardChecks[0]]; run.JobID == "" {
		t.Fatalf("not handed over after the rate limit: %+v", run)
	}
}

// A build that ends between two cycles is handed over before the next one.
func TestHandoffBetweenCycles(t *testing.T) {
	f := newMatrixFixture(t, buildOncePolicy())
	f.options.PollInterval = time.Hour
	f.restart(t)
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- f.p.Run(ctx) }()
	defer func() { cancel(); <-done }()
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(4 * handoffInterval); !ok(); time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("no %s in time", what)
			}
		}
	}
	until("first cycle", func() bool { return f.p.Status().Last != nil })
	f.succeedProducer(t, f.runsByCheck(t, sha)[buildCheck].JobID, "products")
	until("shard job", func() bool { return f.runsByCheck(t, sha)[shardChecks[0]].JobID != "" })
}
