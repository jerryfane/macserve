package githubpull

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubwire"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
	"github.com/jerryfane/macserve/internal/receipt"
)

// newReuseFixture is the build-once policy with a verifier that trusts the
// receipts signedReceipt makes, for the repository they name.
func newReuseFixture(t *testing.T) *ownerFixture {
	t.Helper()
	f := newMatrixFixture(t, buildOncePolicy())
	f.options.VerifyReceipt = func(_ model.Job, repositoryID int64, raw json.RawMessage) error {
		var envelope struct {
			Payload   receipt.Payload   `json:"payload"`
			Signature receipt.Signature `json:"signature"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			return err
		}
		if envelope.Signature.Value != "trusted" || envelope.Payload.Repository.ID != repositoryID {
			return errors.New("untrusted receipt")
		}
		return nil
	}
	f.restart(t)
	return f
}

// signedReceipt is a publishable receipt of jobID as attemptID, signed as
// signature.
func signedReceipt(t *testing.T, jobID, attemptID, signature string) json.RawMessage {
	t.Helper()
	digest := strings.Repeat("a", 64)
	payload, err := json.Marshal(receipt.Payload{Schema: 1, JobID: jobID, AttemptID: attemptID, Repository: receipt.Repository{ID: matrixRepoID, Name: matrixRepo}, Manifest: &receipt.ManifestReference{SHA256: digest, SizeBytes: 1, URL: "/v1/jobs/" + jobID + "/receipt/manifest?sha256=" + digest}})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(receipt.Envelope{Payload: payload, Signature: receipt.Signature{Value: signature}})
	if err != nil {
		t.Fatal(err)
	}
	if raw, err = receipt.Canonical(raw); err != nil {
		t.Fatal(err)
	}
	if _, err = receipt.PublicDigest(raw); err != nil {
		t.Fatalf("test receipt is not publishable: %v", err)
	}
	return raw
}

// succeedSigned ends run's producer job succeeded with sealed products of
// content and a trusted receipt, and returns the products' digest.
func (f *ownerFixture) succeedSigned(t *testing.T, run store.GitHubRun, content string) string {
	t.Helper()
	return f.endProducer(t, run.JobID, content, signedReceipt(t, run.JobID, run.AttemptID, "trusted"))
}

// input is the admission the configured policy makes of profile and shard
// at sha.
func (f *ownerFixture) input(t *testing.T, sha, profile, shard string) store.GitHubAdmission {
	t.Helper()
	input, err := f.p.admission(f.options.Policies[0], matrixPull(1, sha), profile, shard, nil)
	if err != nil {
		t.Fatal(err)
	}
	return input
}

// current is the stored run of profile and shard at sha under the configured
// policy revision; the runs of an earlier revision share its check name.
func (f *ownerFixture) current(t *testing.T, sha, profile, shard string) store.GitHubRun {
	t.Helper()
	run, err := f.s.GitHubRun(context.Background(), f.input(t, sha, profile, shard).Run.Key)
	if err != nil {
		t.Fatal(err)
	}
	return run
}

// shards is the current run of every matrix entry at sha.
func (f *ownerFixture) shards(t *testing.T, sha string) []store.GitHubRun {
	t.Helper()
	var runs []store.GitHubRun
	for _, entry := range f.options.Policies[0].Matrix {
		runs = append(runs, f.current(t, sha, entry.Profile, entry.Shard))
	}
	return runs
}

// bumpPolicy restarts the poller with the next policy revision.
func (f *ownerFixture) bumpPolicy(t *testing.T) {
	t.Helper()
	policy := f.options.Policies[0]
	policy.PolicyRevision++
	f.options.Policies = []githubwire.Policy{policy}
	f.restart(t)
}

// reusedBuild is a head whose build succeeded under policy revision 1 and
// whose revision 2 run took it over.
func reusedBuild(t *testing.T) (f *ownerFixture, sha string, old, run store.GitHubRun, digest string) {
	t.Helper()
	f = newReuseFixture(t)
	sha = headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	old = f.current(t, sha, nativeBuild, "")
	digest = f.succeedSigned(t, old, "head 1 products")
	f.poll(t)
	f.bumpPolicy(t)
	f.poll(t)
	run = f.current(t, sha, nativeBuild, "")
	if run.Key == old.Key || run.JobID != old.JobID || run.AttemptID != old.AttemptID {
		t.Fatalf("revision 2 run %+v did not take over the build of %+v", run, old)
	}
	return f, sha, old, run, digest
}

// requireShardsRunFrom fails unless every current shard run at sha has an
// unfinished job naming producer's products digest.
func (f *ownerFixture) requireShardsRunFrom(t *testing.T, sha, producer, digest string) {
	t.Helper()
	for _, run := range f.shards(t, sha) {
		if run.JobID == "" {
			t.Fatalf("shard %s has no job: %+v", run.Shard, run)
		}
		job := f.job(t, run.JobID)
		if ref := job.Request.Products; job.State.Terminal() || ref == nil || ref.ProducerJobID != producer || ref.SHA256 != digest {
			t.Fatalf("shard %s: job %s %+v, want products of %s", run.Shard, job.State, job.Request, producer)
		}
		if err := f.p.checkDispatch(context.Background(), job); err != nil {
			t.Fatalf("shard %s: dispatch check: %v", run.Shard, err)
		}
	}
}

// A policy revision bump makes new runs of every open head but does not
// change the build: the new run completes from the succeeded build, in the
// same poll its shards run from that build's products, and nothing that
// happens to the superseded run takes the build away.
func TestPolicyBumpReusesTheSucceededBuild(t *testing.T) {
	ctx := context.Background()
	f := newReuseFixture(t)
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	old := f.current(t, sha, nativeBuild, "")
	comment := f.input(t, sha, nativeBuild, "")
	comment.Request = &store.GitHubRequest{CommentID: 5, RequestID: "actions:1:1", BodySHA256: strings.Repeat("b", 64)}
	if _, err := f.s.AdmitGitHub(ctx, comment, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	digest := f.succeedSigned(t, old, "head 1 products")
	f.poll(t)
	f.requireShardsRunFrom(t, sha, old.JobID, digest)

	f.bumpPolicy(t)
	f.poll(t)
	run := f.current(t, sha, nativeBuild, "")
	if run.Key == old.Key || run.JobID != old.JobID {
		t.Fatalf("revision 2 run %+v queued a build that %+v already has", run, old)
	}
	f.requireShardsRunFrom(t, sha, old.JobID, digest)
	if active := f.active(t, matrixRepoID); len(active) != len(shardChecks) {
		t.Fatalf("unfinished runs besides the shards: %+v", active)
	}
	check := f.checksOf(sha)[buildCheck]
	if check.Status != "completed" || check.Conclusion != "success" || check.ExternalID != old.JobID {
		t.Fatalf("build check %+v", check)
	}
	if strings.Contains(check.Output.Text, "actions:1:1") {
		t.Fatalf("revision 2 check answers a comment only revision 1 was asked by: %s", check.Output.Text)
	}

	if err := f.s.BlockGitHub(ctx, old, "superseded", f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.cancelActive(t) // the shards, whose jobs would pin the products too
	f.poll(t)
	if job := f.job(t, run.JobID); job.State != model.Succeeded {
		t.Fatalf("shared build is %s after its first run was blocked", job.State)
	}
	if after := f.current(t, sha, nativeBuild, ""); after.JobID != run.JobID || after.Blocked != "" {
		t.Fatalf("revision 2 run after the old one was blocked: %+v", after)
	}
	if pinned, err := f.s.PinnedProducts(ctx); err != nil || !pinned[digest] {
		t.Fatalf("shared products not pinned: %v %v", pinned, err)
	}
}

// Anything short of a proven, newest, equivalent success still builds.
func TestPolicyBumpBuildsWithoutAnEquivalentBuild(t *testing.T) {
	ctx := context.Background()
	for name, build := range map[string]func(*testing.T, *ownerFixture, store.GitHubRun){
		"another recipe": func(t *testing.T, f *ownerFixture, old store.GitHubRun) {
			f.succeedSigned(t, old, "products")
			templates := matrixTemplates()
			for i := range templates {
				if templates[i].ID == nativeBuild {
					templates[i].Version++
				}
			}
			registry, err := profiles.New(nil, templates)
			if err != nil {
				t.Fatal(err)
			}
			f.options.Profiles = registry
		},
		"evicted products": func(t *testing.T, f *ownerFixture, old store.GitHubRun) {
			if err := f.s.EvictProduct(ctx, f.succeedSigned(t, old, "products"), f.options.Now()); err != nil {
				t.Fatal(err)
			}
		},
		"failed build": func(t *testing.T, f *ownerFixture, old store.GitHubRun) {
			f.finishJob(t, old.JobID, model.Failed, json.RawMessage(`{}`))
		},
		"failed after an older success": func(t *testing.T, f *ownerFixture, old store.GitHubRun) {
			f.succeedSigned(t, old, "products")
			rerun, _, err := f.p.Rerun(ctx, matrixRepoID, matrixRepo, old.SHA, nativeBuild, "", f.options.Now())
			if err != nil {
				t.Fatal(err)
			}
			f.finishJob(t, rerun.JobID, model.Failed, json.RawMessage(`{}`))
		},
		"no receipt": func(t *testing.T, f *ownerFixture, old store.GitHubRun) {
			f.succeedProducer(t, old.JobID, "products")
		},
		"untrusted receipt": func(t *testing.T, f *ownerFixture, old store.GitHubRun) {
			f.endProducer(t, old.JobID, "products", signedReceipt(t, old.JobID, old.AttemptID, "forged"))
		},
		"receipt of another attempt": func(t *testing.T, f *ownerFixture, old store.GitHubRun) {
			f.endProducer(t, old.JobID, "products", signedReceipt(t, old.JobID, "a_other", "trusted"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newReuseFixture(t)
			sha := headSHA('1')
			f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
			f.poll(t)
			build(t, f, f.current(t, sha, nativeBuild, ""))
			done, err := f.s.GitHubRuns(ctx, matrixRepoID)
			if err != nil {
				t.Fatal(err)
			}
			f.bumpPolicy(t)
			f.poll(t)
			run := f.current(t, sha, nativeBuild, "")
			for _, old := range done {
				if old.JobID != "" && old.JobID == run.JobID {
					t.Fatalf("took over job %s", old.JobID)
				}
			}
			if job := f.job(t, run.JobID); job.State != model.Queued || !job.Request.BuildForTesting {
				t.Fatalf("job %s %+v, want a queued build", job.State, job.Request)
			}
			for _, shard := range f.shards(t, sha) {
				if shard.JobID != "" || shard.Awaits != run.Key || shard.Blocked != "" {
					t.Fatalf("shard does not wait for the build: %+v", shard)
				}
			}
		})
	}
}

// A build submitted through the API never serves a pull request's run, even
// for the identical request: its receipt names the API principal, which the
// run's check would publish.
func TestAPIBuildIsNotReused(t *testing.T) {
	f := newReuseFixture(t)
	sha := headSHA('1')
	api, _, err := f.s.Enqueue(context.Background(), "api-client", "key-1", f.input(t, sha, nativeBuild, "").Admission, f.options.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.endProducer(t, api.ID, "api products", signedReceipt(t, api.ID, api.ID, "trusted"))
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	run := f.current(t, sha, nativeBuild, "")
	if run.JobID == api.ID || f.job(t, run.JobID).State != model.Queued {
		t.Fatalf("run %+v, want its own queued build", run)
	}
}

// The code of #367 recorded an API build it took over as an attempt of the
// repository's run. Such a record does not make the build reusable.
func TestAPIBuildRecordedAsAnAttemptIsNotReused(t *testing.T) {
	f := newReuseFixture(t)
	sha := headSHA('1')
	api, _, err := f.s.Enqueue(context.Background(), "api-client", "key-1", f.input(t, sha, nativeBuild, "").Admission, f.options.Now())
	if err != nil {
		t.Fatal(err)
	}
	f.endProducer(t, api.ID, "api products", signedReceipt(t, api.ID, api.ID, "trusted"))
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	old := f.current(t, sha, nativeBuild, "")
	f.cancelActive(t) // its own build, which would count before the older API one
	db, err := sql.Open("sqlite", f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO github_attempts(job_id,run_key,attempt_id,created_at,rerun) VALUES(?,?,?,?,0)", api.ID, old.Key, api.ID, f.options.Now().UnixNano()); err != nil {
		t.Fatal(err)
	}
	f.bumpPolicy(t)
	f.poll(t)
	run := f.current(t, sha, nativeBuild, "")
	if run.Key == old.Key || run.JobID == api.ID || f.job(t, run.JobID).State != model.Queued {
		t.Fatalf("run %+v, want its own queued build", run)
	}
}

// A superseded run that shares a build has no attempt record of its own; it
// still survives the 24-hour publication drain while the build's job is
// retained, as every run of a retained job does.
func TestSupersededRunSharingABuildIsKeptWithItsJob(t *testing.T) {
	ctx := context.Background()
	f, sha, _, middle, _ := reusedBuild(t)
	f.cancelActive(t)
	f.bumpPolicy(t)
	f.poll(t)
	if run := f.current(t, sha, nativeBuild, ""); run.Key == middle.Key || run.JobID != middle.JobID {
		t.Fatalf("revision 3 run %+v did not take over the build of %+v", run, middle)
	}
	f.cancelActive(t)
	f.advance(25 * time.Hour)
	for range 2 { // the first poll drains publications, the second retires runs
		f.poll(t)
	}
	if kept, err := f.s.GitHubRun(ctx, middle.Key); err != nil || kept.JobID != middle.JobID {
		t.Fatalf("superseded run of a retained job: %+v %v", kept, err)
	}
}

// Two runs that share a build both pin its products, and a rerun of one
// gives only that run a new job.
func TestRerunOfARunSharingABuildLeavesTheOther(t *testing.T) {
	ctx := context.Background()
	f, sha, old, run, digest := reusedBuild(t)
	f.cancelActive(t) // the shards, whose jobs would pin the products too
	if err := f.s.MaintainGitHub(ctx, matrixRepoID, map[string]bool{old.Key: true, run.Key: true}, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	rerun, started, err := f.p.Rerun(ctx, matrixRepoID, matrixRepo, sha, nativeBuild, "", f.options.Now())
	if err != nil || !started || rerun.Key != run.Key || rerun.JobID == run.JobID {
		t.Fatalf("rerun %+v %t %v", rerun, started, err)
	}
	other, err := f.s.GitHubRun(ctx, old.Key)
	if err != nil || other.JobID != old.JobID || other.AttemptID != old.AttemptID {
		t.Fatalf("the other run changed: %+v %v", other, err)
	}
	if job := f.job(t, old.JobID); job.State != model.Succeeded {
		t.Fatalf("shared build is %s", job.State)
	}
	if pinned, err := f.s.PinnedProducts(ctx); err != nil || !pinned[digest] {
		t.Fatalf("the other run's products not pinned: %v %v", pinned, err)
	}
}

// Products evicted after the run took the build over and before its shards
// were admitted: the run rebuilds and the shards wait for the rebuild.
func TestReusedBuildEvictedBeforeItsShardsRebuilds(t *testing.T) {
	ctx := context.Background()
	f := newReuseFixture(t)
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	old := f.current(t, sha, nativeBuild, "")
	digest := f.succeedSigned(t, old, "head 1 products")
	f.bumpPolicy(t)
	run, err := f.s.AdmitGitHub(ctx, f.input(t, sha, nativeBuild, ""), f.options.Now())
	if err != nil || run.JobID != old.JobID {
		t.Fatalf("run %+v %v, want job %s", run, err, old.JobID)
	}
	if err = f.s.EvictProduct(ctx, digest, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	f.poll(t)
	rebuilt := f.current(t, sha, nativeBuild, "")
	if rebuilt.JobID == old.JobID || f.job(t, rebuilt.JobID).State != model.Queued {
		t.Fatalf("not rebuilt: %+v", rebuilt)
	}
	for _, shard := range f.shards(t, sha) {
		if shard.JobID != "" || shard.Awaits != run.Key || shard.Blocked != "" {
			t.Fatalf("shard does not wait for the rebuild: %+v", shard)
		}
	}
	if other, err := f.s.GitHubRun(ctx, old.Key); err != nil || other.JobID != old.JobID {
		t.Fatalf("the other run changed: %+v %v", other, err)
	}
	digest = f.succeedSigned(t, rebuilt, "rebuilt products")
	f.poll(t)
	f.requireShardsRunFrom(t, sha, rebuilt.JobID, digest)
}

// The superseded run holds the shared build's attempt record, so it stays
// while the new run is current, past the job's own retention: the head keeps
// being polled and can still be rerun.
func TestRunSharingAPrunedBuildKeepsWorking(t *testing.T) {
	ctx := context.Background()
	f, sha, _, run, _ := reusedBuild(t)
	f.cancelActive(t)
	f.advance(91 * 24 * time.Hour)
	if _, err := f.s.Prune(ctx, f.options.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Get(ctx, run.JobID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("build job not pruned: %v", err)
	}
	for range 2 { // the first poll retires obsolete runs, the second reads what is left
		f.poll(t)
	}
	rerun, started, err := f.p.Rerun(ctx, matrixRepoID, matrixRepo, sha, nativeBuild, "", f.options.Now())
	if err != nil || !started || rerun.Key != run.Key || rerun.JobID == run.JobID {
		t.Fatalf("rerun %+v %t %v", rerun, started, err)
	}
	// With its own job, the run no longer needs the old one, which retires.
	f.poll(t)
	f.poll(t)
	runs, err := f.s.GitHubRunsByHead(ctx, matrixRepoID, matrixRepo, sha, nativeBuild, "")
	if err != nil || len(runs) != 1 || runs[0].Key != run.Key {
		t.Fatalf("build runs after the rerun: %+v %v", runs, err)
	}
}
