package githubpull

import (
	"context"
	"testing"

	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/model"
)

func (f *ownerFixture) handoff(t *testing.T, tried map[string]string) {
	t.Helper()
	if err := f.p.handoff(context.Background(), tried); err != nil {
		t.Fatalf("handoff: %v", err)
	}
}

// #328: shards start from their build's products without another poll, and the
// next poll keeps the jobs they got.
func TestHandoffAdmitsShardsWithoutAPoll(t *testing.T) {
	f := newMatrixFixture(t, buildOncePolicy())
	sha := headSHA('1')
	f.pull(matrixRepo, matrixPull(1, sha), matrixConfig)
	f.poll(t)
	waiting := f.runsByCheck(t, sha)
	tried := make(map[string]string)
	f.handoff(t, tried)
	for _, name := range shardChecks {
		if run := f.runsByCheck(t, sha)[name]; run.JobID != "" {
			t.Fatalf("%s admitted before its build ended: %+v", name, run)
		}
	}

	producer := waiting[buildCheck].JobID
	digest := f.succeedProducer(t, producer, "products")
	f.handoff(t, tried)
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
	f.handoff(t, tried)
	f.poll(t)
	for _, name := range shardChecks {
		if run := f.runsByCheck(t, sha)[name]; run.JobID != admitted[name].JobID {
			t.Fatalf("%s: the poll replaced job %s by %s", name, admitted[name].JobID, run.JobID)
		}
	}
}

// The handoff reads the pull request again: one whose head moved on, or that
// was closed or became a held-back draft, since the last poll starts nothing.
// It asks GitHub once per build job; a later poll admits what is eligible again.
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
			none := func(when string) {
				t.Helper()
				for _, name := range shardChecks {
					if run := f.runsByCheck(t, sha)[name]; run.JobID != "" {
						t.Fatalf("%s: %s admitted: %+v", when, name, run)
					}
				}
			}
			tried := make(map[string]string)
			f.setPull(matrixRepo, change)
			f.handoff(t, tried)
			none("not eligible")
			f.setPull(matrixRepo, func(p *githubapi.PullRequest) { p.HeadSHA, p.State, p.Draft = sha, "open", false })
			f.handoff(t, tried)
			none("second handoff for the same build")
			f.poll(t)
			for _, name := range shardChecks {
				if run := f.runsByCheck(t, sha)[name]; run.JobID == "" {
					t.Fatalf("%s not admitted by the next poll: %+v", name, run)
				}
			}
		})
	}
}
