package githubpull

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/githubwire"
)

// handoffInterval spaces the store reads that look for ended builds. GitHub is
// read only when there is a run to hand over.
const handoffInterval = 5 * time.Second

// runHandoffs admits the runs waiting for a build soon after it succeeded: a
// poll that walks every repository would reach them minutes later (#328).
func (p *Poller) runHandoffs(ctx context.Context) {
	ticker := time.NewTicker(handoffInterval)
	defer ticker.Stop()
	tried := make(map[string]string)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if err := p.handoff(ctx, tried); err != nil && ctx.Err() == nil {
			for _, failure := range leaves(err) {
				log.Printf("GitHub build handoff: %v", failure)
			}
		}
	}
}

// handoff admits each run whose awaited build succeeded, after the same
// repository, pull request and head checks as Rerun. Like Rerun it holds no
// poll lock. tried (run key to build job ID) makes it one attempt per run and
// build job, so a refusal costs GitHub no further reads: the next poll, which
// evaluates every waiting run anyway, retries it.
func (p *Poller) handoff(ctx context.Context, tried map[string]string) error {
	runs, producers, err := p.options.Store.GitHubHandoffs(ctx)
	if err != nil {
		return err
	}
	for key := range tried {
		if _, waiting := producers[key]; !waiting {
			delete(tried, key)
		}
	}
	type verified struct {
		policy githubwire.Policy
		err    error
	}
	type pullKey struct {
		repository string
		number     int
	}
	type fetched struct {
		pull githubapi.PullRequest
		err  error
	}
	repositories := make(map[string]verified)
	pulls := make(map[pullKey]fetched)
	var failures []error
	for _, run := range runs {
		if tried[run.Key] == producers[run.Key] {
			continue
		}
		tried[run.Key] = producers[run.Key]
		policy, ok := p.runPolicy(run)
		if !ok || policy.PolicyRevision != run.PolicyRevision {
			continue
		}
		repository, ok := repositories[run.Repository]
		if !ok {
			repository.policy, repository.err = p.verifyRepository(ctx, policy)
			repositories[run.Repository] = repository
			if repository.err != nil && !errors.Is(repository.err, ErrIneligible) {
				failures = append(failures, inRepository(run.Repository, repository.err)...)
			}
		}
		if repository.err != nil {
			continue
		}
		for _, number := range run.PullRequests {
			key := pullKey{run.Repository, number}
			read, ok := pulls[key]
			if !ok {
				read.pull, read.err = p.options.Client.Pull(ctx, run.Repository, number)
				pulls[key] = read
				if read.err != nil {
					failures = append(failures, inRepository(run.Repository, fmt.Errorf("pull=%d: %w", number, read.err))...)
				}
			}
			if read.err != nil || read.pull.Number != number {
				continue
			}
			input, err := p.runAdmission(ctx, repository.policy, read.pull, run)
			if errors.Is(err, ErrIneligible) || errors.Is(err, ErrNoProducts) {
				continue
			}
			if err == nil {
				_, err = p.options.Store.AdmitGitHub(ctx, input, p.options.Now())
			}
			if err != nil {
				failures = append(failures, inRepository(run.Repository, fmt.Errorf("run=%s: %w", run.Key, err))...)
				continue
			}
			break
		}
	}
	return errors.Join(failures...)
}
