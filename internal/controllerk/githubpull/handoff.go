package githubpull

import (
	"context"
	"errors"
	"log"
	"time"
)

// handoffInterval spaces the store reads that look for ended builds. GitHub is
// read only when there is a run to hand over.
const handoffInterval = 5 * time.Second

// wait waits delay until the next cycle, handing over ended builds meanwhile.
func (p *Poller) wait(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	ticker := time.NewTicker(handoffInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-ticker.C:
		}
		p.mu.Lock()
		err := p.handoff(ctx, make(map[string]bool))
		p.mu.Unlock()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		for _, failure := range leaves(err) {
			log.Printf("GitHub poll: %v", failure)
		}
	}
}

// handoff polls each repository that has a run waiting for a build that has
// succeeded, so its shards start now and not after a walk over every
// repository (#328). It is the repository's ordinary poll: the same rules
// admit, skip or hold back the runs, and free queue slots go out in the same
// order. One poll per waiting run and build job; a run that still waits after
// it is left to the next cycle. A poll GitHub refuses with a rate limit does
// not count: it is made again once the limit has passed. Only repository-form
// policies have such runs.
// The caller holds mu.
func (p *Poller) handoff(ctx context.Context, observed map[string]bool) error {
	p.handedOffAt = p.options.Now()
	if p.handedOffAt.Before(p.handoffAfter) {
		return nil
	}
	waiting, err := p.options.Store.GitHubHandoffs(ctx)
	if err != nil {
		return err
	}
	due := make(map[int64]bool)
	handedOff := make(map[string]string, len(waiting))
	for _, run := range waiting {
		handedOff[run.Key] = run.BuildJobID
		if p.handedOff[run.Key] != run.BuildJobID {
			due[run.RepositoryID] = true
		}
	}
	p.handedOff = handedOff
	var failures []error
	for _, policy := range p.policies {
		if !due[policy.RepositoryID] {
			continue
		}
		if err := p.pollRepository(ctx, policy, observed); err != nil {
			failures = append(failures, inRepository(policy.Repository, err)...)
			if limit := longestLimit(leaves(err)); limit != nil {
				p.handoffAfter = p.options.Now().Add(limit.RetryAfter)
				break
			}
		}
		delete(due, policy.RepositoryID)
	}
	// What is still due was not polled.
	for _, run := range waiting {
		if due[run.RepositoryID] {
			delete(p.handedOff, run.Key)
		}
	}
	return errors.Join(failures...)
}
