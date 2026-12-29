package githubpull

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// The rate limit is timed from GitHub's reply, not from the end of the cycle,
// and every time is UTC.
func TestStatusTimesTheRateLimitFromItsReply(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install("themartianapp/one", 501, martianID, "themartianapp")
	f.remote.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	})
	replied := f.options.Now()
	f.p.options.Now = func() time.Time {
		return f.options.Now().Add(40 * time.Second).In(time.FixedZone("local", 3600))
	}
	f.p.cycle(context.Background())
	s := f.p.Status()
	if l := s.LastRateLimit; l == nil || !l.At.Equal(replied) || !l.RetryAt.Equal(replied.Add(time.Minute)) {
		t.Fatalf("rate limit = %+v, want the reply at %s", l, replied)
	}
	for _, at := range []time.Time{s.Last.StartedAt, s.Last.EndedAt, s.Last.NextAt, s.LastRateLimit.At, s.LastRateLimit.RetryAt} {
		if at.Location() != time.UTC {
			t.Fatalf("%s is not UTC", at)
		}
	}
}

// A rate limit behind another failure of the same cycle still sets the wait
// and its reason, and stays reported after the next cycle succeeds.
func TestStatusExplainsTheWaitAfterACycle(t *testing.T) {
	f, err := newOwnerFixture(t, ownerPolicy("themartianapp", martianID))
	if err != nil {
		t.Fatal(err)
	}
	f.remote.install("themartianapp/one", 501, martianID, "themartianapp")
	f.remote.install("themartianapp/two", 502, martianID, "themartianapp")
	ctx := context.Background()
	f.p.options.PollInterval = 45 * time.Second
	now := f.options.Now()
	if s := f.p.Status(); s.RunningSince != nil || s.Last != nil || s.LastRateLimit != nil {
		t.Fatalf("before the first cycle: %+v", s)
	}

	serve := f.remote.server.Config.Handler
	replies := []int{http.StatusBadGateway, http.StatusTooManyRequests}
	var during []PollStatus
	f.remote.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(replies) == 0 {
			serve.ServeHTTP(w, r)
			return
		}
		during = append(during, f.p.Status())
		w.WriteHeader(replies[0])
		replies = replies[1:]
	})
	delay := f.p.cycle(ctx)
	s := f.p.Status()
	if len(replies) != 0 || during[0].RunningSince == nil || !during[0].RunningSince.Equal(now) {
		t.Fatalf("replies left %v, status during the cycle %+v", replies, during)
	}
	if delay != time.Minute || s.RunningSince != nil || s.Last == nil || s.Last.Failures != 2 || s.Last.WaitReason != WaitRateLimit || !s.Last.NextAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("limited cycle: wait %s, %+v", delay, s.Last)
	}
	if l := s.LastRateLimit; l == nil || l.HTTPStatus != 429 || !l.RetryAt.Equal(now.Add(time.Minute)) {
		t.Fatalf("rate limit: %+v", l)
	}

	f.remote.mu.Lock()
	f.remote.now = now.Add(2 * time.Minute)
	f.remote.mu.Unlock()
	delay = f.p.cycle(ctx)
	s = f.p.Status()
	if delay != 45*time.Second || s.Last.Failures != 0 || s.Last.WaitReason != WaitPollInterval || !s.Last.StartedAt.Equal(now.Add(2*time.Minute)) || s.LastRateLimit == nil {
		t.Fatalf("cycle after the limit: wait %s, %+v", delay, s)
	}
}
