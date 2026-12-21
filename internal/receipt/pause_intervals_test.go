package receipt

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

func TestReceiptRecordsAndValidatesPausedIntervals(t *testing.T) {
	opts, job, result, expected := fixture(t, model.Build)
	pausedAt := job.StartedAt.Add(2 * time.Second)
	resumedAt := pausedAt.Add(15 * time.Minute)
	extended := job.Deadline.Add(15 * time.Minute)
	job.Deadline = &extended
	job.PausedIntervals = []model.PauseInterval{{PausedAt: pausedAt, ResumedAt: resumedAt}}

	_, _, payload := sealFixture(t, opts, job, result)
	if err := ValidateSuccess(payload, expected); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(payload.PausedIntervals) != 1 || !payload.PausedIntervals[0].PausedAt.Equal(pausedAt) || !payload.PausedIntervals[0].ResumedAt.Equal(resumedAt) {
		t.Fatalf("payload paused intervals: %+v", payload.PausedIntervals)
	}

	// Malformed interval (resumed before paused) fails validation.
	bad := payload
	bad.PausedIntervals = []model.PauseInterval{{PausedAt: resumedAt, ResumedAt: pausedAt}}
	if err := ValidateSuccess(bad, expected); err == nil {
		t.Fatal("expected ValidateSuccess to reject resumed_at < paused_at")
	}

	// Receipt without paused intervals omits paused_intervals from JSON.
	opts2, job2, result2, _ := fixture(t, model.Build)
	_, raw2, _ := sealFixture(t, opts2, job2, result2)
	var env Envelope
	if err := json.Unmarshal(raw2, &env); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(env.Payload, &fields); err != nil {
		t.Fatal(err)
	}
	if _, exists := fields["paused_intervals"]; exists {
		t.Fatalf("unpaused receipt must omit paused_intervals: %s", env.Payload)
	}
}
