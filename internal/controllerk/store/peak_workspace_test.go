package store

import (
	"context"
	"testing"

	"github.com/jerryfane/macserve/internal/model"
)

// A version 10 database migrates to 11: it gains the peak_workspace_bytes
// column, keeps existing jobs with 0, and persists peak bytes on later finishes.
func TestPeakWorkspaceBytesMigrationFromVersion10(t *testing.T) {
	ctx := context.Background()
	s, path := newStore(t, Options{})
	existing := enqueueJob(t, s, "owner", "existing", testNow)
	if _, err := s.db.ExecContext(ctx, undoPeakWorkspaceBytesSchema+"PRAGMA user_version=10;"); err != nil {
		t.Fatal(err)
	}
	requireError(t, s.Close(), nil)
	s = openStore(t, path, Options{})
	var version int
	requireError(t, s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version), nil)
	if version != SchemaVersion {
		t.Fatalf("user_version = %d, want %d", version, SchemaVersion)
	}
	if got := getJob(t, s, existing.ID); got.PeakWorkspaceBytes != 0 {
		t.Fatalf("migrated job peak_workspace_bytes = %d, want 0", got.PeakWorkspaceBytes)
	}
	claimed := claimJob(t, s, "epoch-1", testNow)
	requireError(t, s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testNow), nil)
	const wantPeak int64 = 123456789
	requireError(t, s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", wantPeak, testNow), nil)
	if got := getJob(t, s, claimed.ID); got.State != model.Succeeded || got.PeakWorkspaceBytes != wantPeak {
		t.Fatalf("post-migration finish: state=%s peak_workspace_bytes=%d, want %d", got.State, got.PeakWorkspaceBytes, wantPeak)
	}
}

func TestPeakWorkspaceBytesRoundTripAndValidation(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	enqueueJob(t, s, "owner", "job-1", testNow)
	claimed := claimJob(t, s, "epoch-1", testNow)
	requireError(t, s.Transition(ctx, claimed.ID, claimed.LeaseToken, model.Preparing, model.Finalizing, "", testNow), nil)
	// Negative peak_workspace_bytes is rejected without mutating state.
	requireError(t, s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", -1, testNow), ErrInvalid)
	if got := getJob(t, s, claimed.ID); got.State != model.Finalizing || got.PeakWorkspaceBytes != 0 {
		t.Fatalf("rejected Finish mutated job: state=%s peak=%d", got.State, got.PeakWorkspaceBytes)
	}
	const wantPeak int64 = 987654321
	requireError(t, s.Finish(ctx, claimed.ID, claimed.LeaseToken, model.Succeeded, nil, true, "", "", wantPeak, testNow), nil)
	if got := getJob(t, s, claimed.ID); got.PeakWorkspaceBytes != wantPeak {
		t.Fatalf("Get peak_workspace_bytes = %d, want %d", got.PeakWorkspaceBytes, wantPeak)
	}
	jobs, _, err := s.List(ctx, []string{claimed.Request.Repo}, ListFilter{}, "", 10)
	if err != nil || len(jobs) != 1 || jobs[0].PeakWorkspaceBytes != wantPeak {
		t.Fatalf("List peak_workspace_bytes = %+v, %v; want %d", jobs, err, wantPeak)
	}
}
