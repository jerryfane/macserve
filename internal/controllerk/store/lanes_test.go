package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/health"
	"github.com/jerryfane/macserve/internal/model"
)

// undoLaneSchema returns a current database to the version 6 jobs table, for
// tests that emulate an older database.
const undoLaneSchema = undoWorkerLogSeqSchema + "DROP TRIGGER jobs_active_lane_insert; DROP TRIGGER jobs_active_lane_update; DROP INDEX jobs_active_lane; ALTER TABLE jobs DROP COLUMN lane; CREATE UNIQUE INDEX jobs_one_active ON jobs ((1)) WHERE state IN ('preparing','running','cancelling','finalizing');"

func claimLanes(t *testing.T, s *Store, epoch string, now time.Time, lanes int) model.Job {
	t.Helper()
	job, err := s.Claim(context.Background(), epoch, now, lanes, false, testGate)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func enqueueArchive(t *testing.T, s *Store, key string, now time.Time) model.Job {
	t.Helper()
	job, _, err := s.Enqueue(context.Background(), "principal", key, archiveAdmission(t), now)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func TestClaimFillsLowestFreeLaneUpToLanes(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	for _, key := range []string{"a", "b", "c", "d"} {
		enqueueJob(t, s, "principal", key, testNow)
	}
	first := claimLanes(t, s, "epoch", testNow, 2)
	second := claimLanes(t, s, "epoch", testNow.Add(time.Second), 2)
	if first.Lane != 1 || second.Lane != 2 || first.ID == second.ID {
		t.Fatalf("lanes = %d,%d", first.Lane, second.Lane)
	}
	if got := getJob(t, s, second.ID); got.Lane != 2 {
		t.Fatalf("stored lane = %d", got.Lane)
	}
	_, err := s.Claim(ctx, "epoch", testNow.Add(2*time.Second), 2, false, testGate)
	requireError(t, err, ErrNoJob)
	active, err := s.ActiveJobs(ctx)
	if err != nil || len(active) != 2 || active[0].ID != first.ID || active[1].ID != second.ID {
		t.Fatalf("active = %+v %v", active, err)
	}
	finishJob(t, s, first, model.Succeeded, true, testNow.Add(3*time.Second))
	third := claimLanes(t, s, "epoch", testNow.Add(4*time.Second), 2)
	if third.Lane != 1 {
		t.Fatalf("freed lane not reused: %d", third.Lane)
	}
	if got := getJob(t, s, first.ID); got.Lane != 1 {
		t.Fatalf("finished job lost its lane: %d", got.Lane)
	}
}

// Six lanes hold six active claims on lanes 1..6; a seventh waits.
func TestClaimFillsSixLanes(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	for _, key := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		enqueueJob(t, s, "principal", key, testNow)
	}
	for lane := 1; lane <= 6; lane++ {
		if job := claimLanes(t, s, "epoch", testNow.Add(time.Duration(lane)*time.Second), 6); job.Lane != lane {
			t.Fatalf("claim %d got lane %d", lane, job.Lane)
		}
	}
	_, err := s.Claim(ctx, "epoch", testNow.Add(7*time.Second), 6, false, testGate)
	requireError(t, err, ErrNoJob)
	active, err := s.ActiveJobs(ctx)
	if err != nil || len(active) != 6 {
		t.Fatalf("active = %d %v", len(active), err)
	}
	for i, job := range active {
		if job.Lane != i+1 {
			t.Fatalf("active[%d] on lane %d", i, job.Lane)
		}
	}
}

func TestClaimSingleLaneRefusesSecondJob(t *testing.T) {
	s, _ := newStore(t, Options{})
	enqueueJob(t, s, "principal", "a", testNow)
	enqueueJob(t, s, "principal", "b", testNow)
	if job := claimLanes(t, s, "epoch", testNow, 1); job.Lane != 1 {
		t.Fatalf("lane = %d", job.Lane)
	}
	_, err := s.Claim(context.Background(), "epoch", testNow, 1, false, testGate)
	requireError(t, err, ErrNoJob)
	for _, lanes := range []int{0, model.MaxConcurrentJobs + 1} {
		_, err := s.Claim(context.Background(), "epoch", testNow, lanes, false, testGate)
		requireError(t, err, ErrInvalid)
	}
}

// An exclusive job at the fair head drains the lanes; nothing behind it is
// claimed meanwhile, and once claimed it holds every lane.
func TestExclusiveHeadDrainsLanesAndBlocksWhileActive(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	build := enqueueJob(t, s, "principal", "build-1", testNow)
	archive := enqueueArchive(t, s, "archive", testNow.Add(time.Second))
	later := enqueueJob(t, s, "principal", "build-2", testNow.Add(2*time.Second))
	running := claimLanes(t, s, "epoch", testNow.Add(3*time.Second), 3)
	if running.ID != build.ID {
		t.Fatalf("claimed %s, want the head %s", running.ID, build.ID)
	}
	_, err := s.Claim(ctx, "epoch", testNow.Add(4*time.Second), 3, false, testGate)
	requireError(t, err, ErrNoJob)
	if got := getJob(t, s, later.ID); got.State != model.Queued {
		t.Fatalf("later job jumped the exclusive head: %s", got.State)
	}
	finishJob(t, s, running, model.Succeeded, true, testNow.Add(5*time.Second))
	exclusive := claimLanes(t, s, "epoch", testNow.Add(6*time.Second), 3)
	if exclusive.ID != archive.ID || exclusive.Lane != 1 {
		t.Fatalf("claimed %s lane %d, want the archive in lane 1", exclusive.ID, exclusive.Lane)
	}
	_, err = s.Claim(ctx, "epoch", testNow.Add(7*time.Second), 3, false, testGate)
	requireError(t, err, ErrNoJob)
	finishJob(t, s, exclusive, model.Failed, true, testNow.Add(8*time.Second))
	if job := claimLanes(t, s, "epoch", testNow.Add(9*time.Second), 3); job.ID != later.ID {
		t.Fatalf("claimed %s, want %s", job.ID, later.ID)
	}
}

// repoAdmission is admissionFixture for repo: a build, or with a simulator a
// simulator UI test.
func repoAdmission(repo string, simulator bool) model.Admission {
	admission := admissionFixture()
	admission.Request.Repo, admission.Profile.Repo = repo, repo
	if simulator {
		pin := &model.Simulator{Runtime: "com.apple.CoreSimulator.SimRuntime.iOS-18-5", RuntimeBuild: "22F77", DeviceType: "com.apple.CoreSimulator.SimDeviceType.iPhone-16"}
		admission.Request.Kind, admission.Profile.Kind = model.SimulatorUITest, model.SimulatorUITest
		admission.Request.Simulator, admission.Profile.Simulator = pin, pin
		admission.Profile.RequiredTests = []string{"ExampleUITests/testLaunch"}
	}
	setDigest(&admission)
	return admission
}

// While another simulator job is starting (holdSimulators), a simulator job at
// the fair head waits and one build behind it passes; a build at the fair head
// is claimed beside the starting job.
func TestHeldSimulatorHeadLetsOneBuildPass(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	enqueue := func(key, repo string, simulator bool, at time.Time) model.Job {
		t.Helper()
		job, _, err := s.Enqueue(ctx, "principal", key, repoAdmission(repo, simulator), at)
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	first := enqueue("ui-1", "example-org/example-app", true, testNow)
	second := enqueue("ui-2", "example-org/example-app", true, testNow.Add(time.Second))
	third := enqueue("ui-3", "example-org/example-app", true, testNow.Add(time.Second))
	behind := enqueue("build-app", "example-org/example-app", false, testNow.Add(2*time.Second))
	last := enqueue("build-app-2", "example-org/example-app", false, testNow.Add(2*time.Second))
	other := enqueue("build-library", "example-org/example-library", false, testNow.Add(3*time.Second))
	claim := func(at time.Duration, hold bool, want model.Job) {
		t.Helper()
		if job, err := s.Claim(ctx, "epoch", testNow.Add(at), 6, hold, testGate); err != nil || job.ID != want.ID {
			t.Fatalf("hold=%t claimed %s %v, want %s", hold, job.ID, err, want.ID)
		}
	}
	claim(4*time.Second, false, first)
	// The library has waited longer since its last claim: its build, the fair
	// head, starts beside the starting simulator job.
	claim(5*time.Second, true, other)
	// The build passes both held simulator jobs, once: the next build waits
	// for the head, however many builds are queued.
	claim(6*time.Second, true, behind)
	_, err := s.Claim(ctx, "epoch", testNow.Add(7*time.Second), 6, true, testGate)
	requireError(t, err, ErrNoJob)
	claim(8*time.Second, false, second)
	// The new head has not been passed yet.
	claim(9*time.Second, true, last)
	claim(10*time.Second, false, third)
}

// A passed head stays the head until it is claimed, although the build moved
// its repository behind the others in the fair order: neither another
// repository's build nor its archive, which runs alone, goes first (#441, #442).
func TestPassedHeadKeepsItsPlaceAheadOfOtherRepositories(t *testing.T) {
	ctx := context.Background()
	for _, waiting := range []string{"build", "archive"} {
		t.Run(waiting, func(t *testing.T) {
			s, _ := newStore(t, Options{})
			enqueue := func(key string, admission model.Admission, at time.Duration) model.Job {
				t.Helper()
				job, _, err := s.Enqueue(ctx, "principal", key, admission, testNow.Add(at))
				if err != nil {
					t.Fatal(err)
				}
				return job
			}
			claim := func(at time.Duration, hold bool, want model.Job) {
				t.Helper()
				if job, err := s.Claim(ctx, "epoch", testNow.Add(at), 6, hold, testGate); err != nil || job.ID != want.ID {
					t.Fatalf("hold=%t claimed %s %v, want %s", hold, job.ID, err, want.ID)
				}
			}
			starting := enqueue("ui-starting", repoAdmission("example-org/example-tool", true), 0)
			claim(time.Second, false, starting)
			head := enqueue("ui", repoAdmission("example-org/example-library", true), 2*time.Second)
			build := enqueue("build", repoAdmission("example-org/example-library", false), 3*time.Second)
			other := repoAdmission("example-org/example-app", false)
			if waiting == "archive" {
				other = archiveAdmission(t)
			}
			next := enqueue("other", other, 4*time.Second)
			claim(5*time.Second, true, build)
			for _, at := range []time.Duration{6 * time.Second, 7 * time.Second} {
				_, err := s.Claim(ctx, "epoch", testNow.Add(at), 6, true, testGate)
				requireError(t, err, ErrNoJob)
			}
			view, err := s.QueueView(ctx)
			if err != nil || len(view.Queued) != 2 || view.Queued[0].ID != head.ID || view.Queued[1].ID != next.ID {
				t.Fatalf("queue view %+v %v, want the passed head first", view.Queued, err)
			}
			claim(8*time.Second, false, head)
		})
	}
}

// A passed head that was claimed and returned to the queue undelivered keeps
// its place, also beside another job passed meanwhile, and no build passes it
// a second time (#446).
func TestRequeuedPassedHeadKeepsItsPlace(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	const repo, otherRepo = "example-org/example-app", "example-org/example-library"
	enqueue := func(key, repo string, simulator bool, at time.Duration) model.Job {
		t.Helper()
		job, _, err := s.Enqueue(ctx, "principal", key, repoAdmission(repo, simulator), testNow.Add(at))
		if err != nil {
			t.Fatal(err)
		}
		return job
	}
	claim := func(at time.Duration, hold bool, want model.Job) model.Job {
		t.Helper()
		job, err := s.Claim(ctx, "epoch", testNow.Add(at), 6, hold, testGate)
		if err != nil || job.ID != want.ID {
			t.Fatalf("hold=%t claimed %s %v, want %s", hold, job.ID, err, want.ID)
		}
		return job
	}
	head := enqueue("ui-1", repo, true, 0)
	second := enqueue("ui-2", repo, true, time.Second)
	first := enqueue("build-1", repo, false, 2*time.Second)
	next := enqueue("build-2", repo, false, 3*time.Second)
	last := enqueue("build-3", repo, false, 4*time.Second)
	claim(5*time.Second, true, first)
	lease := claim(6*time.Second, false, head)
	claim(7*time.Second, true, next) // passes the second simulator job
	requireError(t, s.Requeue(ctx, head.ID, lease.LeaseToken, "returned to queue", testNow.Add(8*time.Second)), nil)
	other := enqueue("other", otherRepo, false, 9*time.Second)
	for _, at := range []time.Duration{10 * time.Second, 11 * time.Second} {
		_, err := s.Claim(ctx, "epoch", testNow.Add(at), 6, true, testGate)
		requireError(t, err, ErrNoJob)
	}
	claim(12*time.Second, false, head)
	claim(13*time.Second, false, second)
	claim(14*time.Second, false, other)
	claim(15*time.Second, false, last)
}

// A build passes a held simulator head only while the head would still fit
// beside it, and never passes a job that runs alone.
func TestBuildPassesHeldHeadOnlyWhenTheHeadStillFits(t *testing.T) {
	const repo = "example-org/example-app"
	job := func(id string, simulator bool, memoryMiB int) model.Job {
		admission := repoAdmission(repo, simulator)
		admission.Profile.MemoryLimitMiB = memoryMiB
		return model.Job{ID: id, Request: admission.Request, Profile: admission.Profile}
	}
	starting, held, build := job("starting", true, 32<<10), job("held", true, 32<<10), job("build", false, 32<<10)
	archive := job("archive", false, 32<<10)
	archive.Request.Kind, archive.Profile.Kind = model.IOSArchive, model.IOSArchive
	need := diskReserve(starting) + diskReserve(held) + diskReserve(build)
	tight := testGate
	tight.FreeBytes = health.AdmissionFloorBytes + need
	full := tight
	full.FreeBytes--
	for name, tc := range map[string]struct {
		order []model.Job
		gate  health.GateState
		lanes int
		want  bool
	}{
		"fits exactly":            {[]model.Job{held, build}, tight, 3, true},
		"last free lane":          {[]model.Job{held, build}, testGate, 2, false},
		"disk for one only":       {[]model.Job{held, build}, full, 3, false},
		"memory for one only":     {[]model.Job{held, job("big", false, ConcurrentMemoryCapMiB-64<<10+1)}, testGate, 3, false},
		"memory for both":         {[]model.Job{held, job("big", false, ConcurrentMemoryCapMiB-64<<10)}, testGate, 3, true},
		"behind a job run alone":  {[]model.Job{held, archive, build}, testGate, 3, false},
		"only simulator jobs":     {[]model.Job{held, job("ui", true, 32<<10)}, testGate, 3, false},
		"before a job run alone":  {[]model.Job{held, build, archive}, testGate, 3, true},
		"behind another held job": {[]model.Job{held, job("ui", true, 32<<10), build}, testGate, 3, true},
	} {
		if got, ok := passHeld(tc.order, held, nil, []model.Job{starting}, tc.gate, tc.lanes); ok != tc.want || ok && got.Request.Kind != model.Build {
			t.Errorf("%s: passes %t (%s), want %t", name, ok, got.ID, tc.want)
		}
	}
}

// A version 6 database's single active job takes lane 1 and stays active; it
// still finishes on its lease, and the next claim takes the other lane.
func TestLaneMigrationKeepsVersion6ActiveJob(t *testing.T) {
	ctx := context.Background()
	s, path := newStore(t, Options{})
	enqueueJob(t, s, "principal", "old", testNow)
	enqueueJob(t, s, "principal", "new", testNow)
	enqueueJob(t, s, "principal", "third", testNow)
	old := claimJob(t, s, "epoch", testNow)
	if _, err := s.db.ExecContext(ctx, undoLaneSchema+"PRAGMA user_version=6;"); err != nil {
		t.Fatal(err)
	}
	requireError(t, s.Close(), nil)
	s = openStore(t, path, Options{})
	var version int
	requireError(t, s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version), nil)
	if version != SchemaVersion {
		t.Fatalf("user_version = %d", version)
	}
	migrated := getJob(t, s, old.ID)
	if migrated.State != model.Preparing || migrated.Lane != 1 || migrated.LeaseToken != old.LeaseToken {
		t.Fatalf("migrated active job: %+v", migrated)
	}
	if job := claimLanes(t, s, "epoch", testNow.Add(time.Second), 2); job.Lane != 2 {
		t.Fatalf("lane beside migrated job = %d", job.Lane)
	}
	_, err := s.Claim(ctx, "epoch", testNow.Add(2*time.Second), 2, false, testGate)
	requireError(t, err, ErrNoJob)
	finishJob(t, s, migrated, model.Succeeded, true, testNow.Add(3*time.Second))
	if job := claimLanes(t, s, "epoch", testNow.Add(4*time.Second), 2); job.Lane != 1 {
		t.Fatalf("migrated lane not freed: %d", job.Lane)
	}
}

func TestActiveLaneIndexRejectsSharedOrMissingLane(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	enqueueJob(t, s, "principal", "a", testNow)
	enqueueJob(t, s, "principal", "b", testNow)
	enqueueJob(t, s, "principal", "c", testNow)
	first := claimLanes(t, s, "epoch", testNow, 2)
	second := claimLanes(t, s, "epoch", testNow, 2)
	if _, err := s.db.ExecContext(ctx, "UPDATE jobs SET lane=? WHERE id=?", first.Lane, second.ID); !uniqueViolation(err) {
		t.Fatalf("shared active lane: %v", err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE jobs SET lane=NULL WHERE id=?", second.ID); err == nil {
		t.Fatal("active job without a lane")
	}
	// A bypassing claim without a lane is refused too.
	if _, err := s.db.ExecContext(ctx, "UPDATE jobs SET state='preparing',worker_epoch='epoch',lease_token='lease',started_at=?,deadline=? WHERE state='queued'", testNow.UnixNano(), testNow.UnixNano()); err == nil {
		t.Fatal("active job claimed without a lane")
	}
}

// Every active row belongs to the registered epoch, controller recovery
// interrupts all of them, and pause cancel_active cancels all of them.
func TestActiveSetRegistrationRecoveryAndPause(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	enqueueJob(t, s, "principal", "a", testNow)
	enqueueJob(t, s, "principal", "b", testNow)
	requireError(t, s.RegisterWorker(ctx, "epoch"), nil)
	first := claimLanes(t, s, "epoch", testNow, 2)
	second := claimLanes(t, s, "epoch", testNow, 2)
	requireError(t, s.RegisterWorker(ctx, "epoch"), nil)
	requireError(t, s.RegisterWorker(ctx, "other"), ErrTransition)
	if _, err := s.Pause(ctx, "owner", "cancel_active", "admin", nil, testNow); err != nil {
		t.Fatal(err)
	}
	for _, job := range []model.Job{first, second} {
		if got := getJob(t, s, job.ID); !got.CancelRequested || got.State != model.Cancelling {
			t.Fatalf("pause left %s uncancelled: %+v", job.ID, got)
		}
	}
	requireError(t, s.Recover(ctx, testNow.Add(time.Second)), nil)
	for _, job := range []model.Job{first, second} {
		if got := getJob(t, s, job.ID); got.State != model.Interrupted {
			t.Fatalf("recovery left %s %s", job.ID, got.State)
		}
	}
	if active, err := s.ActiveJobs(ctx); err != nil || len(active) != 0 {
		t.Fatalf("active after recovery = %+v %v", active, err)
	}
}

// Concurrent jobs' summed memory budgets stay within ConcurrentMemoryCapMiB
// (192 GiB: six default 32 GiB budgets); a job alone is never refused by it.
func TestClaimKeepsConcurrentMemoryBudgetsUnderCap(t *testing.T) {
	running := []model.Job{{Profile: model.Profile{MemoryLimitMiB: 96 << 10}}}
	if !memoryAdmits(nil, model.Job{Profile: model.Profile{MemoryLimitMiB: 300 << 10}}) {
		t.Fatal("cap refused a job running alone")
	}
	if !memoryAdmits(running, model.Job{Profile: model.Profile{MemoryLimitMiB: 96 << 10}}) {
		t.Fatal("cap refused budgets summing to the cap")
	}
	if memoryAdmits(running, model.Job{Profile: model.Profile{MemoryLimitMiB: 96<<10 + 1}}) {
		t.Fatal("cap admitted budgets above it")
	}
	defaultJob := model.Job{Profile: model.Profile{MemoryLimitMiB: 32768}}
	five := slices.Repeat([]model.Job{defaultJob}, 5)
	if !memoryAdmits(five, defaultJob) {
		t.Fatal("cap refused a sixth default 32 GiB budget")
	}
	if memoryAdmits(append(five, defaultJob), defaultJob) {
		t.Fatal("cap admitted a seventh default 32 GiB budget")
	}
}

// Six parallel-testing UI test jobs at a measured budget (20480 MiB: two
// clones of a job that peaked at 5209 MiB, with headroom) fit the cap beside
// one another, and beside a default 32 GiB job as a seventh. The cap sums
// budgets only, so the opt-in itself does not matter here.
func TestConcurrentMemoryCapAdmitsSixParallelTestingJobs(t *testing.T) {
	parallel := model.Job{Profile: model.Profile{Kind: model.SimulatorUITest, MemoryLimitMiB: 20480}}
	var running []model.Job
	for len(running) < 6 {
		if !memoryAdmits(running, parallel) {
			t.Fatalf("cap refused parallel-testing job %d", len(running)+1)
		}
		running = append(running, parallel)
	}
	if !memoryAdmits(running, model.Job{Profile: model.Profile{MemoryLimitMiB: 32768}}) {
		t.Fatal("cap refused a default job beside six parallel-testing jobs")
	}
}

func TestDiskReserveByKind(t *testing.T) {
	products := &model.ProductsRef{ProducerJobID: "job_p", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Xctestrun: "App.xctestrun"}
	cases := []struct {
		name string
		req  model.Request
		want int64
	}{
		{"build", model.Request{Kind: model.Build}, 30 << 30},
		{"producer", model.Request{Kind: model.Build, BuildForTesting: true}, 30 << 30},
		{"ios_archive", model.Request{Kind: model.IOSArchive}, 30 << 30},
		{"mac_app", model.Request{Kind: model.MacApp}, 30 << 30},
		{"simulator_script", model.Request{Kind: model.SimulatorScript}, 20 << 30},
		{"unit_test", model.Request{Kind: model.UnitTest}, 15 << 30},
		{"simulator_ui_test", model.Request{Kind: model.SimulatorUITest}, 15 << 30},
		{"unit_test consumer", model.Request{Kind: model.UnitTest, Products: products}, 10 << 30},
		{"simulator_ui_test consumer", model.Request{Kind: model.SimulatorUITest, Products: products}, 10 << 30},
		{"unknown fails closed", model.Request{Kind: model.Kind("unknown")}, health.JobReservationBytes},
	}
	for _, tc := range cases {
		if got := diskReserve(model.Job{Request: tc.req}); got != tc.want {
			t.Errorf("%s: diskReserve = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestDiskAdmitsPerKindReserves(t *testing.T) {
	products := &model.ProductsRef{ProducerJobID: "job_p", SHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Xctestrun: "App.xctestrun"}
	build := model.Job{Request: model.Request{Kind: model.Build}}
	script := model.Job{Request: model.Request{Kind: model.SimulatorScript}}
	unit := model.Job{Request: model.Request{Kind: model.UnitTest}}
	ui := model.Job{Request: model.Request{Kind: model.SimulatorUITest}}
	consumer := model.Job{Request: model.Request{Kind: model.SimulatorUITest, Products: products}}

	// First lane is unaffected: the readiness gate's own single-job check applies.
	if !diskAdmits(nil, build, health.GateState{Ready: false, FreeBytes: 0, UsedBytes: 1 << 40}, 2) {
		t.Fatal("first lane refused by concurrent disk check")
	}

	// Gate not ready or cancelling refuses additional lanes.
	if diskAdmits([]model.Job{build}, consumer, health.GateState{Ready: false, FreeBytes: 1 << 40}, 2) {
		t.Fatal("admitted second lane when gate not ready")
	}
	if diskAdmits([]model.Job{build}, consumer, health.GateState{Ready: true, CancelActive: true, FreeBytes: 1 << 40}, 2) {
		t.Fatal("admitted second lane when gate CancelActive")
	}

	// Consumer (10 GiB) is admitted where build (30 GiB) is refused at 160 GiB free.
	gate160 := health.GateState{Ready: true, FreeBytes: health.AdmissionFloorBytes + 40<<30}
	if !diskAdmits([]model.Job{build}, consumer, gate160, 2) {
		t.Fatal("consumer refused beside build at 160 GiB free")
	}
	if diskAdmits([]model.Job{build}, build, gate160, 2) {
		t.Fatal("build admitted beside build at 160 GiB free")
	}

	// Reserves summed over mixed running kinds:
	// build (30) + simulator_script (20) + unit_test (15) + consumer (10) + ui candidate (15) = 90 GiB.
	mixed := []model.Job{build, script, unit, consumer}
	need := int64(90 << 30)
	if !diskAdmits(mixed, ui, health.GateState{Ready: true, FreeBytes: health.AdmissionFloorBytes + need}, 6) {
		t.Fatal("mixed running kinds refused at exact free-space boundary")
	}
	if diskAdmits(mixed, ui, health.GateState{Ready: true, FreeBytes: health.AdmissionFloorBytes + need - 1}, 6) {
		t.Fatal("mixed running kinds admitted 1 byte below free-space boundary")
	}

	// Accounted-budget limb: 4 lanes -> ServiceBudget(4) = 170 GiB.
	// Running build (30) + consumer (10) + candidate unit_test (15) = 55 GiB need -> max UsedBytes = 115 GiB.
	budgetHeadroom := health.ServiceBudget(4) - 55<<30
	if !diskAdmits([]model.Job{build, consumer}, unit, health.GateState{Ready: true, FreeBytes: 1 << 40, UsedBytes: budgetHeadroom}, 4) {
		t.Fatal("accounted-budget limb refused at exact headroom")
	}
	if diskAdmits([]model.Job{build, consumer}, unit, health.GateState{Ready: true, FreeBytes: 1 << 40, UsedBytes: budgetHeadroom + 1}, 4) {
		t.Fatal("accounted-budget limb admitted 1 byte over headroom")
	}
	if diskAdmits([]model.Job{build, consumer}, unit, health.GateState{Ready: true, FreeBytes: 1 << 40, UsedBytes: -1}, 4) {
		t.Fatal("accounted-budget limb admitted negative UsedBytes")
	}
}

func TestClaimEnforcesPerKindDiskReserves(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, Options{})
	first := enqueueJob(t, s, "principal", "a", testNow)
	second := enqueueJob(t, s, "principal", "b", testNow)

	// First lane is unaffected by concurrent disk reserves.
	claimed, err := s.Claim(ctx, "epoch", testNow, 2, false, health.GateState{Ready: true, FreeBytes: health.AdmissionFloorBytes + 30<<30})
	if err != nil || claimed.ID != first.ID {
		t.Fatalf("first claim: %+v %v", claimed, err)
	}
	// Two builds need 120 + 60 = 180 GiB free and UsedBytes <= 110 - 60 = 50 GiB.
	if _, err := s.Claim(ctx, "epoch", testNow.Add(time.Second), 2, false, health.GateState{Ready: true, FreeBytes: health.AdmissionFloorBytes + 60<<30 - 1}); !errors.Is(err, ErrNoJob) {
		t.Fatalf("below free floor: %v, want ErrNoJob", err)
	}
	if _, err := s.Claim(ctx, "epoch", testNow.Add(time.Second), 2, false, health.GateState{Ready: true, FreeBytes: 1 << 40, UsedBytes: 50<<30 + 1}); !errors.Is(err, ErrNoJob) {
		t.Fatalf("above accounted budget: %v, want ErrNoJob", err)
	}
	claimed2, err := s.Claim(ctx, "epoch", testNow.Add(time.Second), 2, false, health.GateState{Ready: true, FreeBytes: health.AdmissionFloorBytes + 60<<30, UsedBytes: 50 << 30})
	if err != nil || claimed2.ID != second.ID || claimed2.Lane != 2 {
		t.Fatalf("second claim at boundary: %+v %v", claimed2, err)
	}
}
