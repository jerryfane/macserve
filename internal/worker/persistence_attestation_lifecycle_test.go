package worker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func holdAttestationPublication(t *testing.T, options Options) func() {
	t.Helper()
	lock, err := os.OpenFile(filepath.Join(filepath.Dir(options.PersistencePath), persistenceAttestationFile+".lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
			lock.Close()
		})
	}
	t.Cleanup(release)
	return release
}

func TestPersistenceFullScanSerializesAcrossProcesses(t *testing.T) {
	const childPath = "MACSERVE_TEST_ATTESTATION_CONTENDER"
	if path := os.Getenv(childPath); path != "" {
		options := Options{PersistencePath: path}
		record, _, err := readAttestation(options)
		if err != nil {
			t.Fatal(err)
		}
		options.JobUID, options.JobGID = record.Binding.JobUID, record.Binding.JobGID
		options.OwnerUID, options.ControllerUID = record.Binding.OwnerUID, record.Binding.ControllerUID
		options.HelperPath = record.Binding.HelperPath
		expected, _, err := readPersistence(path, options.JobUID)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		calls := 0
		err = verifyPersistenceAttestation(ctx, options, false, func(context.Context, Options) (PersistenceManifest, error) {
			calls++
			return expected, nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || calls != 0 {
			t.Fatalf("overlapping process must time out without collecting or publishing: calls=%d err=%v", calls, err)
		}
		return
	}

	options, expected := attestationFixture(t)
	attestFixture(t, options, expected, false)
	entered, release := make(chan struct{}), make(chan struct{})
	finished := make(chan error, 1)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	go func() {
		finished <- verifyPersistenceAttestation(context.Background(), options, false, func(context.Context, Options) (PersistenceManifest, error) {
			close(entered)
			<-release
			return expected, nil
		})
	}()
	select {
	case <-entered:
	case err := <-finished:
		t.Fatalf("first scan did not enter collector: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("first scan did not enter collector")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPersistenceFullScanSerializesAcrossProcesses$", "-test.v")
	cmd.Env = append(os.Environ(), childPath+"="+options.PersistencePath)
	output, contenderErr := cmd.CombinedOutput()
	unblock()
	firstErr := <-finished
	if contenderErr != nil {
		t.Fatalf("cross-process scan exclusion failed: %v\n%s", contenderErr, output)
	}
	if firstErr != nil {
		t.Fatalf("contending invocation damaged active scan: %v", firstErr)
	}
	status, err := PersistenceAttestationStatus(context.Background(), options)
	if err != nil || !status.Valid || status.NeedsReview {
		t.Fatalf("lock contention revoked healthy authority: %+v %v", status, err)
	}
}

func TestPersistenceStaleScanCannotRevokeNewerRevision(t *testing.T) {
	for _, outcome := range []string{"success", "mismatch", "unavailable"} {
		t.Run(outcome, func(t *testing.T) {
			options, expected := attestationFixture(t)
			attestFixture(t, options, expected, false)
			var published []byte
			err := verifyPersistenceAttestation(context.Background(), options, false, func(context.Context, Options) (PersistenceManifest, error) {
				// Publish a later verified revision at the real atomic publication
				// boundary while this scanner still owns its older snapshot.
				if err := withAttestationLock(options, func(root *os.Root) error {
					record, _, err := readAttestation(options)
					if err != nil {
						return err
					}
					record.LastVerified = record.LastVerified.Add(time.Second)
					return writeAttestation(root, record)
				}); err != nil {
					t.Fatal(err)
				}
				_, data, err := readAttestation(options)
				if err != nil {
					t.Fatal(err)
				}
				published = data
				switch outcome {
				case "mismatch":
					return PersistenceManifest{}, ErrContamination
				case "unavailable":
					return PersistenceManifest{}, errors.New("collector unavailable")
				default:
					return expected, nil
				}
			})
			if err == nil {
				t.Fatal("stale scan published over a newer revision")
			}
			record, after, err := readAttestation(options)
			if err != nil || !record.Valid || !bytes.Equal(published, after) {
				t.Fatalf("stale %s scan revoked or rewrote newer authority: %+v %v", outcome, record.PersistenceAttestationMetadata, err)
			}
		})
	}
}

func TestPersistenceAttestationReasonPrecedence(t *testing.T) {
	t.Run("positive evidence outranks unavailable", func(t *testing.T) {
		options, expected := attestationFixture(t)
		attestFixture(t, options, expected, false)
		for _, cause := range []error{errors.New("collector unavailable"), ErrContamination, errors.New("later unavailable")} {
			if err := revokePersistenceAttestation(options, cause); err != nil {
				t.Fatal(err)
			}
		}
		status, err := PersistenceAttestationStatus(context.Background(), options)
		if err != nil || status.Valid || !status.NeedsReview || status.Reason != "mismatch" {
			t.Fatalf("positive mismatch lost to a weaker reason: %+v %v", status, err)
		}
	})
	for _, cause := range []error{errors.New("collector unavailable"), ErrContamination} {
		t.Run("review survives "+cause.Error(), func(t *testing.T) {
			options, expected := attestationFixture(t)
			attestFixture(t, options, expected, false)
			if err := markPersistenceReviewed(options); err != nil {
				t.Fatal(err)
			}
			_, reviewed, err := readAttestation(options)
			if err != nil {
				t.Fatal(err)
			}
			if err := revokePersistenceAttestation(options, cause); err != nil {
				t.Fatal(err)
			}
			err = verifyPersistenceAttestation(context.Background(), options, true, func(context.Context, Options) (PersistenceManifest, error) {
				return PersistenceManifest{}, cause
			})
			if !errors.Is(err, cause) {
				t.Fatalf("reset did not report its scan failure: %v", err)
			}
			record, after, err := readAttestation(options)
			if err != nil || record.Valid || record.Reason != "reset_required" || !bytes.Equal(reviewed, after) {
				t.Fatalf("automatic failure downgraded reviewed reset marker: %+v %v", record.PersistenceAttestationMetadata, err)
			}
			attestFixture(t, options, expected, true)
		})
	}
}

func TestPersistencePublicationLockHonorsScanDeadline(t *testing.T) {
	options, expected := attestationFixture(t)
	attestFixture(t, options, expected, false)
	_, before, err := readAttestation(options)
	if err != nil {
		t.Fatal(err)
	}
	release := holdAttestationPublication(t, options)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	type result struct {
		err   error
		calls int
	}
	finished := make(chan result, 1)
	go func() {
		calls := 0
		err := verifyPersistenceAttestation(ctx, options, false, func(context.Context, Options) (PersistenceManifest, error) {
			calls++
			return expected, nil
		})
		finished <- result{err: err, calls: calls}
	}()
	select {
	case got := <-finished:
		if !errors.Is(got.err, context.DeadlineExceeded) || got.calls != 0 {
			t.Fatalf("contended publication lock ignored deadline: calls=%d err=%v", got.calls, got.err)
		}
	case <-time.After(2 * time.Second):
		release()
		<-finished
		t.Fatal("publication lock blocked beyond caller deadline")
	}
	release()
	_, after, err := readAttestation(options)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("canceled lock waiter changed attestation: %v", err)
	}
}

func TestPersistenceEightStatusReadsDoNotWaitForPublisher(t *testing.T) {
	options, expected := attestationFixture(t)
	attestFixture(t, options, expected, false)
	release := holdAttestationPublication(t, options)
	finished := make(chan error, 1)
	go func() {
		for tick := range 8 {
			probe := options
			if tick == 7 {
				probe.OwnerUID++
			}
			status, err := PersistenceAttestationStatus(context.Background(), probe)
			if err != nil {
				finished <- fmt.Errorf("tick %d: %w", tick, err)
				return
			}
			if tick < 7 && (!status.Valid || status.NeedsReview) || tick == 7 && (status.Valid || status.Reason != "authority_changed") {
				finished <- fmt.Errorf("tick %d lost atomic authority binding: %+v", tick, status)
				return
			}
		}
		finished <- nil
	}()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		release()
		<-finished
		t.Fatal("eight read-only status ticks waited for a writer lock")
	}
}

// #288, #292: the lock itself, without the root-owned authority directory, so
// CI runs it unprivileged: readers share it, each side keeps the other out,
// and a writer waits out overlapping readers for as long as its wait allows.
func TestRootFileLockSharesReadersAndExcludesWriters(t *testing.T) {
	const name = persistenceAttestationFile + ".lock"
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock := func(shared bool, wait time.Duration, operation func()) error {
		return withRootFileLock(context.Background(), root, name, uint32(os.Geteuid()), wait, shared, func(*os.Root) error {
			operation()
			return nil
		})
	}
	const short = 50 * time.Millisecond
	ran := false
	run := func() { ran = true }
	if err := lock(true, short, func() {
		if err := lock(true, short, run); err != nil || !ran {
			t.Errorf("second reader: ran=%t err=%v", ran, err)
		}
		ran = false
		if err := lock(false, short, run); !errors.Is(err, context.DeadlineExceeded) || ran {
			t.Errorf("writer beside a reader: ran=%t err=%v", ran, err)
		}
	}); err != nil {
		t.Fatal(err)
	}
	if err := lock(false, short, func() {
		for _, shared := range []bool{true, false} {
			if err := lock(shared, short, run); !errors.Is(err, context.DeadlineExceeded) || ran {
				t.Errorf("shared=%t beside a writer: ran=%t err=%v", shared, ran, err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}

	// Two overlapping readers: the second starts under the first and ends
	// after it, so the writer gets the lock only after both.
	first, second := make(chan struct{}), make(chan struct{})
	held := make(chan struct{}, 2)
	readers := make(chan error, 2)
	for _, end := range []chan struct{}{first, second} {
		go func() {
			readers <- lock(true, 10*time.Second, func() {
				held <- struct{}{}
				<-end
			})
		}()
		select {
		case <-held:
		case err := <-readers:
			t.Fatalf("overlapping reader did not get the lock: %v", err)
		}
	}
	time.AfterFunc(short, func() { close(first) })
	ended := make(chan struct{})
	time.AfterFunc(4*short, func() {
		close(ended)
		close(second)
	})
	err = lock(false, 10*time.Second, func() {
		select {
		case <-ended:
			ran = true
		default:
			t.Error("writer ran beside a reader")
		}
	})
	if err != nil || !ran {
		t.Errorf("writer behind overlapping readers: ran=%t err=%v", ran, err)
	}
	if err := errors.Join(<-readers, <-readers); err != nil {
		t.Error(err)
	}
}

// #280: verifyHotPersistence's before/after authority brackets are read-only
// and take a shared lock so concurrent lane admissions do not serialize behind
// each other's protected-path ACL checks, while still blocking against a writer
// holding LOCK_EX.
func TestVerifyHotPersistenceSharesReadLockAndBlocksOnWriter(t *testing.T) {
	options, expected := attestationFixture(t)
	attestFixture(t, options, expected, false)

	// Another lane holding LOCK_SH must not block verifyHotPersistence.
	lockPath := filepath.Join(filepath.Dir(options.PersistencePath), persistenceAttestationFile+".lock")
	sharedLock, err := os.OpenFile(lockPath, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(sharedLock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		sharedLock.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		syscall.Flock(int(sharedLock.Fd()), syscall.LOCK_UN)
		sharedLock.Close()
	})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	inspected := false
	err = verifyHotPersistence(ctx, options, func(context.Context, Options, PersistenceManifest) error {
		inspected = true
		return nil
	})
	if err != nil || !inspected {
		t.Fatalf("verifyHotPersistence blocked on sibling shared lock: inspected=%t err=%v", inspected, err)
	}
	syscall.Flock(int(sharedLock.Fd()), syscall.LOCK_UN)
	sharedLock.Close()

	// A writer holding LOCK_EX must still block verifyHotPersistence (fail-closed).
	release := holdAttestationPublication(t, options)
	defer release()
	writerCtx, writerCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer writerCancel()
	inspected = false
	err = verifyHotPersistence(writerCtx, options, func(context.Context, Options, PersistenceManifest) error {
		inspected = true
		return nil
	})
	if !errors.Is(err, context.DeadlineExceeded) || inspected {
		t.Fatalf("verifyHotPersistence bypassed writer LOCK_EX: inspected=%t err=%v", inspected, err)
	}
}

// admissionReader opens the attestation lock as another lane's admission
// does. hold takes it shared and releases it two seconds later; the test does
// not end, nor the file close, before that release.
func admissionReader(t *testing.T, options Options) (hold func()) {
	t.Helper()
	reader, err := os.OpenFile(filepath.Join(filepath.Dir(options.PersistencePath), persistenceAttestationFile+".lock"), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reader.Close() })
	fd := int(reader.Fd())
	return func() {
		if err := syscall.Flock(fd, syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		released := make(chan struct{})
		time.AfterFunc(2*time.Second, func() {
			defer close(released)
			syscall.Flock(fd, syscall.LOCK_UN)
		})
		t.Cleanup(func() { <-released })
	}
}

// #283 review (F2): hot admissions hold the shared lock for up to a bracket
// (hotInspectionShare) and several lanes overlap after a drain pause lifts;
// a revocation that waited only 1s for the exclusive lock failed behind them
// and left a contaminated attestation valid. A writer waits readers out.
func TestRevocationWaitsOutOverlappingAdmissionReaders(t *testing.T) {
	options, expected := attestationFixture(t)
	attestFixture(t, options, expected, false)
	admissionReader(t, options)()
	if err := revokePersistenceAttestation(options, ErrContamination); err != nil {
		t.Fatalf("revocation failed behind an admission reader: %v", err)
	}
	status, err := PersistenceAttestationStatus(context.Background(), options)
	if err != nil || status.Valid || !status.NeedsReview {
		t.Fatalf("status after revocation: %+v %v", status, err)
	}
}

// #291: the revocation hot admission itself triggers on contamination ran
// under a 1 s cleanup context, which capped the writer's lock wait, so it
// still failed behind another lane's shared bracket.
func TestHotContaminationRevokeWaitsOutAdmissionReaders(t *testing.T) {
	options, expected := attestationFixture(t)
	attestFixture(t, options, expected, false)
	hold := admissionReader(t, options)
	err := verifyHotPersistence(context.Background(), options, func(context.Context, Options, PersistenceManifest) error {
		hold()
		return ErrContamination
	})
	if !errors.Is(err, ErrContamination) {
		t.Fatalf("hot contamination: %v", err)
	}
	status, err := PersistenceAttestationStatus(context.Background(), options)
	if err != nil || status.Valid || !status.NeedsReview {
		t.Fatalf("contamination revoke failed behind an admission reader: %+v %v", status, err)
	}
}
