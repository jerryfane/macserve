package qualification

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/deploy"
)

func TestCollectionRejectsPreviousReceiptSchemas(t *testing.T) {
	now := time.Now().UTC()
	c := Challenge{Created: now.Add(-time.Minute), Expires: now.Add(time.Hour), Environment: deploy.Environment{OwnerUID: uint32(os.Getuid())}}
	for _, version := range []int{1, 2, 3, 4} {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		v := Candidate{Schema: schema, ChallengeSHA256: strings.Repeat("a", 64), Collected: now, Artifacts: map[string]string{}}
		r := Receipts{Schema: version, ChallengeSHA256: v.ChallengeSHA256, UID: os.Getuid(), Started: c.Created, Finished: now}
		raw, err := encode(r)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "input.json")
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		_, err = collectArtifacts(dir, "attempt-", c, v, []byte("{}"), []byte("{}"), Snapshot{At: now}, path)
		if version == schema && err != nil {
			t.Fatalf("current receipt refused: %v", err)
		}
		if version != schema && (err == nil || !strings.Contains(err.Error(), "invalid canary receipt document")) {
			t.Fatalf("schema %d receipt did not fail schema validation: %v", version, err)
		}
	}
}

func TestCollectionAcceptsFullUDPMatrixAndOwnerControl(t *testing.T) {
	now := time.Now().UTC()
	for _, count := range []int{129, 130} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			c := Challenge{Created: now.Add(-time.Minute), Expires: now.Add(time.Hour), Environment: deploy.Environment{OwnerUID: uint32(os.Getuid())}}
			for i := range 128 {
				c.UDP = append(c.UDP, fmt.Sprintf("127.0.0.1:%d", 10000+i))
			}
			candidate := Candidate{Schema: schema, ChallengeSHA256: strings.Repeat("a", 64), Collected: now, Artifacts: map[string]string{}}
			paths := make([]string, 0, count)
			for i := range count {
				receipt := Receipts{Schema: schema, ChallengeSHA256: candidate.ChallengeSHA256, UID: os.Getuid(), Started: c.Created, Finished: now}
				if i < len(c.UDP) {
					receipt.Listen = c.UDP[i]
				}
				raw, err := encode(receipt)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, fmt.Sprintf("input-%03d.json", i))
				if err := os.WriteFile(path, raw, 0600); err != nil {
					t.Fatal(err)
				}
				paths = append(paths, path)
			}
			receipts, err := collectArtifacts(dir, "attempt-", c, candidate, []byte("{}"), []byte("{}"), Snapshot{At: now}, strings.Join(paths, ","))
			if count == 129 {
				if err != nil || len(receipts) != count || receipts[128].Listen != "" || len(candidate.Artifacts) != count+3 {
					t.Fatalf("full UDP matrix and owner-home receipt not preserved: receipts=%d artifacts=%d err=%v", len(receipts), len(candidate.Artifacts), err)
				}
				for i, endpoint := range c.UDP {
					if receipts[i].Listen != endpoint {
						t.Fatalf("receipt %d lost endpoint binding", i)
					}
				}
			} else if err == nil || err.Error() != "too many receipt files" {
				t.Fatalf("receipt bound exceeded without refusal: %v", err)
			}
		})
	}
}

func TestCollectionRetryPreservesFailedAttempt(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	c := Challenge{Created: now.Add(-time.Minute), Expires: now.Add(time.Hour), Environment: deploy.Environment{OwnerUID: uint32(os.Getuid())}, UDP: []string{"127.0.0.1:12345"}}
	receiptPath := filepath.Join(dir, "input-receipts.json")
	bad := []byte(`{"schema":`)
	if err := os.WriteFile(receiptPath, bad, 0600); err != nil {
		t.Fatal(err)
	}
	first, err := collectionAttempt(dir)
	if err != nil {
		t.Fatal(err)
	}
	failed := Candidate{ChallengeSHA256: strings.Repeat("a", 64), Collected: now, Artifacts: map[string]string{}}
	if _, err := collectArtifacts(dir, first, c, failed, []byte(`{"role":"job"}`), []byte(`{"role":"owner"}`), Snapshot{At: now}, receiptPath); err == nil {
		t.Fatal("malformed receipt accepted")
	}
	originals := map[string][]byte{}
	for _, name := range []string{"job-report.json", "owner-report.json", "after.json", "receipts-000.json"} {
		b, err := os.ReadFile(filepath.Join(dir, first+name))
		if err != nil {
			t.Fatal(err)
		}
		originals[first+name] = b
	}
	if !bytes.Equal(originals[first+"receipts-000.json"], bad) {
		t.Fatal("failed receipt evidence not retained")
	}
	valid := Receipts{Schema: schema, ChallengeSHA256: failed.ChallengeSHA256, UID: os.Getuid(), Listen: c.UDP[0], Started: c.Created, Finished: now}
	b, err := encode(valid)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(receiptPath, b, 0600); err != nil {
		t.Fatal(err)
	}
	second, err := collectionAttempt(dir)
	if err != nil {
		t.Fatal(err)
	}
	retried := Candidate{ChallengeSHA256: failed.ChallengeSHA256, Collected: now, Artifacts: map[string]string{}}
	receipts, err := collectArtifacts(dir, second, c, retried, []byte(`{"role":"job","refusal":"new evidence"}`), []byte(`{"role":"owner"}`), Snapshot{At: now.Add(time.Second)}, receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(receipts) != 1 || receipts[0].ChallengeSHA256 != valid.ChallengeSHA256 || receipts[0].Listen != valid.Listen {
		t.Fatalf("wrong retry receipts: %+v", receipts)
	}
	for name, original := range originals {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(b, original) {
			t.Fatalf("failed-attempt evidence changed: %s: %v", name, err)
		}
		if _, included := retried.Artifacts[name]; included {
			t.Fatalf("retry includes stale evidence: %s", name)
		}
	}
	for _, name := range []string{"job-report.json", "owner-report.json", "after.json", "receipts-000.json"} {
		b, err := os.ReadFile(filepath.Join(dir, second+name))
		if err != nil {
			t.Fatal(err)
		}
		if retried.Artifacts[second+name] != digest(b) {
			t.Fatalf("retry hash does not bind current artifact: %s", name)
		}
	}
	committed := []byte(`{"schema":3}`)
	if err := os.WriteFile(filepath.Join(dir, "candidate.json"), committed, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := collectionAttempt(dir); err == nil {
		t.Fatal("completed candidate permits recollection")
	}
	got, err := os.ReadFile(filepath.Join(dir, "candidate.json"))
	if err != nil || !bytes.Equal(got, committed) {
		t.Fatal("completed candidate changed")
	}
}

func TestCollectionLockReleasedOnProcessExit(t *testing.T) {
	const helper = "MACSERVE_COLLECTION_LOCK_HELPER"
	if dir := os.Getenv(helper); dir != "" {
		if _, err := lockSessionFile(dir); err != nil {
			t.Fatal(err)
		}
		// Exit without invoking the returned cleanup, as after an interruption.
		os.Exit(0)
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCollectionLockReleasedOnProcessExit$")
	cmd.Env = append(os.Environ(), helper+"="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("lock holder: %v: %s", err, out)
	}
	unlock, err := lockSessionFile(dir)
	if err != nil {
		t.Fatalf("interrupted holder blocked retry: %v", err)
	}
	defer unlock()
	if second, err := lockSessionFile(dir); err == nil {
		second()
		t.Fatal("concurrent session writer admitted")
	}
}

func TestCollectionLockRefusesUnsafeObjects(t *testing.T) {
	for _, kind := range []string{"symlink", "directory", "shared-file", "hard-link"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, ".lock")
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(path, 0700)
			case "shared-file":
				// Chmod: under umask 077 the file would be created private.
				if err = os.WriteFile(path, nil, 0644); err == nil {
					err = os.Chmod(path, 0644)
				}
			default:
				target := filepath.Join(dir, "target")
				if err := os.WriteFile(target, []byte("retain"), 0600); err != nil {
					t.Fatal(err)
				}
				if kind == "symlink" {
					err = os.Symlink(target, path)
				} else {
					err = os.Link(target, path)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if unlock, err := lockSessionFile(dir); err == nil {
				unlock()
				t.Fatal("unsafe lock accepted")
			}
		})
	}
}
