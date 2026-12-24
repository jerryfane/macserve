package evidence

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"golang.org/x/sys/unix"
)

func artifactExportDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "exports")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func artifactFile(t *testing.T, root, name, data string) {
	t.Helper()
	filename := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func assertNoExports(t *testing.T, dest string) {
	t.Helper()
	entries, err := os.ReadDir(dest)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("partial exports remain: %v", entries)
	}
}

func TestCollectCopiesRegularFilesWithContentIdentity(t *testing.T) {
	root, dest := t.TempDir(), artifactExportDir(t)
	artifactFile(t, root, "logs/build.txt", "exact log bytes\n")
	artifactFile(t, root, "unapproved.txt", "not exported")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("offset", 3600))
	artifacts, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "logs/*.txt", Required: true}}, dest, Limits{}, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(artifacts) != 1 {
		t.Fatalf("selection: %+v", artifacts)
	}
	a := artifacts[0]
	digest := sha256.Sum256([]byte("exact log bytes\n"))
	if a.ID != hex.EncodeToString(digest[:]) || a.SHA256 != a.ID || a.Name != "logs/build.txt" || a.SizeBytes != 16 || a.MediaType != "text/plain; charset=utf-8" || !a.ExpiresAt.Equal(now.Add(7*24*time.Hour)) {
		t.Fatalf("artifact metadata: %+v", a)
	}
	sealed, err := os.ReadFile(filepath.Join(dest, a.ID))
	if err != nil || string(sealed) != "exact log bytes\n" {
		t.Fatalf("sealed contents: %q %v", sealed, err)
	}
	info, err := os.Stat(filepath.Join(dest, a.ID))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("export permissions: %v %v", info, err)
	}
	// A later call can append/deduplicate without deleting a previous export.
	artifactFile(t, root, "other.txt", "different")
	if _, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "logs/*.txt"}, {Path: "other.txt"}}, dest, Limits{}, now); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 2 {
		t.Fatalf("append exports: %v %v", entries, err)
	}
}

func TestCollectDeterministicArchiveHasRecoverableSortedContents(t *testing.T) {
	root := t.TempDir()
	artifactFile(t, root, "results/z.txt", "last")
	artifactFile(t, root, "results/nested/b.txt", "second")
	artifactFile(t, root, "results/a.txt", "first")
	var previous []byte
	for iteration := 0; iteration < 2; iteration++ {
		dest := artifactExportDir(t)
		if iteration == 1 {
			if err := os.Chtimes(filepath.Join(root, "results/a.txt"), time.Unix(123, 0), time.Unix(456, 0)); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(root, "results/a.txt"), 0755); err != nil {
				t.Fatal(err)
			}
		}
		artifacts, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "results", Required: true}}, dest, Limits{}, time.Unix(1, 0))
		if err != nil {
			t.Fatal(err)
		}
		if len(artifacts) != 1 || artifacts[0].Name != "results.tar.gz" || artifacts[0].MediaType != "application/gzip" {
			t.Fatalf("archive metadata: %+v", artifacts)
		}
		data, err := os.ReadFile(filepath.Join(dest, artifacts[0].ID))
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(data)
		if artifacts[0].SHA256 != hex.EncodeToString(digest[:]) || artifacts[0].SizeBytes != int64(len(data)) {
			t.Fatal("archive size or hash mismatch")
		}
		if previous != nil && !bytes.Equal(previous, data) {
			t.Fatal("host timestamps or modes changed archive identity")
		}
		previous = data
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(gz)
		var names []string
		contents := make(map[string]string)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, h.Name)
			if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" || !h.ModTime.Equal(time.Unix(0, 0)) || filepath.IsAbs(h.Name) {
				t.Fatalf("host metadata leaked: %+v", h)
			}
			if h.Typeflag == tar.TypeReg {
				body, err := io.ReadAll(tr)
				if err != nil {
					t.Fatal(err)
				}
				contents[h.Name] = string(body)
			}
		}
		if err := gz.Close(); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(names, []string{"results/", "results/a.txt", "results/nested/", "results/nested/b.txt", "results/z.txt"}) {
			t.Fatalf("archive order: %v", names)
		}
		if !reflect.DeepEqual(contents, map[string]string{"results/a.txt": "first", "results/nested/b.txt": "second", "results/z.txt": "last"}) {
			t.Fatalf("archive contents: %v", contents)
		}
	}
}

func TestCollectRejectsTraversalAndUnsafeExportRoots(t *testing.T) {
	for _, pattern := range []string{"", "/etc/passwd", "../secret", "a/../secret", "./a", "a//b", "a\\b", "[", "a\x00b"} {
		t.Run(pattern, func(t *testing.T) {
			root, dest := t.TempDir(), artifactExportDir(t)
			if _, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: pattern}}, dest, Limits{}, time.Time{}); !errors.Is(err, ErrArtifact) {
				t.Fatalf("unsafe pattern accepted: %v", err)
			}
			assertNoExports(t, dest)
		})
	}
	root := t.TempDir()
	artifactFile(t, root, "a", "data")
	for _, dest := range []string{root, filepath.Join(root, "export"), filepath.Dir(root)} {
		if _, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "a"}}, dest, Limits{}, time.Time{}); !errors.Is(err, ErrArtifact) {
			t.Fatalf("overlapping export root accepted: %q %v", dest, err)
		}
	}
	dest := t.TempDir()
	if err := os.Chmod(dest, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(context.Background(), root, nil, dest, Limits{}, time.Time{}); !errors.Is(err, ErrArtifact) {
		t.Fatalf("public export directory accepted: %v", err)
	}
	private := artifactExportDir(t)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(private, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(context.Background(), root, nil, alias, Limits{}, time.Time{}); !errors.Is(err, ErrArtifact) {
		t.Fatalf("symlink export root accepted: %v", err)
	}
}

func TestCollectRejectsSymlinksAndSpecialFiles(t *testing.T) {
	for _, scenario := range []string{"file", "parent", "archive child", "fifo", "source root"} {
		t.Run(scenario, func(t *testing.T) {
			root, outside, dest := t.TempDir(), t.TempDir(), artifactExportDir(t)
			artifactFile(t, outside, "secret", "outside data")
			pattern := "selected"
			switch scenario {
			case "file":
				if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "selected")); err != nil {
					t.Fatal(err)
				}
			case "parent":
				if err := os.Symlink(outside, filepath.Join(root, "selected")); err != nil {
					t.Fatal(err)
				}
				pattern = "selected/secret"
			case "archive child":
				if err := os.Mkdir(filepath.Join(root, "selected"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "selected/link")); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := unix.Mkfifo(filepath.Join(root, "selected"), 0600); err != nil {
					t.Fatal(err)
				}
			case "source root":
				alias := filepath.Join(t.TempDir(), "alias")
				if err := os.Symlink(root, alias); err != nil {
					t.Fatal(err)
				}
				root = alias
			}
			if _, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: pattern}}, dest, Limits{}, time.Time{}); !errors.Is(err, ErrArtifact) {
				t.Fatalf("unsafe input accepted: %v", err)
			}
			assertNoExports(t, dest)
		})
	}
}

func TestCollectRequiredAndBudgetsCleanPartialExports(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rules    []model.ArtifactRule
		limits   Limits
		sentinel error
	}{
		{"required missing", []model.ArtifactRule{{Path: "missing", Required: true}}, Limits{}, ErrArtifact},
		{"file cap", []model.ArtifactRule{{Path: "*.txt"}}, Limits{MaxFileBytes: 5}, ErrArtifactLimit},
		{"total cap", []model.ArtifactRule{{Path: "*.txt"}}, Limits{MaxTotalBytes: 8}, ErrArtifactLimit},
		{"count cap", []model.ArtifactRule{{Path: "*.txt"}}, Limits{MaxEntries: 1}, ErrArtifactLimit},
		{"archive entries", []model.ArtifactRule{{Path: "directory"}}, Limits{MaxEntries: 2}, ErrArtifactLimit},
		{"archive expanded size", []model.ArtifactRule{{Path: "directory"}}, Limits{MaxTotalBytes: 300, MaxFileBytes: 300}, ErrArtifactLimit},
		{"archive output size", []model.ArtifactRule{{Path: "empty"}}, Limits{MaxFileBytes: 16}, ErrArtifactLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, dest := t.TempDir(), artifactExportDir(t)
			artifactFile(t, root, "a.txt", "tiny")
			artifactFile(t, root, "z.txt", "larger content")
			artifactFile(t, root, "directory/one", strings.Repeat("x", 200))
			artifactFile(t, root, "directory/two", strings.Repeat("y", 200))
			if err := os.Mkdir(filepath.Join(root, "empty"), 0700); err != nil {
				t.Fatal(err)
			}
			artifacts, err := Collect(context.Background(), root, tc.rules, dest, tc.limits, time.Time{})
			if !errors.Is(err, tc.sentinel) || artifacts != nil {
				t.Fatalf("budget result: %+v %v", artifacts, err)
			}
			assertNoExports(t, dest)
		})
	}
	root, dest := t.TempDir(), artifactExportDir(t)
	artifacts, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "optional"}}, dest, Limits{}, time.Time{})
	if err != nil || len(artifacts) != 0 {
		t.Fatalf("optional missing: %+v %v", artifacts, err)
	}
}

func TestCollectRollbackLeavesPreexistingExportsUntouched(t *testing.T) {
	root, dest := t.TempDir(), artifactExportDir(t)
	artifactFile(t, root, "kept.txt", "prior export")
	prior, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "kept.txt"}}, dest, Limits{}, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	artifactFile(t, root, "a.txt", "new export")
	if err := os.Mkdir(filepath.Join(root, "zdir"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "kept.txt"), filepath.Join(root, "zdir/link")); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(context.Background(), root, []model.ArtifactRule{{Path: "a.txt"}, {Path: "kept.txt"}, {Path: "zdir"}}, dest, Limits{}, time.Time{}); !errors.Is(err, ErrArtifact) {
		t.Fatalf("unsafe archive accepted: %v", err)
	}
	entries, err := os.ReadDir(dest)
	if err != nil || len(entries) != 1 || entries[0].Name() != prior[0].ID {
		t.Fatalf("rollback changed prior exports: %v %v", entries, err)
	}
	data, err := os.ReadFile(filepath.Join(dest, prior[0].ID))
	if err != nil || string(data) != "prior export" {
		t.Fatalf("prior content changed: %q %v", data, err)
	}
}

// errHook calls hook at every context check of a collection.
type errHook struct {
	context.Context
	hook func()
}

func (c errHook) Err() error {
	c.hook()
	return c.Context.Err()
}

// A system service can still delete job files while they are collected
// (#309). A vanished entry is skipped; a required rule left without a match
// still fails, and so does a directory that gained an entry.
func TestCollectWhileEntriesChange(t *testing.T) {
	remove := func(t *testing.T, name string) {
		if err := os.RemoveAll(name); err != nil {
			t.Error(err)
		}
	}
	for name, tc := range map[string]struct {
		rules []model.ArtifactRule
		// change runs at the at'th context check after the first export began;
		// a directory's third comes after it was listed.
		at     int
		change func(t *testing.T, root string)
		want   []string
		err    string
	}{
		"selected file": {
			rules: []model.ArtifactRule{{Path: "*.log", Required: true}}, at: 1,
			change: func(t *testing.T, root string) { remove(t, filepath.Join(root, "b.log")) },
			want:   []string{"a.log"},
		},
		"required file": {
			rules: []model.ArtifactRule{{Path: "a.log"}, {Path: "b.log", Required: true}}, at: 1,
			change: func(t *testing.T, root string) { remove(t, filepath.Join(root, "b.log")) },
			err:    `required pattern "b.log" did not match`,
		},
		"file being copied": {
			rules: []model.ArtifactRule{{Path: "a.log", Required: true}}, at: 2,
			change: func(t *testing.T, root string) { remove(t, filepath.Join(root, "a.log")) },
			want:   []string{"a.log"},
		},
		"archived child": {
			rules: []model.ArtifactRule{{Path: "dir", Required: true}}, at: 3,
			change: func(t *testing.T, root string) { remove(t, filepath.Join(root, "dir", "y")) },
			want:   []string{"dir.tar.gz"},
		},
		"selected directory loses an entry": {
			rules: []model.ArtifactRule{{Path: "a.log"}, {Path: "dir", Required: true}}, at: 1,
			change: func(t *testing.T, root string) { remove(t, filepath.Join(root, "dir", "y")) },
			want:   []string{"a.log", "dir.tar.gz"},
		},
		"required directory": {
			rules: []model.ArtifactRule{{Path: "dir", Required: true}}, at: 3,
			change: func(t *testing.T, root string) { remove(t, filepath.Join(root, "dir")) },
			err:    `required pattern "dir" did not match`,
		},
		"added child": {
			rules: []model.ArtifactRule{{Path: "dir"}}, at: 3,
			change: func(t *testing.T, root string) { artifactFile(t, root, "dir/z", "new") },
			err:    "directory changed during collection",
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, dest := t.TempDir(), artifactExportDir(t)
			for _, file := range []string{"a.log", "b.log", "dir/x", "dir/y"} {
				artifactFile(t, root, file, file)
			}
			// A change within one clock tick would not show in the mtime.
			old := time.Now().Add(-time.Hour)
			if err := os.Chtimes(filepath.Join(root, "dir"), old, old); err != nil {
				t.Fatal(err)
			}
			checks := 0
			ctx := errHook{context.Background(), func() {
				if partial, _ := filepath.Glob(filepath.Join(dest, ".partial-*")); len(partial) == 0 && checks == 0 {
					return
				}
				if checks++; checks == tc.at {
					tc.change(t, root)
				}
			}}
			artifacts, err := Collect(ctx, root, tc.rules, dest, Limits{}, time.Now())
			if checks < tc.at {
				t.Fatalf("only %d context checks", checks)
			}
			if tc.err != "" {
				if !errors.Is(err, ErrArtifact) || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				assertNoExports(t, dest)
				return
			}
			var got []string
			for _, a := range artifacts {
				got = append(got, a.Name)
			}
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("collected %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

// Everything listed before the first directory is matched can be gone by the
// time it is opened.
func TestCollectSkipsMatchDeletedBeforeItsOpen(t *testing.T) {
	root, dest := t.TempDir(), artifactExportDir(t)
	artifactFile(t, root, "a/build.log", "a")
	artifactFile(t, root, "b/build.log", "b")
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := dir.Readdirnames(-1)
	dir.Close()
	if err != nil {
		t.Fatal(err)
	}
	// Checks: Collect, the root's listing, the first directory's listing.
	checks := 0
	ctx := errHook{context.Background(), func() {
		if checks++; checks == 3 {
			if err := os.RemoveAll(filepath.Join(root, listed[1])); err != nil {
				t.Error(err)
			}
		}
	}}
	artifacts, err := Collect(ctx, root, []model.ArtifactRule{{Path: "*/build.log", Required: true}}, dest, Limits{}, time.Now())
	if err != nil || len(artifacts) != 1 || artifacts[0].Name != listed[0]+"/build.log" {
		t.Fatalf("collected %+v, %v", artifacts, err)
	}
}

type mutateArtifactWriter struct {
	mutate func()
	data   bytes.Buffer
}

func (w *mutateArtifactWriter) Write(data []byte) (int, error) {
	if w.mutate != nil {
		fn := w.mutate
		w.mutate = nil
		fn()
	}
	return w.data.Write(data)
}

func TestCopyDetectsConcurrentContentChange(t *testing.T) {
	root := t.TempDir()
	artifactFile(t, root, "file", "original")
	file, err := os.Open(filepath.Join(root, "file"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	writer := &mutateArtifactWriter{mutate: func() {
		if err := os.WriteFile(filepath.Join(root, "file"), []byte("modified and longer"), 0600); err != nil {
			t.Fatal(err)
		}
	}}
	collector := artifactCollector{ctx: context.Background(), limits: Limits{MaxTotalBytes: 1024, MaxFileBytes: 1024, MaxEntries: 10}, buffer: make([]byte, 128)}
	if err := collector.copyFile(writer, file, before); !errors.Is(err, ErrArtifact) {
		t.Fatalf("concurrent mutation accepted: %v", err)
	}
}
