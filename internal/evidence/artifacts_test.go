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

// exportedFiles lists the exported files, and for a directory the files in
// its archive.
func exportedFiles(t *testing.T, dest string, artifacts []Artifact) (files []string) {
	t.Helper()
	for _, artifact := range artifacts {
		if artifact.MediaType != "application/gzip" {
			files = append(files, artifact.Name)
			continue
		}
		data, err := os.ReadFile(filepath.Join(dest, artifact.ID))
		if err != nil {
			t.Fatal(err)
		}
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		for tr := tar.NewReader(gz); ; {
			header, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if header.Typeflag == tar.TypeReg {
				files = append(files, header.Name)
			}
		}
	}
	return files
}

// A system service can still delete job files while they are collected
// (#309). An export is a consistent picture: an entry that changes while it is
// read is matched and read again, three times at most.
func TestCollectWhileEntriesChange(t *testing.T) {
	remove := func(t *testing.T, root, name string) {
		if err := os.RemoveAll(filepath.Join(root, name)); err != nil {
			t.Error(err)
		}
	}
	// once is a change at the at'th context check of the first export. A
	// directory's third comes after it was listed, before it lost its x.
	once := func(at int, change func(t *testing.T, root string)) func(*testing.T, string, int, int) {
		return func(t *testing.T, root string, export, check int) {
			if export == 1 && check == at {
				change(t, root)
			}
		}
	}
	for name, tc := range map[string]struct {
		rules []model.ArtifactRule
		// change runs at every context check of every export begun.
		change func(t *testing.T, root string, export, check int)
		want   []string
		err    string
	}{
		"selected file": {
			rules:  []model.ArtifactRule{{Path: "*.log", Required: true}},
			change: once(1, func(t *testing.T, root string) { remove(t, root, "b.log") }),
			want:   []string{"a.log"},
		},
		"required file": {
			rules:  []model.ArtifactRule{{Path: "a.log"}, {Path: "b.log", Required: true}},
			change: once(1, func(t *testing.T, root string) { remove(t, root, "b.log") }),
			err:    `required pattern "b.log" did not match`,
		},
		"file being copied": {
			rules:  []model.ArtifactRule{{Path: "*.log", Required: true}},
			change: once(2, func(t *testing.T, root string) { remove(t, root, "a.log") }),
			want:   []string{"b.log"},
		},
		"child gone": {
			rules:  []model.ArtifactRule{{Path: "dir", Required: true}},
			change: once(3, func(t *testing.T, root string) { remove(t, root, "dir/y") }),
			want:   []string{"dir/x", "dir/z"},
		},
		"child gone in every read": {
			rules: []model.ArtifactRule{{Path: "dir", Required: true}},
			change: func(t *testing.T, root string, _, check int) {
				switch check {
				case 1:
					artifactFile(t, root, "dir/y", "back")
				case 3:
					remove(t, root, "dir/y")
				}
			},
			err: `/dir/y": no such file`,
		},
		"child absent then back": {
			rules: []model.ArtifactRule{{Path: "dir", Required: true}},
			change: func(t *testing.T, root string, export, check int) {
				switch {
				case export == 1 && check == 3:
					remove(t, root, "dir/y")
				case export == 1 && check == 5, export == 2 && check == 1:
					artifactFile(t, root, "dir/y", "back")
				}
			},
			want: []string{"dir/x", "dir/y", "dir/z"},
		},
		"other directory at the same path": {
			rules: []model.ArtifactRule{{Path: "dir", Required: true}},
			change: once(3, func(t *testing.T, root string) {
				remove(t, root, "dir")
				artifactFile(t, root, "dir/new", "new")
			}),
			want: []string{"dir/new"},
		},
		"required directory": {
			rules:  []model.ArtifactRule{{Path: "dir", Required: true}},
			change: once(3, func(t *testing.T, root string) { remove(t, root, "dir") }),
			err:    `required pattern "dir" did not match`,
		},
		"added child": {
			rules:  []model.ArtifactRule{{Path: "dir"}},
			change: once(3, func(t *testing.T, root string) { artifactFile(t, root, "dir/new", "new") }),
			want:   []string{"dir/new", "dir/x", "dir/y", "dir/z"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, dest := t.TempDir(), artifactExportDir(t)
			for _, file := range []string{"a.log", "b.log", "dir/x", "dir/y", "dir/z"} {
				artifactFile(t, root, file, file)
			}
			// A change within one clock tick would not show in the mtime.
			old := time.Now().Add(-time.Hour)
			if err := os.Chtimes(filepath.Join(root, "dir"), old, old); err != nil {
				t.Fatal(err)
			}
			current, export, check := "", 0, 0
			ctx := errHook{context.Background(), func() {
				partial, _ := filepath.Glob(filepath.Join(dest, ".partial-*"))
				if len(partial) == 0 {
					return
				}
				if check++; partial[0] != current {
					current, check = partial[0], 1
					export++
				}
				tc.change(t, root, export, check)
			}}
			// The entries of one read fit, those of two do not.
			artifacts, err := Collect(ctx, root, tc.rules, dest, Limits{MaxEntries: 5}, time.Now())
			if tc.err != "" {
				if !errors.Is(err, ErrArtifact) || !strings.Contains(err.Error(), tc.err) {
					t.Fatalf("err = %v, want %q", err, tc.err)
				}
				assertNoExports(t, dest)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := exportedFiles(t, dest, artifacts); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("collected %v, want %v", got, tc.want)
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
