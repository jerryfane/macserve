package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/jerryfane/macserve/internal/evidence"
	"golang.org/x/sys/unix"
)

// maxArchivePath bounds a path below the .xcarchive (macOS PATH_MAX).
const maxArchivePath = 1024

// archiveNode is one entry of a scanned archive tree: its slash path below
// the tree root ("" is the root) and the lstat facts sealing re-checks.
type archiveNode struct {
	rel  string
	dir  bool
	perm uint32
	size int64
	dev  uint64
	ino  uint64
	ctim unix.Timespec
}

// archiveTree is an opened .xcarchive directory and its scanned entries,
// sorted by path.
type archiveTree struct {
	root   *os.File
	device uint64
	dirs   evidence.Listing
	nodes  []archiveNode
	index  map[string]int
}

func (t *archiveTree) node(rel string) (archiveNode, bool) {
	i, ok := t.index[rel]
	if !ok {
		return archiveNode{}, false
	}
	return t.nodes[i], true
}

// children lists the direct entries of the directory rel, sorted by name.
// Nodes are sorted by path, so every path below rel is one contiguous run.
func (t *archiveTree) children(rel string) []archiveNode {
	prefix := rel + "/"
	if rel == "" {
		prefix = ""
	}
	start, _ := slices.BinarySearchFunc(t.nodes, prefix, func(n archiveNode, target string) int { return strings.Compare(n.rel, target) })
	var out []archiveNode
	for _, n := range t.nodes[start:] {
		if !strings.HasPrefix(n.rel, prefix) {
			break
		}
		if n.rel != "" && !strings.Contains(n.rel[len(prefix):], "/") {
			out = append(out, n)
		}
	}
	return out
}

type archiveLimits struct {
	entries int
	bytes   int64
}

func archiveRefusal(format string, args ...any) error {
	return fmt.Errorf("archive refused: "+format, args...)
}

// archiveChanged is an inconsistent read of the entry rel, which
// evidence.Reread repeats.
func archiveChanged(rel string) error {
	return archiveRefusal("%s %w", strconv.Quote(rel), evidence.ErrChanged)
}

// recheckDirs ends a read of the listed directories below root.
func recheckDirs(ctx context.Context, root *os.File, device uint64, listed evidence.Listing) error {
	return listed.Recheck(ctx, func(name string) (*os.File, error) { return openPathAt(root, name, device) })
}

// validArchiveName reports whether a directory entry name may appear in a
// sealed archive: valid UTF-8 without control characters or backslashes.
func validArchiveName(name string) bool {
	if name == "" || name == "." || name == ".." || !utf8.ValidString(name) || strings.ContainsRune(name, '\\') {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// walkDescriptors visits every entry beneath dir, each directory's names in
// byte order, with its lstat facts and slash path. It works on directory
// descriptors: it never follows a symlink, and it refuses any entry or opened
// directory on a device other than device. listed, unless nil, gets
// every directory's entries, and visit decides whether to descend a directory. maxEntries bounds the walk. The caller runs it in an
// evidence.Reread and, once done reading, rechecks the returned directories.
func walkDescriptors(ctx context.Context, dir *os.File, device uint64, maxEntries int, listed func(rel string, entries []os.DirEntry), visit func(parent *os.File, name, rel string, stat *unix.Stat_t) (bool, error)) (evidence.Listing, error) {
	var top unix.Stat_t
	if err := fstatFD(int(dir.Fd()), &top); err != nil {
		return nil, fmt.Errorf("stat archive tree root: %w", err)
	}
	if uint64(top.Dev) != device {
		return nil, archiveRefusal("tree root is on another device")
	}
	var dirs evidence.Listing
	entries := 0
	var walk func(*os.File, string) error
	walk = func(dir *os.File, prefix string) error {
		if err := dirs.Add(dir, path.Join(".", prefix)); err != nil {
			return err
		}
		var found []os.DirEntry
		for {
			batch, readErr := dir.ReadDir(256)
			if readErr != nil && readErr != io.EOF {
				return fmt.Errorf("list archive entry %s: %w", strconv.Quote(prefix), readErr)
			}
			if entries += len(batch); entries > maxEntries {
				return archiveRefusal("more than %d entries", maxEntries)
			}
			found = append(found, batch...)
			if readErr == io.EOF {
				break
			}
		}
		if listed != nil {
			listed(prefix, found)
		}
		slices.SortFunc(found, func(a, b os.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
		for _, entry := range found {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			rel := path.Join(prefix, name)
			var stat unix.Stat_t
			if err := lstatAt(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fmt.Errorf("stat archive entry %s: %w", strconv.Quote(rel), err)
			}
			if uint64(stat.Dev) != device {
				return archiveRefusal("mount point at %s", strconv.Quote(rel))
			}
			descend, err := visit(dir, name, rel, &stat)
			if err != nil {
				return err
			}
			if !descend || stat.Mode&unix.S_IFMT != unix.S_IFDIR {
				continue
			}
			child, err := openDirAt(dir, name, device)
			if err != nil {
				return fmt.Errorf("open archive entry %s: %w", strconv.Quote(rel), err)
			}
			var opened unix.Stat_t
			if err = fstatFD(int(child.Fd()), &opened); err == nil && (uint64(opened.Ino) != uint64(stat.Ino) || uint64(opened.Dev) != uint64(stat.Dev)) {
				err = archiveChanged(rel)
			}
			if err == nil {
				err = walk(child, rel)
			}
			child.Close()
			if err != nil {
				return err
			}
		}
		return nil
	}
	err := walk(dir, "")
	return dirs, err
}

// openDirAt opens the directory name below parent without following a
// symlink and refuses one on another device.
func openDirAt(parent *os.File, name string, device uint64) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), name)
	var stat unix.Stat_t
	if err := fstatFD(fd, &stat); err != nil {
		dir.Close()
		return nil, err
	}
	if uint64(stat.Dev) != device {
		dir.Close()
		return nil, &unsafeFile{archiveRefusal("mount point at %s", strconv.Quote(name))}
	}
	return dir, nil
}

// openPathAt opens the slash path rel below root one component at a time
// (see openDirAt); the last component is opened as a regular file, never a
// symlink, FIFO or device.
func openPathAt(root *os.File, rel string, device uint64) (*os.File, error) {
	parts := strings.Split(rel, "/")
	dir := root
	for _, part := range parts[:len(parts)-1] {
		next, err := openDirAt(dir, part, device)
		if dir != root {
			dir.Close()
		}
		if err != nil {
			return nil, err
		}
		dir = next
	}
	fd, err := unix.Openat(int(dir.Fd()), parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if dir != root {
		dir.Close()
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), rel), nil
}

// scanTree lists the tree below root, refusing what a sealed archive may
// not hold: symlinks, hard-linked files, special files, mount points, names
// that are not UTF-8 or hold control characters or backslashes, names that
// collide case-insensitively within a directory, paths over maxArchivePath,
// and more entries or regular-file bytes than limits. An entry whose slash path
// keep refuses is neither listed, descended nor checked; a nil keep accepts
// every entry.
func scanTree(ctx context.Context, root *os.File, device uint64, limits archiveLimits, keep func(rel string) bool) (*archiveTree, error) {
	var top unix.Stat_t
	if err := fstatFD(int(root.Fd()), &top); err != nil {
		return nil, err
	}
	tree := &archiveTree{root: root, device: device, nodes: []archiveNode{{rel: "", dir: true, perm: uint32(top.Mode) & 0o7777, dev: uint64(top.Dev), ino: uint64(top.Ino)}}}
	folded := map[string]string{}
	var total int64
	dirs, err := walkDescriptors(ctx, root, device, limits.entries-1, nil, func(_ *os.File, name, rel string, stat *unix.Stat_t) (bool, error) {
		if keep != nil && !keep(rel) {
			return false, nil
		}
		if !validArchiveName(name) {
			return false, archiveRefusal("entry name %s", strconv.Quote(rel))
		}
		if len(rel) > maxArchivePath {
			return false, archiveRefusal("path longer than %d bytes", maxArchivePath)
		}
		key := path.Join(path.Dir(rel), strings.ToLower(name))
		if other, ok := folded[key]; ok {
			return false, archiveRefusal("%s and %s collide case-insensitively", strconv.Quote(other), strconv.Quote(rel))
		}
		folded[key] = rel
		node := archiveNode{rel: rel, perm: uint32(stat.Mode) & 0o7777, size: stat.Size, dev: uint64(stat.Dev), ino: uint64(stat.Ino), ctim: stat.Ctim}
		switch stat.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			node.dir = true
		case unix.S_IFREG:
			if uint64(stat.Nlink) != 1 {
				return false, archiveRefusal("hard link at %s", strconv.Quote(rel))
			}
			if stat.Size < 0 || stat.Size > limits.bytes-total {
				return false, archiveRefusal("more than %d bytes", limits.bytes)
			}
			total += stat.Size
		case unix.S_IFLNK:
			return false, archiveRefusal("symlink at %s", strconv.Quote(rel))
		default:
			return false, archiveRefusal("special file at %s", strconv.Quote(rel))
		}
		tree.nodes = append(tree.nodes, node)
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	tree.dirs = dirs
	slices.SortFunc(tree.nodes, func(a, b archiveNode) int { return strings.Compare(a.rel, b.rel) })
	tree.index = make(map[string]int, len(tree.nodes))
	for i, n := range tree.nodes {
		tree.index[n.rel] = i
	}
	return tree, nil
}

// open opens a scanned regular file and verifies it is the scanned inode,
// unchanged and still singly linked.
func (t *archiveTree) open(n archiveNode) (*os.File, error) {
	if n.dir || n.rel == "" {
		return nil, errors.New("not a regular archive file")
	}
	file, err := openPathAt(t.root, n.rel, t.device)
	if err != nil {
		return nil, fmt.Errorf("open archive entry %s: %w", strconv.Quote(n.rel), err)
	}
	if err := n.unchanged(file); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// unchanged reports whether file is still exactly the scanned entry n. Asked
// again after reading it, it also proves that no write mixed old and new bytes.
func (n archiveNode) unchanged(file *os.File) error {
	var stat unix.Stat_t
	if err := fstatFD(int(file.Fd()), &stat); err != nil {
		return fmt.Errorf("stat archive entry %s: %w", strconv.Quote(n.rel), err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || uint64(stat.Dev) != n.dev || uint64(stat.Ino) != n.ino || stat.Size != n.size || stat.Ctim != n.ctim || uint64(stat.Nlink) != 1 {
		return archiveChanged(n.rel)
	}
	return nil
}

// read returns the opened regular file's bytes, unchanged during the read.
func (n archiveNode) read(ctx context.Context, file *os.File) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(&contextReader{ctx: ctx, reader: file}, n.size+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != n.size {
		return nil, archiveChanged(n.rel)
	}
	return data, n.unchanged(file)
}

// read returns a scanned regular file's bytes, at most limit of them.
func (t *archiveTree) read(ctx context.Context, n archiveNode, limit int64) ([]byte, error) {
	if n.size > limit {
		return nil, archiveRefusal("%s exceeds %d bytes", strconv.Quote(n.rel), limit)
	}
	file, err := t.open(n)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return n.read(ctx, file)
}
