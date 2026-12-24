package evidence

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"mime"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jerryfane/macserve/internal/model"
	"golang.org/x/sys/unix"
)

var (
	ErrArtifact      = errors.New("invalid or unsafe artifact")
	ErrArtifactLimit = errors.New("artifact budget exceeded")

	// ErrChanged marks a read whose source changed meanwhile (see Reread).
	ErrChanged = errors.New("changed while it was read")
)

const (
	rereadAttempts = 3
	rereadPause    = 100 * time.Millisecond
)

// inconsistent reports that a read did not see one state of its source: an
// entry it had listed was gone, or something changed.
func inconsistent(err error) bool {
	return errors.Is(err, ErrChanged) || errors.Is(err, unix.ENOENT)
}

// Reread runs read, which returns job files whole or fails and leaves nothing
// behind, again while it fails as inconsistent: system services can still
// delete job files after the job's processes are gone. The last failure is
// final, so an enclosing Reread does not repeat it.
func Reread(ctx context.Context, read func() error) error {
	for attempt := 1; ; attempt++ {
		err := read()
		if !inconsistent(err) {
			return err
		}
		if attempt == rereadAttempts {
			return fmt.Errorf("%w: missing or changing in %d reads: %v", ErrArtifact, attempt, err)
		}
		select {
		case <-ctx.Done():
			return errors.Join(ctx.Err(), err)
		case <-time.After(rereadPause):
		}
	}
}

// sameStat reports whether nothing happened to an entry between two stats.
func sameStat(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}

// listedDir is a directory's path below a read's root and its stat before it
// was listed.
type listedDir struct {
	name string
	stat unix.Stat_t
}

// Listing is the directories a read has listed.
type Listing []listedDir

// Add records the open directory dir, name below the root, before its listing.
func (l *Listing) Add(dir *os.File, name string) error {
	stat, err := statFile(dir)
	*l = append(*l, listedDir{name, stat})
	return err
}

// Recheck ends a read: every directory, opened again by its name, must still
// be the one listed, unchanged.
func (l Listing) Recheck(ctx context.Context, open func(name string) (*os.File, error)) error {
	for _, dir := range l {
		if err := ctx.Err(); err != nil {
			return err
		}
		file, err := open(dir.name)
		if err != nil {
			return stepError("reopen", dir.name, err)
		}
		stat, err := statFile(file)
		file.Close()
		if err != nil {
			return err
		}
		if !sameStat(dir.stat, stat) {
			return stepError("read", dir.name, ErrChanged)
		}
	}
	return nil
}

const defaultArtifactBytes int64 = 5 << 30
const defaultArtifactEntries = 10000

// artifactUsage is what counts against Limits.
type artifactUsage struct {
	entries     int
	inputBytes  int64
	outputBytes int64
}

type artifactCollector struct {
	artifactUsage
	ctx     context.Context
	source  *os.File
	dest    *os.File
	limits  Limits
	listed  Listing // by the current match or collect
	created []string
	buffer  []byte
}

func artifactError(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrArtifact, fmt.Sprintf(format, args...))
}

// stepError names the step and path of err, whose errno alone would be all a
// failed job reports.
func stepError(step, name string, err error) error {
	return fmt.Errorf("%w: %s %q: %w", ErrArtifact, step, name, err)
}

// artifactPath is the path of name in dir. A job can nest directories without
// bound, so only the end of a long path is kept.
func artifactPath(dir *os.File, name string) string {
	const keep = 256
	name = path.Join(dir.Name(), name)
	if len(name) > keep {
		name = "..." + name[len(name)-keep:]
	}
	return name
}

func normalizeLimits(l Limits) (Limits, error) {
	if l.MaxTotalBytes < 0 || l.MaxFileBytes < 0 || l.MaxEntries < 0 {
		return l, artifactError("negative limit")
	}
	if l.MaxTotalBytes == 0 {
		l.MaxTotalBytes = defaultArtifactBytes
	}
	if l.MaxFileBytes == 0 {
		l.MaxFileBytes = defaultArtifactBytes
	}
	if l.MaxEntries == 0 {
		l.MaxEntries = defaultArtifactEntries
	}
	return l, nil
}

func validArtifactPattern(pattern string) bool {
	if pattern == "" || path.IsAbs(pattern) || strings.ContainsAny(pattern, "\\\x00") {
		return false
	}
	for _, part := range strings.Split(pattern, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	_, err := path.Match(pattern, "")
	return err == nil
}

func pathWithin(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// OpenRoot supplies the confinement boundary. All subsequent traversal uses
// directory descriptors with O_NOFOLLOW, including intermediate components;
// neither a symlink swap nor a FIFO can redirect or block a source open.
// fstatFD is unix.Fstat; tests replace it to present a mount at a root.
var fstatFD = unix.Fstat

func openArtifactRoot(name string, private bool) (*os.File, error) {
	before, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.IsDir() || before.Mode()&os.ModeSymlink != 0 {
		return nil, artifactError("root is not a real directory")
	}
	if private && before.Mode().Perm()&0077 != 0 {
		return nil, artifactError("export directory is not private")
	}
	root, err := os.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || (private && after.Mode().Perm()&0077 != 0) {
		file.Close()
		return nil, artifactError("root changed while opening")
	}
	// The root is opened by name: a mount exactly at it would be entered.
	// It must be on its parent directory's device.
	parent, err := os.Open(filepath.Dir(name))
	if err != nil {
		file.Close()
		return nil, err
	}
	var parentStat, rootStat unix.Stat_t
	err = errors.Join(fstatFD(int(parent.Fd()), &parentStat), fstatFD(int(file.Fd()), &rootStat))
	parent.Close()
	if err != nil {
		file.Close()
		return nil, stepError("stat", name, err)
	}
	if parentStat.Dev != rootStat.Dev {
		file.Close()
		return nil, artifactError("root is a mount point")
	}
	if private {
		var stat unix.Stat_t
		if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
			file.Close()
			return nil, stepError("stat", name, err)
		}
		if stat.Uid != uint32(os.Geteuid()) {
			file.Close()
			return nil, artifactError("export directory is not service-owned")
		}
	}
	return file, nil
}

func openArtifactAt(parent *os.File, name string) (*os.File, os.FileInfo, error) {
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	name = artifactPath(parent, name)
	if err != nil {
		return nil, nil, stepError("open", name, err)
	}
	file := os.NewFile(uintptr(fd), name)
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, nil, err
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		file.Close()
		return nil, nil, artifactError("special entry %q", name)
	}
	// Every traversal step stays on the root's filesystem: a mount point
	// beneath an artifact root (any user can attach an image at a directory
	// it owns) is never collected or descended.
	var parentStat, entryStat unix.Stat_t
	if err := errors.Join(unix.Fstat(int(parent.Fd()), &parentStat), unix.Fstat(fd, &entryStat)); err != nil {
		file.Close()
		return nil, nil, stepError("stat", name, err)
	}
	if entryStat.Dev != parentStat.Dev {
		file.Close()
		return nil, nil, artifactError("mount point %q", name)
	}
	return file, info, nil
}

func openArtifactPath(root *os.File, relative string) (*os.File, os.FileInfo, error) {
	parent := root
	owned := false
	parts := strings.Split(relative, "/")
	for i, part := range parts {
		file, info, err := openArtifactAt(parent, part)
		if owned {
			parent.Close()
		}
		if err != nil {
			return nil, nil, err
		}
		if i == len(parts)-1 {
			return file, info, nil
		}
		if !info.IsDir() {
			file.Close()
			return nil, nil, artifactError("non-directory path component")
		}
		parent, owned = file, true
	}
	return nil, nil, artifactError("empty artifact path")
}

func unchanged(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.Mode() == b.Mode() && a.ModTime().Equal(b.ModTime())
}

func statFile(file *os.File) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(int(file.Fd()), &stat); err != nil {
		return stat, stepError("stat", file.Name(), err)
	}
	return stat, nil
}

// recheck checks the directories the current match or collect listed.
func (c *artifactCollector) recheck() error {
	return c.listed.Recheck(c.ctx, func(name string) (*os.File, error) {
		file, _, err := openArtifactPath(c.source, name)
		return file, err
	})
}

// directoryNames lists dir in order.
func directoryNames(dir *os.File, limit int) ([]string, error) {
	var names []string
	for {
		batch, err := dir.Readdirnames(128)
		if len(names)+len(batch) > limit {
			return nil, fmt.Errorf("%w: directory entry count", ErrArtifactLimit)
		}
		names = append(names, batch...)
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(names)
	return names, nil
}

// match returns the sorted names of the entries that rules select.
func (c *artifactCollector) match(rules []model.ArtifactRule) ([]string, error) {
	c.listed = nil
	seen := make(map[string]bool)
	for _, rule := range rules {
		if err := c.matchBelow(c.source, ".", strings.Split(rule.Path, "/"), seen); err != nil {
			return nil, err
		}
	}
	var names []string
	for name, selected := range seen {
		if selected {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, c.recheck()
}

// matchBelow adds the entries below dir that match parts to seen: true for a
// selected entry, false for a directory on the way to one.
func (c *artifactCollector) matchBelow(dir *os.File, prefix string, parts []string, seen map[string]bool) error {
	// Re-open rather than dup: duplicated directory descriptors share offsets.
	walk, _, err := openArtifactAt(dir, ".")
	if err != nil {
		return err
	}
	defer walk.Close()
	if err := c.listed.Add(walk, prefix); err != nil {
		return err
	}
	for {
		if err := c.ctx.Err(); err != nil {
			return err
		}
		names, readErr := walk.Readdirnames(128)
		for _, name := range names {
			ok, _ := path.Match(parts[0], name)
			if !ok {
				continue
			}
			relative := path.Join(prefix, name)
			seen[relative] = seen[relative] || len(parts) == 1
			if len(seen) > c.limits.MaxEntries {
				return fmt.Errorf("%w: matching entry count", ErrArtifactLimit)
			}
			file, info, err := openArtifactAt(walk, name)
			if err != nil {
				return err
			}
			if len(parts) > 1 && info.IsDir() {
				err = c.matchBelow(file, relative, parts[1:], seen)
			}
			file.Close()
			if err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}

func (c *artifactCollector) accountEntry(info os.FileInfo) error {
	if err := c.ctx.Err(); err != nil {
		return err
	}
	c.entries++
	if c.entries > c.limits.MaxEntries {
		return fmt.Errorf("%w: entry count", ErrArtifactLimit)
	}
	if info.Mode().IsRegular() {
		if info.Size() < 0 || info.Size() > c.limits.MaxFileBytes || info.Size() > c.limits.MaxTotalBytes-c.inputBytes {
			return fmt.Errorf("%w: input size", ErrArtifactLimit)
		}
		c.inputBytes += info.Size()
	}
	return nil
}

// copyFile copies the open file, which must not change meanwhile.
func (c *artifactCollector) copyFile(dst io.Writer, file *os.File, before os.FileInfo) error {
	if err := c.accountEntry(before); err != nil {
		return err
	}
	opened, err := statFile(file)
	if err != nil {
		return err
	}
	written, err := io.CopyBuffer(dst, io.LimitReader(contextReader{c.ctx, file}, before.Size()), c.buffer)
	if err != nil {
		return err
	}
	var extra [1]byte
	count, readErr := file.Read(extra[:])
	closing, err := statFile(file)
	if err != nil {
		return err
	}
	if written != before.Size() || count != 0 || readErr != io.EOF || !sameStat(opened, closing) {
		return stepError("read", file.Name(), ErrChanged)
	}
	return nil
}

// archive writes the directory dir, source below the source root, and
// everything beneath it, as name.
func (c *artifactCollector) archive(tw *tar.Writer, dir *os.File, before os.FileInfo, source, name string, depth int) error {
	if depth > 128 {
		return fmt.Errorf("%w: directory nesting", ErrArtifactLimit)
	}
	if err := c.accountEntry(before); err != nil {
		return err
	}
	if err := c.listed.Add(dir, source); err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0755, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}); err != nil {
		return err
	}
	names, err := directoryNames(dir, c.limits.MaxEntries-c.entries)
	if err != nil {
		return err
	}
	for _, child := range names {
		file, info, err := openArtifactAt(dir, child)
		if err != nil {
			return err
		}
		if info.IsDir() {
			err = c.archive(tw, file, info, source+"/"+child, name+"/"+child, depth+1)
		} else {
			if info.Size() > c.limits.MaxFileBytes || info.Size() > c.limits.MaxTotalBytes-c.inputBytes {
				err = fmt.Errorf("%w: input size", ErrArtifactLimit)
			} else {
				err = tw.WriteHeader(&tar.Header{Name: name + "/" + child, Typeflag: tar.TypeReg, Mode: 0644, Size: info.Size(), ModTime: time.Unix(0, 0), Format: tar.FormatPAX})
				if err == nil {
					err = c.copyFile(tw, file, info)
				}
			}
		}
		closeErr := file.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
	}
	return nil
}

type artifactWriter struct {
	collector *artifactCollector
	file      *os.File
	hash      hash.Hash
	size      int64
}

func (w *artifactWriter) Write(data []byte) (int, error) {
	if err := w.collector.ctx.Err(); err != nil {
		return 0, err
	}
	count := int64(len(data))
	if count > w.collector.limits.MaxFileBytes-w.size || count > w.collector.limits.MaxTotalBytes-w.collector.outputBytes {
		return 0, fmt.Errorf("%w: output size", ErrArtifactLimit)
	}
	n, err := w.file.Write(data)
	w.hash.Write(data[:n])
	w.size += int64(n)
	w.collector.outputBytes += int64(n)
	return n, err
}

func (c *artifactCollector) temporary() (*os.File, string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, "", err
	}
	name := ".partial-" + hex.EncodeToString(random[:])
	fd, err := unix.Openat(int(c.dest.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, "", fmt.Errorf("create export %q: %w", name, err)
	}
	return os.NewFile(uintptr(fd), name), name, nil
}

func (c *artifactCollector) existingDigest(name string, size int64) error {
	file, before, err := openArtifactAt(c.dest, name)
	if err != nil {
		return err
	}
	defer file.Close()
	if !before.Mode().IsRegular() || before.Size() != size || before.Mode().Perm()&0077 != 0 {
		return artifactError("invalid existing export")
	}
	digest := sha256.New()
	n, err := io.CopyBuffer(digest, io.LimitReader(contextReader{c.ctx, file}, size+1), c.buffer)
	if err != nil {
		return err
	}
	after, err := file.Stat()
	if err != nil {
		return err
	}
	if n != size || hex.EncodeToString(digest.Sum(nil)) != name || !unchanged(before, after) {
		return artifactError("existing export digest mismatch")
	}
	return nil
}

// collect exports the selected entry name. A failed attempt leaves no output
// and does not count against the limits.
func (c *artifactCollector) collect(name string, now time.Time) (artifact Artifact, resultErr error) {
	if err := c.ctx.Err(); err != nil {
		return artifact, err
	}
	file, before, err := openArtifactPath(c.source, name)
	if err != nil {
		return artifact, err
	}
	defer file.Close()
	temp, tempName, err := c.temporary()
	if err != nil {
		return artifact, err
	}
	selected, usage := name, c.artifactUsage
	c.listed = nil
	defer func() {
		temp.Close()
		if err := unix.Unlinkat(int(c.dest.Fd()), tempName, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove partial export of %q: %w", selected, err))
		}
		if resultErr != nil {
			c.artifactUsage = usage
		}
	}()
	writer := &artifactWriter{collector: c, file: temp, hash: sha256.New()}
	mediaType := mime.TypeByExtension(path.Ext(name))
	if mediaType == "" {
		mediaType = "application/octet-stream"
	}
	if before.IsDir() {
		name += ".tar.gz"
		mediaType = "application/gzip"
		gz := gzip.NewWriter(writer)
		gz.Header.ModTime = time.Unix(0, 0)
		gz.Header.OS = 255
		tw := tar.NewWriter(gz)
		if err = c.archive(tw, file, before, selected, path.Base(selected), 0); err == nil {
			err = errors.Join(tw.Close(), gz.Close(), c.recheck())
		}
	} else {
		err = c.copyFile(writer, file, before)
	}
	if err != nil {
		return artifact, err
	}
	if err := c.ctx.Err(); err != nil {
		return artifact, err
	}
	if err = temp.Sync(); err != nil {
		return artifact, err
	}
	if err = temp.Close(); err != nil {
		return artifact, err
	}
	id := hex.EncodeToString(writer.hash.Sum(nil))
	if err = unix.Linkat(int(c.dest.Fd()), tempName, int(c.dest.Fd()), id, 0); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return artifact, fmt.Errorf("publish export of %q: %w", selected, err)
		}
		if err = c.existingDigest(id, writer.size); err != nil {
			return artifact, err
		}
	} else {
		c.created = append(c.created, id)
	}
	return Artifact{ID: id, Name: name, MediaType: mediaType, SizeBytes: writer.size, SHA256: id, ExpiresAt: now.UTC().Add(7 * 24 * time.Hour)}, nil
}

// Collect exports only approved path.Match selections. Both source bytes and
// sealed bytes are independently bounded. Each export is a consistent picture
// of its entry: after an inconsistent read the rules are matched again and what
// is still missing is read again (see Reread). On any failure every export created
// by this call is removed; pre-existing content-addressed exports are untouched.
func Collect(ctx context.Context, root string, rules []model.ArtifactRule, dest string, limits Limits, now time.Time) (artifacts []Artifact, resultErr error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limits, err := normalizeLimits(limits)
	if err != nil {
		return nil, err
	}
	for _, rule := range rules {
		if !validArtifactPattern(rule.Path) {
			return nil, artifactError("invalid pattern %q", rule.Path)
		}
	}
	rootPath, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	rootPath, err = filepath.Abs(rootPath)
	if err != nil {
		return nil, err
	}
	// Mkdir never adopts a symlink as a new export directory; existing roots are
	// checked below. The service owns its parent directory.
	if err = os.Mkdir(dest, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	destPath, err := filepath.EvalSymlinks(dest)
	if err != nil {
		return nil, err
	}
	destPath, err = filepath.Abs(destPath)
	if err != nil {
		return nil, err
	}
	if pathWithin(rootPath, destPath) || pathWithin(destPath, rootPath) {
		return nil, artifactError("export and source directories must be separate")
	}
	source, err := openArtifactRoot(root, false)
	if err != nil {
		return nil, err
	}
	defer source.Close()
	export, err := openArtifactRoot(dest, true)
	if err != nil {
		return nil, err
	}
	defer export.Close()
	c := artifactCollector{ctx: ctx, source: source, dest: export, limits: limits, buffer: make([]byte, 128<<10)}
	defer func() {
		if resultErr == nil {
			return
		}
		artifacts = nil
		for _, name := range c.created {
			if err := unix.Unlinkat(int(export.Fd()), name, 0); err != nil {
				resultErr = errors.Join(resultErr, fmt.Errorf("remove export %q: %w", name, err))
			}
		}
	}()
	exported := make(map[string]Artifact)
	if err := Reread(ctx, func() error {
		names, err := c.match(rules)
		if err != nil {
			return err
		}
		var again error
		for _, name := range names {
			if _, done := exported[name]; done {
				continue
			}
			artifact, err := c.collect(name, now)
			if inconsistent(err) {
				again = err
			} else if err != nil {
				return err
			} else {
				exported[name] = artifact
			}
		}
		return again
	}); err != nil {
		return nil, err
	}
	collected := slices.Sorted(maps.Keys(exported))
	artifacts = make([]Artifact, 0, len(collected))
	for _, name := range collected {
		artifacts = append(artifacts, exported[name])
	}
	for _, rule := range rules {
		if rule.Required && !slices.ContainsFunc(collected, func(name string) bool {
			ok, _ := path.Match(rule.Path, name)
			return ok
		}) {
			return nil, artifactError("required pattern %q did not match", rule.Path)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := export.Sync(); err != nil {
		return nil, err
	}
	return artifacts, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(data []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(data)
}
