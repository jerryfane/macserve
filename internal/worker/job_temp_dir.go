package worker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// canonicalJobTempDir validates raw (from `getconf DARWIN_USER_TEMP_DIR`) and
// returns its canonical path under /private/var/folders ending in /T (without
// a trailing slash). On macOS /var is a symlink to private/var; no-follow
// traversal requires the real /private/var/folders path.
func canonicalJobTempDir(raw string) (string, error) {
	tmp := strings.TrimSuffix(raw, "\n")
	tmp = strings.TrimSuffix(tmp, "/")
	if rest, ok := strings.CutPrefix(tmp, "/var/folders/"); ok {
		tmp = "/private/var/folders/" + rest
	}
	if !strings.HasPrefix(tmp, "/private/var/folders/") || !strings.HasSuffix(tmp, "/T") || filepath.Clean(tmp) != tmp || tmp == "/private/var/folders/T" {
		return "", errors.New("job temporary directory unavailable")
	}
	return tmp, nil
}

// openJobTempDir opens canonicalPath beneath base ("/" in production) without
// following any symlink along its ancestors or at the leaf, and verifies that
// the opened directory is owned by jobUID.
func openJobTempDir(base, canonicalPath string, jobUID uint32) (*os.File, unix.Stat_t, error) {
	if base == "" {
		base = "/"
	}
	if !filepath.IsAbs(canonicalPath) || filepath.Clean(canonicalPath) != canonicalPath || canonicalPath == "/" {
		return nil, unix.Stat_t{}, errors.New("invalid job temporary directory path")
	}
	fd, err := unix.Openat(unix.AT_FDCWD, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, unix.Stat_t{}, err
	}
	parts := strings.Split(strings.TrimPrefix(canonicalPath, "/"), "/")
	for _, part := range parts {
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, unix.Stat_t{}, fmt.Errorf("job temp dir %s: component %s: %w", canonicalPath, strconv.Quote(part), e)
		}
		fd = next
	}
	file := os.NewFile(uintptr(fd), canonicalPath)
	var st unix.Stat_t
	if err := fstatFD(fd, &st); err != nil {
		file.Close()
		return nil, unix.Stat_t{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		file.Close()
		return nil, unix.Stat_t{}, errors.New("job temporary directory is not a directory")
	}
	if st.Uid != jobUID {
		file.Close()
		return nil, unix.Stat_t{}, fmt.Errorf("job temporary directory owned by uid %d, want %d", st.Uid, jobUID)
	}
	return file, st, nil
}

// validateJobTempDir canonicalizes raw and verifies it is a real directory
// under /private/var/folders (beneath base) owned by jobUID with no symlinks.
func validateJobTempDir(base, raw string, jobUID uint32) (string, error) {
	canonical, err := canonicalJobTempDir(raw)
	if err != nil {
		return "", err
	}
	f, _, err := openJobTempDir(base, canonical, jobUID)
	if err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return canonical, nil
}

// JobTempDir resolves the job account's DARWIN_USER_TEMP_DIR as the job
// credential and verifies that it is a real directory under
// /private/var/folders owned by jobUID with no symlinks.
func JobTempDir(ctx context.Context, jobUID, jobGID uint32) (string, error) {
	raw, err := resolveRawJobTempDir(ctx, jobUID, jobGID)
	if err != nil {
		return "", err
	}
	return validateJobTempDir("/", raw, jobUID)
}
