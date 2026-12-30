package worker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/jerryfane/macserve/internal/profiles"
)

// maxMacAppOutputEntries bounds what a mac_app script may leave below its
// output directory: the app ZIP and a few files beside it.
const maxMacAppOutputEntries = 1000

// exportMacApp copies a mac_app job's app ZIP root-side, after the job UID
// has stopped, into the protected evidence root as profiles.MacAppArtifact.
// The workspace is hostile: its output directory is opened
// descriptor-relative on the workspace device, and it must hold exactly one
// .zip file at any depth. Other files there are not exported.
func (x *execution) exportMacApp(ctx context.Context) (returned error) {
	defer func() {
		if returned != nil {
			returned = fmt.Errorf("mac app: %w", returned)
		}
	}()
	workspace, err := x.engine.workspaces.OpenFile(x.job.ID, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer workspace.Close()
	tree, app, err := scanMacApp(ctx, workspace, archiveLimits{entries: maxMacAppOutputEntries, bytes: x.engine.options.MaxArtifactBytes})
	if err != nil {
		return err
	}
	defer tree.root.Close()
	return x.sealEvidence(profiles.MacAppArtifact, func(out io.Writer) error {
		if err := copyNode(ctx, tree, app, out); err != nil {
			return err
		}
		return recheckDirs(ctx, tree.root, tree.device, tree.dirs)
	})
}

// sealEvidence writes the new protected evidence file name with write and
// records it as the job's sealed artifact. A file that was not written
// completely is removed.
func (x *execution) sealEvidence(name string, write func(io.Writer) error) (returned error) {
	file, err := x.evidenceRoot.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer func() {
		if returned != nil {
			returned = errors.Join(returned, x.evidenceRoot.Remove(name))
		}
	}()
	if err = write(file); err == nil {
		err = file.Sync()
	}
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	x.sealed = name
	return nil
}

// scanMacApp scans the workspace's output directory (see scanTree) and
// returns the tree, whose root the caller closes, and its only .zip file.
func scanMacApp(ctx context.Context, workspace *os.File, limits archiveLimits) (*archiveTree, archiveNode, error) {
	var top unix.Stat_t
	if err := fstatFD(int(workspace.Fd()), &top); err != nil {
		return nil, archiveNode{}, err
	}
	device := uint64(top.Dev)
	root, err := openDirAt(workspace, profiles.ScriptOutputDir, device)
	if err != nil {
		return nil, archiveNode{}, fmt.Errorf("open %s: %w", profiles.ScriptOutputDir, err)
	}
	tree, err := scanTree(ctx, root, device, limits, nil)
	if err != nil {
		root.Close()
		return nil, archiveNode{}, err
	}
	var apps []archiveNode
	for _, n := range tree.nodes {
		if !n.dir && strings.EqualFold(path.Ext(n.rel), ".zip") {
			apps = append(apps, n)
		}
	}
	if len(apps) != 1 || apps[0].size == 0 {
		root.Close()
		return nil, archiveNode{}, archiveRefusal("%d .zip files in the script's output, want exactly one that is not empty", len(apps))
	}
	return tree, apps[0], nil
}

// copyNode copies the scanned file n to out and requires it to be the
// scanned inode, unchanged.
func copyNode(ctx context.Context, tree *archiveTree, n archiveNode, out io.Writer) error {
	file, err := tree.open(n)
	if err != nil {
		return err
	}
	defer file.Close()
	written, err := io.Copy(out, io.LimitReader(&contextReader{ctx: ctx, reader: file}, n.size+1))
	if err != nil {
		return err
	}
	if written != n.size {
		return archiveChanged(n.rel)
	}
	return n.unchanged(file)
}
