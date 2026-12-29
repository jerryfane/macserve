package githubpull

import (
	"context"
	"errors"
	"strings"

	"github.com/jerryfane/macserve/internal/controllerk/store"
	"github.com/jerryfane/macserve/internal/githubapi"
	"github.com/jerryfane/macserve/internal/model"
	"github.com/jerryfane/macserve/internal/profiles"
)

// RepoFiles reads a root file of a repository at a commit
// (githubapi.Client.RegularFile).
type RepoFiles interface {
	RegularFile(ctx context.Context, repo, sha, name string, max int) (data []byte, found bool, err error)
}

// ReadRepoConfig is the .macserve.json of repo at sha: config is nil when the
// file is missing or invalid, and problem says why an existing file is
// invalid. An error means that the file could not be read now.
func ReadRepoConfig(ctx context.Context, files RepoFiles, repo, sha string) (config *model.RepoConfig, problem string, err error) {
	data, found, err := files.RegularFile(ctx, repo, sha, profiles.RepoConfigFile, profiles.MaxRepoConfigBytes)
	if errors.Is(err, githubapi.ErrUnusableFile) {
		return nil, RepoConfigProblem(err), nil
	}
	if err != nil || !found {
		return nil, "", err
	}
	parsed, err := profiles.ParseRepoConfig(data)
	if err != nil {
		return nil, RepoConfigProblem(err), nil
	}
	return &parsed, "", nil
}

// maxConfigProblem bounds the text that a file determines, well within
// store.MaxReasonBytes.
const maxConfigProblem = 1024

// RepoConfigProblem is the bounded text of err, a refusal of a .macserve.json.
func RepoConfigProblem(err error) string {
	problem := strings.TrimPrefix(err.Error(), profiles.ErrRepoConfig.Error()+": ")
	return store.BoundUTF8(strings.ToValidUTF8(problem, "\uFFFD"), maxConfigProblem)
}
