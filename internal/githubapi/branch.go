package githubapi

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/jerryfane/macserve/internal/model"
)

// MaxBranchUpdates is how many of a branch's newest updates
// HeadSupersededAt looks at.
const MaxBranchUpdates = 100

// HeadSupersededAt returns when sha last stopped being the head of branch,
// from GitHub's own record of the branch's updates (GET
// /repos/<repo>/activity), or the zero time when none of its newest
// MaxBranchUpdates updates since since replaced sha. The newest update must
// have set head, the head the caller resolved: a record that lags the
// branch, or a branch that moved meanwhile, is an error to retry.
func (c *Client) HeadSupersededAt(ctx context.Context, repo, branch, sha, head string, since time.Time) (time.Time, error) {
	if c.appID == 0 {
		return time.Time{}, errors.New("branch history requires a GitHub App")
	}
	if !model.ValidBranch(branch) || !validSHA(sha) || !validSHA(head) {
		return time.Time{}, errors.New("invalid branch or commit SHA")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	token, err := c.repositoryToken(ctx, repo)
	if err != nil {
		return time.Time{}, err
	}
	ref := "refs/heads/" + branch
	query := url.Values{"ref": {ref}, "direction": {"desc"}, "per_page": {strconv.Itoa(MaxBranchUpdates)}}
	var updates []struct {
		Ref       string    `json:"ref"`
		Before    string    `json:"before"`
		After     string    `json:"after"`
		Timestamp time.Time `json:"timestamp"`
	}
	if _, _, err := c.request(ctx, http.MethodGet, "/repos/"+repo+"/activity?"+query.Encode(), token, "", nil, &updates); err != nil {
		return time.Time{}, err
	}
	if len(updates) == 0 || updates[0].After != head {
		return time.Time{}, errors.New("GitHub branch history does not end at the branch head")
	}
	for i, u := range updates {
		if u.Ref != ref || !validSHA(u.Before) || !validSHA(u.After) || u.Timestamp.IsZero() || i > 0 && u.Timestamp.After(updates[i-1].Timestamp) {
			return time.Time{}, errors.New("invalid GitHub branch history")
		}
		if u.Timestamp.Before(since) {
			break
		}
		if u.Before == sha {
			return u.Timestamp.UTC(), nil
		}
	}
	return time.Time{}, nil
}

// IsAncestor reports whether head contains sha: their merge base is sha
// itself (GET /repos/<repo>/compare/<sha>...<head>).
func (c *Client) IsAncestor(ctx context.Context, repo, sha, head string) (bool, error) {
	if c.appID == 0 {
		return false, errors.New("commit comparison requires a GitHub App")
	}
	if !validSHA(sha) || !validSHA(head) {
		return false, errors.New("invalid commit SHA")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	token, err := c.repositoryToken(ctx, repo)
	if err != nil {
		return false, err
	}
	var wire struct {
		BaseCommit struct {
			SHA string `json:"sha"`
		} `json:"base_commit"`
		MergeBase struct {
			SHA string `json:"sha"`
		} `json:"merge_base_commit"`
	}
	// The changed files come with the first page only; page 2 leaves them out.
	_, _, err = c.request(ctx, http.MethodGet, "/repos/"+repo+"/compare/"+sha+"..."+head+"?per_page=1&page=2", token, "", nil, &wire)
	// GitHub answers 404 when the two commits share no history or sha is gone.
	var remote *Error
	if errors.As(err, &remote) && remote.Status == http.StatusNotFound {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if wire.BaseCommit.SHA != sha || !validSHA(wire.MergeBase.SHA) {
		return false, errors.New("invalid GitHub compare response")
	}
	return wire.MergeBase.SHA == sha, nil
}

// BranchHead is a repository's default branch and the commit it names.
type BranchHead struct {
	RepositoryID int64
	Branch       string
	SHA          string
}

type refWire struct {
	Ref    string `json:"ref"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

// DefaultBranchHead resolves a repository's numeric ID and default branch
// and the commit at that branch's head, through a GitHub App installation
// token only. The ref must name exactly refs/heads/<branch> and a commit:
// GitHub answers a missing ref with a prefix match list, and an annotated
// tag object does not name the commit a job builds.
func (c *Client) DefaultBranchHead(ctx context.Context, repo string) (BranchHead, error) {
	if c.appID == 0 {
		return BranchHead{}, errors.New("default-branch resolution requires a GitHub App")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	token, err := c.repositoryToken(ctx, repo)
	if err != nil {
		return BranchHead{}, err
	}
	repository, err := c.repository(ctx, repo, token)
	if err != nil {
		return BranchHead{}, err
	}
	branch := repository.DefaultBranch
	if !model.ValidBranch(branch) {
		return BranchHead{}, errors.New("invalid GitHub default branch")
	}
	var ref refWire
	if _, _, err := c.request(ctx, http.MethodGet, "/repos/"+repo+"/git/ref/heads/"+branch, token, "", nil, &ref); err != nil {
		return BranchHead{}, err
	}
	if ref.Ref != "refs/heads/"+branch || ref.Object.Type != "commit" || !validSHA(ref.Object.SHA) {
		return BranchHead{}, errors.New("GitHub default branch does not name a commit")
	}
	return BranchHead{RepositoryID: repository.ID, Branch: branch, SHA: ref.Object.SHA}, nil
}
