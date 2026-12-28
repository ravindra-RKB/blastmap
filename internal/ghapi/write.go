package ghapi

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// These calls create new git objects, a new branch and a pull request. There is
// deliberately no call that moves or deletes a branch, so nothing built on this
// package can push to one that already exists.

// CommitInfo is a git commit.
type CommitInfo struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
	Parents []struct {
		SHA string `json:"sha"`
	} `json:"parents"`
}

// Commit reads a git commit.
func (c *Client) Commit(ctx context.Context, repo, sha string) (*CommitInfo, error) {
	out, err := Get[CommitInfo](ctx, c, fmt.Sprintf("repos/%s/git/commits/%s", repo, sha))
	return &out, err
}

type object struct {
	SHA string `json:"sha"`
}

// CreateBlob stores a file and returns its id.
func (c *Client) CreateBlob(ctx context.Context, repo string, data []byte) (string, error) {
	out, err := Send[object](ctx, c, http.MethodPost, "repos/"+repo+"/git/blobs",
		map[string]string{"content": base64.StdEncoding.EncodeToString(data), "encoding": "base64"})
	return out.SHA, err
}

// CreateTree stores a tree that differs from base only in the given files.
func (c *Client) CreateTree(ctx context.Context, repo, base string, files []TreeEntry) (string, error) {
	type item struct {
		Path string `json:"path"`
		Mode string `json:"mode"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
	}
	list := []item{}
	for _, f := range files {
		list = append(list, item{f.Path, f.Mode, "blob", f.SHA})
	}
	out, err := Send[object](ctx, c, http.MethodPost, "repos/"+repo+"/git/trees", map[string]any{"base_tree": base, "tree": list})
	return out.SHA, err
}

// CreateCommit stores a commit. GitHub uses the app as the author and signs it.
func (c *Client) CreateCommit(ctx context.Context, repo, message, tree, parent string) (string, error) {
	out, err := Send[object](ctx, c, http.MethodPost, "repos/"+repo+"/git/commits",
		map[string]any{"message": message, "tree": tree, "parents": []string{parent}})
	return out.SHA, err
}

// CreateBranch creates a branch. GitHub refuses it when the branch exists.
func (c *Client) CreateBranch(ctx context.Context, repo, name, sha string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "repos/"+repo+"/git/refs", map[string]string{"ref": "refs/heads/" + name, "sha": sha})
	return err
}

// PullRef names a pull request.
type PullRef struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
}

// CreatePull opens a pull request inside one repo.
func (c *Client) CreatePull(ctx context.Context, repo, title, body, head, base string) (*PullRef, error) {
	out, err := Send[PullRef](ctx, c, http.MethodPost, "repos/"+repo+"/pulls",
		map[string]any{"title": title, "body": body, "head": head, "base": base, "maintainer_can_modify": true})
	return &out, err
}

// PullsFrom lists the pull requests, open or closed, that come from a branch of
// the same repo.
func (c *Client) PullsFrom(ctx context.Context, repo, branch string) ([]PullRef, error) {
	owner, _, _ := strings.Cut(repo, "/")
	return Get[[]PullRef](ctx, c, fmt.Sprintf("repos/%s/pulls?state=all&head=%s", repo, url.QueryEscape(owner+":"+branch)))
}
