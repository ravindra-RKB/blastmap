package ghapi

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

// TreeEntry is one file of a git tree.
type TreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}

// Tree is a recursive git tree.
type Tree struct {
	SHA       string      `json:"sha"`
	Entries   []TreeEntry `json:"tree"`
	Truncated bool        `json:"truncated"`
}

// EscapePath escapes each segment of a file path.
func EscapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// CommitSHA resolves a branch, tag or "HEAD" to a commit. Annotated tags are
// followed to the commit they point to.
func (c *Client) CommitSHA(ctx context.Context, repo, ref string) (string, error) {
	b, err := c.Raw(ctx, fmt.Sprintf("repos/%s/commits/%s", repo, EscapePath(ref)), "application/vnd.github.sha")
	if err != nil {
		return "", err
	}
	sha := strings.TrimSpace(string(b))
	if len(sha) != 40 && len(sha) != 64 {
		return "", fmt.Errorf("unexpected commit id for %s@%s", repo, ref)
	}
	return sha, nil
}

// GetTree lists every file at a commit.
func (c *Client) GetTree(ctx context.Context, repo, sha string) (*Tree, error) {
	t, err := Get[Tree](ctx, c, fmt.Sprintf("repos/%s/git/trees/%s?recursive=1", repo, sha))
	return &t, err
}

// Blob returns the content of a blob.
func (c *Client) Blob(ctx context.Context, repo, sha string) ([]byte, error) {
	return c.Raw(ctx, fmt.Sprintf("repos/%s/git/blobs/%s", repo, sha), "application/vnd.github.raw")
}

// File returns one file at a ref.
func (c *Client) File(ctx context.Context, repo, path, ref string) ([]byte, error) {
	return c.Raw(ctx, fmt.Sprintf("repos/%s/contents/%s?ref=%s", repo, EscapePath(path), url.QueryEscape(ref)), "application/vnd.github.raw")
}
