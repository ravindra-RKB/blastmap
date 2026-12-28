package fix

import (
	"bytes"
	"context"
	"crypto/sha1" //nolint:gosec // git object ids are SHA-1
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"blastmap/internal/ghapi"
)

// BranchPrefix starts the name of every branch that BlastMap creates.
const BranchPrefix = "blastmap/fix-"

// Permissions is what the token for one pull request may do, in one repo.
func Permissions() map[string]string {
	return map[string]string{"contents": "write", "pull_requests": "write", "workflows": "write"}
}

// Errors that a person can act on.
var (
	ErrChanged = errors.New("the repository or one of the actions changed since the preview; look at the new diff and approve again")
	ErrBranch  = errors.New("a branch with the name for this fix already exists and holds something else")
	ErrEmpty   = errors.New("there is nothing to change")
)

// Request describes an approved change.
type Request struct {
	Repo          string // owner/name
	DefaultBranch string
	Base          string // the commit that the plan was made from
	Plan          *Plan
	ApprovedBy    string
	URL           string // address of this BlastMap, for the text of the pull request
}

// Branch is the name of the new branch. It depends on every byte of the change,
// so approving the same change twice leads to the same branch.
func (r *Request) Branch() string { return BranchPrefix + r.Plan.Hash(r.Repo, r.Base)[:16] }

// Open puts the approved change on a new branch and opens a pull request for
// it. It never changes a branch that exists. Calling it again after a failure
// continues where the first call stopped.
func Open(ctx context.Context, c *ghapi.Client, r Request) (*ghapi.PullRef, error) {
	if len(r.Plan.Files) == 0 {
		return nil, ErrEmpty
	}
	branch := r.Branch()
	if r.DefaultBranch == "" || branch == r.DefaultBranch {
		return nil, ErrBranch
	}
	switch head, err := c.CommitSHA(ctx, r.Repo, "heads/"+r.DefaultBranch); {
	case err != nil:
		return nil, err
	case head != r.Base:
		return nil, ErrChanged
	}
	base, err := c.Commit(ctx, r.Repo, r.Base)
	if err != nil {
		return nil, err
	}
	files, err := upload(ctx, c, r, base.Tree.SHA)
	if err != nil {
		return nil, err
	}
	tree, err := c.CreateTree(ctx, r.Repo, base.Tree.SHA, files)
	if err != nil {
		return nil, err
	}
	title := r.Plan.Title()
	commit, err := c.CreateCommit(ctx, r.Repo, title+"\n\n"+r.Plan.summary(), tree, r.Base)
	if err != nil {
		return nil, err
	}
	if err := c.CreateBranch(ctx, r.Repo, branch, commit); err != nil {
		var e *ghapi.Error
		if !errors.As(err, &e) || e.Status != http.StatusUnprocessableEntity {
			return nil, err
		}
		// Perhaps an earlier call created it. Use it only if it holds the same.
		if same, serr := holds(ctx, c, r, branch, tree); serr != nil {
			return nil, serr
		} else if !same {
			return nil, ErrBranch
		}
		if open, err := c.PullsFrom(ctx, r.Repo, branch); err != nil {
			return nil, err
		} else if len(open) > 0 {
			return &open[0], nil
		}
	}
	return c.CreatePull(ctx, r.Repo, title, r.Plan.Body(r.ApprovedBy, r.URL), branch, r.DefaultBranch)
}

func upload(ctx context.Context, c *ghapi.Client, r Request, treeSHA string) ([]ghapi.TreeEntry, error) {
	tree, err := c.GetTree(ctx, r.Repo, treeSHA)
	if err != nil {
		return nil, err
	}
	have := map[string]ghapi.TreeEntry{}
	for _, e := range tree.Entries {
		have[e.Path] = e
	}
	var out []ghapi.TreeEntry
	for _, f := range r.Plan.Files {
		e, ok := have[f.Path]
		if !ok || e.Type != "blob" || e.Mode != "100644" && e.Mode != "100755" || len(e.SHA) == 40 && e.SHA != blobID(f.Old) {
			return nil, ErrChanged
		}
		if bytes.Equal(f.Old, f.New) {
			continue
		}
		sha, err := c.CreateBlob(ctx, r.Repo, f.New)
		if err != nil {
			return nil, err
		}
		out = append(out, ghapi.TreeEntry{Path: f.Path, Mode: e.Mode, SHA: sha})
	}
	if len(out) == 0 {
		return nil, ErrEmpty
	}
	return out, nil
}

func holds(ctx context.Context, c *ghapi.Client, r Request, branch, tree string) (bool, error) {
	sha, err := c.CommitSHA(ctx, r.Repo, "heads/"+branch)
	if err != nil {
		return false, err
	}
	k, err := c.Commit(ctx, r.Repo, sha)
	if err != nil {
		return false, err
	}
	return k.Tree.SHA == tree && len(k.Parents) == 1 && k.Parents[0].SHA == r.Base, nil
}

func blobID(data []byte) string {
	h := sha1.New() //nolint:gosec // git object ids are SHA-1
	fmt.Fprintf(h, "blob %d\x00", len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

func (p *Plan) count(kind string) (n int) {
	for _, e := range p.Edits {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

// Title is the title of the pull request and of the commit.
func (p *Plan) Title() string {
	switch {
	case p.count(KindPermissions) == 0:
		return "ci: pin actions to full commit SHAs"
	case p.count(KindPin) == 0:
		return "ci: remove unused write permissions"
	}
	return "ci: pin actions and remove unused write permissions"
}

func (p *Plan) summary() string {
	var b strings.Builder
	for _, e := range p.Edits {
		fmt.Fprintf(&b, "%s:%d: %s -> %s\n", oneLine(e.File), e.Line, oneLine(e.Before), oneLine(e.After))
	}
	return b.String()
}

const maxListed = 100

// Body is the text of the pull request. The repo may be public, so it holds
// only facts from the files that the pull request changes: no attack paths, no
// secret names and no other repos.
func (p *Plan) Body(approvedBy, url string) string {
	var b strings.Builder
	list := func(kind, intro string) {
		n := 0
		for _, e := range p.Edits {
			if e.Kind != kind {
				continue
			}
			if n++; n == 1 {
				b.WriteString(intro + "\n\n")
			}
			if n <= maxListed {
				fmt.Fprintf(&b, "- %s line %d: %s -> %s", code(e.File), e.Line, code(e.Before), code(e.After))
				if kind == KindPin {
					fmt.Fprintf(&b, " (%s)", code(e.Note))
				}
				b.WriteByte('\n')
			}
		}
		if n > maxListed {
			fmt.Fprintf(&b, "- and %d more, see the changed files\n", n-maxListed)
		}
		if n > 0 {
			b.WriteByte('\n')
		}
	}
	list(KindPin, "### Pinned actions\n\nA tag or branch can be moved to other code at any time. A full commit SHA cannot. "+
		"The SHAs are the commits that the references pointed to when this change was made. They were not reviewed.")
	list(KindPermissions, "### Permissions\n\nNo recognized step uses these scopes. This is inferred from the known actions and commands in the jobs, so please run the workflows before you merge.")
	b.WriteString("Dependabot and Renovate can keep pinned actions up to date and also update the version comment.\n\n")
	fmt.Fprintf(&b, "Created by BlastMap (%s) and approved there by %s.\n", code(url), code(approvedBy))
	return b.String()
}

// code quotes text from a repo so that it cannot become Markdown, a link or a
// mention.
func code(s string) string {
	s = oneLine(s)
	fence := "`"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		s = " " + s + " "
	}
	return fence + s + fence
}
