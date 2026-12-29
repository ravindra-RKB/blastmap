// Package pulls judges open pull requests: what each one adds to the graph,
// and who it is waiting for. Everything in a pull request is hostile input,
// because on a public repo anyone can open one.
package pulls

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"blastmap/internal/analyze"
	"blastmap/internal/ghapi"
	"blastmap/internal/graph"
	"blastmap/internal/source"
)

// Info is what GitHub says about one open pull request.
type Info struct {
	Repo      string    `json:"repo"`
	Number    int       `json:"number"`
	Title     string    `json:"title"`
	Author    string    `json:"author"`
	HeadSHA   string    `json:"head_sha"`
	HeadRef   string    `json:"head_ref"`
	HeadRepo  string    `json:"head_repo"` // empty when the fork was deleted
	BaseRef   string    `json:"base_ref"`
	Draft     bool      `json:"draft"`
	Conflict  bool      `json:"conflict"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	Reviews  []Review `json:"reviews"` // the latest decision of each person
	Asked    []string `json:"asked"`   // people whose review was requested
	Teams    []string `json:"teams"`   // teams whose review was requested
	Checks   Checks   `json:"checks"`
	Mentions []int    `json:"mentions"` // "depends on #12"

	Changed []string      `json:"changed"` // changed files that BlastMap understands
	Gaps    []analyze.Gap `json:"gaps"`    // what could not be judged because of this pull request
}

// Fork reports whether the code comes from another repository.
func (p *Info) Fork() bool { return !strings.EqualFold(p.HeadRepo, p.Repo) }

// Review is one person's decision.
type Review struct {
	User     string `json:"user"`
	Approved bool   `json:"approved"` // otherwise the person asked for changes
	Old      bool   `json:"old"`      // the author pushed after it
}

// Checks sums up CI for the head commit.
type Checks struct {
	Passed  int      `json:"passed"`
	Failed  []string `json:"failed"`
	Running []string `json:"running"`
	Unknown bool     `json:"unknown"` // could not be read
}

var dependsOn = regexp.MustCompile(`(?i)\b(?:depends on|blocked by|requires|stacked on)[: ]+#(\d{1,9})\b`)

const maxNames = 20

// Read collects reviews, checks and the changed files. The caller has read pr
// by its number, because the list does not say whether it can be merged.
func Read(ctx context.Context, c *ghapi.Client, repo string, pr ghapi.PullRequest) (*Info, []ghapi.PullFile, error) {
	p := &Info{
		Repo: repo, Number: pr.Number, Title: cut(pr.Title, 300), Author: pr.User.Login, HeadSHA: pr.Head.SHA, HeadRef: pr.Head.Ref, BaseRef: pr.Base.Ref,
		Draft: pr.Draft, Conflict: pr.Mergeable != nil && !*pr.Mergeable, CreatedAt: pr.CreatedAt, UpdatedAt: pr.UpdatedAt,
		Reviews: []Review{}, Asked: []string{}, Teams: []string{}, Mentions: []int{}, Changed: []string{}, Gaps: []analyze.Gap{},
	}
	if pr.Head.Repo != nil {
		p.HeadRepo = pr.Head.Repo.FullName
	}
	for _, u := range pr.RequestedReviewers {
		p.Asked = append(p.Asked, u.Login)
	}
	for _, t := range pr.RequestedTeams {
		p.Teams = append(p.Teams, t.Slug)
	}
	for _, m := range dependsOn.FindAllStringSubmatch(cut(pr.Body, 64<<10), maxNames) {
		if n, err := strconv.Atoi(m[1]); err == nil && n != p.Number && !slices.Contains(p.Mentions, n) {
			p.Mentions = append(p.Mentions, n)
		}
	}
	path := fmt.Sprintf("repos/%s/pulls/%d", repo, pr.Number)
	files, err := ghapi.List[ghapi.PullFile](ctx, c, path+"/files", "")
	if err != nil {
		return nil, nil, err
	}
	reviews, err := ghapi.List[ghapi.Review](ctx, c, path+"/reviews", "")
	if err != nil {
		return nil, nil, err
	}
	p.Reviews = decisions(reviews, p)
	if p.Checks, err = readChecks(ctx, c, repo, p.HeadSHA); err != nil {
		return nil, nil, err
	}
	return p, files, nil
}

// Open lists open pull requests, the latest activity first, up to limit.
func Open(ctx context.Context, c *ghapi.Client, repo string, limit int) ([]ghapi.PullRequest, error) {
	var out []ghapi.PullRequest
	for page := 1; len(out) < limit; page++ {
		list, err := ghapi.Get[[]ghapi.PullRequest](ctx, c, fmt.Sprintf("repos/%s/pulls?state=open&sort=updated&direction=desc&per_page=100&page=%d", repo, page))
		if err != nil {
			return nil, err
		}
		if len(list) == 0 {
			break
		}
		out = append(out, list...)
	}
	return out[:min(len(out), limit)], nil
}

// BaseCommit returns the newest commit of the branch that a pull request goes
// into. The commit in pr itself can be much older.
func BaseCommit(ctx context.Context, c *ghapi.Client, repo string, pr ghapi.PullRequest) (string, error) {
	sha, err := c.CommitSHA(ctx, repo, "heads/"+pr.Base.Ref)
	if ghapi.IsNotFound(err) {
		return pr.Base.SHA, nil // the branch is gone
	}
	return sha, err
}

// Matters reports whether a pull request touches a file that BlastMap reads.
func Matters(files []ghapi.PullFile) bool {
	return slices.ContainsFunc(files, func(f ghapi.PullFile) bool {
		_, now := source.Wanted(f.Name)
		_, before := source.Wanted(f.Previous)
		return now || before && f.Status == "renamed"
	})
}

func cut(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// decisions keeps the last approval or request for changes of each person. A
// comment does not withdraw a decision, a dismissal does.
func decisions(list []ghapi.Review, p *Info) []Review {
	out := []Review{}
	for _, r := range list { // oldest first
		if r.User.Login == "" || r.User.Login == p.Author {
			continue
		}
		switch r.State {
		case "APPROVED", "CHANGES_REQUESTED", "DISMISSED":
			out = slices.DeleteFunc(out, func(x Review) bool { return x.User == r.User.Login })
			if r.State != "DISMISSED" {
				out = append(out, Review{r.User.Login, r.State == "APPROVED", r.Commit != p.HeadSHA})
			}
		}
	}
	return out
}

func readChecks(ctx context.Context, c *ghapi.Client, repo, sha string) (Checks, error) {
	out := Checks{Failed: []string{}, Running: []string{}}
	path := fmt.Sprintf("repos/%s/commits/%s", repo, sha)
	runs, err := ghapi.List[ghapi.CheckRun](ctx, c, path+"/check-runs", "check_runs")
	var states []ghapi.CommitStatus
	if err == nil {
		states, err = ghapi.List[ghapi.CommitStatus](ctx, c, path+"/status", "statuses")
	}
	if ghapi.IsForbidden(err) || ghapi.IsNotFound(err) {
		out.Unknown = true
		return out, nil
	} else if err != nil {
		return out, err
	}
	add := func(list *[]string, name string) {
		if name = cut(name, 100); !slices.Contains(*list, name) && len(*list) < maxNames {
			*list = append(*list, name)
		}
	}
	for _, r := range runs {
		switch {
		case r.Status != "completed":
			add(&out.Running, r.Name)
		case slices.Contains([]string{"success", "neutral", "skipped"}, r.Conclusion):
			out.Passed++
		case r.Conclusion == "stale": // GitHub gave up on it, nobody failed
			add(&out.Running, r.Name)
		default: // failure, cancelled, timed_out, action_required, startup_failure
			add(&out.Failed, r.Name)
		}
	}
	for _, s := range states {
		switch s.State {
		case "success":
			out.Passed++
		case "pending":
			add(&out.Running, s.Context)
		default:
			add(&out.Failed, s.Context)
		}
	}
	return out, nil
}

// Analyze returns what the pull request changes in the graph. settings adds
// what GitHub knows about the repo and may be nil. in describes the base, and
// its Actions and Secrets also serve the head.
func Analyze(ctx context.Context, rem *source.Remote, base *source.Files, in analyze.Input, p *Info, files []ghapi.PullFile, settings func(*graph.Graph)) (graph.Patch, error) {
	head, changed, err := rem.Overlay(ctx, base, p.HeadSHA, files)
	if err != nil {
		return graph.Patch{}, err
	}
	p.Changed = append(p.Changed, changed...)
	if len(head.Gaps) > len(base.Gaps) {
		p.Gaps = append(p.Gaps, head.Gaps[len(base.Gaps):]...)
	}
	if len(changed) == 0 {
		return graph.Patch{}, nil
	}
	run := func(f *source.Files) *analyze.Result {
		in.Repo, in.Commit, in.Files = base.Repo, f.Commit, f.Data
		res := analyze.Repo(in)
		if settings != nil {
			settings(res.Graph)
		}
		return res
	}
	before, after := run(base), run(head)
	if err := ctx.Err(); err != nil { // a cancelled download looks like a missing action
		return graph.Patch{}, err
	}
	known := map[string]bool{}
	for _, g := range before.Gaps {
		known[g.File+"\x00"+g.Message] = true
	}
	unread := slices.DeleteFunc(slices.Clone(after.Unread), func(x string) bool { return slices.Contains(before.Unread, x) })
	for _, g := range slices.Concat(after.Gaps, analyze.UnreadGap("", unread)) {
		if !known[g.File+"\x00"+g.Message] {
			p.Gaps = append(p.Gaps, g)
		}
	}
	return graph.Diff(before.Graph, after.Graph, base.Repo), nil
}
