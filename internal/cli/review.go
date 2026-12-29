package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"blastmap/internal/analyze"
	"blastmap/internal/finding"
	"blastmap/internal/ghapi"
	"blastmap/internal/ignore"
	"blastmap/internal/pulls"
	"blastmap/internal/report"
	"blastmap/internal/rules"
	"blastmap/internal/scan"
	"blastmap/internal/source"
)

type reviewFlags struct {
	format  string
	limit   int
	noColor bool
	verbose bool
}

func reviewCmd() *cobra.Command {
	var f reviewFlags
	c := &cobra.Command{
		Use:   "review <owner/repo>",
		Short: "Rank open pull requests by the risk they add",
		Long: `Review compares the attack paths of a repository before and after each open pull
request. It lists the pull requests with the largest added risk first and says
who each one is waiting for: the author, a reviewer, CI or another pull request.

Nothing from a pull request is executed. It costs about 5 API calls for each
pull request, and GitHub allows 60 calls per hour without a token. Set
GITHUB_TOKEN for private repositories and for a higher limit.`,
		Example: "  blastmap review cli/cli --limit 5\n  blastmap review my-org/api --format json",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runReview(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], f)
		},
	}
	c.Flags().StringVarP(&f.format, "format", "f", "text", "output format: text or json")
	c.Flags().IntVar(&f.limit, "limit", 8, "how many pull requests to read, the latest activity first (at most 200)")
	c.Flags().BoolVar(&f.noColor, "no-color", false, "disable colors")
	c.Flags().BoolVarP(&f.verbose, "verbose", "v", false, "show the whole path of each added finding")
	return c
}

func runReview(ctx context.Context, stdout, stderr io.Writer, target string, f reviewFlags) error {
	repo, ref, ok := source.ParseSlug(target)
	if !ok || ref != "" {
		return fmt.Errorf("%q is not a repository; use owner/repo", target)
	}
	if f.format != "text" && f.format != "json" {
		return fmt.Errorf("unknown format %q", f.format)
	}
	if f.limit < 1 || f.limit > 200 {
		return fmt.Errorf("--limit must be between 1 and 200")
	}
	engine, err := rules.New(nil)
	if err != nil {
		return err
	}
	l := &loader{stderr: stderr}
	base, resolve, err := l.load(ctx, repo)
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	q := &reviewer{rem: l.remote, engine: engine, base: base, in: analyze.Input{Repo: base.Repo, Commit: base.Commit, Files: base.Data, Actions: resolve}}
	if q.before, err = scan.Run(ctx, []analyze.Input{q.in}, engine); err != nil {
		return err
	}
	list, err := pulls.Open(ctx, l.remote.API, repo, f.limit+1)
	if err != nil {
		return err
	}
	more := len(list) > f.limit
	list = list[:min(len(list), f.limit)]
	fmt.Fprintf(stderr, "reading %d open pull requests\n", len(list))

	rows := make([]*pulls.Judged, len(list))
	fails := make([]error, len(list))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i, p := range list {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			if rows[i], fails[i] = q.judge(ctx, p.Number); fails[i] != nil {
				cancel() // for example a rate limit, which the others would hit too
			}
		})
	}
	wg.Wait()
	for i, err := range fails {
		if err != nil && ctx.Err() != nil && !isCanceled(err) {
			return fmt.Errorf("pull request #%d: %w", list[i].Number, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	open := []*pulls.Info{}
	for _, r := range rows {
		open = append(open, r.Info)
	}
	for _, r := range rows {
		r.Waiting = pulls.Waiting(r.Info, open)
	}
	pulls.Sort(rows)
	if f.format == "json" {
		return report.WriteJSON(stdout, map[string]any{"schema": 1, "repo": base.Repo, "commit": base.Commit, "pulls": rows, "more": more})
	}
	color := !f.noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
	return report.Queue(stdout, base.Repo, rows, more, f.verbose, color)
}

func isCanceled(err error) bool { return strings.Contains(err.Error(), context.Canceled.Error()) }

type reviewer struct {
	rem    *source.Remote
	engine *rules.Engine
	base   *source.Files
	in     analyze.Input
	before *scan.Report
}

func (q *reviewer) judge(ctx context.Context, number int) (*pulls.Judged, error) {
	pr, err := ghapi.Get[ghapi.PullRequest](ctx, q.rem.API, fmt.Sprintf("repos/%s/pulls/%d", q.base.Repo, number))
	if err != nil {
		return nil, err
	}
	info, files, err := pulls.Read(ctx, q.rem.API, q.base.Repo, pr)
	if err != nil {
		return nil, err
	}
	// A pull request into another branch is compared with that branch.
	base := q.base
	if pulls.Matters(files) && (pr.Base.Repo == nil || pr.Base.Ref != pr.Base.Repo.DefaultBranch) {
		sha, err := pulls.BaseCommit(ctx, q.rem.API, q.base.Repo, pr)
		if err != nil {
			return nil, err
		}
		if base, err = q.rem.LoadCommit(ctx, q.base.Repo, sha); err != nil {
			return nil, err
		}
	}
	change, err := pulls.Analyze(ctx, q.rem, base, q.in, info, files, nil)
	if err != nil {
		return nil, err
	}
	risk := pulls.Risk{Added: []pulls.Added{}, Fixed: []finding.Finding{}}
	if !change.Empty() {
		after, err := scan.Evaluate(ctx, q.before.Graph.Apply(change), q.engine)
		if err != nil {
			return nil, err
		}
		risk = pulls.Compare(q.before.Findings, after)
	}
	return &pulls.Judged{Info: info, Risk: q.accepted(risk)}, nil
}

// accepted applies the ignore file of the default branch, so a pull request
// cannot excuse itself.
func (q *reviewer) accepted(r pulls.Risk) *pulls.Risk {
	list, err := ignore.Parse(q.base.Data[ignore.File])
	if err != nil || len(list) == 0 { // scan.Run has checked it already
		return &r
	}
	found := make([]finding.Finding, len(r.Added))
	for i, a := range r.Added {
		found[i] = a.Finding
	}
	ignore.Apply(found, list, time.Now())
	r = r.Without(func(i int) bool { return found[i].Ignored != nil })
	return &r
}
