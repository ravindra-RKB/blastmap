package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"blastmap/internal/analyze"
	"blastmap/internal/ghapi"
	"blastmap/internal/graph"
	"blastmap/internal/scan"
	"blastmap/internal/source"
	"blastmap/internal/workflow"
)

type resolver = func(owner, repo, path, ref string) (*workflow.Action, bool)

// loader reads targets. It creates the GitHub client on first use.
type loader struct {
	remote *source.Remote
	stderr io.Writer
	follow bool
	// anonymous is set when remote works without a token.
	anonymous bool
}

func (l *loader) github() (*source.Remote, error) {
	if l.remote != nil {
		return l.remote, nil
	}
	base := os.Getenv("GITHUB_API_URL")
	if base == "" {
		base = ghapi.DefaultBase
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	hc := &http.Client{Timeout: 60 * time.Second}
	api, err := ghapi.New(base, ghapi.Static(token), hc)
	if err != nil {
		return nil, err
	}
	l.anonymous = token == ""
	l.remote = &source.Remote{API: api, Anonymous: token == "" && base == ghapi.DefaultBase, HTTP: hc}
	return l.remote, nil
}

// load reads a target. A folder wins over owner/repo when both could match.
func (l *loader) load(ctx context.Context, target string) (*source.Files, resolver, error) {
	if st, err := os.Stat(target); err == nil && st.IsDir() {
		files, err := source.Local(target)
		if err != nil {
			return nil, nil, err
		}
		if !l.follow {
			return files, nil, nil
		}
		r, err := l.github()
		if err != nil {
			return nil, nil, err
		}
		actions, _ := r.Actions(ctx)
		return files, actions, nil
	}
	repo, ref, ok := source.ParseSlug(target)
	if !ok {
		return nil, nil, source.ErrNotRepo
	}
	r, err := l.github()
	if err != nil {
		return nil, nil, err
	}
	fmt.Fprintf(l.stderr, "reading %s from GitHub\n", target)
	files, err := r.Load(ctx, repo, ref)
	if err != nil {
		if ghapi.IsNotFound(err) {
			return nil, nil, fmt.Errorf("repository or ref not found, or it is private and GITHUB_TOKEN is not set")
		}
		var limit *ghapi.RateLimitError
		if errors.As(err, &limit) && l.anonymous {
			return nil, nil, fmt.Errorf("%w; without GITHUB_TOKEN GitHub allows 60 requests per hour and network address", err)
		}
		return nil, nil, err
	}
	actions, _ := r.Actions(ctx)
	return files, actions, nil
}

// unopened reports actions whose own definition was not read.
func (l *loader) unopened(gaps []analyze.Gap, inputs []analyze.Input, rep *scan.Report) []analyze.Gap {
	uses := map[string]bool{}
	for _, e := range rep.Graph.Edges() {
		if n := rep.Graph.Node(e.Dst); e.Kind == graph.UsesAction && n.Kind == graph.Action {
			uses[strings.ToLower(rep.Graph.Node(e.Src).Repo)] = true
		}
	}
	for _, in := range inputs {
		if in.Actions == nil && uses[strings.ToLower(in.Repo)] {
			gaps = append(gaps, analyze.Gap{Repo: in.Repo, Message: "definitions of remote actions were not opened, so actions that they call were not checked; use --follow-actions to fetch them"})
		}
	}
	if l.remote != nil && l.remote.Skipped() > 0 {
		gaps = append(gaps, analyze.Gap{Message: fmt.Sprintf("the definitions of %d remote actions could not be read, so actions that they call were not checked", l.remote.Skipped())})
	}
	return gaps
}
