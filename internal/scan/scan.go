// Package scan runs the whole pipeline: files to graph to rules to findings.
// The CLI, the worker and the review queue all call it.
package scan

import (
	"context"
	"fmt"
	"time"

	"blastmap/internal/analyze"
	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/ignore"
	"blastmap/internal/rules"
)

// Report is the result of a scan.
type Report struct {
	Repos    []RepoInfo        `json:"repos"`
	Findings []finding.Finding `json:"findings"`
	Gaps     []analyze.Gap     `json:"not_analyzed"`
	Warnings []string          `json:"warnings,omitempty"`
	Graph    *graph.Graph      `json:"-"`
	Rules    []rules.Rule      `json:"-"`
}

// RepoInfo describes one scanned repository.
type RepoInfo struct {
	Name   string        `json:"name"`
	Commit string        `json:"commit,omitempty"`
	Stats  analyze.Stats `json:"stats"`
}

// Run analyzes the inputs together, so paths can cross repositories.
func Run(ctx context.Context, inputs []analyze.Input, engine *rules.Engine) (*Report, error) {
	rep := &Report{Graph: graph.New(), Rules: engine.Rules()}
	type cfg struct {
		repo string
		list []ignore.Rule
	}
	var ignores []cfg
	for _, in := range inputs {
		res := analyze.Repo(in)
		rep.Graph.Merge(res.Graph)
		rep.Gaps = append(rep.Gaps, res.Gaps...)
		rep.Repos = append(rep.Repos, RepoInfo{Name: in.Repo, Commit: in.Commit, Stats: res.Stats})
		if data, ok := in.Files[ignore.File]; ok {
			list, err := ignore.Parse(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", in.Repo, err)
			}
			ignores = append(ignores, cfg{in.Repo, list})
		}
	}
	rep.Graph.Link()
	var err error
	if rep.Findings, err = Evaluate(ctx, rep.Graph, engine); err != nil {
		return nil, err
	}
	for _, c := range ignores {
		var mine []finding.Finding
		var idx []int
		for i, f := range rep.Findings {
			if f.Repo == c.repo {
				mine, idx = append(mine, f), append(idx, i)
			}
		}
		rep.Warnings = append(rep.Warnings, ignore.Apply(mine, c.list, time.Now())...)
		for k, i := range idx {
			rep.Findings[i].Ignored = mine[k].Ignored
		}
	}
	return rep, nil
}

// Evaluate runs the rules on an existing graph.
func Evaluate(ctx context.Context, g *graph.Graph, engine *rules.Engine) ([]finding.Finding, error) {
	raws, err := engine.Eval(ctx, g.Snapshot())
	if err != nil {
		return nil, err
	}
	return finding.Build(ctx, g, raws, engine.Rules())
}
