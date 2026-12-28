package cli

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"blastmap/internal/analyze"
	"blastmap/internal/config"
	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/report"
	"blastmap/internal/rules"
	"blastmap/internal/scan"
	"blastmap/internal/store"
)

type reachFlags struct {
	org           string
	depth         int
	json, paths   bool
	noColor       bool
	followActions bool
}

func (f *reachFlags) add(c *cobra.Command) {
	fl := c.Flags()
	fl.StringVar(&f.org, "org", "", "ask the synced graph of an organization (needs BLASTMAP_DATABASE_URL)")
	fl.IntVar(&f.depth, "depth", graph.DefaultDepth, fmt.Sprintf("longest path to look for, at most %d", graph.MaxDepth))
	fl.BoolVar(&f.json, "json", false, "print JSON")
	fl.BoolVar(&f.noColor, "no-color", false, "disable colors")
	fl.BoolVar(&f.followActions, "follow-actions", false, "download the definition of each remote action")
}

const nodeHelp = `A node is a name such as "some/action@v3", NPM_TOKEN, @acme/sdk or a user login,
or the full key from JSON output, such as action:some/action@v3. Targets are
folders or owner/repo and default to the current folder. With --org the graph
in the database is used instead.`

func reachCmd() *cobra.Command {
	var f reachFlags
	c := &cobra.Command{
		Use:     "reach <node> [path or owner/repo...]",
		Short:   "Show what an attacker can reach from a node",
		Long:    "Reach answers: if this node is compromised, what can the attacker reach?\n\n" + nodeHelp,
		Example: "  blastmap reach some/action@v3 ./sdk ./app\n  blastmap reach dev-amir --org acme",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return ask(cmd, args, f, func(ctx context.Context, src asker, node string) error {
				g, r, err := src.reach(ctx, node, f.depth)
				if err != nil {
					return err
				}
				v := report.NewReach(g, r)
				if f.json {
					return report.WriteJSON(cmd.OutOrStdout(), v)
				}
				return report.ReachText(cmd.OutOrStdout(), v, f.paths, !f.noColor && isTerminal(cmd.OutOrStdout()))
			})
		},
	}
	f.add(c)
	c.Flags().BoolVar(&f.paths, "paths", false, "print the whole path to each node, not only its last step")
	return withEnvFile(c)
}

func whoCmd() *cobra.Command {
	var f reachFlags
	c := &cobra.Command{
		Use:     "who-can-reach <node> [path or owner/repo...]",
		Aliases: []string{"who"},
		Short:   "Show whose compromise leads to a node",
		Long:    "Who-can-reach answers: which actions, packages, secrets and people lead to this node?\n\n" + nodeHelp,
		Example: "  blastmap who-can-reach NPM_TOKEN .\n  blastmap who-can-reach @acme/sdk --org acme",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return ask(cmd, args, f, func(ctx context.Context, src asker, node string) error {
				v, err := src.who(ctx, node, f.depth)
				if err != nil {
					return err
				}
				if f.json {
					return report.WriteJSON(cmd.OutOrStdout(), v)
				}
				return report.WhoText(cmd.OutOrStdout(), v, !f.noColor && isTerminal(cmd.OutOrStdout()))
			})
		},
	}
	f.add(c)
	return withEnvFile(c)
}

// asker answers path questions from memory or from the database.
type asker interface {
	reach(ctx context.Context, node string, depth int) (*graph.Graph, *graph.Result, error)
	who(ctx context.Context, node string, depth int) (report.Who, error)
}

func ask(cmd *cobra.Command, args []string, f reachFlags, do func(context.Context, asker, string) error) error {
	ctx := cmd.Context()
	if f.depth < 1 || f.depth > graph.MaxDepth {
		return fmt.Errorf("--depth must be between 1 and %d", graph.MaxDepth)
	}
	if f.org != "" {
		if len(args) > 1 {
			return errors.New("use either --org or targets, not both")
		}
		url, err := config.DatabaseURL()
		if err != nil {
			return err
		}
		st, err := store.Open(ctx, url.Reveal())
		if err != nil {
			return err
		}
		defer st.Close()
		org, err := st.OrgByLogin(ctx, f.org)
		if err != nil {
			return fmt.Errorf("organization %q was not synced", f.org)
		}
		v, err := st.System(ctx, org.ID)
		if err != nil {
			return err
		}
		g, err := st.Load(ctx, v)
		if err != nil {
			return err
		}
		n, err := findNode(g, args[0])
		if err != nil {
			return err
		}
		return do(ctx, database{st, v, n}, n.Key)
	}
	targets := args[1:]
	if len(targets) == 0 {
		targets = []string{"."}
	}
	l := &loader{stderr: cmd.ErrOrStderr(), follow: f.followActions}
	var inputs []analyze.Input
	for _, t := range targets {
		files, resolve, err := l.load(ctx, t)
		if err != nil {
			return fmt.Errorf("%s: %w", t, err)
		}
		inputs = append(inputs, analyze.Input{Repo: files.Repo, Commit: files.Commit, Files: files.Data, Actions: resolve})
	}
	engine, err := rules.New(nil)
	if err != nil {
		return err
	}
	rep, err := scan.Run(ctx, inputs, engine)
	if err != nil {
		return err
	}
	n, err := findNode(rep.Graph, args[0])
	if err != nil {
		return err
	}
	return do(ctx, memory{rep.Graph, n}, n.Key)
}

type memory struct {
	g *graph.Graph
	n *graph.Node
}

func (m memory) reach(ctx context.Context, node string, depth int) (*graph.Graph, *graph.Result, error) {
	r, err := m.g.Reach(ctx, node, graph.Limits{MaxDepth: depth})
	return m.g, r, err
}

func (m memory) who(ctx context.Context, node string, depth int) (report.Who, error) {
	dist, cut, err := m.g.WhoCanReach(ctx, node, graph.Limits{MaxDepth: depth})
	out := report.Who{Target: ref(m.n), By: []report.Reacher{}, Truncated: cut}
	for k, d := range dist {
		out.By = append(out.By, report.Reacher{NodeRef: ref(m.g.Node(k)), Distance: d})
	}
	sort.Slice(out.By, func(i, j int) bool {
		if a, b := out.By[i], out.By[j]; a.Distance != b.Distance {
			return a.Distance < b.Distance
		}
		return out.By[i].Key < out.By[j].Key
	})
	return out, err
}

type database struct {
	st *store.Store
	v  store.Viewer
	n  *graph.Node
}

func (d database) reach(ctx context.Context, node string, depth int) (*graph.Graph, *graph.Result, error) {
	r, err := d.st.Reach(ctx, d.v, node, depth)
	if err != nil {
		return nil, nil, err
	}
	return r.Graph, r.Result, nil
}

func (d database) who(ctx context.Context, node string, depth int) (report.Who, error) {
	r, err := d.st.WhoCanReach(ctx, d.v, node, depth)
	if err != nil {
		return report.Who{}, err
	}
	out := report.Who{Target: ref(d.n), By: []report.Reacher{}, Truncated: r.Truncated}
	for _, x := range r.By {
		out.By = append(out.By, report.Reacher{NodeRef: finding.NodeRef{Key: x.Key, Kind: x.Kind, Name: x.Name}, Distance: x.Distance})
	}
	return out, nil
}

func ref(n *graph.Node) finding.NodeRef {
	return finding.NodeRef{Key: n.Key, Kind: n.Kind, Name: n.Name}
}

// findNode accepts a key, a name, or a part of a name that fits only one node.
func findNode(g *graph.Graph, q string) (*graph.Node, error) {
	if n := g.Node(q); n != nil {
		return n, nil
	}
	var exact, part []*graph.Node
	for _, n := range g.Nodes() {
		switch {
		case strings.EqualFold(n.Name, q):
			exact = append(exact, n)
		case strings.Contains(strings.ToLower(n.Key), strings.ToLower(q)):
			part = append(part, n)
		}
	}
	list := exact
	if len(list) == 0 {
		list = part
	}
	switch len(list) {
	case 0:
		return nil, fmt.Errorf("no node matches %q; \"blastmap scan --format json --graph\" lists all of them", q)
	case 1:
		return list[0], nil
	}
	keys := []string{}
	for i, n := range list {
		if i == 10 {
			keys = append(keys, fmt.Sprintf("and %d more", len(list)-10))
			break
		}
		keys = append(keys, n.Key)
	}
	return nil, fmt.Errorf("%q matches %d nodes; use one of these keys: %s", q, len(list), strings.Join(keys, ", "))
}
