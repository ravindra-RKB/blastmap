package report

import (
	"encoding/json"
	"fmt"
	"io"

	"blastmap/internal/finding"
	"blastmap/internal/graph"
)

// Reached is one node that an attacker gets to.
type Reached struct {
	finding.NodeRef
	Level      graph.Level      `json:"level"`
	Distance   int              `json:"distance"`
	Confidence graph.Confidence `json:"confidence"`
	Path       []finding.Hop    `json:"path"`
}

// Reach is the answer to "what can X reach?".
type Reach struct {
	Start     finding.NodeRef `json:"start"`
	Reached   []Reached       `json:"reached"`
	Truncated string          `json:"truncated,omitempty"`
}

// NewReach converts a search result. Each node appears once, with the shortest
// path to it.
func NewReach(g *graph.Graph, r *graph.Result) Reach {
	n := g.Node(r.Start.Node)
	out := Reach{Start: finding.NodeRef{Key: n.Key, Kind: n.Kind, Name: n.Name}, Reached: []Reached{}, Truncated: r.Truncated}
	seen := map[string]bool{n.Key: true}
	for _, s := range r.States() {
		if seen[s.Node] {
			continue
		}
		seen[s.Node] = true
		n, p := g.Node(s.Node), r.PathTo(s)
		out.Reached = append(out.Reached, Reached{
			NodeRef: finding.NodeRef{Key: n.Key, Kind: n.Kind, Name: n.Name}, Level: s.Level, Distance: r.Reached[s],
			Confidence: p.Confidence(), Path: finding.Hops(g, p),
		})
	}
	return out
}

// Limit explains why an answer is not complete.
func Limit(truncated string) string {
	switch truncated {
	case "depth":
		return "the search stopped at its depth limit; use a larger depth to see more"
	case "size":
		return "the search stopped at its size limit; the answer is not complete"
	case "time":
		return "the search ran out of time; the answer is not complete"
	}
	return ""
}

// ReachText prints one line per node: how it is reached and the proof.
func ReachText(w io.Writer, r Reach, paths, color bool) error {
	p := &printer{w: w, color: color}
	p.style(bold, r.Start.Name)
	p.printf(" (%s) can reach %d %s\n", string(r.Start.Kind), len(r.Reached), plural(len(r.Reached), "node", "nodes"))
	for _, x := range r.Reached {
		p.printf("\n%2d  %s ", x.Distance, string(x.Kind))
		p.style(bold, x.Name)
		if x.Confidence == graph.Inferred {
			p.printf("  ")
			p.style(yellow, "inferred")
		}
		p.printf("\n")
		hops := x.Path
		if !paths && len(hops) > 0 {
			hops = hops[len(hops)-1:]
		}
		for _, h := range hops {
			p.printf("      %s %s", h.How, h.To.Name)
			if len(h.Evidence) > 0 {
				p.printf("  ")
				p.style(dim, place(h.Evidence[0], ""))
			}
			p.printf("\n")
			if h.Confidence == graph.Inferred {
				p.printf("        because %s\n", h.Reason)
			}
		}
	}
	if s := Limit(r.Truncated); s != "" {
		p.printf("\nNot complete: %s\n", s)
	}
	return p.err
}

// Reacher is a node whose compromise leads to the target.
type Reacher struct {
	finding.NodeRef
	Distance int `json:"distance"`
}

// Who is the answer to "who can reach Y?".
type Who struct {
	Target    finding.NodeRef `json:"target"`
	By        []Reacher       `json:"by"`
	Truncated string          `json:"truncated,omitempty"`
}

// WhoText prints the nodes grouped by kind.
func WhoText(w io.Writer, r Who, color bool) error {
	p := &printer{w: w, color: color}
	p.style(bold, r.Target.Name)
	p.printf(" (%s) can be reached from %d %s\n", string(r.Target.Kind), len(r.By), plural(len(r.By), "node", "nodes"))
	for _, k := range []graph.Kind{
		graph.External, graph.Action, graph.Package, graph.PackageVersion, graph.User, graph.Team, graph.Org, graph.Secret, graph.Repo,
		graph.Environment, graph.Workflow, graph.Job,
	} {
		first := true
		for _, x := range r.By {
			if x.Kind != k {
				continue
			}
			if first {
				p.printf("\n%s\n", string(k))
				first = false
			}
			p.printf("  %s  ", x.Name)
			p.style(dim, fmt.Sprintf("%d %s", x.Distance, plural(x.Distance, "step", "steps")))
			p.printf("\n")
		}
	}
	if s := Limit(r.Truncated); s != "" {
		p.printf("\nNot complete: %s\n", s)
	}
	return p.err
}

// WriteJSON writes any value as indented JSON.
func WriteJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
