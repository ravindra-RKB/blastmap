package graph

import (
	"maps"
	"reflect"
	"slices"
	"strings"
)

// Patch is the difference between two graphs, for example before and after a
// pull request.
type Patch struct {
	Nodes     []Node   `json:"nodes"` // new and changed nodes, and both ends of every edge below
	Edges     []Edge   `json:"edges"` // new and changed edges
	GoneNodes []string `json:"gone_nodes"`
	GoneEdges []string `json:"gone_edges"`
}

// Empty reports whether the patch changes nothing.
func (p *Patch) Empty() bool {
	return len(p.Nodes)+len(p.Edges)+len(p.GoneNodes)+len(p.GoneEdges) == 0
}

// Diff returns what turns before into after. Only nodes of the given repo can
// change or disappear, because other repos may share the rest. A fact that only
// moved to another line is not a change.
func Diff(before, after *Graph, repo string) Patch {
	var p Patch
	add := map[string]bool{}
	ours := func(n *Node) bool { return strings.EqualFold(n.Repo, repo) }
	for _, e := range after.Edges() {
		if old := before.Edge(e.ID); old == nil || !sameFact(old, e) {
			p.Edges = append(p.Edges, *e)
			add[e.Src], add[e.Dst] = true, true
		}
	}
	for _, e := range before.Edges() {
		if after.Edge(e.ID) == nil {
			p.GoneEdges = append(p.GoneEdges, e.ID)
		}
	}
	for _, n := range after.Nodes() {
		old := before.Node(n.Key)
		if add[n.Key] || ours(n) && (old == nil || old.Name != n.Name || !sameProps(old.Props, n.Props)) {
			p.Nodes = append(p.Nodes, *n)
		}
	}
	for _, n := range before.Nodes() {
		if ours(n) && after.Node(n.Key) == nil {
			p.GoneNodes = append(p.GoneNodes, n.Key)
		}
	}
	return p
}

func sameFact(a, b *Edge) bool {
	return a.Grants == b.Grants && a.Confidence == b.Confidence && a.Reason == b.Reason && sameProps(a.Props, b.Props)
}

func sameProps(a, b Props) bool { return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b) }

// Apply returns a new graph with the patch. The receiver does not change, so
// one graph can serve many patches at the same time.
func (g *Graph) Apply(p Patch) *Graph {
	out := New()
	fresh, gone, goneEdge := map[string]Node{}, map[string]bool{}, map[string]bool{}
	for _, n := range p.Nodes {
		fresh[n.Key] = n
	}
	for _, k := range p.GoneNodes {
		gone[k] = true
	}
	for _, e := range p.GoneEdges {
		goneEdge[e] = true
	}
	for _, e := range p.Edges {
		goneEdge[edgeID(&e)] = true // the new version replaces it
	}
	kept := []*Edge{}
	for _, e := range g.Edges() {
		if !goneEdge[e.ID] {
			kept = append(kept, e)
			// Something that others still use stays, for example a workflow
			// that another repo calls.
			delete(gone, e.Src)
			delete(gone, e.Dst)
		}
	}
	add := func(n Node) {
		n.Props = maps.Clone(n.Props) // AddNode may write to it later
		out.AddNode(n)
	}
	for _, n := range g.Nodes() {
		if f, ok := fresh[n.Key]; ok {
			add(f)
		} else if !gone[n.Key] {
			add(*n)
		}
	}
	for _, n := range p.Nodes {
		if out.Node(n.Key) == nil {
			add(n)
		}
	}
	for _, e := range kept {
		c := *e
		c.Evidence = slices.Clip(c.Evidence)
		out.AddEdge(c)
	}
	for _, e := range p.Edges {
		if out.Node(e.Src) != nil && out.Node(e.Dst) != nil {
			e.Evidence = slices.Clip(e.Evidence)
			out.AddEdge(e)
		}
	}
	out.Link()
	return out
}
