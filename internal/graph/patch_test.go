package graph

import (
	"encoding/json"
	"testing"
)

func small(edges ...Edge) *Graph {
	g := New()
	for _, n := range []Node{
		{Key: "repo:o/a", Kind: Repo, Name: "o/a", Repo: "o/a"}, {Key: "job:a", Kind: Job, Name: "a", Repo: "o/a", Props: Props{"x": 1}},
		{Key: "job:b", Kind: Job, Name: "b", Repo: "o/b"}, {Key: "action:z", Kind: Action, Name: "z", Props: Props{"p": "q"}},
	} {
		g.AddNode(n)
	}
	for _, e := range edges {
		g.AddEdge(e)
	}
	return g
}

func ids(g *Graph) string {
	b, _ := json.Marshal(g.Snapshot())
	return string(b)
}

func TestDiffAndApply(t *testing.T) {
	uses := Edge{Kind: UsesAction, Src: "job:a", Dst: "action:z", Grants: Control, Evidence: []Evidence{{File: "w.yml", Line: 3}}}
	other := Edge{Kind: UsesAction, Src: "job:b", Dst: "action:z", Grants: Control}
	before := small(uses, other)

	moved := uses
	moved.Evidence = []Evidence{{File: "w.yml", Line: 9}}
	if p := Diff(before, small(moved, other), "o/a"); !p.Empty() {
		t.Errorf("a moved line is a change: %+v", p)
	}

	weaker := uses
	weaker.Confidence, weaker.Reason = Inferred, "maybe"
	secret := Edge{Kind: ReadsSecret, Src: "job:a", Dst: "secret:s", Grants: Read}
	after := small()
	after.AddNode(Node{Key: "secret:s", Kind: Secret, Name: "S", Repo: "o/a"})
	after.AddNode(Node{Key: "job:a", Props: Props{"x": 2}})
	for _, e := range []Edge{weaker, secret, other} {
		after.AddEdge(e)
	}
	p := Diff(before, after, "O/A")
	if len(p.Edges) != 2 || len(p.Nodes) != 3 || len(p.GoneEdges) != 0 {
		t.Fatalf("%+v", p)
	}
	was := ids(before)
	got := before.Apply(p)
	if ids(before) != was {
		t.Error("Apply changed its input")
	}
	if got.Edge(edgeID(&uses)).Confidence != Inferred || got.Node("job:a").Props["x"] != 2 || got.Node("secret:s") == nil || len(got.Edges()) != 3 {
		t.Error(ids(got))
	}
	// The way back removes what was added.
	back := got.Apply(Diff(after, before, "o/a"))
	if back.Node("secret:s") != nil || len(back.Edges()) != 2 || back.Edge(edgeID(&uses)).Confidence != Confirmed {
		t.Error(ids(back))
	}
}

func TestApplyKeepsWhatOthersUse(t *testing.T) {
	call := Edge{Kind: UsesAction, Src: "job:b", Dst: "job:a", Grants: Control}
	got := small(call).Apply(Patch{GoneNodes: []string{"job:a", "job:missing"}, Edges: []Edge{{Kind: UsesAction, Src: "job:b", Dst: "hidden"}}})
	if got.Node("job:a") == nil || len(got.Edges()) != 1 {
		t.Error(ids(got))
	}
	if small().Apply(Patch{GoneNodes: []string{"job:a"}}).Node("job:a") != nil {
		t.Error("an unused node stays")
	}
}
