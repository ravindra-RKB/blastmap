package graph

import (
	"context"
	"math/rand/v2"
	"reflect"
	"testing"
)

type spec struct {
	kind     EdgeKind
	src, dst string
	grants   Level
	conf     Confidence
}

// build makes a graph from "kind:name" keys.
func build(edges ...spec) *Graph {
	g := New()
	for _, e := range edges {
		for _, k := range []string{e.src, e.dst} {
			for i := range k {
				if k[i] == ':' {
					g.AddNode(Node{Key: k, Kind: Kind(k[:i]), Name: k[i+1:]})
					break
				}
			}
		}
		g.AddEdge(Edge{Kind: e.kind, Src: e.src, Dst: e.dst, Grants: e.grants, Confidence: e.conf})
	}
	return g
}

func reached(t *testing.T, g *Graph, start string) map[string]Level {
	t.Helper()
	r, err := g.Reach(context.Background(), start, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Level{}
	for _, s := range r.States() {
		out[s.Node] = s.Level
	}
	return out
}

// The chain from the project brief, plus the parts of the model that are easy
// to get wrong.
func TestAttackModel(t *testing.T) {
	g := build(
		spec{UsesAction, "job:release", "action:evil@v3", Control, Confirmed},
		spec{UsesAction, "job:release", "action:pinned@sha", None, Confirmed},
		spec{ReadsSecret, "job:release", "secret:NPM", Read, Confirmed},
		spec{Publishes, "secret:NPM", "package:sdk", Control, Inferred},
		spec{DependsOn, "repo:app", "package:sdk", Poisoned, Confirmed},
		spec{DependsOn, "job:apptest", "repo:app", Control, Confirmed},
		spec{ReadsSecret, "job:apptest", "secret:AWS", Read, Confirmed},
		spec{HasPermission, "job:release", "repo:sdk", Write, Confirmed},
		spec{Contains, "repo:sdk", "workflow:release", Control, Inferred},
		spec{Contains, "repo:sdk", "action:own@v1", Control, Confirmed},
		spec{UsesAction, "job:other", "action:own@v1", Control, Confirmed},
		spec{RunsJob, "workflow:release", "job:release", Control, Confirmed},
		spec{CanWrite, "user:amy", "repo:sdk", Control, Confirmed},
		spec{MemberOf, "user:bob", "team:core", Control, Confirmed},
		spec{CanWrite, "team:core", "repo:app", Control, Confirmed},
		spec{MemberOf, "user:bob", "org:acme", None, Confirmed},
	)
	tests := []struct {
		start string
		want  map[string]Level
	}{
		{"action:evil@v3", map[string]Level{
			"job:release": Control, "secret:NPM": Read, "package:sdk": Control, "repo:app": Poisoned,
			"job:apptest": Control, "secret:AWS": Read, "repo:sdk": Write,
			"action:own@v1": Control, "job:other": Control,
			// not workflow:release: a job token cannot change workflow files
		}},
		{"action:pinned@sha", map[string]Level{}},
		{"secret:NPM", map[string]Level{"package:sdk": Control, "repo:app": Poisoned, "job:apptest": Control, "secret:AWS": Read}},
		{"user:bob", map[string]Level{"team:core": Control, "repo:app": Control}},
	}
	for _, tt := range tests {
		if got := reached(t, g, tt.start); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s:\n got %v\nwant %v", tt.start, got, tt.want)
		}
	}
	// A person who can push does reach the workflow.
	if got := reached(t, g, "user:amy"); got["workflow:release"] != Control || got["secret:NPM"] != Read {
		t.Errorf("user:amy: %v", got)
	}
}

// IsStep must agree with the search: an edge that the search uses is a step.
func TestIsStep(t *testing.T) {
	for _, tr := range Transitions {
		g := New()
		g.AddNode(Node{Key: "at", Kind: tr.At})
		g.AddNode(Node{Key: "to", Kind: tr.To})
		src, dst := "at", "to"
		if tr.Dir == Backward {
			src, dst = dst, src
		}
		g.AddEdge(Edge{Kind: tr.Edge, Src: src, Dst: dst, Grants: Control})
		g.AddEdge(Edge{Kind: tr.Edge, Src: src, Dst: dst, Grants: None, Props: Props{"discriminator": "x"}})
		steps := 0
		for _, e := range g.Edges() {
			if g.IsStep(e) {
				steps++
			}
		}
		if len(g.Edges()) != 2 || steps != 1 {
			t.Errorf("%+v: %d of %d edges are steps", tr, steps, len(g.Edges()))
		}
	}
	g := New()
	g.AddNode(Node{Key: "u", Kind: User})
	g.AddNode(Node{Key: "o", Kind: Org})
	g.AddEdge(Edge{Kind: MemberOf, Src: "u", Dst: "o", Grants: Control})
	if g.IsStep(g.Edges()[0]) {
		t.Error("the attack table has no step from a member to the organization")
	}
}

func TestPathAndConfidence(t *testing.T) {
	g := build(
		spec{UsesAction, "job:a", "action:x@v1", Control, Confirmed},
		spec{ReadsSecret, "job:a", "secret:S", Read, Confirmed},
		spec{Publishes, "secret:S", "package:p", Control, Inferred},
	)
	r, err := g.Reach(context.Background(), "action:x@v1", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	p := r.PathTo(State{"package:p", Control})
	if len(p) != 3 || p[0].Dir != Backward || p[2].Dir != Forward || p.End().Node != "package:p" {
		t.Fatalf("path: %+v", p)
	}
	if p.Confidence() != Inferred || p[:2].Confidence() != Confirmed {
		t.Error("a path is confirmed only when every hop is")
	}
	if r.PathTo(State{"package:p", Read}) != nil {
		t.Error("PathTo must return nil for a state that was not reached")
	}
}

func TestCyclesAndLimits(t *testing.T) {
	g := build(
		// A repository that publishes an action, whose release job uses that action.
		spec{UsesAction, "job:j", "action:a@1", Control, Confirmed},
		spec{HasPermission, "job:j", "repo:r", Write, Confirmed},
		spec{Contains, "repo:r", "action:a@1", Control, Confirmed},
	)
	if got := reached(t, g, "action:a@1"); len(got) != 2 {
		t.Errorf("cycle: %v", got)
	}
	r, _ := g.Reach(context.Background(), "action:a@1", Limits{MaxDepth: 1})
	if len(r.States()) != 1 || r.Truncated != "depth" {
		t.Errorf("depth limit: %v %q", r.States(), r.Truncated)
	}
	r, _ = g.Reach(context.Background(), "action:a@1", Limits{MaxStates: 2})
	if r.Truncated != "size" {
		t.Errorf("size limit: %q", r.Truncated)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r, _ = g.Reach(ctx, "action:a@1", Limits{})
	if r.Truncated != "time" {
		t.Errorf("time limit: %q", r.Truncated)
	}
	if _, err := g.Reach(context.Background(), "action:none", Limits{}); err == nil {
		t.Error("unknown start must fail")
	}
}

// Random returns a random graph in which every edge matches a transition or is
// a harmless fact. The store tests use the same idea against PostgreSQL.
func random(r *rand.Rand, nodes, edges int) *Graph {
	g := New()
	kinds := []Kind{Org, User, Team, Repo, Workflow, Job, Action, Secret, Environment, Package, PackageVersion, External}
	byKind := map[Kind][]string{}
	for i := range nodes {
		k := kinds[r.IntN(len(kinds))]
		key := string(k) + ":" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		g.AddNode(Node{Key: key, Kind: k, Name: key})
		byKind[k] = append(byKind[k], key)
	}
	levels := []Level{Control, Write, Read, Poisoned, Affected, None}
	for range edges {
		t := Transitions[r.IntN(len(Transitions))]
		a, b := byKind[t.At], byKind[t.To]
		if len(a) == 0 || len(b) == 0 {
			continue
		}
		src, dst := a[r.IntN(len(a))], b[r.IntN(len(b))]
		if t.Dir == Backward {
			src, dst = dst, src
		}
		g.AddEdge(Edge{Kind: t.Edge, Src: src, Dst: dst, Grants: levels[r.IntN(len(levels))], Confidence: Confirmed})
	}
	return g
}

// X is in WhoCanReach(Y) exactly when Y is in Reach(X).
func TestForwardAndBackwardAgree(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	ctx := context.Background()
	for i := range 60 {
		g := random(r, 30, 80)
		lim := Limits{MaxDepth: 1 + r.IntN(8)}
		forward := map[string]map[string]int{} // target -> start -> distance
		for _, n := range g.Nodes() {
			res, err := g.Reach(ctx, n.Key, lim)
			if err != nil {
				t.Fatal(err)
			}
			for s, d := range res.Reached {
				if s.Node == n.Key {
					continue
				}
				if forward[s.Node] == nil {
					forward[s.Node] = map[string]int{}
				}
				if have, ok := forward[s.Node][n.Key]; !ok || d < have {
					forward[s.Node][n.Key] = d
				}
			}
		}
		for _, n := range g.Nodes() {
			got, _, err := g.WhoCanReach(ctx, n.Key, lim)
			if err != nil {
				t.Fatal(err)
			}
			want := forward[n.Key]
			if len(got) == 0 && len(want) == 0 {
				continue
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("graph %d, target %s:\nbackward %v\nforward  %v", i, n.Key, got, want)
			}
		}
	}
}

func TestSnapshotRoundTrip(t *testing.T) {
	g := random(rand.New(rand.NewPCG(3, 4)), 20, 40)
	h, err := FromSnapshot(g.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(g.Snapshot(), h.Snapshot()) {
		t.Error("a snapshot does not survive a round trip")
	}
	if _, err := FromSnapshot(Snapshot{Edges: []*Edge{{Src: "a", Dst: "b"}}}); err == nil {
		t.Error("dangling edges must be rejected")
	}
}

func TestAddEdgeKeepsStrongerClaim(t *testing.T) {
	g := New()
	g.AddNode(Node{Key: "job:a", Kind: Job})
	g.AddNode(Node{Key: "secret:s", Kind: Secret})
	e1 := Evidence{File: "a.yml", Line: 1}
	e2 := Evidence{File: "a.yml", Line: 2}
	g.AddEdge(Edge{Kind: ReadsSecret, Src: "job:a", Dst: "secret:s", Grants: Read, Confidence: Inferred, Reason: "r", Evidence: []Evidence{e1}})
	e := g.AddEdge(Edge{Kind: ReadsSecret, Src: "job:a", Dst: "secret:s", Grants: Read, Confidence: Confirmed, Evidence: []Evidence{e2, e1}})
	if e.Confidence != Confirmed || e.Reason != "" || len(e.Evidence) != 2 || len(g.Edges()) != 1 {
		t.Errorf("got %+v", e)
	}
}
