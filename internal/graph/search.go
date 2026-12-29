package graph

import (
	"context"
	"errors"
	"sort"
)

// Direction is how an attack crosses an edge.
type Direction int

// Directions.
const (
	Forward  Direction = 1  // from Src to Dst
	Backward Direction = -1 // from Dst to Src
)

// Transition is one row of the attack table: an attacker with From on a node of
// kind At can cross an edge of this kind to a node of kind To, and gets the
// level stored in the edge's Grants field.
type Transition struct {
	At   Kind
	From Level
	Edge EdgeKind
	Dir  Direction
	To   Kind
}

// Transitions is the whole attack model. DESIGN.md section 4 explains each row.
// The SQL search receives this same table as parameters.
var Transitions = []Transition{
	// Accounts.
	{User, Control, MemberOf, Forward, Team},
	{Team, Control, MemberOf, Forward, Team}, // child teams inherit from the parent
	{User, Control, CanWrite, Forward, Repo},
	{Team, Control, CanWrite, Forward, Repo},
	{User, Control, CanAdmin, Forward, Repo},
	{Team, Control, CanAdmin, Forward, Repo},
	{User, Control, CanAdmin, Forward, Org},
	{Org, Control, Contains, Forward, Repo},
	{Org, Control, Contains, Forward, Secret},
	// A person who can push can change workflows, and so reach repo secrets.
	{Repo, Control, Contains, Forward, Workflow},
	{Repo, Control, Contains, Forward, Secret},
	{Repo, Control, Contains, Forward, Environment},
	{Repo, Control, Contains, Forward, Action},
	{Environment, Control, Contains, Forward, Secret},
	// A job token can change code and tags, but never workflow files.
	{Repo, Write, Contains, Forward, Action},
	// Execution.
	{Workflow, Control, RunsJob, Forward, Job},
	{Workflow, Control, UsesAction, Backward, Job},
	{Action, Control, UsesAction, Backward, Job},
	{External, Control, InjectsInto, Forward, Job},
	{Job, Control, ReadsSecret, Forward, Secret},
	{Job, Control, HasPermission, Forward, Repo},
	{Job, Control, DeploysTo, Forward, Environment},
	{Job, Control, Publishes, Forward, Package},
	{Secret, Read, Publishes, Forward, Package},
	// Dependencies.
	{Package, Control, DependsOn, Backward, Repo},
	{PackageVersion, Control, DependsOn, Backward, Repo},
	{Repo, Poisoned, DependsOn, Backward, Job},
}

// IsStep reports whether an attack can cross an edge at all. Being a member of
// an organization, for example, is a fact but not a step.
func (g *Graph) IsStep(e *Edge) bool {
	src, dst := g.Node(e.Src), g.Node(e.Dst)
	if src == nil || dst == nil || e.Grants == None {
		return false
	}
	for _, t := range Transitions {
		if t.Edge == e.Kind && (t.Dir == Forward && t.At == src.Kind && t.To == dst.Kind || t.Dir == Backward && t.At == dst.Kind && t.To == src.Kind) {
			return true
		}
	}
	return false
}

// StartKinds are the kinds that make sense as a starting point.
var StartKinds = []Kind{External, Action, Package, PackageVersion, User, Team, Org, Repo, Workflow, Job, Secret}

// StartLevel is what an attacker has after compromising a node directly.
func StartLevel(k Kind) Level {
	if k == Secret {
		return Read
	}
	return Control
}

var transIndex = func() map[Transition]bool {
	m := make(map[Transition]bool, len(Transitions))
	for _, t := range Transitions {
		m[t] = true
	}
	return m
}()

// State is a node together with an access level.
type State struct {
	Node  string `json:"node"`
	Level Level  `json:"level"`
}

// Hop is one step of a path.
type Hop struct {
	Edge *Edge     `json:"edge"`
	Dir  Direction `json:"dir"`
	From State     `json:"from"`
	To   State     `json:"to"`
}

// Path is a chain of hops. A path with no hops is just the start.
type Path []Hop

// Confidence is confirmed only when every hop is.
func (p Path) Confidence() Confidence {
	for _, h := range p {
		if h.Edge.Confidence != Confirmed {
			return Inferred
		}
	}
	return Confirmed
}

// End returns the last state.
func (p Path) End() State {
	if len(p) == 0 {
		return State{}
	}
	return p[len(p)-1].To
}

// Limits bound a search.
type Limits struct {
	MaxDepth  int
	MaxStates int
}

// Search limits.
const (
	DefaultDepth = 12
	MaxDepth     = 20
	defaultMax   = 200_000
)

func (l Limits) norm() Limits {
	if l.MaxDepth <= 0 {
		l.MaxDepth = DefaultDepth
	}
	if l.MaxDepth > MaxDepth {
		l.MaxDepth = MaxDepth
	}
	if l.MaxStates <= 0 {
		l.MaxStates = defaultMax
	}
	return l
}

// Result is the outcome of a search.
type Result struct {
	Start State
	// Reached maps each reachable state to its distance. The start is included.
	Reached map[State]int
	// Truncated says which limit stopped the search, or is empty.
	Truncated string
	parent    map[State]Hop
}

// PathTo returns the shortest path to s, or nil.
func (r *Result) PathTo(s State) Path {
	if _, ok := r.Reached[s]; !ok {
		return nil
	}
	var p Path
	for s != r.Start {
		h, ok := r.parent[s]
		if !ok {
			return nil
		}
		p = append(p, h)
		s = h.From
	}
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return p
}

// States returns reached states without the start, nearest first.
func (r *Result) States() []State {
	out := make([]State, 0, len(r.Reached))
	for s := range r.Reached {
		if s != r.Start {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if a, b := r.Reached[out[i]], r.Reached[out[j]]; a != b {
			return a < b
		}
		if out[i].Node != out[j].Node {
			return out[i].Node < out[j].Node
		}
		return out[i].Level < out[j].Level
	})
	return out
}

// ErrNoNode is returned when the start does not exist.
var ErrNoNode = errors.New("node not found")

// Reach answers "what can start reach?" with a breadth-first search.
// Each state is visited once, so cycles cannot loop.
func (g *Graph) Reach(ctx context.Context, start string, lim Limits) (*Result, error) {
	n := g.nodes[start]
	if n == nil {
		return nil, ErrNoNode
	}
	return g.ReachFrom(ctx, State{start, StartLevel(n.Kind)}, lim)
}

// ReachFrom is Reach from an explicit state.
func (g *Graph) ReachFrom(ctx context.Context, start State, lim Limits) (*Result, error) {
	return g.search(ctx, start, lim, g.next)
}

// next lists the hops available from a state.
func (g *Graph) next(s State) []Hop {
	at := g.nodes[s.Node].Kind
	var out []Hop
	for _, e := range g.out[s.Node] {
		if e.Grants != None && transIndex[Transition{at, s.Level, e.Kind, Forward, g.nodes[e.Dst].Kind}] {
			out = append(out, Hop{e, Forward, s, State{e.Dst, e.Grants}})
		}
	}
	for _, e := range g.in[s.Node] {
		if e.Grants != None && transIndex[Transition{at, s.Level, e.Kind, Backward, g.nodes[e.Src].Kind}] {
			out = append(out, Hop{e, Backward, s, State{e.Src, e.Grants}})
		}
	}
	return out
}

func (g *Graph) search(ctx context.Context, start State, lim Limits, next func(State) []Hop) (*Result, error) {
	if g.nodes[start.Node] == nil {
		return nil, ErrNoNode
	}
	lim = lim.norm()
	r := &Result{Start: start, Reached: map[State]int{start: 0}, parent: map[State]Hop{}}
	frontier := []State{start}
	for depth := 1; len(frontier) > 0; depth++ {
		if depth > lim.MaxDepth {
			for _, s := range frontier {
				for _, h := range next(s) {
					if _, seen := r.Reached[h.To]; !seen {
						r.Truncated = "depth"
						return r, nil
					}
				}
			}
			return r, nil
		}
		var following []State
		for i, s := range frontier {
			if i%256 == 0 {
				if expired(ctx) { // a partial answer is still an answer, and it is labelled
					r.Truncated = "time"
					return r, nil
				}
			}
			for _, h := range next(s) {
				if have, seen := r.Reached[h.To]; seen {
					// Prefer a confirmed hop among equally short ones.
					if have == depth && h.Edge.Confidence == Confirmed && r.parent[h.To].Edge.Confidence == Inferred {
						r.parent[h.To] = h
					}
					continue
				}
				if len(r.Reached) >= lim.MaxStates {
					r.Truncated = "size"
					return r, nil
				}
				r.Reached[h.To] = depth
				r.parent[h.To] = h
				following = append(following, h.To)
			}
		}
		frontier = following
	}
	return r, nil
}

// WhoCanReach answers "whose compromise leads to target?". It returns every
// node that reaches target when compromised directly, with its distance.
func (g *Graph) WhoCanReach(ctx context.Context, target string, lim Limits) (map[string]int, string, error) {
	n := g.nodes[target]
	if n == nil {
		return nil, "", ErrNoNode
	}
	lim = lim.norm()
	dist := map[State]int{}
	var frontier []State
	for _, l := range []Level{Control, Write, Read, Poisoned, Affected} {
		s := State{target, l}
		dist[s] = 0
		frontier = append(frontier, s)
	}
	truncated := ""
	for depth := 1; len(frontier) > 0 && depth <= lim.MaxDepth; depth++ {
		var following []State
		for i, s := range frontier {
			if i%256 == 0 && expired(ctx) {
				return starts(g, dist, target), "time", nil
			}
			for _, p := range g.prev(s) {
				if _, seen := dist[p]; seen {
					continue
				}
				if len(dist) >= lim.MaxStates {
					return starts(g, dist, target), "size", nil
				}
				dist[p] = depth
				following = append(following, p)
			}
		}
		frontier = following
	}
	if len(frontier) > 0 {
		truncated = "depth"
	}
	return starts(g, dist, target), truncated, nil
}

func expired(ctx context.Context) bool { return ctx.Err() != nil }

func starts(g *Graph, dist map[State]int, target string) map[string]int {
	out := map[string]int{}
	for s, d := range dist {
		if s.Node != target && s.Level == StartLevel(g.nodes[s.Node].Kind) {
			out[s.Node] = d
		}
	}
	return out
}

// prev lists the states from which one hop leads to s.
func (g *Graph) prev(s State) []State {
	to := g.nodes[s.Node].Kind
	var out []State
	for _, e := range g.in[s.Node] {
		if e.Grants != s.Level {
			continue
		}
		at := g.nodes[e.Src].Kind
		for _, l := range fromLevels {
			if transIndex[Transition{at, l, e.Kind, Forward, to}] {
				out = append(out, State{e.Src, l})
			}
		}
	}
	for _, e := range g.out[s.Node] {
		if e.Grants != s.Level {
			continue
		}
		at := g.nodes[e.Dst].Kind
		for _, l := range fromLevels {
			if transIndex[Transition{at, l, e.Kind, Backward, to}] {
				out = append(out, State{e.Dst, l})
			}
		}
	}
	return out
}

var fromLevels = []Level{Control, Write, Read, Poisoned}
