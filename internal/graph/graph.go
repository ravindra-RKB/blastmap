// Package graph holds the security graph and the rules for how an attacker can
// move through it. It does no I/O. The PostgreSQL store runs the same
// transition table, see internal/store.
package graph

import (
	"fmt"
	"sort"
	"time"
)

// Kind is a node kind.
type Kind string

// Node kinds.
const (
	Org            Kind = "org"
	User           Kind = "user"
	Team           Kind = "team"
	Repo           Kind = "repo"
	Workflow       Kind = "workflow"
	Job            Kind = "job"
	Action         Kind = "action"
	Secret         Kind = "secret"
	Environment    Kind = "environment"
	Package        Kind = "package"
	PackageVersion Kind = "package_version"
	External       Kind = "external"
)

// EdgeKind is an edge kind.
type EdgeKind string

// Edge kinds.
const (
	MemberOf      EdgeKind = "member_of"
	CanWrite      EdgeKind = "can_write"
	CanAdmin      EdgeKind = "can_admin"
	UsesAction    EdgeKind = "uses_action"
	RunsJob       EdgeKind = "runs_job"
	ReadsSecret   EdgeKind = "reads_secret"
	HasPermission EdgeKind = "has_permission"
	DeploysTo     EdgeKind = "deploys_to"
	Publishes     EdgeKind = "publishes"
	DependsOn     EdgeKind = "depends_on"
	Contains      EdgeKind = "contains"
	InjectsInto   EdgeKind = "injects_into"
)

// Level is what an attacker has on a node.
type Level string

// Access levels.
const (
	Control  Level = "control"  // can act as it or change it at will
	Write    Level = "write"    // can change a repo's code, but not its workflows
	Read     Level = "read"     // knows a secret's value
	Poisoned Level = "poisoned" // a repo depends on an attacker's package
	Affected Level = "affected" // touched, but it leads nowhere further
	None     Level = "none"     // a fact, not an attack step
)

// Confidence says how sure an edge is.
type Confidence string

// Confidence values.
const (
	Confirmed Confidence = "confirmed"
	Inferred  Confidence = "inferred"
)

// Evidence is where a fact came from: a file position or an API call.
type Evidence struct {
	Repo   string `json:"repo,omitempty"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Commit string `json:"commit,omitempty"`
	API    string `json:"api,omitempty"`
}

func (e Evidence) String() string {
	if e.API != "" {
		return e.API
	}
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d", e.File, e.Line)
	}
	return e.File
}

// Props are free-form attributes. They must survive a JSON round trip.
type Props map[string]any

// Node is a graph node. Key is unique and stable across scans.
type Node struct {
	Key   string `json:"key"`
	Kind  Kind   `json:"kind"`
	Name  string `json:"name"`
	Repo  string `json:"repo,omitempty"` // owning repo as owner/name, if any
	Props Props  `json:"props,omitempty"`
}

// Edge is a directed relationship.
type Edge struct {
	// ID is set by AddEdge. Two facts of the same kind between the same nodes
	// stay apart when Props["discriminator"] differs, for example two scopes.
	ID         string     `json:"id"`
	Kind       EdgeKind   `json:"kind"`
	Src        string     `json:"src"`
	Dst        string     `json:"dst"`
	Grants     Level      `json:"grants"`
	Confidence Confidence `json:"confidence"`
	Reason     string     `json:"reason,omitempty"`
	Evidence   []Evidence `json:"evidence"`
	Props      Props      `json:"props,omitempty"`
	FirstSeen  *time.Time `json:"first_seen,omitempty"`
	LastSeen   *time.Time `json:"last_seen,omitempty"`
}

func edgeID(e *Edge) string {
	d, _ := e.Props["discriminator"].(string)
	return string(e.Kind) + "|" + e.Src + "|" + e.Dst + "|" + d
}

// Graph is a set of nodes and edges.
type Graph struct {
	nodes map[string]*Node
	edges map[string]*Edge
	order []string // edge ids in insertion order
	out   map[string][]*Edge
	in    map[string][]*Edge
}

// New returns an empty graph.
func New() *Graph {
	return &Graph{
		nodes: map[string]*Node{}, edges: map[string]*Edge{},
		out: map[string][]*Edge{}, in: map[string][]*Edge{},
	}
}

// AddNode inserts a node or merges props into an existing one.
func (g *Graph) AddNode(n Node) *Node {
	if have, ok := g.nodes[n.Key]; ok {
		if have.Repo == "" {
			have.Repo = n.Repo
		}
		for k, v := range n.Props {
			if have.Props == nil {
				have.Props = Props{}
			}
			have.Props[k] = v
		}
		return have
	}
	c := n
	g.nodes[n.Key] = &c
	return &c
}

// AddEdge inserts an edge. If it already exists, evidence is merged and the
// stronger claim wins.
func (g *Graph) AddEdge(e Edge) *Edge {
	if g.nodes[e.Src] == nil || g.nodes[e.Dst] == nil {
		panic(fmt.Sprintf("graph: edge %s has a missing node: %s -> %s", e.Kind, e.Src, e.Dst))
	}
	if e.Confidence == "" {
		e.Confidence = Confirmed
	}
	id := edgeID(&e)
	e.ID = id
	if have, ok := g.edges[id]; ok {
		for _, ev := range e.Evidence {
			if !hasEvidence(have.Evidence, ev) {
				have.Evidence = append(have.Evidence, ev)
			}
		}
		if stronger(&e, have) {
			have.Grants, have.Confidence, have.Reason, have.Props = e.Grants, e.Confidence, e.Reason, e.Props
		}
		return have
	}
	c := e
	g.edges[id] = &c
	g.order = append(g.order, id)
	g.out[e.Src] = append(g.out[e.Src], &c)
	g.in[e.Dst] = append(g.in[e.Dst], &c)
	return &c
}

func stronger(a, b *Edge) bool {
	if (a.Grants == None) != (b.Grants == None) {
		return b.Grants == None
	}
	return a.Confidence == Confirmed && b.Confidence == Inferred
}

func hasEvidence(list []Evidence, e Evidence) bool {
	for _, x := range list {
		if x == e {
			return true
		}
	}
	return false
}

// Node returns a node by key, or nil.
func (g *Graph) Node(key string) *Node { return g.nodes[key] }

// Nodes returns all nodes sorted by key.
func (g *Graph) Nodes() []*Node {
	out := make([]*Node, 0, len(g.nodes))
	for _, n := range g.nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// Edges returns all edges in insertion order.
func (g *Graph) Edges() []*Edge {
	out := make([]*Edge, 0, len(g.order))
	for _, id := range g.order {
		out = append(out, g.edges[id])
	}
	return out
}

// Edge returns an edge by id, or nil.
func (g *Graph) Edge(id string) *Edge { return g.edges[id] }

// Out returns edges that start at key.
func (g *Graph) Out(key string) []*Edge { return g.out[key] }

// In returns edges that end at key.
func (g *Graph) In(key string) []*Edge { return g.in[key] }

// Link connects actions and reusable workflows to the repositories that hold
// them, when both are in the graph. This is what makes cross-repository paths:
// whoever can move a tag in acme/actions controls every job that uses it.
func (g *Graph) Link() {
	for _, n := range g.Nodes() {
		if n.Kind != Action && n.Kind != Workflow {
			continue
		}
		slug, _ := n.Props["repo"].(string)
		repo := "repo:" + slug
		if slug == "" || g.nodes[repo] == nil {
			continue
		}
		var ev []Evidence
		for _, e := range g.in[n.Key] {
			if e.Kind == UsesAction && len(e.Evidence) > 0 {
				ev = append(ev, e.Evidence[0])
				break
			}
		}
		g.AddEdge(Edge{Kind: Contains, Src: repo, Dst: n.Key, Grants: Control, Evidence: ev,
			Reason: "the action's code lives in this repository"})
	}
}

// Merge adds everything from other.
func (g *Graph) Merge(other *Graph) {
	for _, n := range other.Nodes() {
		g.AddNode(*n)
	}
	for _, e := range other.Edges() {
		g.AddEdge(*e)
	}
}

// Snapshot is the JSON form given to rules.
type Snapshot struct {
	Schema int     `json:"schema"`
	Nodes  []*Node `json:"nodes"`
	Edges  []*Edge `json:"edges"`
}

// Snapshot returns the graph as plain data.
func (g *Graph) Snapshot() Snapshot {
	return Snapshot{Schema: 1, Nodes: g.Nodes(), Edges: g.Edges()}
}

// FromSnapshot rebuilds a graph.
func FromSnapshot(s Snapshot) (*Graph, error) {
	g := New()
	for _, n := range s.Nodes {
		g.AddNode(*n)
	}
	for _, e := range s.Edges {
		if g.nodes[e.Src] == nil || g.nodes[e.Dst] == nil {
			return nil, fmt.Errorf("edge %s -> %s points to a missing node", e.Src, e.Dst)
		}
		g.AddEdge(*e)
	}
	return g, nil
}
