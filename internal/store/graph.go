package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"blastmap/internal/graph"
	"blastmap/internal/store/db"
)

// Audience is the edge property that limits who may see an edge. Without it,
// everyone who can read the repo sees the edge.
const Audience = "audience_role"

// Audiences.
const (
	AudienceRead   = "read"   // people who can read the repo
	AudienceWrite  = "write"  // people who can write the repo
	AudienceMember = "member" // members of the org
	AudienceOwner  = "owner"  // owners of the org
)

// Viewer is what GitHub says a person may see in one org.
type Viewer struct {
	OrgID  int64
	Read   []int64 // repo row ids
	Write  []int64
	Member bool
	Owner  bool
}

// CanRead reports whether the viewer can read a repo.
func (v Viewer) CanRead(repoID int64) bool { return contains(v.Read, repoID) }

// CanWrite reports whether the viewer can write a repo.
func (v Viewer) CanWrite(repoID int64) bool { return contains(v.Write, repoID) }

func contains(list []int64, x int64) bool {
	for _, v := range list {
		if v == x {
			return true
		}
	}
	return false
}

// System returns a viewer that sees everything in an org. Only the worker uses
// it, never a request handler.
func (s *Store) System(ctx context.Context, orgID int64) (Viewer, error) {
	repos, err := s.LiveRepos(ctx, orgID)
	if err != nil {
		return Viewer{}, err
	}
	v := Viewer{OrgID: orgID, Read: []int64{}, Member: true, Owner: true}
	for _, r := range repos {
		v.Read = append(v.Read, r.ID)
	}
	v.Write = v.Read
	return v, nil
}

// Scope says which sync owns a set of edges.
type Scope struct {
	OrgID int64
	Repo  *db.Repo // nil for org-wide facts
}

func (sc Scope) name() string {
	if sc.Repo == nil {
		return "org"
	}
	return fmt.Sprintf("repo:%d", sc.Repo.ID)
}

type nodeRow struct {
	Key    string      `json:"key"`
	Kind   graph.Kind  `json:"kind"`
	Name   string      `json:"name"`
	RepoID *int64      `json:"repo_id"`
	Repo   string      `json:"repo"`
	Props  graph.Props `json:"props,omitempty"`
}

type edgeRow struct {
	Audience   string           `json:"audience"`
	Key        string           `json:"key"`
	Kind       graph.EdgeKind   `json:"kind"`
	Src        int64            `json:"src_id"`
	Dst        int64            `json:"dst_id"`
	Grants     graph.Level      `json:"grants"`
	Confidence graph.Confidence `json:"confidence"`
	Reason     string           `json:"reason"`
	Evidence   []graph.Evidence `json:"evidence"`
	Props      graph.Props      `json:"props,omitempty"`
}

// WriteGraph replaces everything a scope knew with a new graph, in one
// transaction. Facts that disappeared are marked as deleted, not removed.
// after runs in the same transaction and may be nil.
func (s *Store) WriteGraph(ctx context.Context, sc Scope, g *graph.Graph, after func(q *db.Queries) error) error {
	repoIDs := map[string]int64{}
	repos, err := s.LiveRepos(ctx, sc.OrgID)
	if err != nil {
		return err
	}
	for _, r := range repos {
		repoIDs[strings.ToLower(r.Name)] = r.ID
	}
	var nodes []nodeRow
	for _, n := range g.Nodes() {
		row := nodeRow{Key: n.Key, Kind: n.Kind, Name: n.Name, Repo: n.Repo, Props: n.Props}
		if id, ok := repoIDs[strings.ToLower(n.Repo)]; ok && n.Repo != "" {
			row.RepoID = &id
		}
		nodes = append(nodes, row)
	}
	nodesJSON, err := JSON(nodes)
	if err != nil {
		return err
	}
	err = s.Tx(ctx, func(q *db.Queries) error {
		if _, err := q.LockOrg(ctx, sc.OrgID); err != nil {
			return err
		}
		seen := time.Now().UTC().Truncate(time.Microsecond)
		ids := map[string]int64{}
		if len(nodes) > 0 {
			rows, err := q.UpsertNodes(ctx, db.UpsertNodesParams{OrgID: sc.OrgID, Seen: seen, Nodes: nodesJSON})
			if err != nil {
				return fmt.Errorf("write nodes: %w", err)
			}
			for _, r := range rows {
				ids[r.Key] = r.ID
			}
		}
		edges, err := edgeRows(g, ids)
		if err != nil {
			return err
		}
		var repoID *int64
		if sc.Repo != nil {
			repoID = &sc.Repo.ID
			if err := q.RetireRepoNode(ctx, db.RetireRepoNodeParams{Seen: &seen, OrgID: sc.OrgID, RepoID: repoID, KeepKey: "repo:" + strings.ToLower(sc.Repo.Name)}); err != nil {
				return err
			}
		}
		if err := q.UpsertEdges(ctx, db.UpsertEdgesParams{OrgID: sc.OrgID, Scope: sc.name(), RepoID: repoID, Seen: seen, Edges: edges}); err != nil {
			return fmt.Errorf("write edges: %w", err)
		}
		if err := s.settle(ctx, q, sc, seen); err != nil {
			return err
		}
		if after != nil {
			return after(q)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return s.firstStatistics(ctx)
}

// firstStatistics makes searches fast right after the first sync. Without any
// statistics PostgreSQL expects tiny tables and reads all nodes once per edge.
// Later the autovacuum of PostgreSQL keeps the statistics up to date.
func (s *Store) firstStatistics(ctx context.Context) error {
	var never bool
	err := s.Pool.QueryRow(ctx, "SELECT bool_or(reltuples < 0) FROM pg_class WHERE oid IN ('nodes'::regclass, 'edges'::regclass)").Scan(&never)
	if err != nil || !never {
		return err
	}
	_, err = s.Pool.Exec(ctx, "ANALYZE nodes, edges")
	return err
}

// settle retires old facts, refreshes links between repos and marks the graph
// as changed.
func (s *Store) settle(ctx context.Context, q *db.Queries, sc Scope, seen time.Time) error {
	if _, err := q.RetireEdges(ctx, db.RetireEdgesParams{Seen: &seen, OrgID: sc.OrgID, Scope: sc.name()}); err != nil {
		return err
	}
	if err := q.LinkActions(ctx, db.LinkActionsParams{OrgID: sc.OrgID, Seen: seen}); err != nil {
		return fmt.Errorf("link actions: %w", err)
	}
	if _, err := q.RetireEdges(ctx, db.RetireEdgesParams{Seen: &seen, OrgID: sc.OrgID, Scope: "link"}); err != nil {
		return err
	}
	if _, err := q.RetireNodes(ctx, db.RetireNodesParams{Seen: &seen, OrgID: sc.OrgID}); err != nil {
		return err
	}
	_, err := q.BumpVersion(ctx, sc.OrgID)
	return err
}

func edgeRows(g *graph.Graph, ids map[string]int64) (json.RawMessage, error) {
	rows := []edgeRow{}
	for _, e := range g.Edges() {
		r := edgeRow{
			Audience: AudienceRead, Key: e.ID, Kind: e.Kind, Src: ids[e.Src], Dst: ids[e.Dst], Grants: e.Grants,
			Confidence: e.Confidence, Reason: e.Reason, Evidence: e.Evidence, Props: graph.Props{},
		}
		if r.Evidence == nil {
			r.Evidence = []graph.Evidence{}
		}
		for k, v := range e.Props {
			if k == Audience {
				r.Audience, _ = v.(string)
				continue
			}
			r.Props[k] = v
		}
		rows = append(rows, r)
	}
	return JSON(rows)
}

// DropRepo retires a repo that was deleted, or that the app lost access to.
func (s *Store) DropRepo(ctx context.Context, repo db.Repo) error {
	return s.Tx(ctx, func(q *db.Queries) error {
		if _, err := q.LockOrg(ctx, repo.OrgID); err != nil {
			return err
		}
		seen := time.Now().UTC().Truncate(time.Microsecond)
		if err := q.RetireRepo(ctx, db.RetireRepoParams{Seen: &seen, OrgID: repo.OrgID, ID: repo.ID}); err != nil {
			return err
		}
		if err := q.RetireRepoNode(ctx, db.RetireRepoNodeParams{Seen: &seen, OrgID: repo.OrgID, RepoID: &repo.ID}); err != nil {
			return err
		}
		return s.settle(ctx, q, Scope{OrgID: repo.OrgID, Repo: &repo}, seen)
	})
}

// Search limits.
const (
	QueryTimeout = 3 * time.Second
	maxRows      = 200_000 // (node, level) states
	maxEdges     = 100_000
)

// ErrTimeout means that a graph query ran out of time.
var ErrTimeout = errors.New("the search took longer than " + QueryTimeout.String() + "; try a smaller depth")

// limited runs f in a read-only transaction with a statement timeout.
func (s *Store) limited(ctx context.Context, f func(q *db.Queries) error) error {
	err := pgx.BeginTxFunc(ctx, s.Pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL statement_timeout = %d", QueryTimeout.Milliseconds())); err != nil {
			return err
		}
		return f(s.WithTx(tx))
	})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "57014" {
		return ErrTimeout
	}
	return err
}

var transitions = func() json.RawMessage {
	type row struct {
		At   graph.Kind      `json:"at"`
		From graph.Level     `json:"from"`
		Edge graph.EdgeKind  `json:"edge"`
		Dir  graph.Direction `json:"dir"`
		To   graph.Kind      `json:"to"`
	}
	var rows []row
	for _, t := range graph.Transitions {
		rows = append(rows, row(t))
	}
	b, err := json.Marshal(rows)
	if err != nil {
		panic(err)
	}
	return b
}()

// Reached is the answer to "what can X reach?".
type Reached struct {
	*graph.Result
	// Graph holds the visible part of the graph between reached nodes.
	Graph *graph.Graph
}

// Reach answers "what can start reach?". A recursive query finds every
// reachable node. Distances, paths and the depth limit are worked out on that
// small part of the graph.
func (s *Store) Reach(ctx context.Context, v Viewer, start string, maxDepth int) (*Reached, error) {
	out := &Reached{}
	err := s.limited(ctx, func(q *db.Queries) error {
		kind, err := q.NodeKind(ctx, db.NodeKindParams{OrgID: v.OrgID, Key: start})
		if errors.Is(err, pgx.ErrNoRows) {
			return graph.ErrNoNode
		} else if err != nil {
			return err
		}
		keys, err := q.Reach(ctx, db.ReachParams{
			Transitions: transitions, OrgID: v.OrgID, ReadIds: v.Read, WriteIds: v.Write, IsMember: v.Member, IsOwner: v.Owner,
			StartLevel: string(graph.StartLevel(graph.Kind(kind))), StartKey: start, MaxRows: maxRows,
		})
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return graph.ErrNoNode // not visible
		}
		if out.Graph, err = s.load(ctx, q, v, keys); err != nil {
			return err
		}
		if out.Result, err = out.Graph.Reach(ctx, start, graph.Limits{MaxDepth: maxDepth}); err == nil && len(keys) >= maxRows {
			out.Truncated = "size"
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Reacher is a node whose compromise leads to a target.
type Reacher struct {
	Key      string     `json:"key"`
	Kind     graph.Kind `json:"kind"`
	Name     string     `json:"name"`
	Distance int        `json:"distance"`
}

// Who is the answer to "whose compromise leads to target?".
type Who struct {
	By        []Reacher
	Truncated string       // which limit cut the answer short, if any
	Graph     *graph.Graph // the visible part between these nodes
}

// WhoCanReach answers "whose compromise leads to target?".
func (s *Store) WhoCanReach(ctx context.Context, v Viewer, target string, maxDepth int) (*Who, error) {
	out := &Who{By: []Reacher{}}
	err := s.limited(ctx, func(q *db.Queries) error {
		keys, err := q.WhoCanReach(ctx, db.WhoCanReachParams{
			Transitions: transitions, OrgID: v.OrgID, ReadIds: v.Read, WriteIds: v.Write, IsMember: v.Member, IsOwner: v.Owner,
			Levels:    []string{string(graph.Control), string(graph.Write), string(graph.Read), string(graph.Poisoned), string(graph.Affected)},
			TargetKey: target, MaxRows: maxRows,
		})
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			return graph.ErrNoNode // missing or not visible; both look the same
		}
		g, err := s.load(ctx, q, v, keys)
		if err != nil {
			return err
		}
		dist, cut, err := g.WhoCanReach(ctx, target, graph.Limits{MaxDepth: maxDepth})
		if err != nil {
			return err
		}
		out.Graph = g
		if out.Truncated = cut; len(keys) >= maxRows {
			out.Truncated = "size"
		}
		for k, d := range dist {
			n := g.Node(k)
			out.By = append(out.By, Reacher{k, n.Kind, n.Name, d})
		}
		by := out.By
		sort.Slice(by, func(i, j int) bool {
			if by[i].Distance != by[j].Distance {
				return by[i].Distance < by[j].Distance
			}
			return by[i].Key < by[j].Key
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Load returns the part of an org's graph that the viewer may see.
func (s *Store) Load(ctx context.Context, v Viewer) (*graph.Graph, error) {
	var g *graph.Graph
	err := s.limited(ctx, func(q *db.Queries) error {
		var err error
		g, err = s.load(ctx, q, v, nil)
		return err
	})
	return g, err
}

// ErrTooBig means that a graph has more edges than one answer may hold.
var ErrTooBig = fmt.Errorf("the graph has more than %d edges", maxEdges)

// load reads visible edges, limited to those between keys unless keys is nil.
func (s *Store) load(ctx context.Context, q *db.Queries, v Viewer, keys []string) (*graph.Graph, error) {
	rows, err := q.VisibleEdges(ctx, db.VisibleEdgesParams{
		OrgID: v.OrgID, ReadIds: v.Read, WriteIds: v.Write, IsMember: v.Member, IsOwner: v.Owner,
		AllNodes: keys == nil, Keys: keys, MaxRows: maxEdges + 1,
	})
	if err != nil {
		return nil, err
	}
	if len(rows) > maxEdges {
		return nil, ErrTooBig
	}
	need := map[string]bool{}
	for _, k := range keys {
		need[k] = true
	}
	for _, e := range rows {
		need[e.Src], need[e.Dst] = true, true
	}
	g := graph.New()
	if keys == nil {
		repos, err := q.VisibleRepoNodes(ctx, db.VisibleRepoNodesParams{OrgID: v.OrgID, ReadIds: v.Read})
		if err != nil {
			return nil, err
		}
		for _, n := range repos {
			need[n.Key] = true
		}
	}
	list := make([]string, 0, len(need))
	for k := range need {
		list = append(list, k)
	}
	nodes, err := q.NodesByKey(ctx, db.NodesByKeyParams{OrgID: v.OrgID, Keys: list})
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		node := graph.Node{Key: n.Key, Kind: graph.Kind(n.Kind), Name: n.Name, Repo: n.Repo}
		if err := json.Unmarshal(n.Props, &node.Props); err != nil {
			return nil, err
		}
		g.AddNode(node)
	}
	for _, r := range rows {
		e := graph.Edge{
			Kind: graph.EdgeKind(r.Kind), Src: r.Src, Dst: r.Dst, Grants: graph.Level(r.Grants), Confidence: graph.Confidence(r.Confidence),
			Reason: r.Reason, FirstSeen: &r.FirstSeen, LastSeen: &r.LastSeen,
		}
		if err := errors.Join(json.Unmarshal(r.Evidence, &e.Evidence), json.Unmarshal(r.Props, &e.Props)); err != nil {
			return nil, err
		}
		if g.Node(e.Src) == nil || g.Node(e.Dst) == nil {
			return nil, fmt.Errorf("edge %s has a missing node", r.Key)
		}
		g.AddEdge(e)
	}
	return g, nil
}
