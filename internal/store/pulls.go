package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"blastmap/internal/graph"
	"blastmap/internal/pulls"
	"blastmap/internal/store/db"
)

type pullEdge struct {
	Audience string     `json:"audience"`
	SrcRepo  string     `json:"src_repo"`
	DstRepo  string     `json:"dst_repo"`
	Edge     graph.Edge `json:"edge"`
}

type gone struct {
	Nodes []string `json:"nodes"`
	Edges []string `json:"edges"`
}

// SavePull stores a pull request and what it changes in the graph. baseSHA is
// the commit it was compared with.
func (s *Store) SavePull(ctx context.Context, repo db.Repo, p *pulls.Info, baseSHA string, change graph.Patch) error {
	repos := map[string]string{}
	for _, n := range change.Nodes {
		repos[n.Key] = n.Repo
	}
	edges := []pullEdge{}
	for _, e := range change.Edges {
		row := pullEdge{Audience: AudienceRead, SrcRepo: repos[e.Src], DstRepo: repos[e.Dst], Edge: e}
		row.Edge.Props = graph.Props{}
		for k, v := range e.Props {
			if k == Audience {
				row.Audience, _ = v.(string)
				continue
			}
			row.Edge.Props[k] = v
		}
		edges = append(edges, row)
	}
	nodes := change.Nodes
	if nodes == nil {
		nodes = []graph.Node{}
	}
	infoJSON, err1 := JSON(p)
	nodesJSON, err2 := JSON(nodes)
	edgesJSON, err3 := JSON(edges)
	goneJSON, err4 := JSON(gone{change.GoneNodes, change.GoneEdges})
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return err
	}
	return s.UpsertPull(ctx, db.UpsertPullParams{
		OrgID: repo.OrgID, RepoID: repo.ID, Number: int32(p.Number), HeadSha: p.HeadSHA, HeadRef: p.HeadRef, BaseRef: p.BaseRef, BaseSha: baseSHA, //nolint:gosec // GitHub counts pull requests from 1
		Settled: change.Empty() && len(p.Gaps) == 0,
		Info:    infoJSON, Nodes: nodesJSON, Edges: edgesJSON, Gone: goneJSON,
	})
}

// Pull is an open pull request with the part of its change that a viewer may see.
type Pull struct {
	ID       int64
	Info     *pulls.Info
	Change   graph.Patch
	SyncedAt time.Time

	nodes []graph.Node
}

const maxPulls = 1000

// Pulls returns the open pull requests of all repos that the viewer can read.
// more is true when there are too many for one answer.
func (s *Store) Pulls(ctx context.Context, v Viewer) (list []*Pull, more bool, err error) {
	err = s.limited(ctx, func(q *db.Queries) error {
		rows, err := q.VisiblePulls(ctx, db.VisiblePullsParams{OrgID: v.OrgID, ReadIds: v.Read, MaxRows: maxPulls + 1})
		if err != nil {
			return err
		}
		if more = len(rows) > maxPulls; more {
			rows = rows[:maxPulls]
		}
		byID := map[int64]*Pull{}
		for _, r := range rows {
			p := &Pull{ID: r.ID, SyncedAt: r.SyncedAt}
			var g gone
			if err := errors.Join(json.Unmarshal(r.Info, &p.Info), json.Unmarshal(r.Nodes, &p.nodes), json.Unmarshal(r.Gone, &g)); err != nil {
				return err
			}
			p.Info.Repo = r.Repo // it may have a new name
			p.Change.GoneNodes, p.Change.GoneEdges = g.Nodes, g.Edges
			byID[r.ID] = p
			list = append(list, p)
		}
		edges, err := q.VisiblePullEdges(ctx, db.VisiblePullEdgesParams{
			OrgID: v.OrgID, ReadIds: v.Read, WriteIds: v.Write, IsMember: v.Member, IsOwner: v.Owner, MaxRows: maxEdges + 1,
		})
		if err != nil {
			return err
		}
		if len(edges) > maxEdges {
			return ErrTooBig
		}
		for _, r := range edges {
			p := byID[r.PullID]
			if p == nil {
				continue
			}
			var e graph.Edge
			if err := json.Unmarshal(r.Edge, &e); err != nil {
				return err
			}
			p.Change.Edges = append(p.Change.Edges, e)
		}
		return nil
	})
	return list, more, err
}

// Visible completes the change with nodes. A node counts as visible when g, the
// viewer's own graph, has it, or when a visible edge of the change needs it.
func (p *Pull) Visible(g *graph.Graph) graph.Patch {
	c := p.Change
	ends := map[string]bool{}
	for _, e := range c.Edges {
		ends[e.Src], ends[e.Dst] = true, true
	}
	c.Nodes = nil
	for _, n := range p.nodes {
		if ends[n.Key] || g.Node(n.Key) != nil {
			c.Nodes = append(c.Nodes, n)
		}
	}
	return c
}

// Changes reports whether the pull request changes anything in the graph.
func (p *Pull) Changes() bool {
	return len(p.nodes)+len(p.Change.Edges)+len(p.Change.GoneEdges)+len(p.Change.GoneNodes) > 0
}
