package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"runtime/debug"
	"sync"
	"time"

	"blastmap/internal/auth"
	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/pulls"
	"blastmap/internal/scan"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
)

// queueTime limits one request. Results that arrive later are kept for the next one.
const queueTime = 20 * time.Second

const broken = "something went wrong; the server log has the details"

type queueRow struct {
	*pulls.Judged
	SyncedAt time.Time `json:"synced_at"`
}

type queueNote struct {
	Repo    string `json:"repo"`
	Message string `json:"message"`
}

// queue ranks the open pull requests by the risk that they add to the part of
// the graph that this viewer may see.
func (s *server) queue(r *request) (any, error) {
	ctx, cancel := context.WithTimeout(r.Context(), queueTime)
	defer cancel()
	o := r.org
	list, more, err := s.Store.Pulls(ctx, o.Viewer)
	if err != nil {
		return nil, err
	}
	repos, err := s.Store.VisibleRepos(ctx, db.VisibleReposParams{OrgID: o.ID, ReadIds: o.Viewer.Read})
	if err != nil {
		return nil, err
	}
	notes := []queueNote{}
	for _, x := range repos {
		if x.PullsNote != "" {
			notes = append(notes, queueNote{x.Name, x.PullsNote})
		}
	}
	if more {
		notes = append(notes, queueNote{"", "there are more open pull requests than one page can show"})
	}

	open := map[string][]*pulls.Info{}
	for _, p := range list {
		open[p.Info.Repo] = append(open[p.Info.Repo], p.Info)
	}
	rows := make([]*pulls.Judged, len(list))
	synced := map[*pulls.Judged]time.Time{}
	base := sync.OnceValues(func() (*graph.Graph, error) { return s.Store.Load(context.WithoutCancel(ctx), o.Viewer) })
	var wg sync.WaitGroup
	slots := make(chan struct{}, 3)
	for i, p := range list {
		if !o.Viewer.Member { // the names of teams are for members
			p.Info.Teams = make([]string, 0)
		}
		j := &pulls.Judged{Info: p.Info, Waiting: pulls.Waiting(p.Info, open[p.Info.Repo])}
		rows[i], synced[j] = j, p.SyncedAt
		if !p.Changes() {
			j.Risk = &pulls.Risk{Added: []pulls.Added{}, Fixed: []finding.Finding{}}
			continue
		}
		wg.Go(func() {
			// Nothing else catches a panic here, and it would end the server.
			defer func() {
				if v := recover(); v != nil {
					s.Log.Error("panic", "repo", p.Info.Repo, "number", p.Info.Number, "error", v, "stack", string(debug.Stack()))
					j.Risk, j.Why = nil, broken
				}
			}()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				j.Why = "not worked out yet, please reload the page"
				return
			}
			risk, err := s.judge(ctx, o, p, base)
			switch {
			case err == nil:
				j.Risk = &risk
			case errors.Is(err, context.DeadlineExceeded), errors.Is(err, store.ErrTimeout):
				j.Why = "working it out takes too long"
			default:
				s.Log.Error("judge pull request", "repo", p.Info.Repo, "number", p.Info.Number, "error", err)
				j.Why = broken
			}
		})
	}
	wg.Wait()
	if err := s.acceptRisks(ctx, o, repos, rows); err != nil {
		return nil, err
	}
	pulls.Sort(rows)
	out := []queueRow{}
	for _, j := range rows {
		out = append(out, queueRow{j, synced[j]})
	}
	return map[string]any{"pulls": out, "notes": notes, "synced_at": o.SyncedAt}, nil
}

func (s *server) judge(ctx context.Context, o auth.Org, p *store.Pull, base func() (*graph.Graph, error)) (pulls.Risk, error) {
	keyJSON, err := json.Marshal([]any{o.Version, o.Viewer, p.ID, p.SyncedAt})
	if err != nil {
		return pulls.Risk{}, err
	}
	return s.risks.get(ctx, sha256.Sum256(keyJSON), func(ctx context.Context) (pulls.Risk, error) {
		before, err := s.evaluate(ctx, o)
		if err != nil {
			return pulls.Risk{}, err
		}
		g, err := base()
		if err != nil {
			return pulls.Risk{}, err
		}
		after, err := scan.Evaluate(ctx, g.Apply(p.Visible(g)), s.engine)
		if err != nil {
			return pulls.Risk{}, err
		}
		return pulls.Compare(before, after), nil
	})
}

// acceptRisks removes findings that somebody accepted. The ignore file comes
// from the default branch, so a pull request cannot excuse itself.
func (s *server) acceptRisks(ctx context.Context, o auth.Org, repos []db.Repo, rows []*pulls.Judged) error {
	all := []*finding.Finding{}
	copies := map[*pulls.Judged][]finding.Finding{}
	for _, j := range rows {
		if j.Risk == nil {
			continue
		}
		list := make([]finding.Finding, len(j.Risk.Added))
		for i := range j.Risk.Added {
			list[i] = j.Risk.Added[i].Finding // the cached one must not change
			all = append(all, &list[i])
		}
		copies[j] = list
	}
	if len(all) == 0 {
		return nil
	}
	if _, err := s.ignore(ctx, o, repos, all); err != nil {
		return err
	}
	for j, list := range copies {
		risk := j.Risk.Without(func(i int) bool { return list[i].Ignored != nil })
		j.Risk = &risk
	}
	return nil
}
