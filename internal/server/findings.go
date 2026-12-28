package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"
	"sync"
	"time"

	"blastmap/internal/auth"
	"blastmap/internal/finding"
	"blastmap/internal/ignore"
	"blastmap/internal/scan"
	"blastmap/internal/store/db"
)

// Rules run on the part of the graph that the viewer may see, never on the
// whole org. A finding can therefore not mention a repo, secret or person that
// is hidden from the viewer. People with the same access share one result.
func (s *server) evaluate(ctx context.Context, o auth.Org) ([]finding.Finding, error) {
	keyJSON, err := json.Marshal([]any{o.Version, o.Viewer})
	if err != nil {
		return nil, err
	}
	return s.cache.get(ctx, sha256.Sum256(keyJSON), func(ctx context.Context) ([]finding.Finding, error) {
		g, err := s.Store.Load(ctx, o.Viewer)
		if err != nil {
			return nil, err
		}
		return scan.Evaluate(ctx, g, s.engine)
	})
}

// apiFinding adds what this viewer may do with a finding.
type apiFinding struct {
	finding.Finding
	CanIgnore bool `json:"can_ignore"`
}

func (s *server) findings(r *request) (any, error) {
	ctx, o := r.Context(), r.org
	shared, err := s.evaluate(ctx, o)
	if err != nil {
		return nil, err
	}
	repos, err := s.Store.VisibleRepos(ctx, db.VisibleReposParams{OrgID: o.ID, ReadIds: o.Viewer.Read})
	if err != nil {
		return nil, err
	}
	rows, err := s.Store.VisibleIgnores(ctx, db.VisibleIgnoresParams{OrgID: o.ID, ReadIds: o.Viewer.Read})
	if err != nil {
		return nil, err
	}
	list := append([]finding.Finding{}, shared...) // the shared list must not change
	warnings := []string{}
	canIgnore := map[string]bool{}
	now := time.Now()
	for _, repo := range repos {
		canIgnore[repo.Name] = o.Viewer.CanWrite(repo.ID)
		if repo.IgnoreFile == "" {
			continue
		}
		rules, err := ignore.Parse([]byte(repo.IgnoreFile))
		if err != nil { // it was valid when it was stored
			warnings = append(warnings, repo.Name+": "+err.Error())
			continue
		}
		mine := []*finding.Finding{}
		for i := range list {
			if list[i].Repo == repo.Name {
				mine = append(mine, &list[i])
			}
		}
		for _, w := range ignore.ApplyTo(mine, rules, now) {
			warnings = append(warnings, repo.Name+": "+w)
		}
	}
	for _, row := range rows {
		if !now.Before(row.Expires.AddDate(0, 0, 1)) {
			continue
		}
		for i := range list {
			if f := &list[i]; f.ID == row.FindingID && strings.EqualFold(f.Repo, row.Repo) && f.Ignored == nil {
				f.Ignored = &finding.Ignored{Reason: row.Reason, Expires: row.Expires.Format(time.DateOnly), By: row.CreatedBy, ID: row.ID}
			}
		}
	}
	out := []apiFinding{}
	for _, f := range list {
		out = append(out, apiFinding{f, canIgnore[f.Repo]})
	}
	return map[string]any{"findings": out, "warnings": warnings, "synced_at": o.SyncedAt}, nil
}

// findingCache keeps the newest results. Entries never go stale, because the
// graph version and the whole access list are part of the key.
type findingCache struct {
	mu    sync.Mutex
	max   int
	items map[[32]byte]*cached
	order [][32]byte
}

type cached struct {
	once sync.Once
	list []finding.Finding
	err  error
}

func newFindingCache(n int) *findingCache {
	return &findingCache{max: n, items: map[[32]byte]*cached{}}
}

func (c *findingCache) get(ctx context.Context, key [32]byte, load func(context.Context) ([]finding.Finding, error)) ([]finding.Finding, error) {
	c.mu.Lock()
	it := c.items[key]
	if it == nil {
		it = &cached{}
		c.items[key] = it
		if c.order = append(c.order, key); len(c.order) > c.max {
			delete(c.items, c.order[0])
			c.order = c.order[1:]
		}
	}
	c.mu.Unlock()
	it.once.Do(func() {
		// Shared between requests, so one closed tab must not cancel it.
		lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		if it.list, it.err = load(lctx); it.err != nil {
			c.mu.Lock()
			if c.items[key] == it {
				delete(c.items, key)
			}
			c.mu.Unlock()
		}
	})
	return it.list, it.err
}
