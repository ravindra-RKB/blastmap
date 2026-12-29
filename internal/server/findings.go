package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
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
	return s.found.get(ctx, sha256.Sum256(keyJSON), func(ctx context.Context) ([]finding.Finding, error) {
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
	list := append([]finding.Finding{}, shared...) // the shared list must not change
	refs := []*finding.Finding{}
	for i := range list {
		refs = append(refs, &list[i])
	}
	warnings, err := s.ignore(ctx, o, repos, refs)
	if err != nil {
		return nil, err
	}
	canIgnore := map[string]bool{}
	for _, repo := range repos {
		canIgnore[repo.Name] = o.Viewer.CanWrite(repo.ID)
	}
	out := []apiFinding{}
	for _, f := range list {
		out = append(out, apiFinding{f, canIgnore[f.Repo]})
	}
	return map[string]any{"findings": out, "warnings": warnings, "synced_at": o.SyncedAt}, nil
}

// ignore marks findings that somebody accepted, in a file of the default branch
// or in the web UI.
func (s *server) ignore(ctx context.Context, o auth.Org, repos []db.Repo, list []*finding.Finding) ([]string, error) {
	rows, err := s.Store.VisibleIgnores(ctx, db.VisibleIgnoresParams{OrgID: o.ID, ReadIds: o.Viewer.Read})
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	now := time.Now()
	for _, repo := range repos {
		if repo.IgnoreFile == "" {
			continue
		}
		rules, err := ignore.Parse([]byte(repo.IgnoreFile))
		if err != nil { // it was valid when it was stored
			warnings = append(warnings, repo.Name+": "+err.Error())
			continue
		}
		mine := []*finding.Finding{}
		for _, f := range list {
			if f.Repo == repo.Name {
				mine = append(mine, f)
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
		for _, f := range list {
			if f.ID == row.FindingID && strings.EqualFold(f.Repo, row.Repo) && f.Ignored == nil {
				f.Ignored = &finding.Ignored{Reason: row.Reason, Expires: row.Expires.Format(time.DateOnly), By: row.CreatedBy, ID: row.ID}
			}
		}
	}
	return warnings, nil
}

// cache keeps the newest results. Entries never go stale, because the graph
// version and the whole access list are part of the key.
type cache[T any] struct {
	mu    sync.Mutex
	max   int
	items map[[32]byte]*cached[T]
	order [][32]byte
}

type cached[T any] struct {
	once  sync.Once
	value T
	err   error
}

func newCache[T any](n int) *cache[T] {
	return &cache[T]{max: n, items: map[[32]byte]*cached[T]{}}
}

func (c *cache[T]) get(ctx context.Context, key [32]byte, load func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	it := c.items[key]
	if it == nil {
		it = &cached[T]{}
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
		// A panic in load must not look like an empty result to the next request.
		it.err = errors.New("the result could not be computed")
		defer func() {
			if it.err != nil {
				c.mu.Lock()
				if c.items[key] == it {
					delete(c.items, key)
				}
				c.mu.Unlock()
			}
		}()
		it.value, it.err = load(lctx)
	})
	return it.value, it.err
}
