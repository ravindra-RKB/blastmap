package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"blastmap/internal/ghapi"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
)

// Org is an org that a person may see, with what they may see in it.
type Org struct {
	db.Org
	Viewer store.Viewer
}

// Role is the person's role in words.
func (o Org) Role() string {
	switch {
	case o.Viewer.Owner:
		return "owner"
	case o.Viewer.Member:
		return "member"
	}
	return "outside collaborator"
}

type access struct {
	// done is closed when the list was loaded, so parallel requests share one
	// round of calls to GitHub.
	done chan struct{}
	at   time.Time
	orgs []Org
	err  error
}

func (a *Auth) forget(user int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.access, user)
}

// Orgs returns every org the person may see.
func (a *Auth) Orgs(ctx context.Context, s *Session) ([]Org, error) {
	for _, age := range []time.Duration{a.AccessTTL, a.RetryTTL} {
		orgs, err := a.list(ctx, s, age)
		if err != nil {
			return nil, err
		}
		if orgs, err = a.current(ctx, orgs); err != nil || len(orgs) > 0 {
			return orgs, err
		}
	}
	return nil, nil
}

// current replaces the stored part of the orgs with what the database says now
// and drops the ones that were suspended or uninstalled.
func (a *Auth) current(ctx context.Context, orgs []Org) ([]Org, error) {
	ids := []int64{}
	for _, o := range orgs {
		ids = append(ids, *o.InstallationID)
	}
	rows, err := a.store.OrgsByInstallation(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := []Org{}
	for _, row := range rows {
		for _, o := range orgs {
			if o.ID == row.ID {
				out = append(out, Org{row, o.Viewer})
			}
		}
	}
	return out, nil
}

// list returns what GitHub says, asked with the person's own token. An answer
// that is not older than maxAge is used again.
func (a *Auth) list(ctx context.Context, s *Session, maxAge time.Duration) ([]Org, error) {
	a.mu.Lock()
	c := a.access[s.UserID]
	if c == nil || !c.at.IsZero() && time.Since(c.at) > maxAge {
		c = &access{done: make(chan struct{})}
		a.access[s.UserID] = c
		a.mu.Unlock()
		a.fill(ctx, s, c)
	} else {
		a.mu.Unlock()
	}
	select {
	case <-c.done:
		return c.orgs, c.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (a *Auth) fill(ctx context.Context, s *Session, c *access) {
	// The result is shared, so one closed browser tab must not cancel it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	orgs, err := []Org(nil), errors.New("the list of organizations could not be loaded") // stays after a panic
	defer func() {
		a.mu.Lock()
		defer a.mu.Unlock()
		c.orgs, c.err, c.at = orgs, err, time.Now()
		if err != nil && a.access[s.UserID] == c {
			delete(a.access, s.UserID) // ask again next time
		}
		close(c.done)
	}()
	orgs, err = a.loadOrgs(ctx, s)
}

// Org returns one org by login, or false when the person may not see it.
func (a *Auth) Org(ctx context.Context, s *Session, login string) (Org, bool, error) {
	for _, age := range []time.Duration{a.AccessTTL, a.RetryTTL} {
		orgs, err := a.list(ctx, s, age)
		if err != nil {
			return Org{}, false, err
		}
		for _, o := range orgs {
			if strings.EqualFold(o.Login, login) {
				return o, true, nil
			}
		}
	}
	return Org{}, false, nil
}

// Client calls GitHub as the signed-in person.
func (a *Auth) Client(ctx context.Context, s *Session) (*ghapi.Client, error) {
	tok, err := a.token(ctx, s)
	if err != nil {
		return nil, err
	}
	c, err := ghapi.New(a.cfg.APIURL, ghapi.Static(tok), a.http)
	if err != nil {
		return nil, err
	}
	c.MaxWait = 5 * time.Second
	return c, nil
}

func (a *Auth) loadOrgs(ctx context.Context, s *Session) ([]Org, error) {
	c, err := a.Client(ctx, s)
	if err != nil {
		return nil, err
	}
	list, err := ghapi.List[ghapi.Installation](ctx, c, "user/installations", "installations")
	if err != nil {
		return nil, signedOut(err)
	}
	ids := []int64{}
	for _, in := range list {
		ids = append(ids, in.ID)
	}
	rows, err := a.store.OrgsByInstallation(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := []Org{}
	for _, row := range rows {
		v, err := a.viewer(ctx, c, s, row)
		if err != nil {
			return nil, signedOut(err)
		}
		out = append(out, Org{row, v})
	}
	return out, nil
}

// signedOut maps a revoked token to ErrNoSession.
func signedOut(err error) error {
	var e *ghapi.Error
	if errors.As(err, &e) && e.Status == 401 {
		return ErrNoSession
	}
	return err
}

func (a *Auth) viewer(ctx context.Context, c *ghapi.Client, s *Session, o db.Org) (store.Viewer, error) {
	v := store.Viewer{OrgID: o.ID, Read: []int64{}, Write: []int64{}}
	repos, err := ghapi.List[ghapi.Repository](ctx, c, fmt.Sprintf("user/installations/%d/repositories", *o.InstallationID), "repositories")
	if err != nil {
		return v, err
	}
	rows, err := a.store.LiveRepos(ctx, o.ID)
	if err != nil {
		return v, err
	}
	byID := map[int64]int64{}
	for _, r := range rows {
		byID[r.GithubID] = r.ID
	}
	for _, r := range repos {
		id, ok := byID[r.ID]
		if !ok {
			continue
		}
		v.Read = append(v.Read, id)
		if r.Permissions.Push || r.Permissions.Admin || r.Permissions.Maintain {
			v.Write = append(v.Write, id)
		}
	}
	if o.IsUser {
		v.Owner = s.UserID == o.GithubID
		v.Member = v.Owner
		return v, nil
	}
	m, err := ghapi.Get[struct{ State, Role string }](ctx, c, "user/memberships/orgs/"+o.Login)
	if ghapi.IsNotFound(err) || ghapi.IsForbidden(err) {
		return v, nil // an outside collaborator, or the app may not see members
	} else if err != nil {
		return v, err
	}
	v.Member = m.State == "active"
	v.Owner = v.Member && m.Role == "admin"
	return v, nil
}
