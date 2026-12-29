// Package orgsync copies an organization from GitHub into the graph.
//
// Jobs never trust a webhook payload. A payload only says "something changed
// here", and the job then reads the current state, so the order of deliveries
// does not matter.
package orgsync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"blastmap/internal/analyze"
	"blastmap/internal/ghapi"
	"blastmap/internal/graph"
	"blastmap/internal/ignore"
	"blastmap/internal/jobs"
	"blastmap/internal/source"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
)

// Job kinds.
const (
	KindInstallations = "sync-installations"
	KindOrg           = "sync-org"
	KindRepo          = "sync-repo"
	KindPulls         = "sync-pulls"
	KindPull          = "sync-pull"
)

type orgPayload struct {
	Org int64 `json:"org"`
}

type repoPayload struct {
	Org      int64 `json:"org"`
	GithubID int64 `json:"github_id"`
}

// Syncer reads GitHub and writes the graph.
type Syncer struct {
	Store *store.Store
	App   *ghapi.App
	Log   *slog.Logger
	// RemoteTTL limits how long definitions of remote actions are reused.
	RemoteTTL time.Duration

	mu      sync.Mutex
	remotes map[int64]remote
}

type remote struct {
	*source.Remote
	made time.Time
}

// Handlers returns the job handlers.
func (s *Syncer) Handlers() map[string]jobs.Handler {
	return map[string]jobs.Handler{
		KindInstallations: s.wrap(func(ctx context.Context, _ json.RawMessage) error { return s.Installations(ctx) }),
		KindOrg: s.wrap(func(ctx context.Context, p json.RawMessage) error {
			var v orgPayload
			if err := json.Unmarshal(p, &v); err != nil {
				return jobs.Permanent(err)
			}
			return s.Org(ctx, v.Org)
		}),
		KindRepo: s.wrap(func(ctx context.Context, p json.RawMessage) error {
			var v repoPayload
			if err := json.Unmarshal(p, &v); err != nil {
				return jobs.Permanent(err)
			}
			return s.Repo(ctx, v.Org, v.GithubID)
		}),
		KindPulls: s.wrap(func(ctx context.Context, p json.RawMessage) error {
			var v repoPayload
			if err := json.Unmarshal(p, &v); err != nil {
				return jobs.Permanent(err)
			}
			return s.Pulls(ctx, v.Org, v.GithubID)
		}),
		KindPull: s.wrap(func(ctx context.Context, p json.RawMessage) error {
			var v pullPayload
			if err := json.Unmarshal(p, &v); err != nil {
				return jobs.Permanent(err)
			}
			return s.Pull(ctx, v.Org, v.GithubID, v.Number)
		}),
	}
}

// wrap turns rate limits into a later run.
func (s *Syncer) wrap(h jobs.Handler) jobs.Handler {
	return func(ctx context.Context, p json.RawMessage) error {
		err := h(ctx, p)
		var rl *ghapi.RateLimitError
		if errors.As(err, &rl) {
			return &jobs.Later{At: rl.Until, Reason: err}
		}
		return err
	}
}

// QueueInstallations asks for a fresh list of installations.
func QueueInstallations(ctx context.Context, q *db.Queries) error {
	return jobs.Add(ctx, q, KindInstallations, "all", struct{}{}, time.Now())
}

// QueueOrg asks for a full sync of an org.
func QueueOrg(ctx context.Context, q *db.Queries, org int64) error {
	return jobs.Add(ctx, q, KindOrg, fmt.Sprint(org), orgPayload{org}, time.Now())
}

// QueueRepo asks for a sync of one repo after a short delay, so that a burst of
// events becomes one job.
func QueueRepo(ctx context.Context, q *db.Queries, org, githubID int64, delay time.Duration) error {
	return jobs.Add(ctx, q, KindRepo, fmt.Sprintf("%d/%d", org, githubID), repoPayload{org, githubID}, time.Now().Add(delay))
}

// QueueDue queues a sync for every org that was not synced for a while. It
// catches webhooks that never arrived.
func (s *Syncer) QueueDue(ctx context.Context, every time.Duration) error {
	before := time.Now().Add(-every)
	due, err := s.Store.DueOrgs(ctx, &before)
	if err != nil {
		return err
	}
	for _, o := range due {
		if err := QueueOrg(ctx, s.Store.Queries, o.ID); err != nil {
			return err
		}
	}
	return nil
}

// Installations reads who installed the app and queues new orgs.
func (s *Syncer) Installations(ctx context.Context) error {
	list, err := ghapi.List[ghapi.Installation](ctx, s.App.Client(), "app/installations", "")
	if err != nil {
		return err
	}
	keep := []int64{}
	for _, in := range list {
		keep = append(keep, in.ID)
	}
	// First forget, then add: a reinstalled app has a new id for the same org.
	if err := s.Store.ForgetInstallation(ctx, keep); err != nil {
		return err
	}
	for _, in := range list {
		o, err := s.Store.UpsertOrg(ctx, db.UpsertOrgParams{
			GithubID: in.Account.ID, Login: in.Account.Login, IsUser: in.Account.Type == "User",
			InstallationID: &in.ID, Suspended: in.SuspendedAt != nil,
		})
		if err != nil {
			return err
		}
		if !o.Suspended {
			if err := QueueOrg(ctx, s.Store.Queries, o.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// org loads an org that can be synced. A nil client means there is nothing to do.
func (s *Syncer) org(ctx context.Context, id int64) (db.Org, *ghapi.Client, error) {
	o, err := s.Store.OrgByID(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return o, nil, jobs.Permanent(fmt.Errorf("org %d does not exist", id))
	}
	if err != nil || o.InstallationID == nil || o.Suspended {
		return o, nil, err
	}
	return o, s.App.Installation(*o.InstallationID), nil
}

// gaps collects what could not be read, in the words of a permission.
type gaps []analyze.Gap

func (g *gaps) add(format string, args ...any) {
	*g = append(*g, analyze.Gap{Message: fmt.Sprintf(format, args...)})
}

// optional reads a list that needs a permission the owner may not have given.
func optional[T any](ctx context.Context, c *ghapi.Client, g *gaps, what, path, field string) ([]T, bool, error) {
	list, err := ghapi.List[T](ctx, c, path, field)
	if ghapi.IsForbidden(err) || ghapi.IsNotFound(err) {
		g.add("%s could not be read (%s)", what, short(err))
		return nil, false, nil
	}
	return list, err == nil, err
}

func short(err error) string {
	var e *ghapi.Error
	if errors.As(err, &e) {
		return fmt.Sprintf("GitHub answered %d %s", e.Status, http.StatusText(e.Status))
	}
	return err.Error()
}

func api(format string, args ...any) []graph.Evidence {
	return []graph.Evidence{{API: "GET /" + fmt.Sprintf(format, args...)}}
}

// Org reads repos, teams and members, and queues every repo.
func (s *Syncer) Org(ctx context.Context, id int64) error {
	o, c, err := s.org(ctx, id)
	if err != nil || c == nil {
		return err
	}
	repos, err := ghapi.List[ghapi.Repository](ctx, c, "installation/repositories", "repositories")
	if err != nil {
		return err
	}
	live := map[int64]bool{}
	bySlug := map[string]ghapi.Repository{}
	for _, r := range repos {
		live[r.ID] = true
		bySlug[strings.ToLower(r.FullName)] = r
		if _, err := s.saveRepo(ctx, o.ID, r); err != nil {
			return err
		}
	}
	known, err := s.Store.LiveRepos(ctx, o.ID)
	if err != nil {
		return err
	}
	for _, r := range known {
		if !live[r.GithubID] {
			if err := s.Store.DropRepo(ctx, r); err != nil {
				return err
			}
		}
	}

	g, missing := graph.New(), gaps{}
	orgKey := "org:" + strings.ToLower(o.Login)
	g.AddNode(graph.Node{Key: orgKey, Kind: graph.Org, Name: o.Login})
	for _, r := range repos {
		g.AddNode(repoNode(r))
		g.AddEdge(graph.Edge{Kind: graph.Contains, Src: orgKey, Dst: analyze.RepoKey(r.FullName), Grants: graph.Control, Evidence: api("installation/repositories")})
	}
	if o.IsUser {
		u := userNode(g, ghapi.Account{ID: o.GithubID, Login: o.Login})
		g.AddEdge(graph.Edge{Kind: graph.CanAdmin, Src: u, Dst: orgKey, Grants: graph.Control, Evidence: api("app/installations")})
	} else if err := s.people(ctx, c, o.Login, orgKey, g, bySlug, &missing); err != nil {
		return err
	}
	b, err := store.JSON(missing)
	if err != nil {
		return err
	}
	err = s.Store.WriteGraph(ctx, store.Scope{OrgID: o.ID}, g, func(q *db.Queries) error {
		return q.OrgSynced(ctx, db.OrgSyncedParams{ID: o.ID, Gaps: b})
	})
	if err != nil {
		return err
	}
	for _, r := range repos {
		if err := QueueRepo(ctx, s.Store.Queries, o.ID, r.ID, 0); err != nil {
			return err
		}
	}
	return nil
}

func (s *Syncer) saveRepo(ctx context.Context, org int64, r ghapi.Repository) (db.Repo, error) {
	return s.Store.UpsertRepo(ctx, db.UpsertRepoParams{
		OrgID: org, GithubID: r.ID, Name: r.FullName, DefaultBranch: r.DefaultBranch, Private: r.Private, Archived: r.Archived,
	})
}

func repoNode(r ghapi.Repository) graph.Node {
	return graph.Node{
		Key: analyze.RepoKey(r.FullName), Kind: graph.Repo, Name: r.FullName, Repo: r.FullName,
		Props: graph.Props{"private": r.Private, "archived": r.Archived},
	}
}

func userNode(g *graph.Graph, a ghapi.Account) string {
	key := "user:" + strings.ToLower(a.Login)
	g.AddNode(graph.Node{Key: key, Kind: graph.User, Name: a.Login, Props: graph.Props{"bot": a.Type == "Bot"}})
	return key
}

func member() graph.Props { return graph.Props{store.Audience: store.AudienceMember} }

// people adds owners, members and teams.
func (s *Syncer) people(ctx context.Context, c *ghapi.Client, login, orgKey string, g *graph.Graph, repos map[string]ghapi.Repository, missing *gaps) error {
	for _, role := range []string{"admin", "member"} {
		path := fmt.Sprintf("orgs/%s/members?role=%s", login, role)
		list, ok, err := optional[ghapi.Account](ctx, c, missing, "organization members", path, "")
		if err != nil {
			return err
		}
		if !ok {
			return nil // the same permission guards teams
		}
		for _, m := range list {
			u := userNode(g, m)
			g.AddEdge(graph.Edge{Kind: graph.MemberOf, Src: u, Dst: orgKey, Grants: graph.None, Evidence: api("%s", path), Props: member()})
			if role == "admin" {
				g.AddEdge(graph.Edge{Kind: graph.CanAdmin, Src: u, Dst: orgKey, Grants: graph.Control, Evidence: api("%s", path), Props: member()})
			}
		}
	}
	teams, _, err := optional[ghapi.Team](ctx, c, missing, "teams", fmt.Sprintf("orgs/%s/teams", login), "")
	if err != nil {
		return err
	}
	teamKey := func(t ghapi.Team) string {
		k := "team:" + strings.ToLower(login) + "/" + t.Slug
		g.AddNode(graph.Node{Key: k, Kind: graph.Team, Name: "@" + login + "/" + t.Slug})
		return k
	}
	for _, t := range teams {
		k := teamKey(t)
		if t.Parent != nil {
			g.AddEdge(graph.Edge{
				Kind: graph.MemberOf, Src: k, Dst: teamKey(*t.Parent), Grants: graph.Control, Evidence: api("orgs/%s/teams", login),
				Reason: "a child team inherits the access of its parent", Props: member(),
			})
		}
		path := fmt.Sprintf("orgs/%s/teams/%s/members", login, t.Slug)
		members, _, err := optional[ghapi.Account](ctx, c, missing, "members of team "+t.Slug, path, "")
		if err != nil {
			return err
		}
		for _, m := range members {
			g.AddEdge(graph.Edge{Kind: graph.MemberOf, Src: userNode(g, m), Dst: k, Grants: graph.Control, Evidence: api("%s", path), Props: member()})
		}
		path = fmt.Sprintf("orgs/%s/teams/%s/repos", login, t.Slug)
		list, _, err := optional[ghapi.Repository](ctx, c, missing, "repositories of team "+t.Slug, path, "")
		if err != nil {
			return err
		}
		for _, r := range list {
			if _, ok := repos[strings.ToLower(r.FullName)]; ok {
				access(g, k, analyze.RepoKey(r.FullName), r.Permissions, api("%s", path))
			}
		}
	}
	return nil
}

// access adds can_admin or can_write. Read access is not an attack step.
func access(g *graph.Graph, who, repo string, p ghapi.Permissions, ev []graph.Evidence) {
	e := graph.Edge{Src: who, Dst: repo, Grants: graph.Control, Evidence: ev, Props: member()}
	switch {
	case p.Admin:
		e.Kind = graph.CanAdmin
	case p.Push || p.Maintain:
		e.Kind, e.Confidence = graph.CanWrite, graph.Inferred
		e.Reason = "branch protection or rulesets, which BlastMap cannot read, may stop a direct push"
	default:
		return
	}
	g.AddEdge(e)
}

// Repo reads one repo: its files, settings and people.
func (s *Syncer) Repo(ctx context.Context, org, githubID int64) error {
	o, c, err := s.org(ctx, org)
	if err != nil || c == nil {
		return err
	}
	// The numeric id still works after a rename or a transfer.
	r, err := ghapi.Get[ghapi.Repository](ctx, c, fmt.Sprintf("repositories/%d", githubID))
	gone := ghapi.IsNotFound(err) || ghapi.IsForbidden(err)
	if err != nil && !gone {
		return err
	}
	if gone || r.Owner.ID != o.GithubID {
		row, err := s.Store.RepoByGithubID(ctx, db.RepoByGithubIDParams{OrgID: org, GithubID: githubID})
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		return s.Store.DropRepo(ctx, row)
	}
	row, err := s.saveRepo(ctx, org, r)
	if err != nil {
		return err
	}
	set, err := readSettings(ctx, c, o, r)
	if err != nil {
		return err
	}
	files, err := s.files(ctx, *o.InstallationID, c, r)
	if err != nil {
		return err
	}
	actions, failed := s.remote(*o.InstallationID, c).Actions(ctx)
	res := analyze.Repo(analyze.Input{
		Repo: r.FullName, Commit: files.Commit, Files: files.Data,
		Actions: actions, Secrets: set.lookup,
	})
	// Without some of the actions the graph would lose facts, so keep the old one.
	if err := errors.Join(ctx.Err(), failed()); err != nil {
		return err
	}
	res.Graph.AddNode(repoNode(r))
	set.addTo(res.Graph)
	all := slices.Concat(files.Gaps, res.Gaps, analyze.UnreadGap(r.FullName, res.Unread), set.gaps)
	config := string(files.Data[ignore.File])
	if _, err := ignore.Parse([]byte(config)); err != nil {
		all = append(all, analyze.Gap{File: ignore.File, Message: "is not valid, so nothing is ignored: " + err.Error()})
		config = ""
	}
	for i := range all {
		all[i].Repo = r.FullName
	}
	gapsJSON, err1 := store.JSON(all)
	statsJSON, err2 := store.JSON(res.Stats)
	if err := errors.Join(err1, err2); err != nil {
		return err
	}
	return s.Store.WriteGraph(ctx, store.Scope{OrgID: org, Repo: &row}, res.Graph, func(q *db.Queries) error {
		// Open pull requests are compared with the commit that is stored now.
		if err := queuePulls(ctx, q, org, githubID); err != nil {
			return err
		}
		return q.RepoSynced(ctx, db.RepoSyncedParams{OrgID: org, ID: row.ID, CommitSha: files.Commit, Stats: statsJSON, Gaps: gapsJSON, IgnoreFile: config})
	})
}

func (s *Syncer) files(ctx context.Context, inst int64, c *ghapi.Client, r ghapi.Repository) (*source.Files, error) {
	sha, err := c.CommitSHA(ctx, r.FullName, r.DefaultBranch)
	var e *ghapi.Error
	if errors.As(err, &e) && (e.Status == http.StatusConflict || e.Status == http.StatusNotFound || e.Status == http.StatusUnprocessableEntity) {
		out := &source.Files{Repo: r.FullName}
		if e.Status != http.StatusConflict { // a conflict means that the repository is empty
			out.Gaps = []analyze.Gap{{Message: fmt.Sprintf("the default branch %q could not be read (%s), so no file was looked at", r.DefaultBranch, short(err))}}
		}
		return out, nil
	} else if err != nil {
		return nil, err
	}
	return s.remote(inst, c).LoadCommit(ctx, r.FullName, sha)
}

// remote returns a loader whose caches are shared by the repos of an org.
func (s *Syncer) remote(inst int64, c *ghapi.Client) *source.Remote {
	ttl := s.RemoteTTL
	if ttl <= 0 {
		ttl = time.Hour
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.remotes[inst]; ok && time.Since(r.made) < ttl {
		return r.Remote
	}
	if s.remotes == nil {
		s.remotes = map[int64]remote{}
	}
	r := remote{&source.Remote{API: c, Blobs: &source.BlobCache{}, Strict: true, MaxActions: 3000}, time.Now()}
	s.remotes[inst] = r
	return r.Remote
}
