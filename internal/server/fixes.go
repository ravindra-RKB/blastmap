package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"blastmap/internal/analyze"
	"blastmap/internal/fix"
	"blastmap/internal/ghapi"
	"blastmap/internal/ignore"
	"blastmap/internal/scan"
	"blastmap/internal/source"
	"blastmap/internal/store/db"
)

type fixOptions struct {
	Repo        string `json:"repo"`
	Pin         bool   `json:"pin"`
	Permissions bool   `json:"permissions"`
	AllActions  bool   `json:"all_actions"`
}

const fixTime = 60 * time.Second

func (s *server) listFixes(r *request) (any, error) {
	rows, err := s.Store.VisibleFixPulls(r.Context(), db.VisibleFixPullsParams{OrgID: r.org.ID, ReadIds: r.org.Viewer.Read})
	if err != nil {
		return nil, err
	}
	type pull struct {
		Repo       string    `json:"repo"`
		Number     int32     `json:"number"`
		Edits      int32     `json:"edits"`
		ApprovedBy string    `json:"approved_by"`
		CreatedAt  time.Time `json:"created_at"`
	}
	list := []pull{}
	for _, x := range rows {
		list = append(list, pull{x.Repo, x.Number, x.Edits, x.ApprovedBy, x.CreatedAt})
	}
	repos, err := s.Store.VisibleRepos(r.Context(), db.VisibleReposParams{OrgID: r.org.ID, ReadIds: r.org.Viewer.Read})
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, x := range repos {
		if r.org.Viewer.CanWrite(x.ID) && !x.Archived {
			names = append(names, x.Name)
		}
	}
	return map[string]any{"pulls": list, "repos": names, "enabled": s.Config.Fixer != nil}, nil
}

// previewFix shows a change. It writes nothing, neither here nor on GitHub.
func (s *server) previewFix(r *request) (any, error) {
	var in fixOptions
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), fixTime)
	defer cancel()
	c, err := s.makeFix(ctx, r, in)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"repo": c.repo.FullName, "branch": c.repo.DefaultBranch, "base": c.base, "hash": c.plan.Hash(c.repo.FullName, c.base),
		"title": c.plan.Title(), "body": c.plan.Body(r.session.Login, s.Config.URL),
		"edits": c.plan.Edits, "skipped": c.plan.Skipped, "gaps": c.gaps, "diff": c.plan.Diff(),
	}, nil
}

// openFix makes the change again from GitHub and opens a pull request only if
// it is byte for byte what the person approved.
func (s *server) openFix(r *request) (any, error) {
	var in struct {
		fixOptions
		Base string `json:"base"`
		Hash string `json:"hash"`
	}
	if err := r.decode(&in); err != nil {
		return nil, err
	}
	if s.fixer == nil {
		return nil, &apiError{http.StatusConflict, "opening pull requests is not set up; the diff can be applied by hand"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), fixTime)
	defer cancel()
	c, err := s.makeFix(ctx, r, in.fixOptions)
	if err != nil {
		return nil, err
	}
	hash := c.plan.Hash(c.repo.FullName, c.base)
	if in.Hash != hash || in.Base != c.base {
		return nil, &apiError{http.StatusConflict, fix.ErrChanged.Error()}
	}
	inst, err := s.fixer.OrgInstallation(ctx, r.org.Login)
	if ghapi.IsNotFound(err) {
		return nil, &apiError{http.StatusConflict, "the BlastMap Fixer app is not installed in this organization"}
	} else if err != nil {
		return nil, err
	}
	pr, err := fix.Open(ctx, s.fixer.ForRepo(inst, c.repo.ID, fix.Permissions()), fix.Request{
		Repo: c.repo.FullName, DefaultBranch: c.repo.DefaultBranch, Base: c.base, Plan: c.plan, ApprovedBy: r.session.Login, URL: s.Config.URL,
	})
	switch {
	case errors.Is(err, fix.ErrChanged), errors.Is(err, fix.ErrBranch), errors.Is(err, fix.ErrEmpty):
		return nil, &apiError{http.StatusConflict, err.Error()}
	case refused(err):
		s.Log.Warn("fix refused by GitHub", "repo", c.repo.FullName, "error", err)
		return nil, &apiError{http.StatusConflict, "GitHub refused the change; check that the BlastMap Fixer app has access to this repository and its three write permissions"}
	case err != nil:
		return nil, err
	}
	s.Log.Info("fix pull request opened", "repo", c.repo.FullName, "number", pr.Number, "approved_by", r.session.Login, "change", hash)
	if err := s.Store.InsertFixPull(ctx, db.InsertFixPullParams{
		OrgID: r.org.ID, RepoID: c.row.ID, Number: int32(pr.Number), BaseSha: c.base, ChangeHash: hash, Edits: int32(len(c.plan.Edits)), ApprovedBy: r.session.Login, //nolint:gosec // small numbers
	}); err != nil {
		// The pull request exists, so this must not look like a failure.
		s.Log.Error("fix pull request not recorded", "repo", c.repo.FullName, "number", pr.Number, "error", err)
	}
	return map[string]any{"number": pr.Number, "url": fmt.Sprintf("%s/%s/pull/%d", s.Config.WebURL, c.repo.FullName, pr.Number)}, nil
}

// refused reports a permission problem. GitHub answers 422 when a scoped token
// asks for a repo or permission that the installation does not have.
func refused(err error) bool {
	var e *ghapi.Error
	return ghapi.IsForbidden(err) || ghapi.IsNotFound(err) || errors.As(err, &e) && e.Status == http.StatusUnprocessableEntity
}

type change struct {
	row  db.Repo
	repo ghapi.Repository
	base string
	plan *fix.Plan
	gaps []analyze.Gap
}

func (s *server) makeFix(ctx context.Context, r *request, in fixOptions) (*change, error) {
	if !in.Pin && !in.Permissions {
		return nil, bad("choose what to fix")
	}
	row, ok, err := s.repoOf(ctx, r.org, in.Repo)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errNotFound
	}
	denied := &apiError{http.StatusForbidden, "only people who can push to the repository can fix it"}
	if !r.org.Viewer.CanWrite(row.ID) {
		return nil, denied
	}
	select {
	case s.fixes <- struct{}{}:
		defer func() { <-s.fixes }()
	default:
		return nil, &apiError{http.StatusTooManyRequests, "other changes are being prepared; try again in a moment"}
	}
	// The access list may be some minutes old. Ask GitHub again, as this person.
	user, err := s.auth.Client(ctx, r.session)
	if err != nil {
		return nil, err
	}
	now, err := ghapi.Get[ghapi.Repository](ctx, user, fmt.Sprintf("repositories/%d", row.GithubID))
	if ghapi.IsNotFound(err) || ghapi.IsForbidden(err) || err == nil && !now.Permissions.Push {
		return nil, denied
	} else if err != nil {
		return nil, err
	}
	if now.Archived {
		return nil, bad("the repository is archived")
	}
	if !strings.EqualFold(now.Owner.Login, r.org.Login) {
		return nil, errNotFound // it was moved to another owner
	}

	api := s.App.Installation(*r.org.InstallationID)
	remote := &source.Remote{API: api, Strict: true}
	files, err := remote.Load(ctx, now.FullName, "heads/"+now.DefaultBranch)
	var gone *ghapi.Error
	if errors.As(err, &gone) && (gone.Status == http.StatusConflict || gone.Status == http.StatusUnprocessableEntity) {
		return nil, bad("the repository has no commits on its default branch")
	} else if err != nil {
		return nil, err
	}
	if _, err := ignore.Parse(files.Data[ignore.File]); err != nil {
		delete(files.Data, ignore.File) // the Coverage page reports it
	}
	actions, failed := remote.Actions(ctx)
	rep, err := scan.Run(ctx, []analyze.Input{{Repo: now.FullName, Commit: files.Commit, Files: files.Data, Actions: actions}}, s.engine)
	if err := errors.Join(err, failed()); err != nil {
		return nil, err
	}
	ignored, err := s.Store.VisibleIgnores(ctx, db.VisibleIgnoresParams{OrgID: r.org.ID, ReadIds: []int64{row.ID}})
	if err != nil {
		return nil, err
	}
	kept := rep.Findings[:0]
	for _, f := range rep.Findings {
		skip := false
		for _, i := range ignored {
			skip = skip || i.FindingID == f.ID && time.Now().Before(i.Expires.AddDate(0, 0, 1))
		}
		if !skip {
			kept = append(kept, f)
		}
	}
	plan, err := fix.Make(ctx, files.Data, rep.Graph, kept, &visibleOnly{r, s, &fix.GitHub{API: api}}, fix.Options{Pin: in.Pin, Permissions: in.Permissions, AllActions: in.AllActions})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	gaps := append([]analyze.Gap{}, files.Gaps...)
	return &change{row, now, files.Commit, plan, append(gaps, rep.Gaps...)}, nil
}

// visibleOnly keeps people from learning about private repos of the org
// through the tags of their actions.
type visibleOnly struct {
	r    *request
	s    *server
	next fix.Resolver
}

func (v *visibleOnly) Resolve(ctx context.Context, repo, ref string) (string, string, error) {
	owner, _, _ := strings.Cut(repo, "/")
	if strings.EqualFold(owner, v.r.org.Login) {
		rows, err := v.s.Store.VisibleRepos(ctx, db.VisibleReposParams{OrgID: v.r.org.ID, ReadIds: v.r.org.Viewer.Read})
		if err != nil {
			return "", "", err
		}
		ok := false
		for _, x := range rows {
			ok = ok || strings.EqualFold(x.Name, repo)
		}
		if !ok {
			return "", "", &fix.Unresolved{Reason: fmt.Sprintf("%s was not found, or you do not have access to it", repo)}
		}
	}
	return v.next.Resolve(ctx, repo, ref)
}
