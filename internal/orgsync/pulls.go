package orgsync

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"blastmap/internal/analyze"
	"blastmap/internal/ghapi"
	"blastmap/internal/jobs"
	"blastmap/internal/pulls"
	"blastmap/internal/source"
	"blastmap/internal/store/db"
)

type pullPayload struct {
	Org      int64 `json:"org"`
	GithubID int64 `json:"github_id"`
	Number   int   `json:"number"`
}

func queuePulls(ctx context.Context, q *db.Queries, org, githubID int64) error {
	return jobs.Add(ctx, q, KindPulls, fmt.Sprintf("%d/%d", org, githubID), repoPayload{org, githubID}, time.Now())
}

// QueuePull asks for a fresh look at one pull request.
func QueuePull(ctx context.Context, q *db.Queries, org, githubID int64, number int, delay time.Duration) error {
	return jobs.Add(ctx, q, KindPull, fmt.Sprintf("%d/%d/%d", org, githubID, number), pullPayload{org, githubID, number}, time.Now().Add(delay))
}

// maxOpenPulls keeps one busy repo from using the whole rate limit of an org.
const maxOpenPulls = 200

// synced returns a repo that is part of the graph. A nil client means that
// there is nothing to do.
func (s *Syncer) synced(ctx context.Context, org, githubID int64) (db.Org, db.Repo, *ghapi.Client, error) {
	o, c, err := s.org(ctx, org)
	if err != nil || c == nil {
		return o, db.Repo{}, nil, err
	}
	repo, err := s.Store.RepoByGithubID(ctx, db.RepoByGithubIDParams{OrgID: org, GithubID: githubID})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (repo.DeletedAt != nil || repo.SyncedAt == nil) {
		return o, repo, nil, nil // the sync of the repo queues its pull requests
	}
	return o, repo, c, err
}

// Pulls lists the open pull requests of a repo and queues those that changed.
func (s *Syncer) Pulls(ctx context.Context, org, githubID int64) error {
	_, repo, c, err := s.synced(ctx, org, githubID)
	if err != nil || c == nil {
		return err
	}
	list, err := pulls.Open(ctx, c, repo.Name, maxOpenPulls+1)
	note := ""
	switch {
	case ghapi.IsForbidden(err) || ghapi.IsNotFound(err):
		note = "pull requests could not be read (" + short(err) + ")"
	case err != nil:
		return err
	case len(list) > maxOpenPulls:
		list = list[:maxOpenPulls]
		note = fmt.Sprintf("only the %d open pull requests with the latest activity are in the queue", maxOpenPulls)
	}
	if err := s.Store.SetPullsNote(ctx, db.SetPullsNoteParams{PullsNote: note, OrgID: org, ID: repo.ID}); err != nil {
		return err
	}
	numbers := []int32{}
	for _, p := range list {
		numbers = append(numbers, int32(p.Number)) //nolint:gosec // GitHub counts pull requests from 1
	}
	if err := s.Store.KeepPulls(ctx, db.KeepPullsParams{OrgID: org, RepoID: repo.ID, Numbers: numbers}); err != nil {
		return err
	}
	rows, err := s.Store.PullState(ctx, db.PullStateParams{OrgID: org, RepoID: repo.ID})
	if err != nil {
		return err
	}
	known := map[int]db.PullStateRow{}
	for _, r := range rows {
		known[int(r.Number)] = r
	}
	for _, p := range list {
		// A pull request without effect on the graph has none on a newer base
		// either, so most of them cost nothing here.
		if r, ok := known[p.Number]; ok && r.HeadSha == p.Head.SHA && r.BaseRef == p.Base.Ref && r.UpdatedAt.Equal(p.UpdatedAt) &&
			!r.Running && (r.Settled || r.BaseSha == repo.CommitSha && p.Base.Ref == repo.DefaultBranch) {
			continue
		}
		if err := QueuePull(ctx, s.Store.Queries, org, githubID, p.Number, 0); err != nil {
			return err
		}
	}
	return nil
}

// Pull reads one pull request and stores what it changes in the graph.
func (s *Syncer) Pull(ctx context.Context, org, githubID int64, number int) error {
	o, repo, c, err := s.synced(ctx, org, githubID)
	if err != nil || c == nil {
		return err
	}
	pr, err := ghapi.Get[ghapi.PullRequest](ctx, c, fmt.Sprintf("repos/%s/pulls/%d", repo.Name, number))
	if ghapi.IsNotFound(err) || ghapi.IsForbidden(err) || err == nil && pr.State != "open" {
		return s.Store.DeletePull(ctx, db.DeletePullParams{OrgID: org, RepoID: repo.ID, Number: int32(number)}) //nolint:gosec // from our own queue
	} else if err != nil {
		return err
	}
	info, files, err := pulls.Read(ctx, c, repo.Name, pr)
	if err != nil {
		return err
	}
	// Compare with the commit that the graph shows, not with a newer one.
	baseSHA := repo.CommitSha
	if info.BaseRef != repo.DefaultBranch {
		if baseSHA, err = c.CommitSHA(ctx, repo.Name, "heads/"+info.BaseRef); ghapi.IsNotFound(err) {
			baseSHA = pr.Base.SHA // the branch is gone
		} else if err != nil {
			return err
		}
	}
	rem := s.remote(*o.InstallationID, c)
	base := &source.Files{Repo: repo.Name}
	in := analyze.Input{Actions: rem.Action(ctx)}
	set := &settings{org: o, repo: repo.Name}
	if pulls.Matters(files) {
		if baseSHA != "" {
			if base, err = rem.LoadCommit(ctx, repo.Name, baseSHA); err != nil {
				return err
			}
		}
		if set, err = readSettings(ctx, c, o, ghapi.Repository{FullName: repo.Name}); err != nil {
			return err
		}
		in.Secrets = set.lookup
	}
	change, err := pulls.Analyze(ctx, rem, base, in, info, files, set.addTo)
	if err != nil {
		return err
	}
	rows, err := s.Store.PullState(ctx, db.PullStateParams{OrgID: org, RepoID: repo.ID})
	if err != nil {
		return err
	}
	if err := s.Store.SavePull(ctx, repo, info, baseSHA, change); err != nil {
		return err
	}
	// Others may be based on this branch. Only a new commit starts this, so two
	// pull requests that point at each other cannot keep the queue busy.
	moved := true
	for _, r := range rows {
		moved = moved && (int(r.Number) != number || r.HeadSha != info.HeadSHA)
	}
	for _, r := range rows {
		if moved && !info.Fork() && int(r.Number) != number && r.BaseRef == info.HeadRef {
			if err := QueuePull(ctx, s.Store.Queries, org, githubID, int(r.Number), 0); err != nil {
				return err
			}
		}
	}
	return nil
}
