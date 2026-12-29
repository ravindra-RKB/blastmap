package orgsync_test

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"net/http/httptest"
	"strings"
	"testing"

	"blastmap/internal/fakegithub"
	"blastmap/internal/store"
	"blastmap/internal/webhook"
)

func (e *env) pulls() map[string]*store.Pull {
	e.t.Helper()
	v, err := e.st.System(context.Background(), e.org().ID)
	if err != nil {
		e.t.Fatal(err)
	}
	list, _, err := e.st.Pulls(context.Background(), v)
	if err != nil {
		e.t.Fatal(err)
	}
	out := map[string]*store.Pull{}
	for _, p := range list {
		out[fmt.Sprintf("%s#%d", p.Info.Repo, p.Info.Number)] = p
	}
	return out
}

func TestPullRequestsFollowWebhooks(t *testing.T) {
	t.Parallel()
	e := setup(t, readOnly)
	e.full()
	const secret = "hook-secret"
	srv := httptest.NewServer(&webhook.Handler{Store: e.st, Secret: secret, Log: slog.New(slog.DiscardHandler)})
	defer srv.Close()
	e.gh.Webhooks(srv.URL, secret, func(err error) { t.Error(err) })
	if got := e.pulls(); len(got) != 6 || len(got["acme/web#1"].Change.Edges) == 0 || got["acme/docs#1"].Changes() {
		t.Fatalf("%d pull requests", len(got))
	}

	// A stranger opens one from a fork.
	fork := e.gh.Fork(e.gh.Docs, "eve")
	e.gh.Commit(fork, "main", "Label better", "eve", map[string]string{".github/workflows/label.yml": "on: issues\njobs:\n  l:\n    runs-on: ubuntu-latest\n    steps: [{uses: eve/label@v1}]\n"})
	p := e.gh.OpenPull(e.gh.Docs, fork, "main", "Label better", "eve")
	event := func(event, action string, extra map[string]any) {
		t.Helper()
		e.gh.Emit(event, action, &e.gh.Org.Account, e.gh.Docs, extra)
		e.gh.WaitHooks()
		e.run()
	}
	number := map[string]any{"pull_request": map[string]any{"number": p.Number}}
	event("pull_request", "opened", number)
	key := fmt.Sprintf("acme/docs#%d", p.Number)
	got := e.pulls()[key]
	if got == nil || !got.Info.Fork() || !strings.Contains(fmt.Sprint(got.Change.Edges), "eve/label@v1") {
		t.Fatalf("%+v", got)
	}

	// CI events of a fork name only the commit.
	e.gh.Update(func() {
		fork.Checks[p.HeadSHA()] = []fakegithub.Check{{Name: "ci", Status: "completed", Conclusion: "failure"}}
	})
	event("check_suite", "completed", map[string]any{"check_suite": map[string]any{"head_sha": p.HeadSHA(), "pull_requests": []int{}}})
	if got := e.pulls()[key].Info.Checks; len(got.Failed)+got.Passed != 0 {
		t.Errorf("checks of the fork itself are not checks of the base repo: %+v", got)
	}
	e.gh.Update(func() {
		e.gh.Docs.Checks[p.HeadSHA()] = []fakegithub.Check{{Name: "ci", Status: "completed", Conclusion: "failure"}}
		e.gh.Docs.Statuses = map[string][]fakegithub.Status{p.HeadSHA(): {{Context: "legacy", State: "pending"}}}
	})
	event("status", "", map[string]any{"sha": p.HeadSHA()})
	if got := e.pulls()[key].Info.Checks; fmt.Sprint(got) != "{0 [ci] [legacy] false}" {
		t.Errorf("checks: %+v", got)
	}

	// A push to the default branch compares it again, but leaves those alone
	// that change nothing.
	e.gh.Commit(e.gh.Docs, "main", "Same file", "olivia", map[string]string{".github/workflows/label.yml": "on: issues\njobs:\n  l:\n    runs-on: ubuntu-latest\n    steps: [{uses: eve/label@v1}]\n"})
	from := len(e.gh.Requests())
	event("push", "", map[string]any{"ref": "refs/heads/main"})
	if e.pulls()[key].Changes() {
		t.Error("the change is already in the default branch")
	}
	if asked := strings.Join(e.gh.Requests()[from:], "\n"); strings.Contains(asked, "/docs/pulls/1/") || !strings.Contains(asked, fmt.Sprintf("/docs/pulls/%d/", p.Number)) {
		t.Errorf("requests:\n%s", asked)
	}

	e.gh.Update(func() { p.State = "closed" })
	event("pull_request", "closed", number)
	if e.pulls()[key] != nil {
		t.Error("the closed pull request is still there")
	}
}

// Two pull requests that are based on each other must not keep the queue busy.
func TestPullRequestCircle(t *testing.T) {
	t.Parallel()
	e := setup(t, readOnly)
	e.gh.Update(func() {
		for _, p := range e.gh.Web.Pulls {
			if p.HeadRef == "notify" {
				p.BaseRef = "notify-docs"
			}
		}
	})
	e.full()
	if got := e.pulls(); len(got) != 6 {
		t.Errorf("%d pull requests", len(got))
	}
}

func TestPullRequestsWithoutPermission(t *testing.T) {
	t.Parallel()
	some := maps.Clone(readOnly)
	delete(some, "pull_requests")
	e := setup(t, some)
	e.full()
	repos, err := e.st.LiveRepos(context.Background(), e.org().ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range repos {
		if r.PullsNote != "pull requests could not be read (GitHub answered 403 Forbidden)" {
			t.Errorf("%s: %q", r.Name, r.PullsNote)
		}
	}
	some = maps.Clone(readOnly)
	delete(some, "checks")
	e = setup(t, some)
	e.full()
	if got := e.pulls(); len(got) != 6 || !got["acme/web#1"].Info.Checks.Unknown {
		t.Errorf("%d pull requests", len(got))
	}
}
