package orgsync_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"blastmap/internal/fakegithub"
	"blastmap/internal/ghapi"
	"blastmap/internal/graph"
	"blastmap/internal/jobs"
	"blastmap/internal/orgsync"
	"blastmap/internal/store"
	"blastmap/internal/store/db"
	"blastmap/internal/testdb"
	"blastmap/internal/webhook"
)

// The permissions that docs/GITHUB_APP.md asks for. The fake enforces them, so
// these tests also prove that the list is long enough.
var readOnly = fakegithub.ReadPermissions()

var appKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

type env struct {
	t    *testing.T
	gh   *fakegithub.Demo
	st   *store.Store
	sync *orgsync.Syncer
	w    *jobs.Worker
	log  *bytes.Buffer
	inst int64
}

func setup(t *testing.T, permissions map[string]string) *env {
	t.Helper()
	e := &env{t: t, gh: fakegithub.NewDemo(), st: testdb.New(t), log: &bytes.Buffer{}}
	srv := httptest.NewServer(e.gh)
	t.Cleanup(srv.Close)
	e.gh.AddApp("app-1", "client-secret", &appKey().PublicKey, permissions)
	e.inst = e.gh.Install("app-1", "acme")
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey())})
	app, err := ghapi.NewApp(srv.URL, "app-1", key, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(e.log, nil))
	e.sync = &orgsync.Syncer{Store: e.st, App: app, Log: log, RemoteTTL: time.Nanosecond}
	e.w = &jobs.Worker{Queries: e.st.Queries, Handlers: e.sync.Handlers(), Log: log, Backoff: func(int) time.Duration { return 0 }}
	t.Cleanup(func() {
		for _, bad := range []string{"ghs_", "ghu_", "PRIVATE KEY", "client-secret"} {
			if strings.Contains(e.log.String(), bad) {
				t.Errorf("the log contains %q", bad)
			}
		}
	})
	return e
}

func (e *env) run() {
	e.t.Helper()
	if err := e.w.Drain(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	dead, err := e.st.DeadJobs(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, j := range dead {
		e.t.Errorf("job %s failed: %s", j.DedupeKey, j.LastError)
	}
}

func (e *env) full() {
	e.t.Helper()
	if err := orgsync.QueueInstallations(context.Background(), e.st.Queries); err != nil {
		e.t.Fatal(err)
	}
	e.run()
}

func (e *env) org() db.Org {
	e.t.Helper()
	list, err := e.st.InstalledOrgs(context.Background())
	if err != nil || len(list) != 1 {
		e.t.Fatalf("orgs: %v %v", list, err)
	}
	return list[0]
}

func (e *env) graph() *graph.Graph {
	e.t.Helper()
	v, err := e.st.System(context.Background(), e.org().ID)
	if err != nil {
		e.t.Fatal(err)
	}
	g, err := e.st.Load(context.Background(), v)
	if err != nil {
		e.t.Fatal(err)
	}
	return g
}

// path returns the shortest path as text, or nothing.
func path(t *testing.T, g *graph.Graph, from, to string) string {
	t.Helper()
	r, err := g.Reach(context.Background(), from, graph.Limits{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.States() {
		if s.Node == to {
			var hops []string
			for _, h := range r.PathTo(s) {
				hops = append(hops, h.To.Node)
			}
			return strings.Join(hops, " > ")
		}
	}
	return ""
}

func TestFullSync(t *testing.T) {
	t.Parallel()
	e := setup(t, readOnly)
	e.gh.MaxPage(2) // every list needs several pages
	e.full()
	g := e.graph()

	paths := []struct{ from, to, want string }{
		{"action:cool-actions/publish-helper@v3", "secret:env:acme/web/production/CLOUD_KEY",
			"job:acme/sdk/.github/workflows/release.yml#publish > secret:repo:acme/sdk/NPM_TOKEN > package:npm/@acme/sdk > repo:acme/web > job:acme/web/.github/workflows/deploy.yml#deploy > secret:env:acme/web/production/CLOUD_KEY"},
		// A child team member can change a shared action and gets another repo's secret.
		{"user:dev-bea", "secret:org:acme/DEPLOY_KEY", "repo:acme/infra > secret:org:acme/DEPLOY_KEY"},
		{"user:olivia", "repo:acme/docs", "repo:acme/docs"},
		{"user:intern-kit", "secret:org:acme/SLACK_TOKEN", "repo:acme/docs > secret:org:acme/SLACK_TOKEN"},
		{"user:intern-kit", "repo:acme/sdk", ""},
		{"team:acme/platform", "repo:acme/web", "repo:acme/web"},
		{"external:anyone", "secret:org:acme/SLACK_TOKEN", "job:acme/docs/.github/workflows/triage.yml#label > secret:org:acme/SLACK_TOKEN"},
	}
	for _, p := range paths {
		if got := path(t, g, p.from, p.to); got != p.want {
			t.Errorf("%s to %s:\ngot  %s\nwant %s", p.from, p.to, got, p.want)
		}
	}
	if got := path(t, g, "repo:acme/actions", "secret:org:acme/DEPLOY_KEY"); !strings.Contains(got, "action:acme/actions/setup@v1 > job:acme/infra") {
		t.Errorf("no path through the shared action: %s", got)
	}
	for _, ed := range g.Edges() {
		if len(ed.Evidence) == 0 {
			t.Errorf("no evidence for %s", ed.ID)
		}
		if ed.Confidence == graph.Inferred && ed.Reason == "" {
			t.Errorf("no reason for %s", ed.ID)
		}
		if ed.FirstSeen == nil || ed.LastSeen == nil {
			t.Errorf("no times for %s", ed.ID)
		}
	}
	// SQL gives the same answer.
	v, _ := e.st.System(context.Background(), e.org().ID)
	who, err := e.st.WhoCanReach(context.Background(), v, "package:npm/@acme/sdk", 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, w := range who.By {
		names = append(names, w.Name)
	}
	for _, want := range []string{"cool-actions/publish-helper@v3", "NPM_TOKEN", "dev-amir", "@acme/engineering", "olivia"} {
		if !strings.Contains(" "+strings.Join(names, " ")+" ", " "+want+" ") {
			t.Errorf("who can reach the package lacks %s: %v", want, names)
		}
	}
}

func TestMissingPermissionsAreReported(t *testing.T) {
	t.Parallel()
	e := setup(t, map[string]string{"metadata": "read", "contents": "read"})
	e.full()
	o := e.org()
	if !strings.Contains(string(o.Gaps), "organization members could not be read") {
		t.Errorf("org gaps: %s", o.Gaps)
	}
	repos, err := e.st.LiveRepos(context.Background(), o.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range repos {
		if !strings.Contains(string(r.Gaps), "names of repository secrets could not be read (GitHub answered 403 Forbidden)") {
			t.Errorf("%s gaps: %s", r.Name, r.Gaps)
		}
	}
	// Workflow files alone still give the main path.
	if path(t, e.graph(), "action:cool-actions/publish-helper@v3", "package:npm/@acme/sdk") == "" {
		t.Error("no path without optional permissions")
	}
}

func TestRateLimitsAndErrorsAreRetried(t *testing.T) {
	t.Parallel()
	e := setup(t, readOnly)
	e.gh.Fail(fakegithub.Failure{Path: "/installation/repositories", Status: 502, Times: 2})
	e.gh.Fail(fakegithub.Failure{Path: "/git/trees/", Status: 429, Header: http.Header{"Retry-After": {"0"}}, Times: 3})
	e.gh.Fail(fakegithub.Failure{Path: "/orgs/acme/teams", Status: 403, Header: http.Header{"X-RateLimit-Remaining": {"0"}, "X-RateLimit-Reset": {"1"}}, Times: 1})
	e.full()
	if path(t, e.graph(), "action:cool-actions/publish-helper@v3", "package:npm/@acme/sdk") == "" {
		t.Error("the sync did not recover")
	}
	if !strings.Contains(string(e.org().Gaps), "[]") && string(e.org().Gaps) != "null" {
		t.Errorf("a rate limit must not become a gap: %s", e.org().Gaps)
	}
}

// A long rate limit postpones the job and keeps the old graph.
func TestLongRateLimitPostpones(t *testing.T) {
	t.Parallel()
	e := setup(t, readOnly)
	e.full()
	before := len(e.graph().Edges())
	reset := time.Now().Add(time.Hour).Unix()
	b, _ := json.Marshal(reset)
	e.gh.Fail(fakegithub.Failure{Path: "/repositories/", Status: 403, Header: http.Header{"X-RateLimit-Remaining": {"0"}, "X-RateLimit-Reset": {string(b)}}, Times: 1})
	if err := orgsync.QueueRepo(context.Background(), e.st.Queries, e.org().ID, e.gh.SDK.ID, 0); err != nil {
		t.Fatal(err)
	}
	e.run()
	var wait float64
	var attempts int
	err := e.st.Pool.QueryRow(context.Background(), "SELECT extract(epoch FROM run_at - now())::float8, attempts FROM jobs WHERE state = 'queued'").Scan(&wait, &attempts)
	if err != nil || wait < 3000 || attempts != 0 {
		t.Errorf("wait %v, attempts %d, %v", wait, attempts, err)
	}
	if after := len(e.graph().Edges()); after != before {
		t.Errorf("the graph changed from %d to %d edges", before, after)
	}
}

func TestWebhooks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := setup(t, readOnly)
	e.full()
	const secret = "hook-secret"
	h := &webhook.Handler{Store: e.st, Secret: secret, Log: slog.New(slog.DiscardHandler)}
	srv := httptest.NewServer(h)
	defer srv.Close()
	e.gh.Webhooks(srv.URL, secret, func(err error) { t.Error(err) })
	waiting := func() int {
		n := 0
		if err := e.st.Pool.QueryRow(ctx, "SELECT count(*) FROM jobs WHERE state = 'queued'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	const attack, target = "action:cool-actions/publish-helper@v3", "package:npm/@acme/sdk"

	// Push to the default branch: the path is fixed.
	fixed := strings.Replace(e.gh.Read(e.gh.SDK, "main", ".github/workflows/release.yml"), "publish-helper@v3", "publish-helper@"+strings.Repeat("a", 40), 1)
	e.gh.Commit(e.gh.SDK, "main", "Pin", "dev-amir", map[string]string{".github/workflows/release.yml": fixed})
	for range 5 {
		e.gh.EmitPush(e.gh.SDK, "main")
	}
	e.gh.WaitHooks()
	if n := waiting(); n != 1 {
		t.Errorf("5 pushes made %d jobs, want 1", n)
	}
	e.run()
	if g := e.graph(); g.Node(attack) != nil {
		t.Errorf("the old action is still there: %s", path(t, g, attack, target))
	}

	// A push to another branch changes nothing.
	e.gh.EmitPush(e.gh.SDK, "pin")
	e.gh.WaitHooks()
	if n := waiting(); n != 0 {
		t.Errorf("%d jobs for a feature branch", n)
	}

	// Rename.
	id := e.gh.Web.ID
	e.gh.Update(func() { e.gh.Web.Name = "website" })
	e.gh.Emit("repository", "renamed", &e.gh.Org.Account, e.gh.Web, nil)
	e.gh.WaitHooks()
	e.run()
	g := e.graph()
	if g.Node("repo:acme/website") == nil || g.Node("repo:acme/web") != nil {
		t.Error("the rename was not followed")
	}
	row, err := e.st.RepoByGithubID(ctx, db.RepoByGithubIDParams{OrgID: e.org().ID, GithubID: id})
	if err != nil || row.Name != "acme/website" {
		t.Errorf("row: %v %v", row.Name, err)
	}

	// Delete.
	e.gh.DeleteRepo(e.gh.Docs)
	e.gh.Emit("repository", "deleted", &e.gh.Org.Account, e.gh.Docs, nil)
	e.gh.WaitHooks()
	e.run()
	if g := e.graph(); g.Node("repo:acme/docs") != nil || g.Node("external:anyone") != nil {
		t.Error("the deleted repo is still there")
	}

	// A member leaves.
	e.gh.Update(func() { e.gh.Org.Teams[1].Members = nil })
	e.gh.Emit("membership", "removed", &e.gh.Org.Account, nil, nil)
	e.gh.WaitHooks()
	e.run()
	if got := path(t, e.graph(), "user:dev-bea", "repo:acme/infra"); got != "" {
		t.Errorf("dev-bea still has access: %s", got)
	}

	// Uninstall.
	e.gh.Uninstall(e.inst)
	e.gh.Emit("installation", "deleted", &e.gh.Org.Account, nil, nil)
	e.gh.WaitHooks()
	e.run()
	if list, _ := e.st.InstalledOrgs(ctx); len(list) != 0 {
		t.Errorf("still installed: %v", list)
	}
}

func TestWebhookChecks(t *testing.T) {
	t.Parallel()
	e := setup(t, readOnly)
	const secret = ghapi.Secret("hook-secret")
	h := &webhook.Handler{Store: e.st, Secret: secret, Log: slog.New(slog.DiscardHandler)}
	body := `{"action":"created","installation":{"id":1}}`
	const id = "72d3162e-cc78-11e3-81ab-4c9367dc0958"
	send := func(h http.Handler, sig, delivery, body string) int {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("X-GitHub-Event", "installation")
		r.Header.Set("X-GitHub-Delivery", delivery)
		r.Header.Set("X-Hub-Signature-256", sig)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	good := webhook.Sign(secret, []byte(body))
	tests := []struct {
		name, sig, id, body string
		want                int
	}{
		{"no signature", "", id, body, 401},
		{"wrong secret", webhook.Sign("other", []byte(body)), id, body, 401},
		{"changed body", good, id, body + " ", 401},
		{"sha1", "sha1=abc", id, body, 401},
		{"no delivery id", good, "", body, 400},
		{"odd delivery id", good, "x'; DROP TABLE jobs", body, 400},
		{"valid", good, id, body, 202},
		{"replayed", good, id, body, 200},
		{"replayed in upper case", good, strings.ToUpper(id), body, 200},
		{"not JSON", webhook.Sign(secret, []byte("x")), id, "x", 400},
	}
	for _, tt := range tests {
		if got := send(h, tt.sig, tt.id, tt.body); got != tt.want {
			t.Errorf("%s: got %d, want %d", tt.name, got, tt.want)
		}
	}
	// A push with many commits can be large. The limit is GitHub's own.
	big := `{"action":"created","installation":{"id":1},"x":"` + strings.Repeat("a", 2<<20) + `"}`
	if got := send(h, webhook.Sign(secret, []byte(big)), "72d3162e-cc78-11e3-81ab-4c9367dc0959", big); got != 202 {
		t.Errorf("large body: got %d", got)
	}
	huge := strings.Repeat("a", webhook.MaxBody+1)
	if got := send(h, webhook.Sign(secret, []byte(huge)), "72d3162e-cc78-11e3-81ab-4c9367dc0960", huge); got != 413 {
		t.Errorf("huge body: got %d", got)
	}
	// Without a configured secret nothing is accepted.
	if got := send(&webhook.Handler{Store: e.st, Log: slog.New(slog.DiscardHandler)}, webhook.Sign("", []byte(body)), id, body); got != 401 {
		t.Errorf("empty secret: got %d", got)
	}
}

// A repo that was read completely must not claim that something is missing.
func TestCleanReposHaveNoGaps(t *testing.T) {
	e := setup(t, readOnly)
	e.full()
	repos, err := e.st.LiveRepos(context.Background(), e.org().ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range repos {
		if string(r.Gaps) != "[]" && string(r.Gaps) != "null" {
			t.Errorf("%s: %s", r.Name, r.Gaps)
		}
	}
	// A broken file is reported and ignores nothing.
	e.gh.Commit(e.gh.Docs, "main", "Ignore everything", "intern-kit", map[string]string{".blastmap.yml": "ignore: [{rule: script-injection}]"})
	e.full()
	r, err := e.st.RepoByGithubID(context.Background(), db.RepoByGithubIDParams{OrgID: e.org().ID, GithubID: e.gh.Docs.ID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(r.Gaps), "nothing is ignored") || r.IgnoreFile != "" {
		t.Errorf("gaps %s, file %q", r.Gaps, r.IgnoreFile)
	}
}

// An outage of GitHub must not make facts disappear, and an action that cannot
// be opened must be named.
func TestActionsThatCannotBeRead(t *testing.T) {
	t.Parallel()
	e := setup(t, readOnly)
	inner := "runs:\n  using: composite\n  steps:\n    - uses: someone/inner@main\n"
	e.gh.Commit(e.gh.Upstream, "main", "Call another action", "cool-dev", map[string]string{"action.yml": inner})
	e.gh.Branch(e.gh.Upstream, "refs/tags/v3", "main")
	e.full()
	sdk := func() db.Repo {
		r, err := e.st.RepoByGithubID(context.Background(), db.RepoByGithubIDParams{OrgID: e.org().ID, GithubID: e.gh.SDK.ID})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	const key = "action:someone/inner@main"
	if e.graph().Node(key) == nil || !strings.Contains(string(sdk().Gaps), "could not be read, so actions that they call were not checked: someone/inner@main") {
		t.Fatalf("node %v, gaps %s", e.graph().Node(key), sdk().Gaps)
	}

	// Every attempt of the client fails, so the first run of the job fails too.
	e.gh.Fail(fakegithub.Failure{Path: "/cool-actions/publish-helper/contents/", Status: 502, Times: 6})
	if err := e.sync.Repo(context.Background(), e.org().ID, e.gh.SDK.ID); err == nil {
		t.Error("an outage must fail the sync")
	}
	if e.graph().Node(key) == nil {
		t.Error("an outage removed a fact")
	}
	e.full()
	if e.graph().Node(key) == nil {
		t.Error("the next sync did not work")
	}

	// A default branch that cannot be read is not an empty repository.
	e.gh.Fail(fakegithub.Failure{Path: "/repos/acme/sdk/commits/", Status: 404, Times: 1})
	if err := e.sync.Repo(context.Background(), e.org().ID, e.gh.SDK.ID); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sdk().Gaps), `could not be read (GitHub answered 404 Not Found), so no file was looked at`) {
		t.Errorf("gaps: %s", sdk().Gaps)
	}
}
