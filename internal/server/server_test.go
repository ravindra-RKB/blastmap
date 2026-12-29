package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"blastmap/internal/config"
	"blastmap/internal/fakegithub"
	"blastmap/internal/ghapi"
	"blastmap/internal/jobs"
	"blastmap/internal/orgsync"
	"blastmap/internal/playground"
	"blastmap/internal/server"
	"blastmap/internal/store"
	"blastmap/internal/testdb"

	"github.com/jackc/pgx/v5"
)

func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == playground.Arg {
		if err := playground.Child(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

var appKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	t   *testing.T
	gh  *fakegithub.Demo
	st  *store.Store
	url string
	w   *jobs.Worker
	log *safeBuffer
	in  int64 // the installation on acme
	cfg *config.Config
	dep server.Deps
}

// setup starts the fake GitHub with two unrelated orgs, acme and rival, syncs
// both and starts BlastMap.
func setup(t *testing.T, change ...func(*server.Deps)) *env {
	t.Helper()
	e := &env{t: t, gh: fakegithub.NewDemo(), st: testdb.New(t), log: &safeBuffer{}}
	e.gh.AddOrg("rival", []string{"rita"}, nil)
	x := e.gh.AddRepo("rival", "vault", true, map[string]string{
		"package.json":              `{"name": "@rival/vault", "version": "1.0.0"}`,
		".github/workflows/cd.yml":  "on: push\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    permissions: {contents: write}\n    steps:\n      - uses: rival-tools/ship@v1\n      - run: npm publish\n        env: {NODE_AUTH_TOKEN: \"${{ secrets.RIVAL_TOKEN }}\"}\n",
		".github/workflows/cd2.yml": "on: push\njobs: {}\n",
	})
	x.Secrets = []string{"RIVAL_TOKEN"}
	e.gh.Branch(x, "refs/heads/more", "main")
	e.gh.Commit(x, "more", "More", "rita", map[string]string{".github/workflows/cd2.yml": "on: push\njobs:\n  x:\n    runs-on: ubuntu-latest\n    steps: [{uses: rival-tools/more@v1}]\n"})
	e.gh.OpenPull(x, x, "more", "More for the vault", "rita")
	gh := httptest.NewServer(e.gh)
	t.Cleanup(gh.Close)
	e.gh.AddApp("app-1", "client-secret", &appKey().PublicKey, fakegithub.ReadPermissions())
	e.in = e.gh.Install("app-1", "acme")
	e.gh.Install("app-1", "rival")
	e.gh.AddApp("app-2", "", &appKey().PublicKey, fakegithub.FixerPermissions())
	e.gh.Install("app-2", "acme")
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(appKey())})
	app, err := ghapi.NewApp(gh.URL, "app-1", keyPEM, nil)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(e.log, nil))
	sync := &orgsync.Syncer{Store: e.st, App: app, Log: log}
	e.w = &jobs.Worker{Queries: e.st.Queries, Handlers: sync.Handlers(), Log: log}
	if err := orgsync.QueueInstallations(context.Background(), e.st.Queries); err != nil {
		t.Fatal(err)
	}
	if err := e.w.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.synced()
	srv := httptest.NewUnstartedServer(nil)
	e.url = "http://" + srv.Listener.Addr().String()
	e.cfg = &config.Config{
		App:           config.App{ClientID: "app-1", ClientSecret: "client-secret", Key: ghapi.Secret(keyPEM)},
		Fixer:         &config.App{ClientID: "app-2", Key: ghapi.Secret(keyPEM)},
		WebhookSecret: "hook-secret", EncryptionKey: bytes.Repeat([]byte{7}, 32), URL: e.url, APIURL: gh.URL, WebURL: gh.URL,
	}
	e.dep = server.Deps{Config: e.cfg, Store: e.st, App: app, Log: log}
	for _, f := range change {
		f(&e.dep)
	}
	h, err := server.New(e.dep)
	if err != nil {
		t.Fatal(err)
	}
	srv.Config.Handler = h
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(func() {
		for _, secret := range []string{"ghs_", "ghu_", "ghr_", "PRIVATE KEY", "client-secret", "hook-secret"} {
			if strings.Contains(e.log.String(), secret) {
				t.Errorf("the log contains %q", secret)
			}
		}
	})
	return e
}

// synced fails when a job is left, because its result would be missing.
func (e *env) synced() {
	e.t.Helper()
	rows, err := e.st.Pool.Query(context.Background(), "SELECT kind || ' ' || state || ', attempts ' || attempts || ', due in ' || run_at - clock_timestamp() || ': ' || last_error FROM jobs WHERE state <> 'done'")
	if err != nil {
		e.t.Fatal(err)
	}
	left, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		e.t.Fatal(err)
	}
	if len(left) > 0 {
		e.t.Fatalf("the sync is not finished:\n%s", strings.Join(left, "\n"))
	}
}

type person struct {
	e *env
	c *http.Client
}

func (e *env) visitor() *person {
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return &person{e, &http.Client{Jar: jar, Timeout: 20 * time.Second}}
}

// login goes through the whole OAuth flow, with the person's click on the
// login page of the fake GitHub.
func (e *env) login(user string) *person {
	e.t.Helper()
	p := e.visitor()
	p.c.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), e.cfg.WebURL) {
			q := req.URL.Query()
			q.Set("login", user)
			req.URL.RawQuery = q.Encode()
		}
		return nil
	}
	resp, err := p.c.Get(e.url + "/auth/login")
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // only read from
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		e.t.Fatalf("login of %s: %d %s", user, resp.StatusCode, b)
	}
	return p
}

func (p *person) do(method, path, body string, header ...string) (int, string) {
	p.e.t.Helper()
	req, err := http.NewRequest(method, p.e.url+path, strings.NewReader(body))
	if err != nil {
		p.e.t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := p.c.Do(req)
	if err != nil {
		p.e.t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // only read from
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		p.e.t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func (p *person) get(path string, into any) {
	p.e.t.Helper()
	code, body := p.do("GET", path, "")
	if code != 200 {
		p.e.t.Fatalf("GET %s: %d %s", path, code, body)
	}
	if err := json.Unmarshal([]byte(body), into); err != nil {
		p.e.t.Fatal(err)
	}
}

type findingList struct {
	Findings []struct {
		ID        string
		Rule      string
		Repo      string
		CanIgnore bool `json:"can_ignore"`
		Ignored   *struct {
			Reason, By string
			ID         int64
		}
	}
}

const rule = `# METADATA\n# title: Every node\n# custom:\n#   id: every-node\npackage blastmap.rules.all\n\nfinding contains {\"node\": n.key, \"message\": sprintf(\"%s %s\", [n.key, n.name]), \"note\": true} if some n in input.nodes\n`

// routes are all calls about one org.
func routes(org string) [][3]string {
	o := "/api/orgs/" + org
	return [][3]string{
		{"GET", o + "/findings", ""},
		{"GET", o + "/repos", ""},
		{"GET", o + "/nodes?q=", ""},
		{"GET", o + "/nodes?q=RIVAL_TOKEN", ""},
		{"GET", o + "/reach?node=" + url.QueryEscape("org:rival"), ""},
		{"GET", o + "/reach?node=" + url.QueryEscape("repo:rival/vault"), ""},
		{"GET", o + "/who?node=" + url.QueryEscape("package:npm/@rival/vault"), ""},
		{"GET", o + "/path?from=" + url.QueryEscape("action:rival-tools/ship@v1") + "&to=" + url.QueryEscape("repo:rival/vault"), ""},
		{"POST", o + "/ignores", `{"finding": "x", "reason": "because", "expires": "` + time.Now().AddDate(0, 0, 9).Format(time.DateOnly) + `"}`},
		{"DELETE", o + "/ignores/1", ""},
		{"GET", o + "/fixes", ""},
		{"GET", o + "/pulls", ""},
		{"POST", o + "/fixes/preview", `{"repo": "rival/vault", "pin": true}`},
		{"POST", o + "/fixes", `{"repo": "rival/vault", "pin": true, "base": "", "hash": ""}`},
		{"POST", o + "/playground", `{"source": "` + rule + `"}`},
	}
}

func TestEveryRouteNeedsLogin(t *testing.T) {
	e := setup(t)
	v := e.visitor()
	for _, r := range append(routes("rival"), [3]string{"GET", "/api/me"}, [3]string{"GET", "/api/rules"}) {
		if code, body := v.do(r[0], r[1], r[2]); code != 401 || strings.Contains(strings.ToLower(body), "vault") {
			t.Errorf("%s %s: %d %s", r[0], r[1], code, body)
		}
	}
	u, _ := url.Parse(e.url)
	v.c.Jar.SetCookies(u, []*http.Cookie{{Name: "blastmap_session", Value: "made-up"}})
	if code, _ := v.do("GET", "/api/me", ""); code != 401 {
		t.Errorf("a made-up session works: %d", code)
	}
}

// Nobody can learn anything about an org that they have no access to, not even
// that it uses BlastMap.
func TestOrgsAreSeparate(t *testing.T) {
	e := setup(t)
	// The owner of acme has every right there and none in rival.
	olivia, rita := e.login("olivia"), e.login("rita")
	missing := routes("no-such-org")
	for i, r := range routes("rival") {
		code, body := olivia.do(r[0], r[1], r[2])
		wantCode, want := olivia.do(missing[i][0], missing[i][1], missing[i][2])
		if code != 404 || code != wantCode || body != want {
			t.Errorf("%s %s: %d %s", r[0], r[1], code, body)
		}
	}
	// Asking about rival's nodes through the own org must not work either.
	for _, r := range routes("acme") {
		_, body := olivia.do(r[0], r[1], r[2])
		if low := strings.ToLower(body); strings.Contains(low, "vault") || strings.Contains(low, "rival") {
			t.Errorf("%s %s leaks: %s", r[0], r[1], body)
		}
	}
	// The same calls do return data to people who may see it.
	seen := ""
	for _, r := range routes("rival") {
		_, body := rita.do(r[0], r[1], r[2])
		seen += body
	}
	for _, want := range []string{"RIVAL_TOKEN", "rival/vault", "@rival/vault", "rival-tools/ship@v1", "More for the vault", "rival-tools/more@v1"} {
		if !strings.Contains(seen, want) {
			t.Errorf("rita does not see %s", want)
		}
	}
	var me struct {
		Orgs []struct{ Login, Role string }
	}
	olivia.get("/api/me", &me)
	if len(me.Orgs) != 1 || me.Orgs[0].Login != "acme" || me.Orgs[0].Role != "owner" {
		t.Errorf("me = %+v", me)
	}
}

// intern-kit is a member of acme and can write docs. The public repos sdk and
// actions are visible to every member. The private repos web and infra are not,
// and neither is anything that only they know, in any answer.
func TestPeopleSeeOnlyTheirRepos(t *testing.T) {
	e := setup(t)
	kit := e.login("intern-kit")
	all := ""
	o := "/api/orgs/acme"
	for _, r := range append(routes("acme"),
		[3]string{"GET", o + "/nodes?q=CLOUD"}, [3]string{"GET", o + "/reach?node=" + url.QueryEscape("user:intern-kit")},
		[3]string{"GET", o + "/reach?node=" + url.QueryEscape("action:cool-actions/publish-helper@v3")},
		[3]string{"GET", o + "/who?node=" + url.QueryEscape("package:npm/@acme/sdk")},
	) {
		_, body := kit.do(r[0], r[1], r[2])
		all += body + "\n"
	}
	if !strings.Contains(all, "acme/docs") {
		t.Fatal("intern-kit does not even see acme/docs")
	}
	for _, hidden := range []string{"acme/web", "acme/infra", "CLOUD_KEY", "DEPLOY_KEY", "production", "deploy.yml", "plan.yml"} {
		if strings.Contains(all, hidden) {
			t.Errorf("intern-kit sees %s", hidden)
		}
	}
	var repos struct{ Repos []struct{ Name string } }
	kit.get(o+"/repos", &repos)
	if len(repos.Repos) != 3 {
		t.Errorf("repos = %+v", repos)
	}

	// An outside collaborator sees one repo, and none of the facts about members.
	e.gh.AddUser("outsider")
	e.gh.Update(func() { e.gh.Docs.Collaborators["outsider"] = fakegithub.Pull })
	out := e.login("outsider")
	out.get(o+"/repos", &repos)
	if len(repos.Repos) != 1 || repos.Repos[0].Name != "acme/docs" {
		t.Errorf("repos of the outsider = %+v", repos)
	}
	all = ""
	for _, r := range append(routes("acme"), [3]string{"GET", o + "/nodes?q=dev-"}, [3]string{"GET", o + "/nodes?q=engineering"}) {
		_, body := out.do(r[0], r[1], r[2])
		if strings.HasSuffix(r[1], "/pulls") { // GitHub shows the author and the reviewers to every reader
			body = strings.NewReplacer(`"author":"intern-kit"`, "", `"user":"olivia"`, "", "approved by olivia", "").Replace(body)
		}
		all += body + "\n"
	}
	for _, hidden := range []string{"acme/web", "acme/infra", "acme/sdk", "dev-amir", "dev-bea", "olivia", "engineering", "NPM_TOKEN"} {
		if strings.Contains(all, hidden) {
			t.Errorf("the outsider sees %s", hidden)
		}
	}
}

// The picture says that its arrows show where an attack goes.
func TestPictureShowsOnlySteps(t *testing.T) {
	e := setup(t)
	bea := e.login("dev-bea")
	for path, want := range map[string]string{
		"/who?node=" + url.QueryEscape("secret:repo:acme/sdk/NPM_TOKEN"): "can_admin|user:olivia|org:acme|",
		"/reach?node=" + url.QueryEscape("user:olivia"):                  "can_admin|user:olivia|org:acme|",
	} {
		code, body := bea.do("GET", "/api/orgs/acme"+path, "")
		if code != 200 || !strings.Contains(body, want) {
			t.Fatalf("%s: %d, no %q in %s", path, code, want, body)
		}
		if strings.Contains(body, "member_of|user:dev-bea|org:acme|") || strings.Contains(body, "member_of|user:olivia|org:acme|") {
			t.Errorf("%s: being a member is drawn as a step", path)
		}
	}
}

func TestIgnore(t *testing.T) {
	e := setup(t)
	amir, olivia := e.login("dev-amir"), e.login("olivia")
	find := func(p *person, repo string) (string, *int64) {
		var l findingList
		p.get("/api/orgs/acme/findings", &l)
		for _, f := range l.Findings {
			if f.Repo == repo && f.Rule == "unpinned-action" {
				if f.Ignored != nil {
					return f.ID, &f.Ignored.ID
				}
				return f.ID, nil
			}
		}
		t.Fatalf("no unpinned-action finding in %s", repo)
		return "", nil
	}
	post := func(p *person, id, reason string, days int) (int, string) {
		b, _ := json.Marshal(map[string]string{"finding": id, "reason": reason, "expires": time.Now().UTC().AddDate(0, 0, days).Format(time.DateOnly)})
		return p.do("POST", "/api/orgs/acme/ignores", string(b))
	}
	sdk, _ := find(amir, "acme/sdk")
	for _, tt := range []struct {
		name, id, reason string
		days, want       int
	}{
		{"no reason", sdk, "  ", 9, 400},
		{"already over", sdk, "we trust them", -3, 400},
		{"too long", sdk, "we trust them", 500, 400},
		{"unknown finding", "bm-000", "we trust them", 9, 404},
	} {
		if code, body := post(amir, tt.id, tt.reason, tt.days); code != tt.want {
			t.Errorf("%s: %d %s", tt.name, code, body)
		}
	}
	if code, body := post(amir, sdk, "we trust them", 30); code != 200 {
		t.Fatal(code, body)
	}
	_, row := find(olivia, "acme/sdk")
	if row == nil {
		t.Fatal("the finding is not ignored for others")
	}
	path := "/api/orgs/acme/ignores/" + jsonNumber(*row)
	// rita has no access to acme, intern-kit cannot write acme/sdk.
	for _, who := range []string{"rita", "intern-kit"} {
		if code, _ := e.login(who).do("DELETE", path, ""); code != 404 {
			t.Errorf("%s: %d", who, code)
		}
	}
	if code, _ := e.login("rita").do("DELETE", strings.Replace(path, "acme", "rival", 1), ""); code != 404 {
		t.Errorf("an ignore of acme can be deleted through rival: %d", code)
	}
	if code, body := olivia.do("DELETE", path, ""); code != 200 {
		t.Fatal(code, body)
	}
	if _, row := find(amir, "acme/sdk"); row != nil {
		t.Error("the finding is still ignored")
	}
	// Someone who can read but not write a repo cannot ignore its findings.
	e.gh.Update(func() { e.gh.SDK.Collaborators["intern-kit"] = fakegithub.Pull })
	kit := e.login("intern-kit")
	if id, _ := find(kit, "acme/sdk"); id == sdk {
		if code, _ := post(kit, id, "I am only reading", 9); code != 403 {
			t.Errorf("reader can ignore: %d", code)
		}
	} else {
		t.Errorf("finding ids differ between viewers: %s and %s", id, sdk)
	}
}

func jsonNumber(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestWritesFromOtherSites(t *testing.T) {
	e := setup(t)
	olivia := e.login("olivia")
	for _, h := range [][]string{{"Origin", "https://evil.example"}, {"Sec-Fetch-Site", "cross-site"}, {"Origin", "null"}} {
		if code, _ := olivia.do("POST", "/auth/logout", "", h...); code != 403 {
			t.Errorf("%v: %d", h, code)
		}
	}
	if code, _ := olivia.do("GET", "/api/me", ""); code != 200 {
		t.Error("the session ended")
	}
	if code, _ := olivia.do("POST", "/auth/logout", "", "Origin", e.url); code != 204 {
		t.Error("logout from the own site does not work")
	}
	if code, _ := olivia.do("GET", "/api/me", ""); code != 401 {
		t.Error("the session works after logout")
	}
}

func TestLogin(t *testing.T) {
	e := setup(t)
	olivia := e.login("olivia")
	u, _ := url.Parse(e.url)
	cookie := olivia.c.Jar.Cookies(u)[0].Value
	var row struct{ hash, token []byte }
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT id_hash, access_token FROM sessions").Scan(&row.hash, &row.token); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(row.hash, []byte(cookie)) || bytes.Contains(row.token, []byte("ghu_")) {
		t.Error("the database holds a usable session id or token")
	}
	// A callback with a state that this browser did not start is refused.
	v := e.visitor()
	if code, _ := v.do("GET", "/auth/callback?code=x&state=y", ""); code != 400 {
		t.Errorf("callback without cookie: %d", code)
	}
	v.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := v.c.Get(e.url + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	c := resp.Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/auth" {
		t.Errorf("cookie = %+v", c)
	}
	to, _ := url.Parse(resp.Header.Get("Location"))
	if to.Query().Get("code_challenge_method") != "S256" || to.Query().Get("state") == "" {
		t.Errorf("authorize URL = %s", to)
	}
	if code, _ := v.do("GET", "/auth/callback?code=x&state=wrong", ""); code != 400 {
		t.Errorf("callback with a wrong state: %d", code)
	}
	// Another name of the same server leads to the configured one, but only
	// once, because a proxy may change the name on every request.
	for path, want := range map[string]string{"/auth/login": e.url + "/auth/login?moved=1", "/auth/login?moved=1": e.cfg.WebURL + "/login/oauth/authorize?"} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, e.url+path, nil)
		req.Host = "evil.example"
		resp, err := v.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if to := resp.Header.Get("Location"); !strings.HasPrefix(to, want) || strings.Contains(to, "evil") {
			t.Errorf("%s leads to %s", path, to)
		}
	}
}

// Somebody who clicks Cancel on GitHub comes back without a code.
func TestCancelledLogin(t *testing.T) {
	e := setup(t)
	v := e.visitor()
	v.c.CheckRedirect = func(req *http.Request, _ []*http.Request) error {
		if strings.HasPrefix(req.URL.String(), e.cfg.WebURL) {
			q := req.URL.Query()
			q.Set("cancel", "1")
			req.URL.RawQuery = q.Encode()
		}
		return nil
	}
	code, body := v.do("GET", "/auth/login", "")
	if code != 403 || !strings.Contains(body, "cancelled") || !strings.Contains(body, `<a href="/">`) {
		t.Errorf("%d %s", code, body)
	}
	if strings.Contains(body, "denied your application") {
		t.Error("the page repeats text from the address")
	}
	if code, _ := v.do("GET", "/api/me", ""); code != 401 {
		t.Errorf("signed in after a cancelled login: %d", code)
	}
	var sessions int
	if err := e.st.Pool.QueryRow(t.Context(), "SELECT count(*) FROM sessions").Scan(&sessions); err != nil || sessions != 0 {
		t.Errorf("%d sessions, %v", sessions, err)
	}
	e.login("olivia") // the next try works
}

// When GitHub takes access away, BlastMap follows after AccessTTL at the latest.
// A new login asks GitHub again, which is what this test uses.
func TestLostAccess(t *testing.T) {
	e := setup(t)
	kit := e.login("intern-kit")
	if code, _ := kit.do("GET", "/api/orgs/acme/findings", ""); code != 200 {
		t.Fatal(code)
	}
	e.gh.Update(func() {
		delete(e.gh.Docs.Collaborators, "intern-kit")
		e.gh.Org.Members = []string{"dev-amir", "dev-bea"}
	})
	kit = e.login("intern-kit")
	if code, _ := kit.do("GET", "/api/orgs/acme/findings", ""); code != 404 {
		t.Errorf("still has access: %d", code)
	}
}

// An org that was missing in the last answer from GitHub may be there now: the
// app was just installed or is active again. Nobody should wait for AccessTTL.
func TestNewAccess(t *testing.T) {
	e := setup(t, func(d *server.Deps) { d.AccessRetry = time.Nanosecond })
	suspend := func(on bool) {
		t.Helper()
		e.gh.Suspend(e.in, on)
		if err := orgsync.QueueInstallations(t.Context(), e.st.Queries); err != nil {
			t.Fatal(err)
		}
		if err := e.w.Drain(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	olivia := e.login("olivia")
	for _, step := range []struct {
		suspended bool
		code      int
	}{{false, 200}, {true, 404}, {false, 200}} {
		suspend(step.suspended)
		if code, body := olivia.do("GET", "/api/orgs/acme/findings", ""); code != step.code {
			t.Errorf("suspended %v: %d %.200s", step.suspended, code, body)
		}
		if _, body := olivia.do("GET", "/api/me", ""); strings.Contains(body, `"acme"`) == step.suspended {
			t.Errorf("suspended %v: %s", step.suspended, body)
		}
		if step.suspended {
			olivia = e.login("olivia") // now the kept answer is without the org
			olivia.do("GET", "/api/me", "")
		}
	}
}

// Asking for orgs that do not exist must not cause a call to GitHub each time.
func TestUnknownOrg(t *testing.T) {
	e := setup(t, func(d *server.Deps) { d.AccessRetry = time.Minute })
	calls := func() (n int) {
		for _, r := range e.gh.Requests() {
			if strings.HasPrefix(r, "GET /user/installations") {
				n++
			}
		}
		return n
	}
	olivia := e.login("olivia")
	olivia.do("GET", "/api/me", "")
	before := calls()
	for range 5 {
		if code, _ := olivia.do("GET", "/api/orgs/nobody/findings", ""); code != 404 {
			t.Error(code)
		}
	}
	if n := calls() - before; before == 0 || n != 0 {
		t.Errorf("%d calls before, %d more for an unknown org", before, n)
	}
}

// After the encryption key was replaced, people have to sign in again. They
// must not be stuck on an error page.
func TestNewEncryptionKey(t *testing.T) {
	e := setup(t)
	olivia := e.login("olivia")
	if _, err := e.st.Pool.Exec(context.Background(), "UPDATE sessions SET access_token = set_byte(access_token, 20, 255 - get_byte(access_token, 20))"); err != nil {
		t.Fatal(err)
	}
	if code, body := olivia.do("GET", "/api/me", ""); code != 401 {
		t.Fatal(code, body)
	}
	var left int
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT count(*) FROM sessions").Scan(&left); err != nil || left != 0 {
		t.Errorf("%d sessions left, %v", left, err)
	}
	if code, body := e.login("olivia").do("GET", "/api/me", ""); code != 200 {
		t.Error(code, body)
	}
}

func TestTokenRefresh(t *testing.T) {
	e := setup(t)
	olivia := e.login("olivia")
	if _, err := e.st.Pool.Exec(context.Background(), "UPDATE sessions SET token_expires_at = now()"); err != nil {
		t.Fatal(err)
	}
	if code, body := olivia.do("GET", "/api/me", ""); code != 200 {
		t.Fatal(code, body)
	}
	var left time.Time
	if err := e.st.Pool.QueryRow(context.Background(), "SELECT token_expires_at FROM sessions").Scan(&left); err != nil || time.Until(left) < time.Hour {
		t.Errorf("the token was not renewed: %v %v", left, err)
	}
	expire := func() {
		if _, err := e.st.Pool.Exec(context.Background(), "UPDATE sessions SET token_expires_at = now()"); err != nil {
			t.Fatal(err)
		}
	}
	// A preview asks GitHub again, whatever is cached.
	preview := func(p *person) (int, string) {
		return p.do("POST", "/api/orgs/acme/fixes/preview", `{"repo":"acme/docs","pin":true}`)
	}

	// A refresh token works only once, but a browser sends several requests, and
	// they can end up at different servers.
	h, err := server.New(e.dep)
	if err != nil {
		t.Fatal(err)
	}
	second := httptest.NewServer(h)
	defer second.Close()
	e2 := *e
	e2.url = second.URL
	for range 5 {
		expire()
		codes := make(chan string, 8)
		for i := range 8 {
			go func() {
				p := olivia
				if i%2 == 0 {
					p = &person{&e2, olivia.c}
				}
				code, text := preview(p)
				codes <- fmt.Sprint(code, " ", text)
			}()
		}
		for range 8 {
			// 429 only means that too many previews run at the same time.
			if got := <-codes; !strings.HasPrefix(got, "200") && !strings.HasPrefix(got, "429") {
				t.Errorf("a parallel request failed: %s", got)
			}
		}
	}

	// An outage of GitHub is not a reason to sign in again.
	expire()
	e.gh.Fail(fakegithub.Failure{Path: "/login/oauth/access_token", Status: 503, Times: 1})
	if code, body := preview(olivia); code != 500 {
		t.Errorf("during the outage: %d %s", code, body)
	}
	if code, body := preview(olivia); code != 200 {
		t.Errorf("after the outage: %d %s", code, body)
	}
	// A refresh token that GitHub does not accept ends it.
	expire()
	e.gh.Fail(fakegithub.Failure{Path: "/login/oauth/access_token", Status: 200, Body: `{"error": "bad_refresh_token"}`, Times: 1})
	if code, body := preview(olivia); code != 401 {
		t.Errorf("a refused refresh token: %d %s", code, body)
	}
}

// A GitHub that does not answer must not take the database connections of
// everybody else.
func TestHangingRefresh(t *testing.T) {
	e := setup(t)
	people := []*person{e.login("olivia"), e.login("dev-amir"), e.login("dev-bea"), e.login("intern-kit")}
	if _, err := e.st.Pool.Exec(context.Background(), "UPDATE sessions SET token_expires_at = now()"); err != nil {
		t.Fatal(err)
	}
	small, err := store.Open(context.Background(), e.st.Pool.Config().ConnString()+"?pool_max_conns=3")
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	dep := e.dep
	dep.Store = small
	h, err := server.New(dep)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	e2 := *e
	e2.url = srv.URL

	hangs, answers, updated := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		defer close(updated)
		e.gh.Update(func() { close(hangs); <-answers })
	}()
	<-hangs
	codes := make(chan int, len(people))
	for _, p := range people {
		go func() {
			code, _ := (&person{&e2, p.c}).do("GET", "/api/me", "")
			codes <- code
		}()
	}
	for start := time.Now(); small.Pool.Stat().AcquiredConns() < 2 && time.Since(start) < 10*time.Second; {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(300 * time.Millisecond) // the others arrive as well
	quick := &http.Client{Timeout: 5 * time.Second}
	if resp, err := quick.Get(srv.URL + "/healthz"); err != nil {
		t.Error("the server is stuck:", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("health: %d", resp.StatusCode)
		}
	}
	close(answers)
	<-updated
	for range people {
		if code := <-codes; code != 200 {
			t.Errorf("after GitHub answered: %d", code)
		}
	}
}

func TestHeadersAndPages(t *testing.T) {
	e := setup(t)
	resp, err := http.Get(e.url + "/acme/findings")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck // only read from
	if resp.StatusCode != http.StatusOK || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("%d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
		t.Errorf("CSP = %q", csp)
	}
	for path, want := range map[string]int{"/healthz": 200, "/assets/none.js": 404, "/api/none": 404, "/assets/../../../go.mod": 200} {
		code, body := e.visitor().do("GET", path, "")
		if code != want || strings.Contains(body, "module blastmap") {
			t.Errorf("%s: %d", path, code)
		}
	}
}
