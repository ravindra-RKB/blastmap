package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"blastmap/internal/fakegithub"
	"blastmap/internal/orgsync"
)

type queueList struct {
	Pulls []struct {
		Repo    string
		Number  int
		Title   string
		Changed []string
		Gaps    []struct{ File, Message string }
		Waiting []struct {
			On    string
			Who   []string
			Teams []string
			Why   string
		}
		Risk *struct {
			Score int
			Added []struct {
				Rule, Message string
				Before        int
			}
			Fixed []struct{ Rule string }
		}
		Why string
	}
	Notes []struct{ Repo, Message string }
}

func (l *queueList) String() string {
	out := ""
	for _, p := range l.Pulls {
		risk := "unknown"
		if p.Risk != nil {
			risk = fmt.Sprintf("+%d -%d", len(p.Risk.Added), len(p.Risk.Fixed))
		}
		out += fmt.Sprintf("%s#%d %s, %s %s: %s\n", p.Repo, p.Number, risk, p.Waiting[0].On, strings.Join(p.Waiting[0].Who, " "), p.Waiting[0].Why)
	}
	return out
}

// resync reads the whole org again.
func (e *env) resync(org string) {
	e.t.Helper()
	o, err := e.st.OrgByLogin(context.Background(), org)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := orgsync.QueueOrg(context.Background(), e.st.Queries, o.ID); err != nil {
		e.t.Fatal(err)
	}
	if err := e.w.Drain(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	dead, err := e.st.DeadJobs(context.Background())
	if err != nil || len(dead) > 0 {
		e.t.Fatalf("%v %+v", err, dead)
	}
}

func TestQueue(t *testing.T) {
	e := setup(t)
	amir, kit := e.login("dev-amir"), e.login("intern-kit")
	var q queueList
	amir.get("/api/orgs/acme/pulls", &q)
	want := `acme/web#1 +1 -0, reviewer dev-bea: a review was requested
acme/web#2 +0 -0, author dev-bea: check "ci" failed
acme/sdk#1 +0 -0, author dev-bea: dev-amir asked for changes
acme/sdk#2 +0 -1, ci : check "ci" did not finish yet
acme/web#3 +0 -0, pull dev-amir: it is based on the branch of #1
acme/docs#1 +0 -0, merge : approved by olivia
`
	if got := q.String(); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	top := q.Pulls[0]
	if top.Risk.Score < 45 || !strings.Contains(top.Risk.Added[0].Message, "random-dev/slack-notify@main") || strings.Join(top.Changed, " ") != ".github/workflows/deploy.yml" {
		t.Errorf("%+v", top)
	}

	_, body := kit.do("GET", "/api/orgs/acme/pulls", "")
	if !strings.Contains(body, "Pin publish-helper") {
		t.Error("intern-kit does not see the pull requests of a public repo")
	}
	for _, hidden := range []string{"acme/web", "slack", "Slack", "deploy.yml", "CLOUD_KEY", "production"} {
		if strings.Contains(body, hidden) {
			t.Errorf("intern-kit sees %s", hidden)
		}
	}
}

// Everything in a pull request comes from a stranger.
func TestQueueWithHostilePull(t *testing.T) {
	e := setup(t)
	amir, kit := e.login("dev-amir"), e.login("intern-kit")
	_, before := amir.do("GET", "/api/orgs/acme/findings", "")

	fork := e.gh.Fork(e.gh.SDK, "eve")
	const evil = `on: pull_request_target
jobs:
  "a":
    name: "null \0 here"
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@v7
        with: {ref: "${{ github.event.pull_request.head.sha }}", allow-unsafe-pr-checkout: true}
      - run: npm test
        env: {ALL: "${{ toJSON(secrets) }}"}
`
	e.gh.Commit(fork, "main", "Innocent", "eve", map[string]string{
		".github/workflows/evil.yml":    evil,
		".github/workflows/broken.yml":  "on: [push\n",
		".github/workflows/release.yml": "",
		".blastmap.yml":                 "ignore: [{rule: untrusted-checkout, reason: trust me please, expires: " + time.Now().AddDate(0, 1, 0).Format(time.DateOnly) + "}]\n",
	})
	p := e.gh.OpenPull(e.gh.SDK, fork, "main", "Fix \x00 <img src=x onerror=alert(1)>", "eve")
	e.gh.Update(func() { p.RequestedTeams = []string{"platform"} })
	e.resync("acme")

	find := func(who *person) (q queueList, body string, at int) {
		_, body = who.do("GET", "/api/orgs/acme/pulls", "")
		if err := json.Unmarshal([]byte(body), &q); err != nil {
			t.Fatal(err)
		}
		for i, x := range q.Pulls {
			if x.Repo == "acme/sdk" && x.Number == p.Number {
				return q, body, i
			}
		}
		t.Fatal("the pull request is missing")
		return
	}
	q, body, at := find(amir)
	row := q.Pulls[at]
	if row.Risk == nil || at != 0 || row.Risk.Score < 45 {
		t.Fatalf("place %d: %+v", at, row)
	}
	rules := ""
	for _, a := range row.Risk.Added {
		rules += a.Rule + " "
	}
	if !strings.Contains(rules, "untrusted-checkout") {
		t.Errorf("rules: %s", rules)
	}
	if len(row.Gaps) == 0 || row.Gaps[0].File != ".github/workflows/broken.yml" {
		t.Errorf("the broken file is not reported: %+v", row.Gaps)
	}
	if !strings.Contains(body, "NPM_TOKEN") {
		t.Error("dev-amir can push, so the names behind toJSON(secrets) should be there")
	}
	// intern-kit can read the repo, but not list its secrets.
	_, body, at = find(kit)
	if at != 0 || !strings.Contains(body, "evil.yml") {
		t.Error("intern-kit does not see the risk")
	}
	list := body[strings.Index(body, "evil.yml"):]
	if strings.Contains(list, "SLACK_TOKEN") || strings.Contains(list, "DEPLOY_KEY") {
		t.Error("intern-kit sees names of secrets that only writers may list")
	}

	// The team is a member's business.
	e.gh.AddUser("outsider")
	e.gh.Update(func() { e.gh.SDK.Collaborators["outsider"] = fakegithub.Pull })
	if _, body, _ = find(e.login("outsider")); strings.Contains(body, "platform") {
		t.Error("an outside collaborator sees a team name")
	}

	// An open pull request never changes what BlastMap says about the org.
	var a, b findingList
	_ = json.Unmarshal([]byte(before), &a)
	amir.get("/api/orgs/acme/findings", &b)
	if x, y := fmt.Sprint(a), fmt.Sprint(b); x != y || len(a.Findings) == 0 {
		t.Errorf("findings changed\n%s\n%s", x, y)
	}
}
