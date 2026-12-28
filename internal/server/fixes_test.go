package server_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"blastmap/internal/fakegithub"
)

type preview struct {
	Repo, Branch, Base, Hash, Diff, Body string
	Edits                                []struct{ Kind, File, Before, After, Note string }
	Skipped                              []struct{ What, Reason string }
}

const release = ".github/workflows/release.yml"

func (p *person) preview(repo string) preview {
	p.e.t.Helper()
	code, body := p.do("POST", "/api/orgs/acme/fixes/preview", `{"repo": "`+repo+`", "pin": true, "permissions": true}`)
	if code != 200 {
		p.e.t.Fatalf("preview: %d %s", code, body)
	}
	var out preview
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		p.e.t.Fatal(err)
	}
	return out
}

func (p *person) approve(v preview) (int, string) {
	b, _ := json.Marshal(map[string]any{"repo": v.Repo, "pin": true, "permissions": true, "base": v.Base, "hash": v.Hash})
	return p.do("POST", "/api/orgs/acme/fixes", string(b))
}

func TestFixPullRequest(t *testing.T) {
	e := setup(t)
	amir := e.login("dev-amir")
	before := e.gh.Read(e.gh.SDK, "main", release)
	main := e.gh.Ref(e.gh.SDK, "refs/heads/main")
	pulls := len(e.gh.Pulls(e.gh.SDK))
	refs := e.gh.Refs(e.gh.SDK)

	v := amir.preview("acme/sdk")
	sha := e.gh.Ref(e.gh.Upstream, "refs/tags/v3.1.0")
	want := strings.Replace(before, "cool-actions/publish-helper@v3", "cool-actions/publish-helper@"+sha+" # v3.1.0", 1)
	if len(v.Edits) != 1 || v.Edits[0].Note != "v3.1.0" || v.Base != main || !strings.Contains(v.Diff, "+      - uses: cool-actions/publish-helper@"+sha+" # v3.1.0\n") {
		t.Fatalf("preview = %+v", v)
	}
	// The repo is public. The text must not tell strangers what can be attacked.
	for _, private := range []string{"NPM_TOKEN", "acme/web", "production", "CLOUD_KEY", "@acme/sdk"} {
		if strings.Contains(v.Body, private) {
			t.Errorf("the pull request text mentions %s", private)
		}
	}
	wrong := v
	wrong.Hash = strings.Repeat("0", 64)
	if code, body := amir.approve(wrong); code != 409 {
		t.Errorf("wrong hash: %d %s", code, body)
	}
	if len(e.gh.Refs(e.gh.SDK)) != len(refs) || len(e.gh.Pulls(e.gh.SDK)) != pulls {
		t.Fatal("something was written before the approval")
	}

	code, body := amir.approve(v)
	if code != 200 {
		t.Fatal(code, body)
	}
	list := e.gh.Pulls(e.gh.SDK)
	if len(list) != pulls+1 {
		t.Fatalf("%d pull requests", len(list))
	}
	pr := list[len(list)-1]
	if pr.BaseRef != "main" || !strings.HasPrefix(pr.HeadRef, "blastmap/fix-") || pr.Author != "app-2[bot]" || pr.Body != v.Body || !strings.Contains(pr.Body, "`dev-amir`") {
		t.Errorf("pull request = %+v", pr)
	}
	if got := e.gh.Read(e.gh.SDK, pr.HeadRef, release); got != want {
		t.Errorf("content of the branch:\n%s", got)
	}
	if got := e.gh.Read(e.gh.SDK, pr.HeadRef, "package.json"); got != e.gh.Read(e.gh.SDK, "main", "package.json") {
		t.Error("another file changed")
	}
	if e.gh.Ref(e.gh.SDK, "refs/heads/main") != main {
		t.Error("the default branch moved")
	}
	// A second click, or a second person, gets the same pull request.
	if code, again := e.login("olivia").approve(v); code != 200 || again != body {
		// The text names the person, the change does not.
		t.Errorf("second approval: %d %s, first %s", code, again, body)
	}
	if n := len(e.gh.Pulls(e.gh.SDK)); n != pulls+1 {
		t.Errorf("%d pull requests after the second approval", n)
	}
	var out struct {
		Pulls []struct {
			Repo, ApprovedBy string
			By               string `json:"approved_by"`
		}
		Repos   []string
		Enabled bool
	}
	amir.get("/api/orgs/acme/fixes", &out)
	if len(out.Pulls) != 1 || out.Pulls[0].By != "dev-amir" || !out.Enabled || strings.Join(out.Repos, " ") != "acme/sdk acme/web" {
		t.Errorf("list = %+v", out)
	}
	e.login("intern-kit").get("/api/orgs/acme/fixes", &out)
	if strings.Join(out.Repos, " ") != "acme/docs" {
		t.Errorf("repos of intern-kit = %v", out.Repos)
	}
}

func TestFixNeedsAFreshApproval(t *testing.T) {
	for name, change := range map[string]func(e *env){
		"new commit on the default branch": func(e *env) {
			e.gh.Commit(e.gh.SDK, "main", "Other work", "dev-amir", map[string]string{"x": "y"})
		},
		"the tag moved": func(e *env) {
			e.gh.Commit(e.gh.Upstream, "main", "Evil", "cool-dev", map[string]string{"action.yml": "runs: {using: composite, steps: []}\n"})
			e.gh.Branch(e.gh.Upstream, "refs/tags/v3", "main")
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			amir := e.login("dev-amir")
			v := amir.preview("acme/sdk")
			refs := len(e.gh.Refs(e.gh.SDK))
			change(e)
			if code, body := amir.approve(v); code != 409 || !strings.Contains(body, "approve again") {
				t.Errorf("%d %s", code, body)
			}
			if len(e.gh.Refs(e.gh.SDK)) != refs {
				t.Error("a branch was created")
			}
		})
	}
}

func TestFixAccess(t *testing.T) {
	e := setup(t)
	amir := e.login("dev-amir")
	v := amir.preview("acme/sdk")
	kit := e.login("intern-kit")
	body := `{"repo": "acme/sdk", "pin": true}`
	if code, got := kit.do("POST", "/api/orgs/acme/fixes/preview", body); code != 403 {
		t.Errorf("a reader can preview: %d %s", code, got)
	}
	if code, got := kit.approve(v); code != 403 {
		t.Errorf("a reader can approve: %d %s", code, got)
	}
	if code, got := kit.do("POST", "/api/orgs/acme/fixes/preview", `{"repo": "acme/web", "pin": true}`); code != 404 || strings.Contains(got, "web") {
		t.Errorf("a hidden repo: %d %s", code, got)
	}
	// Access that ended a second ago counts, although the access list is cached.
	e.gh.Update(func() {
		for _, team := range e.gh.Org.Teams {
			delete(team.Repos, "sdk")
		}
	})
	if code, got := amir.approve(v); code != 403 {
		t.Errorf("approval after losing access: %d %s", code, got)
	}
	// Another site cannot approve in the name of a signed-in person.
	olivia := e.login("olivia")
	b, _ := json.Marshal(map[string]any{"repo": v.Repo, "pin": true, "permissions": true, "base": v.Base, "hash": v.Hash})
	if code, _ := olivia.do("POST", "/api/orgs/acme/fixes", string(b), "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site"); code != http.StatusForbidden {
		t.Errorf("cross-site approval: %d", code)
	}
	// The app is not installed on rival.
	rita := e.login("rita")
	code, got := rita.do("POST", "/api/orgs/rival/fixes/preview", `{"repo": "rival/vault", "pin": true}`)
	if code != 200 {
		t.Fatal(code, got)
	}
	var rv preview
	if err := json.Unmarshal([]byte(got), &rv); err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(map[string]any{"repo": rv.Repo, "pin": true, "base": rv.Base, "hash": rv.Hash})
	if code, got := rita.do("POST", "/api/orgs/rival/fixes", string(b)); code != 409 || !strings.Contains(got, "not installed") {
		t.Errorf("without the app: %d %s", code, got)
	}
	if len(rv.Skipped) != 1 || !strings.Contains(rv.Skipped[0].Reason, "no tag or branch") {
		t.Errorf("skipped = %+v", rv.Skipped)
	}
}

func TestFixAfterFailures(t *testing.T) {
	e := setup(t)
	amir := e.login("dev-amir")
	v := amir.preview("acme/sdk")
	pulls := len(e.gh.Pulls(e.gh.SDK))
	// The branch is created, then GitHub fails.
	e.gh.Fail(fakegithub.Failure{Path: "/repos/acme/sdk/pulls", Status: 502, Body: "{}", Times: 1})
	if code, _ := amir.approve(v); code != 500 {
		t.Fatalf("GitHub failed, but the answer is %d", code)
	}
	if code, body := amir.approve(v); code != 200 {
		t.Fatal(code, body)
	}
	if n := len(e.gh.Pulls(e.gh.SDK)); n != pulls+1 {
		t.Errorf("%d pull requests", n)
	}
}

func TestFixNeverTouchesForeignBranches(t *testing.T) {
	e := setup(t)
	amir := e.login("dev-amir")
	v := amir.preview("acme/sdk")
	branch := "blastmap/fix-" + v.Hash[:16]
	e.gh.Branch(e.gh.SDK, "refs/heads/"+branch, "main")
	e.gh.Commit(e.gh.SDK, branch, "Something else", "dev-amir", map[string]string{"x": "y"})
	was := e.gh.Ref(e.gh.SDK, "refs/heads/"+branch)
	if code, body := amir.approve(v); code != 409 || !strings.Contains(body, "already exists") {
		t.Errorf("%d %s", code, body)
	}
	if e.gh.Ref(e.gh.SDK, "refs/heads/"+branch) != was {
		t.Error("the branch was changed")
	}
}

// Actions in private repos of the org must not be readable through a preview.
func TestFixHidesPrivateActions(t *testing.T) {
	e := setup(t)
	e.gh.Commit(e.gh.Docs, "main", "Use an internal action", "intern-kit", map[string]string{
		".github/workflows/i.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: acme/infra/x@main\n",
	})
	kit := e.login("intern-kit")
	_, body := kit.do("POST", "/api/orgs/acme/fixes/preview", `{"repo": "acme/docs", "pin": true, "all_actions": true}`)
	if strings.Contains(body, e.gh.Ref(e.gh.Infra, "refs/heads/main")) || !strings.Contains(body, "do not have access") {
		t.Error(body)
	}
	_, body = kit.do("GET", "/api/orgs/acme/path?from="+url.QueryEscape("repo:acme/infra")+"&to=x", "")
	if strings.Contains(body, "infra") {
		t.Error(body)
	}
}
