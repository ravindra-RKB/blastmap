package fakegithub

import (
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const pinned = "0123456789abcdef0123456789abcdef01234567"

// Demo is a made-up org with one good example of every attack path.
type Demo struct {
	*Server
	Org                          *Org
	SDK, Web, Tools, Infra, Docs *Repo
	Upstream                     *Repo
}

// NewDemo builds the demo org "acme".
func NewDemo() *Demo {
	s := New()
	d := &Demo{Server: s}
	clock := time.Now().Add(-9 * 24 * time.Hour)
	s.now = func() time.Time { return clock }

	d.Upstream = s.AddRepo("cool-actions", "publish-helper", false, map[string]string{
		"action.yml": "name: Publish helper\ndescription: Test data\nruns:\n  using: composite\n  steps:\n    - run: echo publishing\n      shell: bash\n",
	})
	s.Branch(d.Upstream, "refs/tags/v3", "main")
	s.Commit(d.Upstream, "main", "Release v3.1.0", "cool-dev", map[string]string{"README.md": "Test data\n"})
	s.Branch(d.Upstream, "refs/tags/v3", "main")
	s.Branch(d.Upstream, "refs/tags/v3.1.0", "main")

	checkout := s.AddRepo("actions", "checkout", false, map[string]string{
		"action.yml": "name: Checkout\ndescription: Test data\nruns:\n  using: node24\n  main: dist/index.js\n",
	})
	s.Branch(checkout, "refs/tags/"+pinned, "main")
	s.AddRepo("random-dev", "slack-notify", false, map[string]string{
		"action.yml": "name: Slack notify\ndescription: Test data\nruns:\n  using: node24\n  main: index.js\n",
	})

	d.Org = s.AddOrg("acme", []string{"olivia"}, []string{"dev-amir", "dev-bea", "intern-kit"})
	d.Org.Secrets = map[string][]string{"SLACK_TOKEN": nil, "DEPLOY_KEY": {"infra"}}

	d.SDK = s.AddRepo("acme", "sdk", false, map[string]string{
		"package.json": "{\n  \"name\": \"@acme/sdk\",\n  \"version\": \"2.4.0\"\n}\n",
		".github/workflows/release.yml": `name: Release
on:
  push:
    tags: ["v*"]
permissions:
  contents: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + pinned + ` # v7.0.1
      - uses: cool-actions/publish-helper@v3
      - run: npm ci
      - run: npm publish
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
`,
	})
	d.SDK.Secrets = []string{"NPM_TOKEN"}

	d.Web = s.AddRepo("acme", "web", true, map[string]string{
		"package.json": "{\n  \"name\": \"web\",\n  \"private\": true,\n  \"dependencies\": {\n    \"@acme/sdk\": \"^2.4.0\"\n  }\n}\n",
		".github/workflows/deploy.yml": `name: Deploy
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  deploy:
    runs-on: ubuntu-latest
    environment: production
    steps:
      - uses: actions/checkout@` + pinned + ` # v7.0.1
      - run: npm install
      - run: ./scripts/deploy.sh
        env:
          CLOUD_KEY: ${{ secrets.CLOUD_KEY }}
`,
		"scripts/deploy.sh": "echo deploy\n",
	})
	d.Web.Envs["production"] = &Env{Secrets: []string{"CLOUD_KEY"}}

	d.Tools = s.AddRepo("acme", "actions", false, map[string]string{
		"setup/action.yml": "name: Setup\ndescription: Test data\nruns:\n  using: composite\n  steps:\n    - run: echo setup\n      shell: bash\n",
	})
	s.Branch(d.Tools, "refs/tags/v1", "main")

	d.Infra = s.AddRepo("acme", "infra", true, map[string]string{
		".github/workflows/plan.yml": `name: Plan
on:
  push:
permissions:
  contents: read
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + pinned + ` # v7.0.1
      - uses: acme/actions/setup@v1
      - run: ./plan.sh
        env:
          KEY: ${{ secrets.DEPLOY_KEY }}
`,
	})
	d.Docs = s.AddRepo("acme", "docs", false, map[string]string{
		".github/workflows/triage.yml": `name: Triage
on:
  issues:
    types: [opened]
permissions:
  issues: write
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - run: echo "New issue ${{ github.event.issue.title }}"
      - run: ./notify.sh
        env:
          SLACK: ${{ secrets.SLACK_TOKEN }}
`,
	})
	s.AddTeam(d.Org, "engineering", "", []string{"dev-amir"}, map[string]Role{"sdk": Push, "web": Push})
	s.AddTeam(d.Org, "platform", "engineering", []string{"dev-bea"}, map[string]Role{"actions": Admin, "infra": Push})
	d.Docs.Collaborators["intern-kit"] = Push
	d.demoPulls(&clock)
	s.now = time.Now
	return d
}

// demoPulls opens pull requests with different risks and different blockers.
func (d *Demo) demoPulls(clock *time.Time) {
	s := d.Server
	day := func(n int) { *clock = time.Now().Add(-time.Duration(n) * 24 * time.Hour) }
	open := func(r *Repo, branch, title, author string, files map[string]string) *PullRequest {
		s.Branch(r, "refs/heads/"+branch, "main")
		s.Commit(r, branch, title, author, files)
		return s.OpenPull(r, r, branch, title, author)
	}
	check := func(p *PullRequest, status, conclusion string) {
		p.HeadRepo.Checks[p.HeadSHA()] = []Check{{"ci", status, conclusion}}
	}
	review := func(p *PullRequest, user, state string) {
		p.Reviews = append(p.Reviews, Review{user, state, p.HeadSHA(), *clock})
	}
	deploy := s.Read(d.Web, "main", ".github/workflows/deploy.yml")

	day(6)
	risky := open(d.Web, "notify", "Notify Slack after a deploy", "dev-amir", map[string]string{
		".github/workflows/deploy.yml": deploy + "      - uses: random-dev/slack-notify@main\n",
	})
	risky.Requested = []string{"dev-bea"}
	check(risky, "completed", "success")

	day(5)
	failing := open(d.Web, "bump-sdk", "Bump @acme/sdk to 2.5.0", "dev-bea", map[string]string{
		"package.json": strings.Replace(s.Read(d.Web, "main", "package.json"), "^2.4.0", "^2.5.0", 1),
	})
	check(failing, "completed", "failure")

	day(4)
	changes := open(d.SDK, "retry", "Add retries to the client", "dev-bea", map[string]string{"src/client.js": "// test data\n"})
	check(changes, "completed", "success")
	review(changes, "dev-amir", "CHANGES_REQUESTED")

	day(3)
	pin := open(d.SDK, "pin", "Pin publish-helper to a commit", "dev-amir", map[string]string{
		".github/workflows/release.yml": strings.Replace(s.Read(d.SDK, "main", ".github/workflows/release.yml"),
			"cool-actions/publish-helper@v3", "cool-actions/publish-helper@"+s.Ref(d.Upstream, "refs/tags/v3.1.0")+" # v3.1.0", 1),
	})
	check(pin, "in_progress", "")

	day(2)
	s.Commit(d.Web, "notify", "Second change", "dev-amir", map[string]string{"docs/slack.md": "Test data\n"})
	check(risky, "completed", "success")
	stacked := func() *PullRequest {
		s.Branch(d.Web, "refs/heads/notify-docs", "notify")
		s.Commit(d.Web, "notify-docs", "Explain Slack notices", "dev-amir", map[string]string{"docs/more.md": "Test data\n"})
		p := s.OpenPull(d.Web, d.Web, "notify-docs", "Explain Slack notices", "dev-amir")
		p.BaseRef = "notify"
		return p
	}()
	check(stacked, "completed", "success")

	day(1)
	ready := open(d.Docs, "typo", "Fix a typo", "intern-kit", map[string]string{"index.md": "Test data\n"})
	check(ready, "completed", "success")
	review(ready, "olivia", "APPROVED")
}

// ReadPermissions are the permissions of the main app, as documented in
// docs/GITHUB_APP.md. The fake refuses everything else.
func ReadPermissions() map[string]string {
	return map[string]string{
		"metadata": "read", "contents": "read", "members": "read", "actions": "read", "environments": "read", "secrets": "read",
		"pull_requests": "read", "checks": "read", "statuses": "read",
	}
}

// FixerPermissions are the permissions of the optional second app.
func FixerPermissions() map[string]string {
	return map[string]string{"metadata": "read", "contents": "write", "pull_requests": "write", "workflows": "write"}
}

const strangersWorkflow = `name: Preview
on: pull_request_target
jobs:
  preview:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@` + pinned + ` # v7.0.1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
          allow-unsafe-pr-checkout: true
      - run: npm install && npm run build
        env:
          SLACK: ${{ secrets.SLACK_TOKEN }}
`

// DemoControls adds a page with buttons that change the demo org and send the
// matching webhook.
func (d *Demo) DemoControls(mux *http.ServeMux) {
	actions := []struct {
		name, label string
		run         func()
	}{
		{"pin", "Push a commit to acme/sdk that pins the unsafe action", func() {
			old := d.Read(d.SDK, "main", ".github/workflows/release.yml")
			d.Commit(d.SDK, "main", "Pin publish-helper", "dev-amir", map[string]string{".github/workflows/release.yml": strings.Replace(old,
				"cool-actions/publish-helper@v3\n", "cool-actions/publish-helper@"+d.Ref(d.Upstream, "refs/tags/v3.1.0")+" # v3.1.0\n", 1)})
			d.EmitPush(d.SDK, "main")
		}},
		{"unpin", "Push a commit to acme/sdk that uses the unsafe tag again", func() {
			old := d.Read(d.SDK, "main", ".github/workflows/release.yml")
			d.Commit(d.SDK, "main", "Use publish-helper v3", "dev-amir", map[string]string{".github/workflows/release.yml": strings.Replace(old,
				"cool-actions/publish-helper@"+d.Ref(d.Upstream, "refs/tags/v3.1.0")+" # v3.1.0\n", "cool-actions/publish-helper@v3\n", 1)})
			d.EmitPush(d.SDK, "main")
		}},
		{"rename", "Rename acme/web to acme/website", func() {
			d.Update(func() { d.Web.Name = "website" })
			d.Emit("repository", "renamed", &d.Org.Account, d.Web, nil)
		}},
		{"leave", "Remove dev-bea from the platform team", func() {
			d.Update(func() { d.Org.Teams[1].Members = nil })
			d.Emit("membership", "removed", &d.Org.Account, nil, nil)
		}},
		{"stranger", "A stranger opens a pull request in acme/docs that would leak a secret", func() {
			fork := d.Fork(d.Docs, "eve")
			d.Commit(fork, "main", "Build previews", "eve", map[string]string{".github/workflows/preview.yml": strangersWorkflow})
			p := d.OpenPull(d.Docs, fork, "main", "Build a preview of each pull request", "eve")
			d.Emit("pull_request", "opened", &d.Org.Account, d.Docs, map[string]any{"pull_request": obj{"number": p.Number}})
		}},
	}
	// Links in the UI point to pages of GitHub. The fake shows pull requests.
	page := template.Must(template.New("").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>{{.Title}}</title>
<body style="font:16px system-ui;max-width:50rem;margin:3rem auto"><p>Fake GitHub, test data</p><h1>{{.Title}} #{{.Number}}</h1>
<p>{{.Author}} wants to merge {{.HeadRef}} into {{.BaseRef}}</p><pre style="white-space:pre-wrap">{{.Body}}</pre>`))
	mux.HandleFunc("GET /{owner}/{repo}/pull/{number}", func(w http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(r.PathValue("number"))
		for _, repo := range []*Repo{d.SDK, d.Web, d.Tools, d.Infra, d.Docs} {
			for _, p := range d.Pulls(repo) {
				if repo.Name == r.PathValue("repo") && p.Number == n {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_ = page.Execute(w, p)
					return
				}
			}
		}
		http.NotFound(w, r)
	})
	mux.HandleFunc("GET /_demo", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<!doctype html><html lang="en"><meta charset="utf-8"><title>Demo events</title><body style="font:16px system-ui;max-width:40rem;margin:3rem auto"><h1>Demo events</h1><p>Each button changes the fake org and sends the webhook that GitHub would send.</p>`)
		for _, a := range actions {
			fmt.Fprintf(w, `<form method="post" action="/_demo/%s"><button style="margin:.4rem 0;padding:.5rem">%s</button></form>`, a.name, a.label)
		}
	})
	for _, a := range actions {
		mux.HandleFunc("POST /_demo/"+a.name, func(w http.ResponseWriter, r *http.Request) {
			a.run()
			http.Redirect(w, r, "/_demo", http.StatusSeeOther)
		})
	}
}
