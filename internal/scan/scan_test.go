package scan

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"blastmap/internal/analyze"
	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/rules"
	"blastmap/internal/source"
	"blastmap/internal/workflow"
)

const repos = "../../testdata/repos"

func run(t *testing.T, names ...string) *Report {
	t.Helper()
	e, err := rules.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	var in []analyze.Input
	for _, n := range names {
		f, err := source.Local(filepath.Join(repos, n))
		if err != nil {
			t.Fatal(err)
		}
		in = append(in, analyze.Input{Repo: "acme/" + n, Files: f.Data})
	}
	rep, err := Run(context.Background(), in, e)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func lines(rep *Report) []string {
	var out []string
	for _, f := range rep.Findings {
		ev := f.Evidence[0]
		out = append(out, fmt.Sprintf("%s %s %s:%d %s", f.Severity, f.Rule, strings.TrimPrefix(ev.File, ".github/"), ev.Line, f.Entry.Name))
	}
	sort.Strings(out)
	return out
}

// Every finding of every test repository is listed here by hand. A rule that
// reports too much fails just like a rule that reports too little.
func TestFindings(t *testing.T) {
	const anyone = "anyone with a GitHub account"
	tests := map[string][]string{
		"vulnerable-release": {
			"high secret-exposed-to-unpinned-action workflows/release.yml:12 some/action@v3",
			"high unpinned-action workflows/release.yml:12 some/action@v3",
		},
		"consumer": nil,
		"pwn-request": {
			"high untrusted-checkout workflows/comment.yml:12 " + anyone,
			"high untrusted-checkout workflows/pr.yml:12 " + anyone,
		},
		"safe-pr": {
			"note untrusted-checkout workflows/target.yml:19 " + anyone,
			"note untrusted-checkout workflows/target.yml:26 " + anyone,
			"note untrusted-checkout workflows/target.yml:34 " + anyone,
			"note untrusted-checkout workflows/target.yml:42 " + anyone,
			"note untrusted-checkout workflows/target.yml:50 " + anyone,
		},
		"injection": {
			"critical script-injection workflows/triage.yml:17 " + anyone,
			"medium script-injection actions/say/action.yml:9 " + anyone,
			"medium script-injection workflows/triage.yml:23 " + anyone,
			"medium script-injection workflows/triage.yml:30 " + anyone,
			"medium script-injection workflows/triage.yml:35 " + anyone,
		},
		"safe-injection": {
			"note script-injection workflows/triage.yml:29 " + anyone,
			"note script-injection workflows/triage.yml:34 " + anyone,
		},
		"pinning": {
			"high secret-exposed-to-unpinned-action workflows/unlocked.yml:12 third/by-tag@v1",
			"high secret-exposed-to-unpinned-action workflows/unlocked.yml:13 third/by-branch/sub/dir@main",
			"high secret-exposed-to-unpinned-action workflows/unlocked.yml:14 third/short-sha@0123456",
			"high unpinned-action workflows/unlocked.yml:12 third/by-tag@v1",
			"high unpinned-action workflows/unlocked.yml:13 third/by-branch/sub/dir@main",
			"high unpinned-action workflows/unlocked.yml:14 third/short-sha@0123456",
			"medium secret-exposed-to-unpinned-action workflows/unlocked.yml:16 docker://alpine:3",
			"medium unpinned-action workflows/unlocked.yml:16 docker://alpine:3",
		},
		"permissions": {
			"low excessive-permissions workflows/perms.yml:31 perms.yml / hidden-script",
			"low excessive-permissions workflows/perms.yml:6 perms.yml / unused-write",
		},
		"reusable": {
			"critical script-injection workflows/callee.yml:17 " + anyone,
			"high secret-exposed-to-unpinned-action workflows/callee.yml:18 third/party@v2",
			"high secret-exposed-to-unpinned-action workflows/caller.yml:14 other/workflows/.github/workflows/deploy.yml@v1",
			"high unpinned-action workflows/callee.yml:18 third/party@v2",
			"high unpinned-action workflows/caller.yml:14 other/workflows/.github/workflows/deploy.yml@v1",
		},
		"quiet": {
			"low unpinned-action actions/setup/action.yml:6 third/setup@v1",
		},
		"hostile": {
			"medium script-injection workflows/escape.yml:7 " + anyone,
		},
	}
	dirs, err := os.ReadDir(repos)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		want, ok := tests[d.Name()]
		if !ok {
			t.Errorf("testdata/repos/%s has no expectation", d.Name())
			continue
		}
		t.Run(d.Name(), func(t *testing.T) {
			got := lines(run(t, d.Name()))
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
			}
		})
	}
}

// Cases that were reported wrongly on public repositories, see
// docs/EVALUATION.md.
func TestLessonsFromPublicRepos(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	e, err := rules.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	inner := map[string]string{"big/retry@v3": "big/retry@v3-js", "big/retry@" + sha: "big/retry@v3-js", "x/a@v1": "y/b@v1"}
	check := func(name, steps string, files map[string]string, want ...string) {
		t.Helper()
		in := analyze.Input{Repo: "acme/app", Files: map[string][]byte{".github/workflows/w.yml": []byte("on: push\npermissions: {}\njobs:\n  a:\n" + steps)}}
		for k, v := range files {
			in.Files[k] = []byte(v)
		}
		in.Actions = func(owner, repo, _, ref string) (*workflow.Action, bool) {
			uses, ok := inner[owner+"/"+repo+"@"+ref]
			if !ok {
				return nil, false
			}
			act, err := workflow.ParseAction("action.yml", []byte("runs:\n  using: composite\n  steps:\n    - uses: "+uses+"\n"))
			return act, err == nil
		}
		rep, err := Run(context.Background(), []analyze.Input{in}, e)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, f := range rep.Findings {
			line := fmt.Sprintf("%s %s", f.Severity, f.Entry.Name)
			for _, h := range f.Path {
				if h.Reason != "" {
					line += " | " + h.Reason
				}
			}
			got = append(got, line)
		}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s:\n  got  %q\n  want %q", name, got, want)
		}
	}
	const start = "    runs-on: x\n    steps:\n      - uses: "
	check("one upstream, one finding", start+"big/retry@v3\n", nil, "low big/retry@v3")
	check("pinned outside, not inside", start+"big/retry@"+sha+"\n", nil, "low big/retry@v3-js")
	check("two upstreams, two findings", start+"x/a@v1\n", nil, "low x/a@v1", "low y/b@v1")
	const slsa = "slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml"
	check("release tag required", "    uses: "+slsa+"@v2.1.0\n", nil, "note "+slsa+"@v2.1.0")
	check("a branch is still wrong", "    uses: "+slsa+"@main\n", nil, "low "+slsa+"@main")
	check("guessed package name", "    runs-on: x\n    permissions: {id-token: write}\n    steps:\n      - uses: pypa/gh-action-pypi-publish@release/v1\n",
		map[string]string{"py/pyproject.toml": "[project]\nname = \"tool\"\n"},
		"high pypa/gh-action-pypi-publish@release/v1 | the job runs \"pypa/gh-action-pypi-publish@release/v1\" and can request an OIDC token, so this looks like trusted publishing; the package name is a guess from py/pyproject.toml")
}

func TestInjectionThroughJobOutputs(t *testing.T) {
	e, err := rules.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	wf := func(needs, output, use string) string {
		return `on: issues
permissions: {contents: write}
jobs:
  read:
    runs-on: x
    outputs: {title: "` + output + `"}
    steps: [{run: "true"}]
  pass:
    needs: read
    runs-on: x
    outputs: {again: "${{ needs.read.outputs.title }}"}
    steps: [{run: "true"}]
  say:
    needs: ` + needs + `
    runs-on: x
    steps:
      - run: echo "` + use + `"
`
	}
	const title = "${{ github.event.issue.title }}"
	for name, tt := range map[string]struct {
		file string
		want int
	}{
		"direct":             {wf("read", title, "${{ needs.read.outputs.title }}"), 1},
		"through two jobs":   {wf("pass", title, "${{ needs.pass.outputs.again }}"), 1},
		"upper case":         {wf("read", title, "${{ needs.READ.outputs.Title }}"), 1},
		"number":             {wf("read", "${{ github.event.issue.number }}", "${{ needs.read.outputs.title }}"), 0},
		"compared only":      {wf("read", "${{ github.event.issue.title == 'x' }}", "${{ needs.read.outputs.title }}"), 0},
		"not in needs":       {wf("pass", title, "${{ needs.read.outputs.title }}"), 0}, // GitHub gives an empty string
		"other output":       {wf("read", title, "${{ needs.read.outputs.name }}"), 0},
		"result, not output": {wf("read", title, "${{ needs.read.result }}"), 0},
		"job needs itself":   {strings.Replace(wf("pass", title, "${{ needs.pass.outputs.again }}"), "needs: read", "needs: pass", 1), 0},
	} {
		rep, err := Run(context.Background(), []analyze.Input{{Repo: "acme/app", Files: map[string][]byte{".github/workflows/w.yml": []byte(tt.file)}}}, e)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range rep.Findings {
			if f.Rule == "script-injection" && f.Severity != finding.Note {
				n++
			}
		}
		if n != tt.want {
			t.Errorf("%s: %d findings, want %d (%v)", name, n, tt.want, rep.Findings)
		}
	}
}

// What cannot be decided has to be said, not skipped.
func TestComputedCheckoutIsReported(t *testing.T) {
	e, err := rules.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	gaps := func(on, with string) int {
		wf := "on: " + on + "\npermissions: {}\njobs:\n  a:\n    runs-on: x\n    steps:\n      - id: pr\n        uses: actions/github-script@v9\n      - uses: actions/checkout@v7\n        with: {" + with + "}\n      - run: npm test\n"
		rep, err := Run(context.Background(), []analyze.Input{{Repo: "acme/app", Files: map[string][]byte{".github/workflows/w.yml": []byte(wf)}}}, e)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, g := range rep.Gaps {
			if strings.Contains(g.Message, "computed at run time") {
				n++
			}
		}
		return n
	}
	for _, tt := range []struct {
		on, with string
		want     int
	}{
		{"issue_comment", `ref: "${{ steps.pr.outputs.sha }}"`, 1},
		{"issue_comment", `repository: "${{ steps.pr.outputs.owner }}/x", ref: "${{ steps.pr.outputs.sha }}"`, 1},
		{"issue_comment", `repository: acme/other`, 0},
		{"push", `ref: "${{ steps.pr.outputs.sha }}"`, 0},
	} {
		if got := gaps(tt.on, tt.with); got != tt.want {
			t.Errorf("%s %s: %d gaps, want %d", tt.on, tt.with, got, tt.want)
		}
	}
}

func path(f finding.Finding) string {
	s := f.Entry.Name
	for _, h := range f.Path {
		s += " > " + h.To.Name
	}
	return s
}

func TestPathCrossesRepositories(t *testing.T) {
	rep := run(t, "vulnerable-release", "consumer")
	want := "some/action@v3 > release.yml / publish > NPM_TOKEN > @acme/sdk > acme/consumer > ci.yml / test > AWS_DEPLOY_KEY"
	if got := path(rep.Findings[0]); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, h := range rep.Findings[0].Path {
		if len(h.Evidence) == 0 || h.Evidence[0].File == "" || h.Evidence[0].Line == 0 {
			t.Errorf("hop to %s has no file and line", h.To.Name)
		}
		if h.Confidence == "inferred" && h.Reason == "" {
			t.Errorf("hop to %s is inferred without a reason", h.To.Name)
		}
	}
}

func TestIDsAreUniqueAndSurviveEdits(t *testing.T) {
	a := run(t, "injection")
	seen := map[string]bool{}
	for _, f := range a.Findings {
		if seen[f.ID] {
			t.Errorf("id %s is used twice", f.ID)
		}
		seen[f.ID] = true
	}
	files, err := source.Local(filepath.Join(repos, "injection"))
	if err != nil {
		t.Fatal(err)
	}
	const p = ".github/workflows/triage.yml"
	files.Data[p] = append([]byte("# a new comment\n\n"), files.Data[p]...)
	e, _ := rules.New(nil)
	b, err := Run(context.Background(), []analyze.Input{{Repo: "acme/injection", Files: files.Data}}, e)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range b.Findings {
		if !seen[f.ID] {
			t.Errorf("id of %s at %s changed when lines moved", f.Rule, f.Evidence[0])
		}
	}
}

func TestIgnore(t *testing.T) {
	files := map[string][]byte{}
	f, err := source.Local(filepath.Join(repos, "vulnerable-release"))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range f.Data {
		files[k] = v
	}
	e, _ := rules.New(nil)
	scan := func(cfg string) (*Report, error) {
		files[".blastmap.yml"] = []byte(cfg)
		return Run(context.Background(), []analyze.Input{{Repo: "acme/x", Files: files}}, e)
	}
	soon := time.Now().AddDate(0, 1, 0).Format(time.DateOnly)
	rep, err := scan("ignore:\n  - rule: unpinned-action\n    entry: some/*\n    reason: we own this action\n    expires: " + soon + "\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if (f.Ignored != nil) != (f.Rule == "unpinned-action") {
			t.Errorf("%s: ignored = %v", f.Rule, f.Ignored)
		}
	}
	if _, err := scan("ignore:\n  - rule: unpinned-action\n"); err == nil {
		t.Error("an entry without a reason and expiry must be an error")
	}
}

// Nothing starts the workflows of an archived repository, so its findings are
// notes. A repository that is not archived keeps its own level.
func TestArchivedRepository(t *testing.T) {
	rep := run(t, "vulnerable-release", "injection")
	before := map[string]finding.Severity{}
	for _, f := range rep.Findings {
		before[f.ID] = f.Severity
	}
	rep.Graph.AddNode(graph.Node{Key: analyze.RepoKey("acme/vulnerable-release"), Kind: graph.Repo, Props: graph.Props{"archived": true}})
	rep.Graph.AddNode(graph.Node{Key: analyze.RepoKey("acme/injection"), Kind: graph.Repo, Props: graph.Props{"archived": false}})
	e, err := rules.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	after, err := Evaluate(t.Context(), rep.Graph, e)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Errorf("%d findings, want %d: they must not disappear", len(after), len(before))
	}
	archived, other := 0, 0
	for _, f := range after {
		if f.Repo != "acme/vulnerable-release" {
			other++
			if f.Severity != before[f.ID] {
				t.Errorf("%s in %s changed from %s to %s", f.Rule, f.Repo, before[f.ID], f.Severity)
			}
			continue
		}
		archived++
		if f.Severity != finding.Note || f.Score.Total != 0 || !strings.Contains(strings.Join(f.Score.Why, " "), "archived") {
			t.Errorf("%s is %s, score %d, %v", f.Rule, f.Severity, f.Score.Total, f.Score.Why)
		}
	}
	if archived == 0 || other == 0 {
		t.Errorf("%d findings in the archived repository, %d in the other one", archived, other)
	}
}
