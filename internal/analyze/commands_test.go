package analyze

import (
	"sort"
	"strings"
	"testing"

	"blastmap/internal/workflow"
)

func TestCommands(t *testing.T) {
	tests := map[string]string{
		"a && b || c; d | e":                 "a+b+c+d+e",
		"# comment\nnpm ci # why\n":          "npm ci",
		"npm \\\n  publish":                  "npm     publish",
		"if ! sudo make; then exec ./x; fi":  "make+./x+fi",
		"A=1 B=\"x y\" npm publish":          "npm publish",
		"(cd a && make)":                     "cd a+make",
		"FOO=bar":                            "FOO=bar",
		"for f in *; do ./run \"$f\"; done ": "for f in *+./run \"$f\"+done",
	}
	for in, want := range tests {
		var got []string
		for _, c := range commands(in) {
			got = append(got, c.text)
		}
		if s := strings.Join(got, "+"); s != want {
			t.Errorf("%q: got %q, want %q", in, s, want)
		}
	}
}

func TestExecutes(t *testing.T) {
	yes := []string{
		"npm ci", "npm test", "yarn", "npx tsc", "make", "make test", "./gradlew build", "bash scripts/ci.sh", "bash -eux ci/run",
		"python setup.py build", "python -m pytest", "pip install .", "pytest", "go test ./...", "cargo build", "docker build .", "source ./env.sh", ". ./env.sh",
		`bash "$GITHUB_WORKSPACE/x.sh"`, `node tools/x.js`,
	}
	no := []string{
		"git status", "echo npm ci", "cat package.json", "python --version", "go version", "gh pr diff", "npm view x", "jq . a.json",
		// Files that a checkout cannot replace.
		`bash "${RUNNER_TEMP}/tools/x.sh"`, `bash $RUNNER_TEMP/x.sh`, "bash /usr/local/bin/x", "/usr/bin/make-report", `node "${{ runner.temp }}/x.js"`, "sh ~/x.sh", `source "$HOME/.cargo/env"`,
	}
	for _, c := range yes {
		if !executes(c) {
			t.Errorf("%q runs code from the repository", c)
		}
	}
	for _, c := range no {
		if executes(c) {
			t.Errorf("%q does not run code from the repository", c)
		}
	}
}

func TestPublishAndInstallCommands(t *testing.T) {
	kind := func(c string) string {
		switch {
		case npmPublish.MatchString(c) || npmRelease.MatchString(c):
			return "npm"
		case pyPublish.MatchString(c):
			return "pypi"
		case npmInstall.MatchString(c) && !npmGlobal.MatchString(c):
			return "npm install"
		case pyInstall.MatchString(c):
			return "py install"
		}
		return ""
	}
	for c, want := range map[string]string{
		"npm publish --access public": "npm", "npm --workspace a publish": "npm", "pnpm -r publish": "npm", "yarn npm publish": "npm",
		"npx semantic-release": "npm", "npx changeset publish": "npm", "changeset version": "",
		"twine upload dist/*": "pypi", "python -m twine upload x": "pypi", "uv publish": "pypi",
		"npm ci": "npm install", "npm install": "npm install", "npm install -g npm": "", "yarn": "npm install", "yarn install --immutable": "npm install", "yarn test": "",
		"pip install -r requirements.txt": "py install", "pip install -e .": "py install", "pip install build": "", "uv sync": "py install",
	} {
		if got := kind(c); got != want {
			t.Errorf("%q: got %q, want %q", c, got, want)
		}
	}
}

func TestJobNeeds(t *testing.T) {
	step := func(uses, run string) flatStep { return flatStep{Step: &workflow.Step{Uses: uses, Run: run}} }
	tests := []struct {
		name    string
		steps   []flatStep
		token   bool
		scopes  string
		unknown bool
	}{
		{"checkout needs nothing", []flatStep{step("actions/checkout@v4", "")}, false, "", false},
		{"unknown action", []flatStep{step("x/y@v1", "")}, false, "", true},
		{"git push", []flatStep{step("", "git push origin main")}, false, "contents", false},
		{"gh pr edit reads classic projects", []flatStep{step("", "gh pr edit 1 --add-label x")}, true, "issues,pull-requests,repository-projects", false},
		{"gh issue takes pull request numbers", []flatStep{step("", "gh issue comment 1 -b x")}, true, "issues,pull-requests", false},
		{"unknown gh command", []flatStep{step("", "gh api -X POST x")}, true, "", true},
		{"token given to a script", []flatStep{step("", "curl x")}, true, "", true},
		{"hand-written OIDC request", []flatStep{step("", `curl -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL"`)}, false, "id-token", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := jobNeeds(tt.steps, tt.token)
			var got []string
			for s := range n.scopes {
				got = append(got, s)
			}
			sort.Strings(got)
			if s := strings.Join(got, ","); s != tt.scopes || (n.unknown != "") != tt.unknown {
				t.Errorf("scopes %q unknown %q", s, n.unknown)
			}
		})
	}
}
