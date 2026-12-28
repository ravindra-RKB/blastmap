package analyze

import (
	"strings"
)

// allScopes are the GITHUB_TOKEN permission scopes that accept "write".
var allScopes = []string{
	"actions", "artifact-metadata", "attestations", "checks", "contents", "deployments", "discussions",
	"id-token", "issues", "packages", "pages", "pull-requests", "repository-projects", "security-events", "statuses",
}

// actionNeeds lists write scopes that well-known actions may use. An action
// that is not listed is "unknown", and rule b then stays silent for the job.
// Entries are generous: a scope is listed if any documented option uses it.
var actionNeeds = map[string][]string{
	"actions/checkout": {}, "actions/setup-node": {}, "actions/setup-python": {}, "actions/setup-go": {},
	"actions/setup-java": {}, "actions/setup-dotnet": {}, "actions/cache": {}, "actions/upload-artifact": {},
	"actions/download-artifact": {}, "actions/upload-pages-artifact": {}, "actions/dependency-review-action": {"pull-requests"},
	"actions/stale":                         {"issues", "pull-requests", "contents", "actions"},
	"actions/labeler":                       {"pull-requests", "issues", "contents"},
	"actions/deploy-pages":                  {"pages", "id-token"},
	"actions/configure-pages":               {"pages"},
	"actions/attest":                        {"id-token", "attestations", "packages", "artifact-metadata"},
	"actions/attest-build-provenance":       {"id-token", "attestations", "packages", "artifact-metadata"},
	"actions/attest-sbom":                   {"id-token", "attestations", "packages", "artifact-metadata"},
	"actions/first-interaction":             {"issues", "pull-requests"},
	"actions/create-release":                {"contents"},
	"actions/upload-release-asset":          {"contents"},
	"actions/add-to-project":                {},
	"github/codeql-action":                  {"security-events"},
	"ruby/setup-ruby":                       {},
	"pnpm/action-setup":                     {},
	"oven-sh/setup-bun":                     {},
	"denoland/setup-deno":                   {},
	"dtolnay/rust-toolchain":                {},
	"actions-rs/toolchain":                  {},
	"swatinem/rust-cache":                   {},
	"astral-sh/setup-uv":                    {},
	"gradle/actions":                        {"contents", "pull-requests"},
	"gradle/wrapper-validation-action":      {},
	"shivammathur/setup-php":                {},
	"docker/setup-buildx-action":            {},
	"docker/setup-qemu-action":              {},
	"docker/metadata-action":                {},
	"docker/login-action":                   {"packages"},
	"docker/build-push-action":              {"packages", "id-token", "attestations"},
	"docker/bake-action":                    {"packages", "id-token", "attestations"},
	"golangci/golangci-lint-action":         {"checks", "pull-requests"},
	"codecov/codecov-action":                {"id-token"},
	"softprops/action-gh-release":           {"contents", "discussions"},
	"ncipollo/release-action":               {"contents", "discussions"},
	"peter-evans/create-pull-request":       {"contents", "pull-requests"},
	"peter-evans/create-or-update-comment":  {"issues", "pull-requests"},
	"pypa/gh-action-pypi-publish":           {"id-token", "attestations"},
	"ossf/scorecard-action":                 {"security-events", "id-token"},
	"googleapis/release-please-action":      {"contents", "pull-requests", "issues"},
	"goreleaser/goreleaser-action":          {"contents", "packages", "id-token", "issues", "attestations", "discussions", "pull-requests"},
	"aws-actions/configure-aws-credentials": {"id-token"},
	"google-github-actions/auth":            {"id-token"},
	"azure/login":                           {"id-token"},
	"sigstore/cosign-installer":             {},
	"dependabot/fetch-metadata":             {},
	"dorny/paths-filter":                    {},
	"changesets/action":                     {"contents", "pull-requests", "id-token", "issues"},
	"peaceiris/actions-gh-pages":            {"contents"},
	"jamesives/github-pages-deploy-action":  {"contents"},
	"dessant/lock-threads":                  {"issues", "pull-requests", "discussions"},
	"zizmorcore/zizmor-action":              {"security-events"},
	"release-drafter/release-drafter":       {"contents", "pull-requests"},
	"ludeeus/action-shellcheck":             {},
	"rhysd/actionlint":                      {},
	"crate-ci/typos":                        {},
}

// ghNeeds maps "gh <command> <subcommand>" to write scopes. A missing entry
// makes the step unknown. Read-only commands map to an empty list. "gh issue"
// also accepts pull request numbers, and "edit" reads classic projects.
var ghNeeds = map[string][]string{
	"pr comment": {"pull-requests", "issues"}, "pr edit": {"pull-requests", "issues", "repository-projects"}, "pr review": {"pull-requests"},
	"pr close": {"pull-requests", "contents"}, "pr reopen": {"pull-requests"}, "pr ready": {"pull-requests"},
	"pr merge": {"pull-requests", "contents"}, "pr create": {"pull-requests", "contents"}, "pr lock": {"pull-requests", "issues"},
	"pr view": {}, "pr list": {}, "pr diff": {}, "pr checks": {}, "pr checkout": {}, "pr status": {},
	"issue comment": {"issues", "pull-requests"}, "issue edit": {"issues", "pull-requests", "repository-projects"}, "issue close": {"issues", "pull-requests"}, "issue create": {"issues", "repository-projects"},
	"issue reopen": {"issues", "pull-requests"}, "issue lock": {"issues", "pull-requests"}, "issue pin": {"issues"}, "issue delete": {"issues"},
	"issue view": {}, "issue list": {}, "label create": {"issues"}, "label list": {}, "label edit": {"issues"},
	"release create": {"contents", "discussions"}, "release upload": {"contents"}, "release edit": {"contents"},
	"release delete": {"contents"}, "release view": {}, "release list": {}, "release download": {},
	"run view": {}, "run list": {}, "run download": {}, "run watch": {}, "run cancel": {"actions"}, "run rerun": {"actions"},
	"run delete": {"actions"}, "workflow run": {"actions"}, "workflow list": {}, "workflow view": {},
	"cache delete": {"actions"}, "cache list": {}, "repo view": {}, "repo clone": {}, "auth status": {},
	"auth setup-git": {}, "attestation verify": {},
}

// needs is what the steps of a job appear to require.
type needs struct {
	// unknown is set when a step cannot be judged; the reason names it.
	unknown string
	// scopes maps a write scope to the step that needs it.
	scopes map[string]string
	// undecided scopes might be used by a step whose effect is hidden.
	undecided map[string]string
}

func (n *needs) add(why string, scopes ...string) {
	for _, s := range scopes {
		if _, ok := n.scopes[s]; !ok {
			n.scopes[s] = why
		}
	}
}

func (n *needs) hide(why string, scopes ...string) {
	for _, s := range scopes {
		if _, ok := n.undecided[s]; !ok {
			n.undecided[s] = why
		}
	}
}

func jobNeeds(steps []flatStep, jobToken bool) needs {
	n := needs{scopes: map[string]string{}, undecided: map[string]string{}}
	for i := range steps {
		s := &steps[i]
		if s.composite {
			continue // its inner steps are in the list
		}
		if s.Uses != "" {
			u := parseUses(s.Uses)
			var list []string
			ok := false
			if u.kind == usesRemote {
				list, ok = actionNeeds[u.slug()]
			}
			if !ok {
				if n.unknown == "" {
					n.unknown = s.Uses
				}
				continue
			}
			n.add(s.Uses, list...)
			continue
		}
		n.script(s, jobToken || s.usesToken())
	}
	return n
}

func (n *needs) script(s *flatStep, token bool) {
	explained := false
	if strings.Contains(s.Run, "ACTIONS_ID_TOKEN_REQUEST") {
		n.add("a script that requests an OIDC token", "id-token")
	}
	for _, c := range commands(s.Run) {
		label := firstWords(c.text, 3)
		switch {
		case gitPush.MatchString(c.text):
			n.add(label, "contents")
			explained = true
		case ghCmd.MatchString(c.text):
			m := ghCmd.FindStringSubmatch(c.text)
			list, ok := ghNeeds[m[1]+" "+m[2]]
			if !ok {
				if n.unknown == "" {
					n.unknown = label
				}
				continue
			}
			explained = true
			n.add(label, list...)
		case npmPublish.MatchString(c.text), npmRelease.MatchString(c.text), pyPublish.MatchString(c.text):
			n.add(label, "id-token", "packages", "contents")
			explained = true
		case opaque.MatchString(c.text):
			// Local programs can push with the credentials that checkout left
			// behind, or request an OIDC token from the environment.
			n.hide(label, "contents", "id-token", "packages", "attestations")
		}
	}
	if token && !explained && n.unknown == "" {
		n.unknown = "a script that receives the job token"
	}
}

func firstWords(s string, k int) string {
	f := strings.Fields(s)
	if len(f) > k {
		f = f[:k]
	}
	return strings.Join(f, " ")
}
