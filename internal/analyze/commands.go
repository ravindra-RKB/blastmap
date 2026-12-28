package analyze

import (
	"regexp"
	"strings"
)

// command is one simple command inside a shell script, with the byte offset of
// its first character. Splitting is approximate on purpose: it does not expand
// variables, functions or subshells.
type command struct {
	text   string
	offset int
}

var splitRe = regexp.MustCompile(`&&|\|\||[;|\n]`)

// commands splits a script and drops comments. Lines that end in a backslash
// are joined.
func commands(script string) []command {
	joined := strings.ReplaceAll(strings.ReplaceAll(script, "\\\r\n", "   "), "\\\n", "  ")
	var out []command
	start := 0
	add := func(end int) {
		seg := joined[start:end]
		trimmed := strings.TrimLeft(seg, " \t\r({")
		off := start + len(seg) - len(trimmed)
		if i := strings.Index(trimmed, " #"); i >= 0 {
			trimmed = trimmed[:i]
		}
		trimmed = strings.TrimRight(trimmed, " \t\r)}")
		for {
			before := trimmed
			for _, p := range []string{"sudo ", "exec ", "time ", "if ", "then ", "do ", "else ", "! "} {
				if strings.HasPrefix(trimmed, p) {
					trimmed = strings.TrimLeft(trimmed[len(p):], " ")
				}
			}
			if m := assignRe.FindString(trimmed); m != "" {
				trimmed = trimmed[len(m):]
			}
			if trimmed == before {
				break
			}
		}
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			out = append(out, command{trimmed, off})
		}
	}
	for _, m := range splitRe.FindAllStringIndex(joined, -1) {
		add(m[0])
		start = m[1]
	}
	add(len(joined))
	return out
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s"']*)\s+`)

var (
	dryRun = regexp.MustCompile(`--dry-run\b`)

	npmPublish = regexp.MustCompile(`^(?:npm|pnpm|bun)\s+(?:.*\s)?publish\b|^yarn\s+(?:.*\s)?(?:npm\s+)?publish\b`)
	npmRelease = regexp.MustCompile(`^(?:npx\s+|pnpm\s+(?:exec\s+|dlx\s+)?|yarn\s+|bunx\s+)?(?:semantic-release\b|(?:@changesets/cli|changeset)\s+publish\b|lerna\s+publish\b|nx\s+release\s+publish\b)`)
	pyPublish  = regexp.MustCompile(`^(?:python[0-9.]*\s+-m\s+)?twine\s+upload\b|^(?:uv|poetry|hatch|flit|pdm)\s+publish\b`)

	npmInstall = regexp.MustCompile(`^(?:npm\s+(?:.*\s)?(?:ci|install|i|clean-install)|pnpm\s+(?:.*\s)?(?:install|i)|bun\s+install)(?:\s|$)|^yarn(?:\s+install\b.*|(?:\s+--\S+)*)\s*$`)
	pyInstall  = regexp.MustCompile(`^(?:python[0-9.]*\s+-m\s+)?(?:uv\s+)?pip[0-9.]*\s+install\b.*(?:\s-e\b|\s-r\b|\s\.(?:\[|\s|$)|\s"\.\[)|^poetry\s+install\b|^uv\s+sync\b|^pdm\s+(?:install|sync)\b`)
	npmGlobal  = regexp.MustCompile(`\s(?:-g|--global|--location=global)\b`)

	npmRun = regexp.MustCompile(`^(?:npm\s+(?:run|run-script)|pnpm(?:\s+run)?|yarn(?:\s+run)?|bun\s+run)\s+([A-Za-z0-9:_.-]+)`)
)

// executesWorkspace matches commands that run code from the checked out tree:
// build files, tests, package scripts and local programs.
var executesWorkspace = regexp.MustCompile(`^(?:` + strings.Join([]string{
	`(?:npm|pnpm|yarn|bun)\s+(?:.*\s)?(?:ci|install|i|run|run-script|test|t|start|build|exec|pack|rebuild)\b`,
	`yarn\s*$`, `(?:npx|bunx)\s`,
	`(?:g?make|cmake|ninja|bazel|bazelisk|mvn|gradle|ant|rake|just|task)(?:\s|$)`,
	`(?:\./|\.\\)\S+`,
	`(?:bash|sh|zsh|pwsh|powershell)\s+(?:-\S+\s+)*[^-\s]\S*`,
	`(?:source|\.)\s+\S+`,
	`(?:python[0-9.]*|node|ruby|perl|php|deno\s+run|tsx|ts-node)\s+(?:-\S+\s+)*[^-\s]\S*\.(?:py|js|mjs|cjs|ts|rb|pl|php)\b`,
	`python[0-9.]*\s+(?:-\S+\s+)*-m\s+(?:pytest|unittest|build|tox|nox|pip)\b`,
	`(?:uv\s+)?pip[0-9.]*\s+install\b`, `(?:pytest|tox|nox)(?:\s|$)`, `(?:uv|poetry|pdm|hatch|pipenv)\s+(?:run|install|sync|build)\b`,
	`go\s+(?:run|test|generate)\b`, `cargo\s+(?:build|test|run|check|clippy|bench|publish)\b`,
	`dotnet\s+(?:build|test|run|restore|publish)\b`, `(?:bundle|composer|mix|swift|sbt|lein|stack|cabal)\s`,
	`docker\s+(?:build|compose|buildx)\b`, `docker-compose\b`, `pre-commit\s+run\b`, `terraform\s+(?:init|plan|apply)\b`,
}, "|") + `)`)

// runsFile matches an interpreter or a direct call, and captures the file.
var runsFile = regexp.MustCompile(`^(?:(?:bash|sh|zsh|pwsh|powershell|source|\.|python[0-9.]*|node|ruby|perl|php|tsx|ts-node)\s+(?:-\S+\s+)*)?(\S+)`)

// outside matches files that a checkout cannot replace: absolute paths, the
// home folder and the runner's temp folder.
var outside = regexp.MustCompile(`^["']*(?:/|~|\$\{?(?:HOME|RUNNER_TEMP|RUNNER_TOOL_CACHE)\b|\$\{\{\s*runner\.(?:temp|tool_cache)\b)`)

// executes reports whether a command runs code from the checked out tree.
func executes(cmd string) bool {
	if !executesWorkspace.MatchString(cmd) {
		return false
	}
	m := runsFile.FindStringSubmatch(cmd)
	return m == nil || !outside.MatchString(m[1])
}

// fetchesPR matches shell commands that check out pull request code.
var fetchesPR = regexp.MustCompile(`^gh\s+pr\s+checkout\b|^hub\s+pr\s+checkout\b|^git\s+(?:.*\s)?(?:fetch|pull)\s.*(?:refs/)?pull/`)

// opaque matches commands whose effects we cannot see from the workflow file.
var opaque = regexp.MustCompile(`^(?:(?:npm|pnpm|yarn|bun)\s|npx\s|g?make\b|mvn\b|gradle\b|just\b|task\b|rake\b|\./|\.\\|(?:bash|sh|zsh|pwsh|python[0-9.]*|node|ruby|perl)\s|go\s+(?:run|generate)|cargo\s+(?:run|publish|release)|uv\s|poetry\s|hatch\s|nox\b|tox\b|docker\s|cosign\b|goreleaser\b|terraform\b|aws\b|gcloud\b|az\b|curl\b|wget\b|source\s|\.\s|eval\b)`)

var (
	gitPush = regexp.MustCompile(`^git\s+(?:.*\s)?push\b`)
	ghCmd   = regexp.MustCompile(`^gh\s+(\S+)(?:\s+(\S+))?`)
)
