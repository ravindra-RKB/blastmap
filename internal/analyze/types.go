// Package analyze turns the files of one repository into a security graph.
//
// It does no I/O. Everything it cannot understand becomes a Gap, so silence in
// the output always means "looked at and found nothing".
package analyze

import (
	"fmt"
	"strings"

	"blastmap/internal/graph"
	"blastmap/internal/workflow"
)

// SecretStatus is what is known about a secret name.
type SecretStatus int

// Statuses.
const (
	SecretUnknown SecretStatus = iota // the settings could not be read
	SecretFound
	SecretMissing // no secret with this name exists, so its value is empty
)

// Input is one repository at one commit.
type Input struct {
	Repo   string // owner/name
	Commit string
	Files  map[string][]byte
	// DefaultPermissions is the repository setting for jobs without a
	// permissions block: "read", "write", or empty when unknown.
	DefaultPermissions string
	// Actions resolves the contents of a remote action. It may be nil. The
	// boolean is false when the action could not be loaded.
	Actions func(owner, repo, path, ref string) (*workflow.Action, bool)
	// Secrets resolves a secret name to a node that already exists, for
	// example an organization secret found through the API. It may be nil.
	Secrets func(name, environment string) (graph.Node, SecretStatus)
	// Transitive adds indirect npm dependencies from package-lock.json.
	Transitive bool
}

// Gap is something that was not analyzed.
type Gap struct {
	Repo    string `json:"repo,omitempty"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
}

// Stats count what was read.
type Stats struct {
	Workflows int `json:"workflows"`
	Jobs      int `json:"jobs"`
	Steps     int `json:"steps"`
	Actions   int `json:"local_actions"`
	Manifests int `json:"manifests"`
}

// Result is the graph of one repository.
type Result struct {
	Graph *graph.Graph
	Gaps  []Gap
	Stats Stats
	// Unread lists remote actions whose definition was asked for and not found.
	Unread []string
}

// Key helpers. Owner and repository names are case-insensitive on GitHub.

// UnreadGap says which definitions of remote actions are missing.
func UnreadGap(repo string, actions []string) []Gap {
	if len(actions) == 0 {
		return nil
	}
	names := strings.Join(actions[:min(len(actions), 5)], ", ")
	if len(actions) > 5 {
		names += fmt.Sprintf(" and %d more", len(actions)-5)
	}
	return []Gap{{Repo: repo, Message: "the definitions of these actions could not be read, so actions that they call were not checked: " + names}}
}

// RepoKey returns the node key of a repository.
func RepoKey(repo string) string { return "repo:" + strings.ToLower(repo) }

// WorkflowKey returns the node key of a workflow file.
func WorkflowKey(repo, path string) string { return "workflow:" + strings.ToLower(repo) + "/" + path }

// JobKey returns the node key of a job.
func JobKey(repo, path, id string) string {
	return "job:" + strings.ToLower(repo) + "/" + path + "#" + id
}

// PackageKey returns the node key of a package.
func PackageKey(ecosystem, name string) string { return "package:" + ecosystem + "/" + name }

// SecretKey returns the node key of a repository secret.
func SecretKey(repo, name string) string { return "secret:repo:" + strings.ToLower(repo) + "/" + name }

// EnvironmentKey returns the node key of an environment.
func EnvironmentKey(repo, name string) string {
	return "environment:" + strings.ToLower(repo) + "/" + name
}

// ExternalKey is the node for anyone with a GitHub account.
const ExternalKey = "external:anyone"

// flatStep is a workflow step, or a step of a local composite action that the
// job runs. Inner steps keep their own file and line.
type flatStep struct {
	*workflow.Step
	file string
	// composite is true for the outer step of an expanded local action.
	composite bool
	// inputs maps an input name to the expressions the caller passed.
	inputs map[string][]string
	// conds are the if: conditions of this step and of its callers.
	conds []string
}

func (s *flatStep) usesToken() bool {
	has := func(v string) bool {
		for _, sp := range workflow.FindExprs(v) {
			for _, r := range sp.Expr.Refs() {
				switch r {
				case "github.token", "secrets.github_token", "github", "github.*", "secrets", "secrets.*":
					return true // toJSON(github) holds the token too
				}
				if in, ok := strings.CutPrefix(r, "inputs."); ok {
					for _, up := range s.inputs[in] {
						if up == "github.token" || up == "secrets.github_token" {
							return true
						}
					}
				}
			}
		}
		return false
	}
	for _, kv := range s.Env {
		if has(kv.Value) {
			return true
		}
	}
	return has(s.Run)
}
