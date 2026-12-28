// Package lockfile reads .github/workflows/actions.lock, the workflow
// dependency lockfile written by "gh actions-lock".
//
// Format: https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles
package lockfile

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Path is where GitHub expects the lockfile.
const Path = ".github/workflows/actions.lock"

const maxSize = 4 << 20

// Dependency is one locked action.
type Dependency struct {
	Ref    string
	Commit string // 40 or 64 hex digits, without the algorithm prefix
	Uses   []string
}

// File is a parsed lockfile.
type File struct {
	Version      string
	workflows    map[string]map[string]bool
	dependencies map[string]Dependency
}

var commitRe = regexp.MustCompile(`^(?:sha1-[0-9a-f]{40}|sha256-[0-9a-f]{64})$`)

// ErrVersion means the format is newer than this code understands.
var ErrVersion = errors.New("unsupported lockfile version")

// Parse parses a lockfile. On error nothing in the repository should be treated
// as locked, which matches GitHub: a malformed lockfile counts as missing.
func Parse(data []byte) (*File, error) {
	if len(data) > maxSize {
		return nil, errors.New("lockfile is larger than 4 MiB")
	}
	var raw struct {
		Version      string              `yaml:"version"`
		Workflows    map[string][]string `yaml:"workflows"`
		Dependencies map[string]struct {
			Ref    string   `yaml:"ref"`
			Commit string   `yaml:"commit"`
			Uses   []string `yaml:"uses"`
		} `yaml:"dependencies"`
	}
	if err := unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(raw.Version, "v0.0.") {
		return nil, fmt.Errorf("%w %q", ErrVersion, raw.Version)
	}
	f := &File{
		Version:      raw.Version,
		workflows:    make(map[string]map[string]bool, len(raw.Workflows)),
		dependencies: make(map[string]Dependency, len(raw.Dependencies)),
	}
	for wf, deps := range raw.Workflows {
		set := make(map[string]bool, len(deps))
		for _, d := range deps {
			set[normalize(d)] = true
		}
		f.workflows[strings.TrimPrefix(wf, "./")] = set
	}
	for k, d := range raw.Dependencies {
		if !commitRe.MatchString(d.Commit) {
			return nil, fmt.Errorf("dependency %q has an invalid commit", k)
		}
		_, sha, _ := strings.Cut(d.Commit, "-")
		f.dependencies[normalize(k)] = Dependency{Ref: d.Ref, Commit: sha, Uses: d.Uses}
	}
	return f, nil
}

func unmarshal(data []byte, v any) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("YAML parser failed: %v", r)
		}
	}()
	return yaml.Unmarshal(data, v)
}

// normalize lowercases the repository part. Refs are case sensitive.
func normalize(uses string) string {
	name, ref, ok := strings.Cut(uses, "@")
	if !ok {
		return strings.ToLower(uses)
	}
	return strings.ToLower(name) + "@" + ref
}

// Onboarded reports whether GitHub enforces the lockfile for a workflow.
func (f *File) Onboarded(workflowPath string) bool {
	if f == nil {
		return false
	}
	_, ok := f.workflows[workflowPath]
	return ok
}

// Lookup returns the locked dependency for a uses: value in a workflow.
// Paths inside a repository (owner/repo/sub@ref) are also matched by repository.
func (f *File) Lookup(workflowPath, uses string) (Dependency, bool) {
	if !f.Onboarded(workflowPath) {
		return Dependency{}, false
	}
	key := normalize(uses)
	if d, ok := f.dependencies[key]; ok {
		return d, true
	}
	name, ref, ok := strings.Cut(key, "@")
	if !ok {
		return Dependency{}, false
	}
	if parts := strings.SplitN(name, "/", 3); len(parts) == 3 {
		d, ok := f.dependencies[parts[0]+"/"+parts[1]+"@"+ref]
		return d, ok
	}
	return Dependency{}, false
}
