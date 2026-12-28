// Package manifest reads package names and dependencies from project files.
package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

const (
	maxManifest = 2 << 20
	maxLock     = 32 << 20
)

// Dependency is one direct dependency.
type Dependency struct {
	Name  string
	Range string
	Dev   bool
	Line  int
}

// Package is a project file.
type Package struct {
	Ecosystem string // npm or pypi
	Name      string
	NameLine  int
	Private   bool
	Deps      []Dependency
	Scripts   map[string]string
}

// ParseNPM parses package.json.
func ParseNPM(data []byte) (*Package, error) {
	if len(data) > maxManifest {
		return nil, errors.New("package.json is larger than 2 MiB")
	}
	var raw struct {
		Name                 string          `json:"name"`
		Private              json.RawMessage `json:"private"`
		Dependencies         looseMap        `json:"dependencies"`
		DevDependencies      looseMap        `json:"devDependencies"`
		OptionalDependencies looseMap        `json:"optionalDependencies"`
		Scripts              looseMap        `json:"scripts"`
	}
	if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), &raw); err != nil {
		return nil, err
	}
	p := &Package{Ecosystem: "npm", Name: raw.Name, Scripts: raw.Scripts}
	p.Private = string(raw.Private) == "true" || string(raw.Private) == `"true"`
	lines := newLineIndex(data)
	p.NameLine = lines.find(`"name"`, raw.Name)
	add := func(m map[string]string, dev bool) {
		for name, rng := range m {
			if isLocalSpec(rng) {
				continue
			}
			p.Deps = append(p.Deps, Dependency{Name: name, Range: rng, Dev: dev, Line: lines.find(`"`+name+`"`, rng)})
		}
	}
	add(raw.Dependencies, false)
	add(raw.OptionalDependencies, false)
	add(raw.DevDependencies, true)
	sort.Slice(p.Deps, func(i, j int) bool { return p.Deps[i].Name < p.Deps[j].Name })
	return p, nil
}

// looseMap ignores values that are not strings instead of failing the file.
type looseMap map[string]string

func (m *looseMap) UnmarshalJSON(b []byte) error {
	var any map[string]json.RawMessage
	if err := json.Unmarshal(b, &any); err != nil {
		return nil //nolint:nilerr // a wrong type here is not worth losing the file
	}
	out := make(map[string]string, len(any))
	for k, v := range any {
		var s string
		if json.Unmarshal(v, &s) == nil {
			out[k] = s
		}
	}
	*m = out
	return nil
}

func isLocalSpec(r string) bool {
	for _, p := range []string{"file:", "link:", "workspace:", "portal:", "."} {
		if strings.HasPrefix(r, p) {
			return true
		}
	}
	return false
}

type lineIndex struct{ lines []string }

func newLineIndex(data []byte) lineIndex {
	return lineIndex{strings.Split(string(data), "\n")}
}

// find returns the first line that has both strings, or 1.
func (l lineIndex) find(a, b string) int {
	for i, s := range l.lines {
		if j := strings.Index(s, a); j >= 0 && strings.Contains(s[j+len(a):], b) {
			return i + 1
		}
	}
	return 1
}

// Locked is a resolved version from a lockfile.
type Locked struct {
	Name, Version string
	Direct        bool
}

// ParseNPMLock parses package-lock.json (lockfileVersion 2 and 3) and returns
// the packages it resolves.
func ParseNPMLock(data []byte) ([]Locked, error) {
	if len(data) > maxLock {
		return nil, errors.New("package-lock.json is larger than 32 MiB")
	}
	var raw struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]struct {
			Version         string            `json:"version"`
			Link            bool              `json:"link"`
			Name            string            `json:"name"`
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
			Optional        map[string]string `json:"optionalDependencies"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	if raw.Packages == nil {
		return nil, fmt.Errorf("lockfileVersion %d is not supported, only 2 and 3", raw.LockfileVersion)
	}
	direct := map[string]bool{}
	for path, p := range raw.Packages {
		if strings.Contains(path, "node_modules/") {
			continue // only the root and workspaces declare direct dependencies
		}
		for _, m := range []map[string]string{p.Dependencies, p.DevDependencies, p.Optional} {
			for n := range m {
				direct[n] = true
			}
		}
	}
	seen := map[Locked]bool{}
	var out []Locked
	for path, p := range raw.Packages {
		i := strings.LastIndex(path, "node_modules/")
		if i < 0 || p.Link || p.Version == "" {
			continue
		}
		name := path[i+len("node_modules/"):]
		if p.Name != "" {
			name = p.Name
		}
		l := Locked{Name: name, Version: p.Version, Direct: i == 0 && direct[name]}
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

var pypiName = regexp.MustCompile(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)`)

// ParsePyProject reads the [project] table of pyproject.toml.
func ParsePyProject(data []byte) (*Package, error) {
	if len(data) > maxManifest {
		return nil, errors.New("pyproject.toml is larger than 2 MiB")
	}
	var raw struct {
		Project struct {
			Name         string   `toml:"name"`
			Dependencies []string `toml:"dependencies"`
		} `toml:"project"`
		Tool struct {
			Poetry struct {
				Name string `toml:"name"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if err := toml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	name := raw.Project.Name
	if name == "" {
		name = raw.Tool.Poetry.Name
	}
	lines := newLineIndex(data)
	p := &Package{Ecosystem: "pypi", Name: normalizePyPI(name), NameLine: lines.find("name", name)}
	for _, d := range raw.Project.Dependencies {
		if m := pypiName.FindStringSubmatch(d); m != nil {
			p.Deps = append(p.Deps, Dependency{Name: normalizePyPI(m[1]), Range: strings.TrimSpace(d[len(m[0]):]), Line: lines.find(m[1], "")})
		}
	}
	return p, nil
}

var pypiSep = regexp.MustCompile(`[-_.]+`)

func normalizePyPI(s string) string {
	return strings.ToLower(pypiSep.ReplaceAllString(s, "-"))
}
