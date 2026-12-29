package analyze

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"blastmap/internal/graph"
	"blastmap/internal/manifest"
	"blastmap/internal/workflow"
)

// grant is one effective token permission.
type grant struct {
	access string
	file   string
	line   int
}

// perms is the effective GITHUB_TOKEN permission set of a job.
type perms struct {
	known   bool
	assumed bool // from Input.DefaultPermissions, not from a file
	scopes  map[string]grant
	line    int
	file    string
}

var accessRank = map[string]int{"none": 0, "read": 1, "write": 2}

func (a *analyzer) permissions(w *workflow.Workflow, j *workflow.Job, seen map[string]bool) perms {
	declared := declaredPerms(w, j)
	callers := a.callers[w.Path]
	id := w.Path + "#" + j.ID
	if len(callers) == 0 || seen[id] {
		return a.orDefault(declared, w, j)
	}
	seen[id] = true
	defer delete(seen, id)

	// A called workflow can lower the caller's permissions, never raise them.
	var out perms
	for _, c := range callers {
		up := a.permissions(c.w, c.j, seen)
		eff := up
		if declared.known {
			eff = perms{known: up.known, assumed: up.assumed, scopes: map[string]grant{}, line: declared.line, file: declared.file}
			for s, g := range declared.scopes {
				if have, ok := up.scopes[s]; up.known && (!ok || accessRank[have.access] < accessRank[g.access]) {
					if !ok {
						continue
					}
					g.access = have.access
				}
				eff.scopes[s] = g
			}
			eff.known = true
		}
		out = mergePerms(out, eff)
	}
	if startsAlone(w) {
		out = mergePerms(out, a.orDefault(declared, w, j))
	}
	return out
}

func startsAlone(w *workflow.Workflow) bool {
	for _, t := range w.Triggers {
		if t.Event != "workflow_call" {
			return true
		}
	}
	return false
}

func mergePerms(x, y perms) perms {
	if x.scopes == nil {
		return y
	}
	for s, g := range y.scopes {
		if accessRank[g.access] > accessRank[x.scopes[s].access] {
			x.scopes[s] = g
		}
	}
	x.known = x.known || y.known
	x.assumed = x.assumed || y.assumed
	return x
}

func declaredPerms(w *workflow.Workflow, j *workflow.Job) perms {
	p := j.Permissions
	if p == nil {
		p = w.Permissions
	}
	if p == nil {
		return perms{}
	}
	out := perms{known: true, scopes: map[string]grant{}, line: p.Line, file: w.Path}
	if p.All != "" {
		access := strings.TrimSuffix(p.All, "-all")
		for _, s := range allScopes {
			out.scopes[s] = grant{access, w.Path, p.Line}
		}
		return out
	}
	for s, v := range p.Scopes {
		out.scopes[s] = grant{v, w.Path, p.Lines[s]}
	}
	return out
}

func (a *analyzer) orDefault(p perms, w *workflow.Workflow, j *workflow.Job) perms {
	if p.known {
		return p
	}
	switch a.in.DefaultPermissions {
	case "write":
		out := perms{known: true, assumed: true, scopes: map[string]grant{}, line: j.Line, file: w.Path}
		for _, s := range allScopes {
			if s != "id-token" { // never part of the default
				out.scopes[s] = grant{"write", w.Path, j.Line}
			}
		}
		return out
	case "read":
		return perms{known: true, assumed: true, line: j.Line, file: w.Path, scopes: map[string]grant{
			"contents": {"read", w.Path, j.Line}, "packages": {"read", w.Path, j.Line},
		}}
	}
	a.noPerms = appendNew(a.noPerms, fmt.Sprintf("%s:%d %q", w.Path, j.Line, j.ID))
	return perms{scopes: map[string]grant{}, line: j.Line, file: w.Path}
}

func (a *analyzer) permissionEdges(w *workflow.Workflow, j *workflow.Job, jk string, node *graph.Node, p perms, steps []flatStep) {
	list := map[string]any{}
	for _, s := range sortedKeys(p.scopes) {
		g := p.scopes[s]
		list[s] = map[string]any{"access": g.access, "file": g.file, "line": g.line}
		if g.access == "none" {
			continue
		}
		e := graph.Edge{
			Kind: graph.HasPermission, Src: jk, Dst: a.repoKey, Grants: graph.None, Evidence: a.ev(g.file, g.line),
			Props: graph.Props{"discriminator": s, "scope": s, "access": g.access},
		}
		if g.access == "write" {
			e.Grants = graph.Affected
			if s == "contents" {
				e.Grants = graph.Write
			}
		}
		if p.assumed {
			e.Confidence, e.Reason = graph.Inferred, "assumes the repository default is "+a.in.DefaultPermissions
		}
		a.g.AddEdge(e)
	}
	n := jobNeeds(steps, a.jobHasToken(w, j))
	if j.Uses != "" {
		n.unknown = "reusable workflow " + j.Uses
	}
	node.Props["permissions"] = map[string]any{"known": p.known, "assumed": p.assumed, "file": p.file, "line": p.line, "scopes": list}
	node.Props["needs"] = map[string]any{"unknown": n.unknown, "scopes": toAny(n.scopes), "undecided": toAny(n.undecided)}
	if p.scopes["id-token"].access == "write" {
		a.gap(w.Path, p.scopes["id-token"].line, "job %q can request an OIDC token; which cloud roles or registries trust it is not visible here", j.ID)
	}
}

func (a *analyzer) jobHasToken(w *workflow.Workflow, j *workflow.Job) bool {
	fs := flatStep{Step: &workflow.Step{Env: append(append([]workflow.KV{}, w.Env...), j.Env...)}}
	return fs.usesToken()
}

func toAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// secretUse is one reference to a secret.
type secretUse struct {
	name string // upper case, or "*" for all of them
	key  string
	step int // index into the flattened steps, or -1 for the whole job
}

func (a *analyzer) secrets(w *workflow.Workflow, j *workflow.Job, jk string, steps []flatStep) []secretUse {
	var out []secretUse
	record := func(value, file string, lineOf func(int) int, step int) {
		for _, sp := range workflow.FindExprs(value) {
			for _, r := range sp.Expr.Refs() {
				names := a.secretNames(w, r, map[string]bool{})
				for _, name := range names {
					key := a.secretEdge(w, j, jk, name, file, lineOf(sp.Start))
					if key != "" {
						out = append(out, secretUse{name, key, step})
					}
				}
			}
		}
	}
	list := func(kvs []workflow.KV, file string, step int) {
		for _, kv := range kvs {
			record(kv.Value, file, kv.LineAt, step)
		}
	}
	list(w.Env, w.Path, -1)
	list(j.Env, w.Path, -1)
	list(j.ContainerValues, w.Path, -1)
	list(j.Secrets, w.Path, -1)
	for i := range steps {
		s := &steps[i]
		list(s.With, s.file, i)
		list(s.Env, s.file, i)
		record(s.Run, s.file, s.RunLineAt, i)
	}
	if j.SecretsInherit {
		key := a.secretEdge(w, j, jk, "*", w.Path, j.SecretsLine)
		out = append(out, secretUse{"*", key, -1})
	}
	return out
}

// secretNames resolves a reference such as "secrets.npm_token". Inside a
// reusable workflow it follows the names that local callers pass.
func (a *analyzer) secretNames(w *workflow.Workflow, ref string, seen map[string]bool) []string {
	if ref == "secrets" || ref == "secrets.*" {
		return []string{"*"}
	}
	name, ok := strings.CutPrefix(ref, "secrets.")
	if !ok || name == "github_token" {
		return nil
	}
	callers := a.callers[w.Path]
	if len(callers) == 0 || seen[w.Path] {
		return []string{strings.ToUpper(name)}
	}
	seen[w.Path] = true
	defer delete(seen, w.Path)
	var out []string
	for _, c := range callers {
		if c.j.SecretsInherit {
			out = appendNew(out, a.secretNames(c.w, ref, seen)...)
			continue
		}
		for _, kv := range c.j.Secrets {
			if !strings.EqualFold(kv.Key, name) {
				continue
			}
			for _, sp := range workflow.FindExprs(kv.Value) {
				for _, r := range sp.Expr.Refs() {
					out = appendNew(out, a.secretNames(c.w, r, seen)...)
				}
			}
		}
	}
	if startsAlone(w) {
		out = appendNew(out, strings.ToUpper(name))
	}
	return out
}

// secretEdge returns the key of the secret, or nothing when it does not exist.
func (a *analyzer) secretEdge(w *workflow.Workflow, j *workflow.Job, jk, name, file string, line int) string {
	n := graph.Node{Key: SecretKey(a.in.Repo, name), Kind: graph.Secret, Name: name, Repo: a.in.Repo, Props: graph.Props{}}
	e := graph.Edge{Kind: graph.ReadsSecret, Src: jk, Grants: graph.Read, Evidence: a.ev(file, line)}
	elsewhere := len(a.callers[w.Path]) == 0 && !startsAlone(w)
	if name == "*" {
		n.Name = "every secret of the repository"
		n.Props["wildcard"] = true
		a.gap(file, line, "job %q receives every secret; their names are not in the workflow file", j.ID)
	} else if a.in.Secrets != nil && !elsewhere {
		switch found, status := a.in.Secrets(name, j.Environment); status {
		case SecretFound:
			n = found
		case SecretMissing:
			a.gap(file, line, "secret %s is used here, but no such secret exists", name)
			return ""
		case SecretUnknown:
		}
	}
	if elsewhere {
		e.Confidence, e.Reason = graph.Inferred, "the caller of this reusable workflow decides which secret this is"
	}
	a.g.AddNode(n)
	e.Dst = n.Key
	a.g.AddEdge(e)
	return n.Key
}

func (a *analyzer) environments(w *workflow.Workflow, j *workflow.Job, jk string) {
	if j.Environment == "" {
		return
	}
	names, exact := expandLiterals(j.Environment, j)
	if len(names) == 0 {
		a.gap(w.Path, j.EnvironmentLine, "environment name %q is computed at run time", j.Environment)
		return
	}
	for _, name := range names {
		k := EnvironmentKey(a.in.Repo, name)
		a.g.AddNode(graph.Node{Key: k, Kind: graph.Environment, Name: name, Repo: a.in.Repo})
		e := graph.Edge{Kind: graph.DeploysTo, Src: jk, Dst: k, Grants: graph.Affected, Evidence: a.ev(w.Path, j.EnvironmentLine)}
		if !exact {
			e.Confidence, e.Reason = graph.Inferred, "the name comes from an expression; this is one of its possible values"
		}
		a.g.AddEdge(e)
	}
}

// expandLiterals lists the possible values of a string when they are visible:
// a plain string, a matrix value, or the literals in an expression.
func expandLiterals(s string, j *workflow.Job) (values []string, exact bool) {
	spans := workflow.FindExprs(s)
	if len(spans) == 0 {
		return []string{s}, true
	}
	if len(spans) != 1 || spans[0].Start != 0 || spans[0].End != len(s) || spans[0].Expr == nil {
		return nil, false
	}
	e := spans[0].Expr
	values = append(values, e.ValueLiterals()...)
	for _, r := range e.ValueRefs() {
		key, ok := strings.CutPrefix(r, "matrix.")
		if !ok {
			continue
		}
		for name, vals := range j.Matrix {
			if strings.EqualFold(name, key) {
				values = appendNew(values, vals...)
			}
		}
	}
	return values, false
}

// Publishing.

var publishActions = map[string]string{
	"js-devtools/npm-publish":          "npm",
	"changesets/action":                "npm",
	"cycjimmy/semantic-release-action": "npm",
	"pypa/gh-action-pypi-publish":      "pypi",
}

var credentialName = map[string]*regexp.Regexp{
	"npm":  regexp.MustCompile(`(?i)NPM|NODE_AUTH`),
	"pypi": regexp.MustCompile(`(?i)PYPI|TWINE`),
}

func (a *analyzer) publishing(jk string, steps []flatStep, secrets []secretUse, p perms) {
	for i := range steps {
		s := &steps[i]
		if s.composite {
			continue
		}
		if s.Uses != "" {
			u := parseUses(s.Uses)
			eco := publishActions[u.slug()]
			if u.kind != usesRemote || eco == "" {
				continue
			}
			if u.slug() == "changesets/action" {
				if _, ok := s.Input("publish"); !ok {
					continue // only opens the version pull request
				}
			}
			a.publishEdges(jk, eco, s, i, s.UsesLine, s.Uses, secrets, p)
			continue
		}
		for _, c := range commands(s.Run) {
			eco, label := a.publishCommand(c.text, s.WorkingDir, 0)
			if eco == "" {
				continue
			}
			a.publishEdges(jk, eco, s, i, s.RunLineAt(c.offset), label, secrets, p)
		}
	}
}

// publishCommand reports the ecosystem that a command publishes to. It looks
// through "npm run <script>" up to three levels.
func (a *analyzer) publishCommand(cmd, dir string, depth int) (eco, label string) {
	switch {
	case dryRun.MatchString(cmd):
		return "", ""
	case npmPublish.MatchString(cmd), npmRelease.MatchString(cmd):
		return "npm", firstWords(cmd, 3)
	case pyPublish.MatchString(cmd):
		return "pypi", firstWords(cmd, 3)
	}
	if m := npmRun.FindStringSubmatch(cmd); m != nil && depth < 3 {
		if pkg := a.manifests[path.Join(dir, "package.json")]; pkg != nil {
			for _, c := range commands(pkg.Scripts[m[1]]) {
				if eco, inner := a.publishCommand(c.text, dir, depth+1); eco != "" {
					return eco, firstWords(cmd, 3) + " -> " + inner
				}
			}
		}
	}
	return "", ""
}

func (a *analyzer) publishEdges(jk, eco string, s *flatStep, step, line int, label string, secrets []secretUse, p perms) {
	pkgs, exact, only := a.publishTargets(eco, s.WorkingDir)
	if len(pkgs) == 0 {
		a.gap(s.file, line, "%q publishes a package, but its name was not found in a manifest", label)
		return
	}
	// The credential is what lets an attacker publish. Prefer secrets given to
	// this step, then secrets given to the whole job.
	var creds []secretUse
	for _, want := range []int{step, -1} {
		for _, u := range secrets {
			if u.step == want && (credentialName[eco].MatchString(u.name) || want == step && a.credentialEnv(s, u, eco)) {
				creds = append(creds, u)
			}
		}
		if len(creds) > 0 {
			break
		}
	}
	trusted := p.scopes["id-token"].access == "write"
	for _, m := range pkgs {
		k := PackageKey(eco, m.Name)
		a.g.AddNode(graph.Node{Key: k, Kind: graph.Package, Name: m.Name, Props: graph.Props{"ecosystem": eco}})
		more := ""
		switch {
		case exact:
		case only != "":
			more = "; the package name is a guess from " + only
		default:
			more = "; which package of this monorepo is published was not determined"
		}
		e := graph.Edge{
			Kind: graph.Publishes, Dst: k, Grants: graph.Control, Confidence: graph.Inferred,
			Evidence: a.ev(s.file, line), Props: graph.Props{"command": label},
		}
		switch {
		case len(creds) > 0:
			for _, c := range creds {
				e.Src = c.key
				e.Reason = fmt.Sprintf("the step that runs %q uses %s; GitHub does not show what the token can do%s", label, c.name, more)
				a.g.AddEdge(e)
			}
		case trusted:
			e.Src = jk
			e.Reason = fmt.Sprintf("the job runs %q and can request an OIDC token, so this looks like trusted publishing%s", label, more)
			a.g.AddEdge(e)
		default:
			e.Src = jk
			e.Reason = fmt.Sprintf("the job runs %q, but no publishing credential was recognized%s", label, more)
			a.g.AddEdge(e)
		}
	}
}

// credentialEnv reports whether a secret is passed under a name such as
// NODE_AUTH_TOKEN, whatever the secret itself is called.
func (a *analyzer) credentialEnv(s *flatStep, u secretUse, eco string) bool {
	check := func(kvs []workflow.KV) bool {
		for _, kv := range kvs {
			if strings.Contains(strings.ToUpper(kv.Value), "SECRETS."+u.name) &&
				(credentialName[eco].MatchString(kv.Key) || strings.EqualFold(kv.Key, "token") || strings.EqualFold(kv.Key, "password")) {
				return true
			}
		}
		return false
	}
	return check(s.Env) || check(s.With)
}

// publishTargets returns the packages that a step in dir may publish. It is
// exact when the folder has a manifest. If the repository has only one manifest
// with a name, only is its path.
func (a *analyzer) publishTargets(eco, dir string) (list []*manifest.Package, exact bool, only string) {
	file := "package.json"
	if eco == "pypi" {
		file = "pyproject.toml"
	}
	if m := a.manifests[path.Join(dir, file)]; m != nil && m.Name != "" && !m.Private {
		return []*manifest.Package{m}, true, ""
	}
	for _, p := range sortedKeys(a.manifests) {
		m := a.manifests[p]
		if m.Ecosystem == eco && m.Name != "" && !m.Private && len(list) < 100 {
			list, only = append(list, m), p
		}
	}
	if len(list) != 1 {
		only = ""
	}
	return list, false, only
}

// Dependencies.

func (a *analyzer) installs(jk string, steps []flatStep) {
	for i := range steps {
		s := &steps[i]
		for _, c := range commands(s.Run) {
			eco := ""
			switch {
			case npmInstall.MatchString(c.text) && !npmGlobal.MatchString(c.text):
				eco = "npm"
			case pyInstall.MatchString(c.text):
				eco = "pypi"
			}
			if eco == "" || !a.installable[eco] {
				continue
			}
			e := graph.Edge{
				Kind: graph.DependsOn, Src: jk, Dst: a.repoKey, Grants: graph.Control, Evidence: a.ev(s.file, s.RunLineAt(c.offset)),
				Props: graph.Props{"command": firstWords(c.text, 3), "ecosystem": eco},
			}
			if strings.Contains(c.text, "--ignore-scripts") {
				e.Confidence = graph.Inferred
				e.Reason = "install scripts are off, but later steps may still load the packages"
			}
			a.g.AddEdge(e)
		}
	}
}

var exactVersion = regexp.MustCompile(`^(?:==)?v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$`)

func (a *analyzer) dependencies() {
	a.installable = map[string]bool{}
	for _, p := range sortedKeys(a.manifests) {
		m := a.manifests[p]
		dir := path.Dir(p)
		locked, lockName := a.lockedVersions(dir, m.Ecosystem)
		for _, d := range m.Deps {
			a.installable[m.Ecosystem] = true
			k := PackageKey(m.Ecosystem, d.Name)
			a.g.AddNode(graph.Node{Key: k, Kind: graph.Package, Name: d.Name, Props: graph.Props{"ecosystem": m.Ecosystem}})
			e := graph.Edge{
				Kind: graph.DependsOn, Src: a.repoKey, Dst: k, Grants: graph.Poisoned, Evidence: a.ev(p, d.Line),
				Props: graph.Props{"range": d.Range, "dev": d.Dev},
			}
			switch {
			case len(locked[d.Name]) > 0:
				e.Confidence = graph.Inferred
				e.Reason = fmt.Sprintf("%s pins %s; a malicious new release arrives with the next update", lockName, locked[d.Name][0])
			case lockName != "":
				e.Confidence, e.Reason = graph.Inferred, lockName+" pins the version; a malicious new release arrives with the next update"
			case exactVersion.MatchString(strings.TrimSpace(d.Range)):
				e.Confidence, e.Reason = graph.Inferred, "the manifest asks for one exact version; a malicious new release arrives with the next update"
			}
			a.g.AddEdge(e)
			for _, v := range locked[d.Name] {
				a.versionEdge(m.Ecosystem, d.Name, v, path.Join(dir, lockName))
			}
		}
	}
	if a.in.Transitive {
		for _, p := range sortedKeys(a.in.Files) {
			if path.Base(p) != "package-lock.json" {
				continue
			}
			list, err := manifest.ParseNPMLock(a.in.Files[p])
			if err != nil {
				continue // already reported by lockedVersions
			}
			for _, l := range list {
				if !l.Direct {
					a.versionEdge("npm", l.Name, l.Version, p)
				}
			}
		}
	}
}

func (a *analyzer) versionEdge(eco, name, version, file string) {
	pk := PackageKey(eco, name)
	vk := "package_version:" + eco + "/" + name + "@" + version
	a.g.AddNode(graph.Node{Key: pk, Kind: graph.Package, Name: name, Props: graph.Props{"ecosystem": eco}})
	a.g.AddNode(graph.Node{Key: vk, Kind: graph.PackageVersion, Name: name + "@" + version, Props: graph.Props{"ecosystem": eco}})
	a.g.AddEdge(graph.Edge{Kind: graph.Contains, Src: pk, Dst: vk, Grants: graph.None, Evidence: a.ev(file, 1), Reason: "a published version cannot be changed"})
	a.g.AddEdge(graph.Edge{Kind: graph.DependsOn, Src: a.repoKey, Dst: vk, Grants: graph.Poisoned, Evidence: a.ev(file, 1)})
}

// lockedVersions reads the lockfile next to a manifest, or the one at the root.
func (a *analyzer) lockedVersions(dir, eco string) (map[string][]string, string) {
	names := []string{"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"}
	if eco == "pypi" {
		names = []string{"uv.lock", "poetry.lock", "pdm.lock"}
	}
	for _, d := range []string{dir, "."} {
		for _, n := range names {
			p := path.Join(d, n)
			data, ok := a.in.Files[p]
			if !ok {
				continue
			}
			if n != "package-lock.json" {
				a.gap(p, 0, "lockfile was seen but its versions were not read")
				return nil, n
			}
			if v, ok := a.lockCache[p]; ok {
				return v, n
			}
			list, err := manifest.ParseNPMLock(data)
			if err != nil {
				a.gap(p, 0, "lockfile was not read: %v", err)
				return nil, n
			}
			out := map[string][]string{}
			indirect := 0
			for _, l := range list {
				if l.Direct {
					out[l.Name] = append(out[l.Name], l.Version)
				} else {
					indirect++
				}
			}
			if indirect > 0 && !a.in.Transitive {
				a.gap(p, 0, "%d indirect dependencies were left out; use --transitive to include them", indirect)
			}
			if a.lockCache == nil {
				a.lockCache = map[string]map[string][]string{}
			}
			a.lockCache[p] = out
			return out, n
		}
	}
	return nil, ""
}
