package analyze

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"blastmap/internal/graph"
	"blastmap/internal/lockfile"
	"blastmap/internal/manifest"
	"blastmap/internal/workflow"
)

const maxCompositeDepth = 10 // GitHub's own limit for nested composite actions

type analyzer struct {
	in        Input
	g         *graph.Graph
	res       *Result
	repoKey   string
	owner     string
	lock      *lockfile.File
	workflows map[string]*workflow.Workflow
	actions   map[string]*workflow.Action // by directory
	callers   map[string][]caller         // called workflow path to its local callers
	manifests map[string]*manifest.Package
	// installable marks ecosystems with dependencies that a job could install.
	installable map[string]bool
	lockCache   map[string]map[string][]string
	seenGap     map[string]bool
	noPerms     []string // jobs without a permissions block
	unread      []string // remote actions whose definition was not available
}

// caller is a job in this repository that calls a reusable workflow.
type caller struct {
	w *workflow.Workflow
	j *workflow.Job
}

// Repo analyzes one repository.
func Repo(in Input) *Result {
	g := graph.New()
	a := &analyzer{
		in: in, g: g, res: &Result{Graph: g}, repoKey: RepoKey(in.Repo),
		workflows: map[string]*workflow.Workflow{}, actions: map[string]*workflow.Action{},
		callers: map[string][]caller{}, manifests: map[string]*manifest.Package{}, seenGap: map[string]bool{},
	}
	a.owner, _, _ = strings.Cut(strings.ToLower(in.Repo), "/")
	g.AddNode(graph.Node{Key: a.repoKey, Kind: graph.Repo, Name: in.Repo, Repo: in.Repo})
	a.parse()
	a.dependencies()
	for _, p := range sortedKeys(a.workflows) {
		a.workflow(a.workflows[p])
	}
	if n := len(a.noPerms); n > 0 {
		a.gap("", 0, "%d %s no permissions block, so the token scope depends on a repository setting (for example %s). Use --default-permissions to say what it is",
			n, plural(n, "job has", "jobs have"), a.noPerms[0])
	}
	sort.SliceStable(a.res.Gaps, func(i, j int) bool {
		x, y := a.res.Gaps[i], a.res.Gaps[j]
		if x.File != y.File {
			return x.File < y.File
		}
		return x.Line < y.Line
	})
	a.res.Unread = a.unread
	return a.res
}

func (a *analyzer) gap(file string, line int, format string, args ...any) {
	g := Gap{Repo: a.in.Repo, File: file, Line: line, Message: fmt.Sprintf(format, args...)}
	id := fmt.Sprintf("%s:%d:%s", file, line, g.Message)
	if !a.seenGap[id] {
		a.seenGap[id] = true
		a.res.Gaps = append(a.res.Gaps, g)
	}
}

func (a *analyzer) ev(file string, line int) []graph.Evidence {
	return []graph.Evidence{{Repo: a.in.Repo, File: file, Line: line, Commit: a.in.Commit}}
}

// IsWorkflow reports whether GitHub runs a path as a workflow.
func IsWorkflow(p string) bool {
	return path.Dir(p) == ".github/workflows" && isYAML(p)
}

// IsAction reports whether a path is an action definition.
func IsAction(p string) bool { b := path.Base(p); return b == "action.yml" || b == "action.yaml" }

func isYAML(p string) bool { return strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml") }

func (a *analyzer) parse() {
	for _, p := range sortedKeys(a.in.Files) {
		data := a.in.Files[p]
		switch {
		case p == lockfile.Path:
			f, err := lockfile.Parse(data)
			if err != nil {
				a.gap(p, 0, "lockfile was not used: %v", err)
				continue
			}
			a.lock = f
		case IsWorkflow(p):
			w, err := workflow.Parse(p, data)
			if err != nil {
				a.gap(p, 0, "workflow was not analyzed: %v", err)
				continue
			}
			a.res.Stats.Workflows++
			a.workflows[p] = w
			for _, pr := range w.Problems {
				a.gap(p, pr.Line, "%s", pr.Message)
			}
		case IsAction(p):
			act, err := workflow.ParseAction(p, data)
			if err != nil {
				a.gap(p, 0, "action was not analyzed: %v", err)
				continue
			}
			a.res.Stats.Actions++
			a.actions[path.Dir(p)] = act
			for _, pr := range act.Problems {
				a.gap(p, pr.Line, "%s", pr.Message)
			}
		case path.Base(p) == "package.json":
			a.manifest(p, data, manifest.ParseNPM)
		case path.Base(p) == "pyproject.toml":
			a.manifest(p, data, manifest.ParsePyProject)
		}
	}
	for _, p := range sortedKeys(a.workflows) {
		w := a.workflows[p]
		for _, j := range w.Jobs {
			if u := parseUses(j.Uses); u.kind == usesLocal {
				a.callers[u.path] = append(a.callers[u.path], caller{w, j})
			}
		}
	}
}

func (a *analyzer) manifest(p string, data []byte, parse func([]byte) (*manifest.Package, error)) {
	m, err := parse(data)
	if err != nil {
		a.gap(p, 0, "manifest was not analyzed: %v", err)
		return
	}
	a.res.Stats.Manifests++
	a.manifests[p] = m
}

// event is a way in which a workflow starts, with the label guard that comes
// from "types: [labeled]".
type event struct {
	name  string
	line  int
	file  string
	guard workflow.Guard
}

// events returns how a workflow can start, following local reusable calls.
func (a *analyzer) events(w *workflow.Workflow, seen map[string]bool) []event {
	if seen[w.Path] {
		return nil
	}
	seen[w.Path] = true
	defer delete(seen, w.Path)
	var out []event
	for _, t := range w.Triggers {
		if t.Event == "workflow_call" {
			for _, c := range a.callers[w.Path] {
				for _, e := range a.events(c.w, seen) {
					if r, g := workflow.Reach(c.j.If, e.name); r == workflow.False {
						if g == workflow.GuardEvent {
							continue
						}
						e.guard = g
					}
					out = append(out, e)
				}
			}
			continue
		}
		e := event{name: t.Event, line: t.Line, file: w.Path}
		if len(t.Types) == 1 && t.Types[0] == "labeled" {
			e.guard = workflow.GuardLabel
		}
		out = append(out, e)
	}
	return out
}

func (a *analyzer) workflow(w *workflow.Workflow) {
	wk := WorkflowKey(a.in.Repo, w.Path)
	events := a.events(w, map[string]bool{})
	names := make([]any, 0, len(events))
	for _, e := range events {
		names = append(names, e.name)
	}
	a.g.AddNode(graph.Node{Key: wk, Kind: graph.Workflow, Name: path.Base(w.Path), Repo: a.in.Repo, Props: graph.Props{
		"path": w.Path, "title": w.Name, "events": names, "locked": a.lock.Onboarded(w.Path),
	}})
	a.g.AddEdge(graph.Edge{
		Kind: graph.Contains, Src: a.repoKey, Dst: wk, Grants: graph.Control, Confidence: graph.Inferred,
		Reason:   "anyone who can push to the repository can change its workflows, unless a rule we cannot see prevents it",
		Evidence: a.ev(w.Path, 1),
	})
	for _, j := range w.Jobs {
		a.res.Stats.Jobs++
		a.job(w, j, wk, events)
	}
}

func (a *analyzer) job(w *workflow.Workflow, j *workflow.Job, wk string, events []event) {
	jk := JobKey(a.in.Repo, w.Path, j.ID)
	steps := a.flatten(w, j)
	a.res.Stats.Steps += len(steps)
	node := a.g.AddNode(graph.Node{Key: jk, Kind: graph.Job, Name: path.Base(w.Path) + " / " + j.ID, Repo: a.in.Repo, Props: graph.Props{
		"id": j.ID, "workflow": w.Path, "line": j.Line, "matrix": j.HasMatrix, "steps": len(steps),
		"self_hosted": contains(j.RunsOn, "self-hosted"),
	}})
	a.g.AddEdge(graph.Edge{Kind: graph.RunsJob, Src: wk, Dst: jk, Grants: graph.Control, Evidence: a.ev(w.Path, j.Line)})
	if len(j.RunsOn) == 1 && strings.Contains(j.RunsOn[0], "${{") && !j.HasMatrix {
		a.gap(w.Path, j.Line, "job %q picks its runner with an expression; self-hosted runners were not checked", j.ID)
	}

	perms := a.permissions(w, j, map[string]bool{})
	a.reusable(w, j, jk)
	a.usesActions(w, j, jk, steps)
	secrets := a.secrets(w, j, jk, steps)
	a.permissionEdges(w, j, jk, node, perms, steps)
	a.environments(w, j, jk)
	a.publishing(jk, steps, secrets, perms)
	a.installs(jk, steps)
	a.injections(w, j, jk, steps, events)
	a.checkouts(w, j, jk, steps, events)
}

// flatten returns the steps of a job with local composite actions expanded.
func (a *analyzer) flatten(w *workflow.Workflow, j *workflow.Job) []flatStep {
	var out []flatStep
	var walk func(list []*workflow.Step, file string, inputs map[string][]string, conds []string, depth int)
	walk = func(list []*workflow.Step, file string, inputs map[string][]string, conds []string, depth int) {
		for _, s := range list {
			fs := flatStep{Step: s, file: file, inputs: inputs, conds: conds}
			if s.If != "" {
				fs.conds = append(append([]string{}, conds...), s.If)
			}
			u := parseUses(s.Uses)
			if u.kind != usesLocal {
				out = append(out, fs)
				continue
			}
			act := a.actions[orDot(u.path)]
			if act == nil {
				a.gap(file, s.UsesLine, "local action %s was not found in the repository; it may come from another checkout", s.Uses)
				out = append(out, fs)
				continue
			}
			if act.Using != "composite" {
				out = append(out, fs)
				continue
			}
			if depth >= maxCompositeDepth {
				a.gap(file, s.UsesLine, "composite actions are nested more than %d levels deep", maxCompositeDepth)
				continue
			}
			fs.composite = true
			out = append(out, fs)
			walk(act.Steps, act.Path, bindInputs(act, s.With, inputs), fs.conds, depth+1)
		}
	}
	walk(j.Steps, w.Path, a.callInputs(w, map[string]bool{}), nil, 0)
	return out
}

func orDot(p string) string {
	if p == "" {
		return "."
	}
	return p
}

// bindInputs maps each input of a composite action to the value references that
// the caller passes, or to those in the default.
func bindInputs(act *workflow.Action, with []workflow.KV, outer map[string][]string) map[string][]string {
	out := map[string][]string{}
	for name, def := range act.Inputs {
		out[strings.ToLower(name)] = valueRefs(def, outer)
	}
	for _, kv := range with {
		out[strings.ToLower(kv.Key)] = valueRefs(kv.Value, outer)
	}
	return out
}

// callInputs does the same for a reusable workflow with local callers.
func (a *analyzer) callInputs(w *workflow.Workflow, seen map[string]bool) map[string][]string {
	if len(a.callers[w.Path]) == 0 || seen[w.Path] {
		return nil
	}
	seen[w.Path] = true
	defer delete(seen, w.Path)
	out := map[string][]string{}
	for _, c := range a.callers[w.Path] {
		outer := a.callInputs(c.w, seen)
		for _, kv := range c.j.With {
			k := strings.ToLower(kv.Key)
			out[k] = appendNew(out[k], valueRefs(kv.Value, outer)...)
		}
	}
	return out
}

// valueRefs lists context references whose text ends up in value, with inputs
// replaced by what the caller passed.
func valueRefs(value string, inputs map[string][]string) []string {
	var out []string
	for _, sp := range workflow.FindExprs(value) {
		for _, r := range sp.Expr.ValueRefs() {
			out = appendNew(out, expandInput(r, inputs)...)
		}
	}
	return out
}

func expandInput(ref string, inputs map[string][]string) []string {
	name, ok := strings.CutPrefix(ref, "inputs.")
	if !ok {
		name, ok = strings.CutPrefix(ref, "github.event.inputs.")
	}
	if ok {
		if up, known := inputs[name]; known {
			return up
		}
	}
	return []string{ref}
}

// The SLSA generators refuse to run when they are called by commit, because the
// signature has to name a release. Asking people to pin them would break builds.
// https://github.com/slsa-framework/slsa-github-generator/blob/main/internal/builders/generic/README.md
const slsaGenerator = "slsa-framework/slsa-github-generator"

var releaseTag = regexp.MustCompile(`^v\d+\.\d+\.\d+$`)

// reusable adds the edge for a job that calls another workflow.
func (a *analyzer) reusable(w *workflow.Workflow, j *workflow.Job, jk string) {
	if j.Uses == "" {
		return
	}
	u := parseUses(j.Uses)
	switch u.kind {
	case usesLocal:
		target := a.workflows[u.path]
		if target == nil {
			a.gap(w.Path, j.UsesLine, "reusable workflow %s was not found", j.Uses)
			return
		}
		dst := WorkflowKey(a.in.Repo, target.Path)
		a.g.AddNode(graph.Node{Key: dst, Kind: graph.Workflow, Name: path.Base(target.Path), Repo: a.in.Repo})
		a.g.AddEdge(graph.Edge{
			Kind: graph.UsesAction, Src: jk, Dst: dst, Grants: graph.None, Evidence: a.ev(w.Path, j.UsesLine),
			Reason: "same repository, same commit",
			Props:  graph.Props{"uses": j.Uses, "pinned": true, "pin": "same-repo", "third_party": false, "reusable": true},
		})
	case usesRemote:
		dst := "workflow:" + u.full() + "@" + u.ref
		a.g.AddNode(graph.Node{Key: dst, Kind: graph.Workflow, Name: u.full() + "@" + u.ref, Props: graph.Props{
			"remote": true, "owner": strings.ToLower(u.owner), "repo": u.slug(), "ref": u.ref,
		}})
		e := graph.Edge{
			Kind: graph.UsesAction, Src: jk, Dst: dst, Grants: graph.Control, Evidence: a.ev(w.Path, j.UsesLine),
			Props: graph.Props{"uses": j.Uses, "pinned": false, "third_party": a.thirdParty(u), "reusable": true},
		}
		if fullSHA.MatchString(u.ref) {
			e.Grants, e.Reason = graph.None, "pinned to a commit"
			e.Props["pinned"], e.Props["pin"] = true, "sha"
		}
		if u.slug() == slsaGenerator && releaseTag.MatchString(u.ref) {
			e.Props["tag_only"] = true
		}
		a.g.AddEdge(e)
		a.gap(w.Path, j.UsesLine, "steps inside the reusable workflow %s are in another repository and were not read", j.Uses)
	default:
		a.gap(w.Path, j.UsesLine, "cannot parse uses: %q", j.Uses)
	}
}

func (a *analyzer) thirdParty(u uses) bool {
	if u.kind == usesDocker {
		// An image namespace with the name of the repo's owner counts as their
		// own. GitHub guarantees that for ghcr.io. For Docker Hub it is likely.
		o, _ := imageOwner(u.raw)
		return o == "" || o != a.owner
	}
	o := strings.ToLower(u.owner)
	return o != a.owner && o != "actions" && o != "github"
}

func (a *analyzer) usesActions(w *workflow.Workflow, j *workflow.Job, jk string, steps []flatStep) {
	for i := range steps {
		s := &steps[i]
		if s.Uses == "" || s.composite {
			continue
		}
		u := parseUses(s.Uses)
		switch u.kind {
		case usesInvalid:
			a.gap(s.file, s.UsesLine, "cannot parse uses: %q", s.Uses)
		case usesLocal:
		default:
			a.actionEdge(w, jk, u, s)
		}
	}
	if img := j.ContainerImage; img != "" && !strings.Contains(img, "${{") {
		u := uses{raw: "docker://" + strings.TrimPrefix(img, "docker://"), kind: usesDocker}
		s := &flatStep{Step: &workflow.Step{Uses: u.raw, UsesLine: j.ContainerLine}, file: w.Path}
		a.actionEdge(w, jk, u, s).Props["container"] = true
	}
}

// actionEdge records that a job runs an action.
func (a *analyzer) actionEdge(w *workflow.Workflow, jk string, u uses, s *flatStep) *graph.Edge {
	e := a.actionEdgeFor(w, jk, u, s.Uses)
	e.Evidence = a.ev(s.file, s.UsesLine)
	if e.Props["pin"] == "lockfile-missing" {
		a.gap(s.file, s.UsesLine, "%s is missing from actions.lock; GitHub refuses to run this workflow until it is added", s.Uses)
	}
	out := a.g.AddEdge(e)
	if u.kind == usesRemote {
		a.nested(w, jk, u, s, 1, map[string]bool{u.key(): true})
	}
	return out
}

// actionEdgeFor builds the edge and decides whether the action's code can
// change without a change in this repository.
func (a *analyzer) actionEdgeFor(w *workflow.Workflow, jk string, u uses, written string) graph.Edge {
	node := graph.Node{Key: u.key(), Kind: graph.Action, Name: strings.TrimPrefix(u.key(), "action:"), Props: graph.Props{"ref": u.ref}}
	if u.kind == usesDocker {
		node.Props["docker"] = true
		if _, official := imageOwner(u.raw); official {
			node.Props["official_image"] = true
		}
	} else {
		node.Props["owner"], node.Props["repo"] = strings.ToLower(u.owner), u.slug()
	}
	a.g.AddNode(node)
	e := graph.Edge{
		Kind: graph.UsesAction, Src: jk, Dst: node.Key, Grants: graph.Control,
		Props: graph.Props{"uses": written, "pinned": false, "third_party": a.thirdParty(u)},
	}
	pin := func(how, reason string) {
		e.Grants, e.Reason = graph.None, reason
		e.Props["pinned"], e.Props["pin"] = true, how
	}
	switch {
	case u.kind == usesDocker:
		if digestRe.MatchString(u.raw) {
			pin("digest", "pinned to an image digest")
		}
	case fullSHA.MatchString(u.ref):
		pin("sha", "pinned to a commit")
	default:
		if d, ok := a.lock.Lookup(w.Path, written); ok {
			pin("lockfile", "actions.lock runs commit "+d.Commit[:12])
		} else if a.lock.Onboarded(w.Path) {
			pin("lockfile-missing", "GitHub does not run a locked workflow with a missing entry")
		}
	}
	return e
}

// nested follows composite actions in other repositories when a resolver is
// available. An inner action runs in the job no matter how the outer one is
// pinned, so its edge goes straight to the job. The first evidence is the line
// in this repository, the second is the line in the outer action.
func (a *analyzer) nested(w *workflow.Workflow, jk string, outer uses, s *flatStep, depth int, seen map[string]bool) {
	if a.in.Actions == nil || depth > maxCompositeDepth {
		return
	}
	act, ok := a.in.Actions(outer.owner, outer.repo, outer.path, outer.ref)
	if !ok || act == nil {
		a.unread = appendNew(a.unread, strings.TrimPrefix(outer.key(), "action:"))
		return
	}
	if act.Using != "composite" {
		return
	}
	from := graph.Evidence{Repo: outer.owner + "/" + outer.repo, File: act.Path}
	if fullSHA.MatchString(outer.ref) {
		from.Commit = outer.ref
	}
	for _, inner := range act.Steps {
		c := parseUses(inner.Uses)
		if c.kind != usesRemote && c.kind != usesDocker || seen[c.key()] {
			continue
		}
		seen[c.key()] = true
		from.Line = inner.UsesLine
		e := a.actionEdgeFor(w, jk, c, inner.Uses)
		e.Evidence = append(a.ev(s.file, s.UsesLine), from)
		e.Props["nested"], e.Props["via"] = true, strings.TrimPrefix(outer.key(), "action:")
		e.Props["discriminator"] = outer.key()
		// An unpinned action that calls another part of its own repository is one
		// problem, not two.
		if c.kind == usesRemote && c.slug() == outer.slug() && !fullSHA.MatchString(outer.ref) {
			e.Props["same_source"] = true
		}
		a.g.AddEdge(e)
		if c.kind == usesRemote {
			a.nested(w, jk, c, s, depth+1, seen)
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func appendNew(list []string, add ...string) []string {
	for _, s := range add {
		if !contains(list, s) {
			list = append(list, s)
		}
	}
	return list
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
