package analyze

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"blastmap/internal/graph"
	"blastmap/internal/workflow"
)

// entry describes how an outside user can reach a piece of code.
type entry struct {
	event      event
	audience   workflow.Audience
	guard      workflow.Guard
	unknown    string // a condition that could not be evaluated
	grants     graph.Level
	confidence graph.Confidence
	reason     string
	ease       string // anyone, label, merge
}

const prtPolicy = "public repositories block pull_request_target by default since 2026-12-02, so this assumes a policy allows it"

// bestEntry picks the most dangerous event out of those that can deliver the
// input. It returns false when no event fits.
func bestEntry(events []event, want func(string) bool, conds []string, doubt string) (entry, bool) {
	best, found, bestRank := entry{}, false, -1
	for _, ev := range events {
		if !want(ev.name) {
			continue
		}
		en := entry{event: ev, audience: workflow.EventAudience(ev.name), guard: ev.guard, unknown: doubt}
		skip := false
		for _, c := range conds {
			r, g := workflow.Reach(c, ev.name)
			switch r {
			case workflow.False:
				if g == workflow.GuardEvent {
					skip = true
				}
				if en.guard == workflow.GuardNone || softGuard(en.guard) {
					en.guard = g
				}
			case workflow.Unknown:
				en.unknown = "the condition " + shorten(c) + " was not evaluated"
			}
		}
		if skip {
			continue
		}
		rank := int(en.audience) * 10
		switch {
		case en.guard == workflow.GuardNone:
			rank += 2
		case softGuard(en.guard):
			rank++
		}
		if rank > bestRank {
			best, bestRank, found = en, rank, true
		}
	}
	if found {
		best.judge()
	}
	return best, found
}

func softGuard(g workflow.Guard) bool {
	return g == workflow.GuardLabel || g == workflow.GuardMerged
}

func (en *entry) judge() {
	en.grants, en.confidence, en.ease = graph.None, graph.Confirmed, "anyone"
	switch en.audience {
	case workflow.AudienceTrusted:
		en.reason = fmt.Sprintf("the %s event needs write access, or a maintainer who merges the change", en.event.name)
		return
	case workflow.AudienceSandboxed:
		en.reason = fmt.Sprintf("%s runs from forks get a read-only token and no secrets", en.event.name)
		return
	}
	switch en.guard {
	case workflow.GuardSameRepo:
		en.reason = "a condition only allows branches of this repository, not forks"
		return
	case workflow.GuardAssociation:
		en.reason = "a condition only allows members or collaborators"
		return
	case workflow.GuardActor:
		en.reason = "a condition only allows a specific account"
		return
	}
	en.grants = graph.Control
	var why []string
	switch en.guard {
	case workflow.GuardLabel:
		en.ease = "label"
		why = append(why, "a maintainer has to add a label first")
	case workflow.GuardMerged:
		en.ease = "merge"
		why = append(why, "a maintainer has to merge first")
	}
	if en.event.name == "pull_request_target" {
		why = append(why, prtPolicy)
	}
	if en.unknown != "" {
		why = append(why, en.unknown)
	}
	if len(why) > 0 {
		en.confidence, en.reason = graph.Inferred, strings.Join(why, "; ")
	}
}

func shorten(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 80 {
		s = s[:77] + "..."
	}
	return `"` + s + `"`
}

func (a *analyzer) external() {
	a.g.AddNode(graph.Node{Key: ExternalKey, Kind: graph.External, Name: "anyone with a GitHub account"})
}

func (en *entry) edge(jk, via, disc string, ev []graph.Evidence, props graph.Props) graph.Edge {
	props["via"], props["event"], props["ease"] = via, en.event.name, en.ease
	props["discriminator"] = via + "|" + disc
	props["audience"] = [...]string{"trusted", "sandboxed", "anyone"}[en.audience]
	props["guard"] = string(en.guard)
	return graph.Edge{
		Kind: graph.InjectsInto, Src: ExternalKey, Dst: jk, Grants: en.grants,
		Confidence: en.confidence, Reason: en.reason, Evidence: ev, Props: props,
	}
}

// jobConds returns the conditions that must hold before the job starts,
// including those of jobs it needs. It also reports doubt about approvals.
func (a *analyzer) jobConds(w *workflow.Workflow, j *workflow.Job) (conds []string, doubt string) {
	byID := map[string]*workflow.Job{}
	for _, x := range w.Jobs {
		byID[x.ID] = x
	}
	seen := map[string]bool{}
	var walk func(x *workflow.Job)
	walk = func(x *workflow.Job) {
		if x == nil || seen[x.ID] {
			return
		}
		seen[x.ID] = true
		if x.If != "" {
			conds = append(conds, x.If)
		}
		if x != j {
			for _, s := range x.Steps {
				if looksLikeGate(s) {
					doubt = fmt.Sprintf("job %q looks like a permission check", x.ID)
				}
			}
		}
		if statusFunc.MatchString(x.If) {
			return // runs even when a needed job was skipped
		}
		for _, n := range x.Needs {
			walk(byID[n])
		}
	}
	walk(j)
	if j.Environment != "" {
		doubt = "the environment may require an approval"
	}
	return conds, doubt
}

var (
	statusFunc = regexp.MustCompile(`(?i)\b(?:always|failure|cancelled)\s*\(`)
	gateRe     = regexp.MustCompile(`(?i)permission|collaborator|is.?member|authoriz|author_association|org.member|team.member`)
)

func looksLikeGate(s *workflow.Step) bool {
	return gateRe.MatchString(s.Name) || gateRe.MatchString(s.Uses) || gateRe.MatchString(s.Run) || inputMatches(s, "script", gateRe)
}

func inputMatches(s *workflow.Step, name string, re *regexp.Regexp) bool {
	kv, ok := s.Input(name)
	return ok && re.MatchString(kv.Value)
}

// Script injection.

// codeInputs are action inputs that are executed as code.
var codeInputs = map[string]string{
	"actions/github-script": "script", "azure/cli": "inlinescript", "azure/powershell": "inlinescript",
}

func (a *analyzer) injections(w *workflow.Workflow, j *workflow.Job, jk string, steps []flatStep, events []event) {
	conds, doubt := a.jobConds(w, j)
	for i := range steps {
		s := &steps[i]
		stepConds := append(append([]string{}, conds...), s.conds...)
		if s.Run != "" {
			a.inject(w, j, jk, s, s.Run, s.RunLineAt, "run", stepConds, doubt, events)
		}
		if u := parseUses(s.Uses); u.kind == usesRemote && codeInputs[u.slug()] != "" {
			if kv, ok := s.Input(codeInputs[u.slug()]); ok {
				a.inject(w, j, jk, s, kv.Value, kv.LineAt, u.slug(), stepConds, doubt, events)
			}
		}
		if looksLikeGate(s.Step) {
			doubt = "an earlier step looks like a permission check"
		}
	}
}

func (a *analyzer) inject(w *workflow.Workflow, j *workflow.Job, jk string, s *flatStep, script string, lineOf func(int) int, sink string, conds []string, doubt string, events []event) {
	for _, sp := range workflow.FindExprs(script) {
		if sp.Err != nil {
			a.gap(s.file, lineOf(sp.Start), "expression %s could not be parsed", shorten(sp.Body))
			continue
		}
		for _, r := range a.resolveRefs(sp.Expr.ValueRefs(), w, j, s) {
			from := workflow.UntrustedEvents(r)
			if len(from) == 0 {
				continue
			}
			en, ok := bestEntry(events, func(e string) bool { return contains(from, e) }, conds, doubt)
			if !ok {
				continue
			}
			if sink == "run" && isInert(script, sp, r) {
				continue
			}
			line := lineOf(sp.Start)
			a.g.AddEdge(en.edge(jk, "script-injection", fmt.Sprintf("%s:%d|%s", s.file, line, r), a.evNode(s.file, line), graph.Props{
				"expression": strings.TrimSuffix(r, ".**"), "written": sp.Body, "sink": sink,
			}))
		}
	}
}

func (a *analyzer) evNode(file string, line int) []graph.Evidence {
	a.external()
	return a.ev(file, line)
}

// resolveRefs replaces inputs.X, env.X and needs.X.outputs.Y with what they were
// set to. The output of a step is computed at run time and stays unknown.
func (a *analyzer) resolveRefs(refs []string, w *workflow.Workflow, j *workflow.Job, s *flatStep) []string {
	var out []string
	for _, r := range refs {
		for _, x := range expandInput(r, s.inputs) {
			if strings.HasPrefix(x, "needs.") {
				for _, y := range jobOutput(x, w, j, 0) {
					out = appendNew(out, y)
				}
				continue
			}
			name, isEnv := strings.CutPrefix(x, "env.")
			if !isEnv {
				out = appendNew(out, x)
				continue
			}
			for _, scope := range [][]workflow.KV{s.Env, j.Env, w.Env} {
				found := false
				for _, kv := range scope {
					if strings.EqualFold(kv.Key, name) {
						out = appendNew(out, valueRefs(kv.Value, s.inputs)...)
						found = true
					}
				}
				if found {
					break
				}
			}
		}
	}
	return out
}

// jobOutput returns what an output of an earlier job was set to, or the
// reference itself when that is not known.
func jobOutput(ref string, w *workflow.Workflow, j *workflow.Job, depth int) []string {
	parts := strings.Split(ref, ".")
	if len(parts) != 4 || parts[0] != "needs" || parts[2] != "outputs" || depth > 5 {
		return []string{ref}
	}
	for _, from := range w.Jobs {
		if !strings.EqualFold(from.ID, parts[1]) || !slices.ContainsFunc(j.Needs, func(n string) bool { return strings.EqualFold(n, from.ID) }) {
			continue
		}
		for _, kv := range from.Outputs {
			if !strings.EqualFold(kv.Key, parts[3]) {
				continue
			}
			var out []string
			for _, r := range valueRefs(kv.Value, nil) {
				out = appendNew(out, jobOutput(r, w, from, depth+1)...)
			}
			return out
		}
	}
	return []string{ref}
}

// Checkouts of untrusted code.

// tree is a directory that holds pull request code.
type tree struct {
	dir     string
	file    string
	line    int
	how     string
	events  []string
	v7      bool // actions/checkout refuses forks for some events
	conds   []string
	doubt   string
	runs    []graph.Evidence
	what    []string
	unknown []string // actions that ran afterwards and may execute the code
}

func (a *analyzer) checkouts(w *workflow.Workflow, j *workflow.Job, jk string, steps []flatStep, events []event) {
	conds, doubt := a.jobConds(w, j)
	var active, all []*tree
	drop := func(dir string) {
		var keep []*tree
		for _, t := range active {
			if t.dir != dir {
				keep = append(keep, t)
			}
		}
		active = keep
	}
	add := func(t *tree, s *flatStep) {
		t.file, t.conds, t.doubt = s.file, append(append([]string{}, conds...), s.conds...), doubt
		drop(t.dir)
		active = append(active, t)
		all = append(all, t)
	}
	ran := func(t *tree, s *flatStep, line int, what string) {
		if len(t.what) < 5 && !contains(t.what, what) {
			t.what = append(t.what, what)
			t.runs = append(t.runs, a.ev(s.file, line)...)
		}
	}
	for i := range steps {
		s := &steps[i]
		u := parseUses(s.Uses)
		switch {
		case u.kind == usesRemote && u.slug() == "actions/checkout":
			dir := "."
			if kv, ok := s.Input("path"); ok && kv.Value != "" {
				dir = strings.Trim(strings.TrimPrefix(kv.Value, "./"), "/")
			}
			t := a.prCheckout(w, j, s, u, events)
			if t == nil {
				drop(dir)
				continue
			}
			t.dir = dir
			add(t, s)
		case u.kind == usesLocal && strings.HasPrefix(s.Uses, "./"):
			for _, t := range active {
				if t.dir == "." || strings.HasPrefix(u.path, t.dir+"/") {
					ran(t, s, s.UsesLine, "local action "+s.Uses)
				}
			}
		case u.kind == usesRemote || u.kind == usesDocker:
			if _, known := actionNeeds[u.slug()]; !known {
				for _, t := range active {
					t.unknown = appendNew(t.unknown, s.Uses)
				}
			}
		}
		for _, c := range commands(s.Run) {
			if fetchesPR.MatchString(c.text) {
				add(&tree{dir: ".", line: s.RunLineAt(c.offset), how: firstWords(c.text, 3),
					events: []string{"pull_request_target", "issue_comment", "workflow_run"}}, s)
				continue
			}
			if !executes(c.text) {
				continue
			}
			for _, t := range active {
				if inTree(t.dir, s, c.text) {
					ran(t, s, s.RunLineAt(c.offset), firstWords(c.text, 4))
				}
			}
		}
		if looksLikeGate(s.Step) {
			doubt = "an earlier step looks like a permission check"
		}
	}
	for _, t := range all {
		a.treeEdge(jk, t, events)
	}
}

func inTree(dir string, s *flatStep, cmd string) bool {
	if dir == "." {
		return true
	}
	wd := strings.Trim(strings.TrimPrefix(s.WorkingDir, "./"), "/")
	if wd == dir || strings.HasPrefix(wd, dir+"/") {
		return true
	}
	re, err := regexp.Compile(`(?:^|[\s"'=/])` + regexp.QuoteMeta(dir) + `(?:/|\s|"|'|$)`)
	return err == nil && (re.MatchString(cmd) || regexp.MustCompile(`(?m)^\s*(?:cd|pushd)\s+"?(?:\./)?`+regexp.QuoteMeta(dir)+`\b`).MatchString(s.Run))
}

func (a *analyzer) treeEdge(jk string, t *tree, events []event) {
	en, ok := bestEntry(events, func(e string) bool { return contains(t.events, e) }, t.conds, t.doubt)
	if !ok || en.audience != workflow.AudienceAnyone {
		return
	}
	switch {
	case en.grants == graph.None:
	case t.v7 && en.event.name != "issue_comment":
		en.grants, en.confidence, en.reason = graph.None, graph.Confirmed, "actions/checkout v7 and later refuses fork code for this event"
	case len(t.what) == 0:
		en.grants, en.reason = graph.None, "no step was seen to run it"
		if len(t.unknown) > 0 {
			a.gap(t.file, t.line, "pull request code is checked out here and %s runs afterwards; whether it executes that code was not checked", t.unknown[0])
		}
	}
	a.external()
	a.g.AddEdge(en.edge(jk, "untrusted-checkout", fmt.Sprintf("%s:%d", t.file, t.line), append(a.ev(t.file, t.line), t.runs...), graph.Props{
		"how": t.how, "runs": strings.Join(t.what, ", "), "path": t.dir,
	}))
}

var pullRef = regexp.MustCompile(`(?:^|refs/)pull/`)

// prCheckout returns a tree when an actions/checkout step fetches code that an
// outside pull request controls, and nil when it does not.
func (a *analyzer) prCheckout(w *workflow.Workflow, j *workflow.Job, s *flatStep, u uses, events []event) *tree {
	t := &tree{line: s.UsesLine}
	repo, hasRepo := s.Input("repository")
	ref, hasRef := s.Input("ref")
	// unsure reports a value that only exists at run time.
	unsure := func(refs []string, line int) {
		for _, r := range refs {
			if !strings.HasPrefix(r, "steps.") && !strings.HasPrefix(r, "needs.") {
				continue
			}
			for _, e := range events {
				if e.name == "issue_comment" || e.name == "pull_request_target" || e.name == "workflow_run" {
					a.gap(s.file, line, "checkout uses %s, computed at run time; whether it is pull request code was not determined", r)
					return
				}
			}
		}
	}
	if hasRepo {
		refs := a.resolveRefs(allRefs(repo.Value), w, j, s)
		for _, r := range refs {
			switch {
			case strings.HasPrefix(r, "github.event.pull_request.head."):
				t.events = appendNew(t.events, "pull_request_target")
			case strings.HasPrefix(r, "github.event.workflow_run.head_repository."):
				t.events = appendNew(t.events, "workflow_run")
			}
		}
		if len(t.events) == 0 && !strings.Contains(repo.Value, "github.repository") {
			unsure(refs, repo.Line)
			return nil // some other repository
		}
		if len(t.events) > 0 {
			t.line, t.how = repo.Line, "repository: "+repo.Value
		}
	}
	if hasRef && len(t.events) == 0 {
		refs := a.resolveRefs(allRefs(ref.Value), w, j, s)
		t.line, t.how = ref.Line, "ref: "+ref.Value
		if pullRef.MatchString(ref.Value) {
			switch {
			case anyPrefix(refs, "github.event.issue."):
				t.events = []string{"issue_comment"}
			case anyPrefix(refs, "github.event.pull_request.", "github.event.number"):
				t.events = []string{"pull_request_target"}
			default:
				t.events = []string{"pull_request_target", "issue_comment", "workflow_run"}
			}
		}
		for _, r := range refs {
			switch r {
			case "github.event.pull_request.head.sha", "github.event.pull_request.merge_commit_sha":
				t.events = appendNew(t.events, "pull_request_target")
			case "github.event.workflow_run.head_sha", "github.event.workflow_run.head_commit.id":
				t.events = appendNew(t.events, "workflow_run")
			}
		}
		if len(t.events) == 0 {
			unsure(refs, ref.Line)
		}
	}
	if len(t.events) == 0 {
		return nil
	}
	allow, _ := s.Input("allow-unsafe-pr-checkout")
	locked := ""
	if d, ok := a.lock.Lookup(w.Path, s.Uses); ok {
		locked = d.Ref
	}
	t.v7 = major(locked, u.ref, s.UsesComment) >= 7 && !strings.EqualFold(allow.Value, "true")
	return t
}

func allRefs(v string) []string {
	var out []string
	for _, sp := range workflow.FindExprs(v) {
		out = appendNew(out, sp.Expr.Refs()...)
	}
	return out
}

func anyPrefix(list []string, prefixes ...string) bool {
	for _, s := range list {
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) {
				return true
			}
		}
	}
	return false
}
