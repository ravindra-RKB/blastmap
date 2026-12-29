// Package finding turns rule results into findings with a path, a score and a
// stable id.
package finding

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"blastmap/internal/graph"
	"blastmap/internal/rules"
)

// Severity is derived from the score.
type Severity string

// Severities.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Note     Severity = "note"
)

// Rank orders severities. A higher value is worse.
func (s Severity) Rank() int {
	switch s {
	case Critical:
		return 5
	case High:
		return 4
	case Medium:
		return 3
	case Low:
		return 2
	case Note:
		return 1
	}
	return 0
}

// Score is ease x sensitivity x 4 x confidence, at most 100.
type Score struct {
	Total       int      `json:"total"`
	Ease        int      `json:"ease"`
	Sensitivity int      `json:"sensitivity"`
	Factor      float64  `json:"confidence_factor"`
	Why         []string `json:"why"`
}

// NodeRef is the short form of a node.
type NodeRef struct {
	Key  string     `json:"key"`
	Kind graph.Kind `json:"kind"`
	Name string     `json:"name"`
}

// Target is something the attacker reaches.
type Target struct {
	NodeRef
	Level       graph.Level      `json:"level"`
	Detail      string           `json:"detail"`
	Sensitivity int              `json:"sensitivity"`
	Confidence  graph.Confidence `json:"confidence"`
	Distance    int              `json:"distance"`
}

// Hop is one printed step of the main path.
type Hop struct {
	Edge       string           `json:"edge"` // id of the edge in the graph
	To         NodeRef          `json:"to"`
	How        string           `json:"how"`
	Confidence graph.Confidence `json:"confidence"`
	Reason     string           `json:"reason,omitempty"`
	Evidence   []graph.Evidence `json:"evidence"`
}

// Finding is a result shown to people.
type Finding struct {
	ID         string           `json:"id"`
	Rule       string           `json:"rule"`
	Title      string           `json:"title"`
	Help       string           `json:"help"`
	Severity   Severity         `json:"severity"`
	Confidence graph.Confidence `json:"confidence"`
	Message    string           `json:"message"`
	Reason     string           `json:"reason,omitempty"`
	Repo       string           `json:"repo"`
	Evidence   []graph.Evidence `json:"evidence"`
	Entry      NodeRef          `json:"entry"`
	Score      Score            `json:"score"`
	Path       []Hop            `json:"path,omitempty"`
	Targets    []Target         `json:"targets,omitempty"`
	Scopes     []string         `json:"scopes,omitempty"`
	Ignored    *Ignored         `json:"ignored,omitempty"`
	// CoveredBy is the id of a finding that says more about the same step.
	CoveredBy string `json:"covered_by,omitempty"`

	edges []string
}

// Ignored says who accepted a finding and until when.
type Ignored struct {
	Reason  string `json:"reason"`
	Expires string `json:"expires"`
	By      string `json:"by,omitempty"` // who ignored it in the web UI
	ID      int64  `json:"id,omitempty"` // row in the web UI
}

const maxTargets = 50

// Build scores every raw result. Findings are sorted with the worst first.
func Build(ctx context.Context, g *graph.Graph, raws []rules.Raw, defs []rules.Rule) ([]Finding, error) {
	byID := map[string]rules.Rule{}
	for _, d := range defs {
		byID[d.ID] = d
	}
	var out []Finding
	seen := map[string]int{}
	places := map[string]int{}
	for _, r := range raws {
		f, err := build(ctx, g, r, byID[r.Rule])
		if err != nil {
			return nil, err
		}
		if f.Severity != Note && archived(g, f.Repo) {
			f.Severity = Note
			f.Score = Score{Why: []string{"recorded as a note: the repository is archived and therefore read-only, so no push, issue or pull request can start its workflows"}}
		}
		f.edges = []string{r.Edge}
		// Two jobs that run the same line, for example in a composite action,
		// have one problem, not two.
		if i, ok := places[place(f)]; ok && r.Edge != "" {
			out[i] = merge(out[i], f)
			continue
		}
		places[place(f)] = len(out)
		// The same text twice in one job gets a counter, so ids are unique and
		// stay stable when unrelated lines move.
		seen[f.ID]++
		if n := seen[f.ID]; n > 1 {
			f.ID = fmt.Sprintf("%s-%d", f.ID, n)
		}
		out = append(out, f)
	}
	cover(out)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if x, y := a.Severity.Rank(), b.Severity.Rank(); x != y {
			return x > y
		}
		if a.Score.Total != b.Score.Total {
			return a.Score.Total > b.Score.Total
		}
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		if x, y := first(a.Evidence), first(b.Evidence); x != y {
			if x.File != y.File {
				return x.File < y.File
			}
			return x.Line < y.Line
		}
		return a.Rule < b.Rule
	})
	return out, nil
}

// cover links "unpinned action" to "secret exposed to that action", so that one
// uses: line does not show up as two separate problems.
func cover(list []Finding) {
	exposed := map[string]string{}
	for _, f := range list {
		if f.Rule == "secret-exposed-to-unpinned-action" {
			for _, e := range f.edges {
				exposed[e] = f.ID
			}
		}
	}
	for i := range list {
		if list[i].Rule == "unpinned-action" {
			for _, e := range list[i].edges {
				if id := exposed[e]; id != "" {
					list[i].CoveredBy = id
				}
			}
		}
	}
}

func archived(g *graph.Graph, repo string) bool {
	n := g.Node("repo:" + strings.ToLower(repo))
	return n != nil && n.Props["archived"] == true
}

// place identifies the line that has to change.
func place(f Finding) string {
	e := first(f.Evidence)
	return fmt.Sprintf("%s|%s|%s|%s|%s:%d|%s", f.Rule, f.Entry.Key, f.Repo, e.Repo, e.File, e.Line, f.Message)
}

// merge keeps the worse of two findings about one line, with the targets of both.
func merge(a, b Finding) Finding {
	if b.Score.Total > a.Score.Total {
		b.ID = a.ID
		a, b = b, a
	}
	a.edges = append(a.edges, b.edges...)
	have := map[string]bool{}
	for _, t := range a.Targets {
		have[t.Key] = true
	}
	for _, t := range b.Targets {
		if !have[t.Key] && len(a.Targets) < maxTargets {
			a.Targets = append(a.Targets, t)
		}
	}
	return a
}

func first(ev []graph.Evidence) graph.Evidence {
	if len(ev) == 0 {
		return graph.Evidence{}
	}
	return ev[0]
}

func ref(n *graph.Node) NodeRef { return NodeRef{n.Key, n.Kind, n.Name} }

func build(ctx context.Context, g *graph.Graph, r rules.Raw, def rules.Rule) (Finding, error) {
	f := Finding{
		Rule: r.Rule, Title: def.Title, Help: def.Help, Message: r.Message,
		Evidence: r.Evidence, Confidence: r.Confidence, Reason: r.Reason, Scopes: r.Scopes,
	}
	if r.Node != "" {
		return buildNode(g, r, f)
	}
	e := g.Edge(r.Edge)
	if e == nil {
		return f, fmt.Errorf("rule %s: edge %q does not exist", r.Rule, r.Edge)
	}
	if f.Evidence == nil {
		f.Evidence = e.Evidence
	}
	if f.Reason == "" {
		f.Reason = e.Reason
	}
	// The attack starts at the far end of a backward edge.
	hop := graph.Hop{Edge: e, Dir: graph.Forward, From: graph.State{Node: e.Src, Level: graph.Control}, To: graph.State{Node: e.Dst, Level: e.Grants}}
	if e.Kind == graph.UsesAction || e.Kind == graph.DependsOn {
		hop.Dir = graph.Backward
		hop.From.Node, hop.To.Node = e.Dst, e.Src
	}
	entry, landing := g.Node(hop.From.Node), g.Node(hop.To.Node)
	f.Entry, f.Repo = ref(entry), landing.Repo
	f.ID = fingerprint(r.Rule, entry.Key, landing.Key, edgeText(e))
	if f.Confidence == "" {
		f.Confidence = e.Confidence
	}
	if r.Note || e.Grants == graph.None {
		f.Severity = Note
		f.Score = Score{Why: []string{"recorded as a note, not as an attack path"}}
		return f, nil
	}

	res, err := g.ReachFrom(ctx, hop.To, graph.Limits{})
	if err != nil {
		return f, err
	}
	type cand struct {
		t    Target
		path graph.Path
	}
	var cands []cand
	for _, s := range res.States() {
		p := append(graph.Path{hop}, res.PathTo(s)...)
		sens, detail, last := sensitivity(g, p)
		if sens == 0 {
			continue
		}
		p[len(p)-1].Edge = last
		cands = append(cands, cand{Target{
			NodeRef: ref(g.Node(s.Node)), Level: s.Level, Detail: detail, Sensitivity: sens,
			Confidence: p.Confidence(), Distance: len(p),
		}, p})
	}
	ease, easeWhy := easeOf(entry, e)
	f.Score = Score{Ease: ease, Sensitivity: 1, Factor: factor(e.Confidence)}
	why := "nothing valuable was found behind this job, so only the runner is exposed"
	mainPath := graph.Path{hop}
	if len(cands) > 0 {
		value := func(c cand) float64 { return float64(c.t.Sensitivity) * factor(c.t.Confidence) }
		sort.SliceStable(cands, func(i, j int) bool {
			a, b := cands[i], cands[j]
			if x, y := value(a), value(b); x != y {
				return x > y
			}
			if a.t.Sensitivity != b.t.Sensitivity {
				return a.t.Sensitivity > b.t.Sensitivity
			}
			return a.t.Distance < b.t.Distance
		})
		best := cands[0]
		f.Score.Sensitivity, f.Score.Factor = best.t.Sensitivity, factor(best.t.Confidence)
		f.Confidence = best.t.Confidence
		why = best.t.Name + ": " + best.t.Detail
		mainPath = extend(best.path, func(yield func(graph.Path, float64) bool) {
			for _, c := range cands[1:] {
				if !yield(c.path, value(c)) {
					return
				}
			}
		})
		for i, c := range cands {
			if i < maxTargets {
				f.Targets = append(f.Targets, c.t)
			}
		}
	}
	f.Score.Total = int(float64(f.Score.Ease*f.Score.Sensitivity*4)*f.Score.Factor + 0.5)
	f.Score.Why = []string{
		fmt.Sprintf("ease %d of 5: %s", f.Score.Ease, easeWhy),
		fmt.Sprintf("sensitivity %d of 5: %s", f.Score.Sensitivity, why),
		confidenceWhy(mainPath),
	}
	f.Severity = severityOf(f.Score.Total)
	f.Path = Hops(g, mainPath)
	return f, nil
}

// extend continues the main path past its best target, for example from a
// published package to the repositories that install it. The score stays that
// of the target.
func extend(best graph.Path, others func(func(graph.Path, float64) bool)) graph.Path {
	out, outValue := best, 0.0
	others(func(p graph.Path, v float64) bool {
		if len(p) <= len(best) {
			return true
		}
		for i := range best {
			if p[i].To != best[i].To {
				return true
			}
		}
		if v > outValue || v == outValue && len(p) > len(out) {
			out, outValue = p, v
		}
		return true
	})
	return out
}

func buildNode(g *graph.Graph, r rules.Raw, f Finding) (Finding, error) {
	n := g.Node(r.Node)
	if n == nil {
		return f, fmt.Errorf("rule %s: node %q does not exist", r.Rule, r.Node)
	}
	f.Entry, f.Repo = ref(n), n.Repo
	if f.Confidence == "" {
		f.Confidence = graph.Confirmed
	}
	f.ID = fingerprint(r.Rule, n.Key, strings.Join(r.Scopes, ","))
	if r.Note {
		f.Severity = Note
		f.Score = Score{Why: []string{"recorded as a note"}}
		return f, nil
	}
	sens, why := 1, "a single node, no path"
	for _, s := range r.Scopes {
		if v := scopeSensitivity(s); v > sens {
			sens, why = v, s+": write"
		}
	}
	f.Score = Score{Ease: 1, Sensitivity: sens, Factor: factor(f.Confidence)}
	f.Score.Total = int(float64(sens*4)*f.Score.Factor + 0.5)
	f.Score.Why = []string{
		"ease 1 of 5: only useful to an attacker who already runs code in the job",
		fmt.Sprintf("sensitivity %d of 5: %s", sens, why),
		fmt.Sprintf("confidence x%.1f: %s", f.Score.Factor, f.Confidence),
	}
	f.Severity = severityOf(f.Score.Total)
	return f, nil
}

func severityOf(total int) Severity {
	switch {
	case total >= 70:
		return Critical
	case total >= 45:
		return High
	case total >= 20:
		return Medium
	}
	return Low
}

func factor(c graph.Confidence) float64 {
	if c == graph.Confirmed {
		return 1
	}
	return 0.8
}

func confidenceWhy(p graph.Path) string {
	for _, h := range p {
		if h.Edge.Confidence == graph.Inferred {
			return "confidence x0.8: at least one step is inferred: " + h.Edge.Reason
		}
	}
	return "confidence x1.0: every step is confirmed by a file"
}

func easeOf(entry *graph.Node, e *graph.Edge) (int, string) {
	switch entry.Kind {
	case graph.External:
		switch e.Props["ease"] {
		case "label":
			return 2, "a maintainer has to add a label first"
		case "merge":
			return 2, "a maintainer has to merge first"
		}
		return 5, "any GitHub user can start it"
	case graph.Action, graph.Workflow, graph.Package, graph.PackageVersion:
		if entry.Props["official_image"] == true {
			return 2, "the attacker first has to take over an official image, which Docker reviews"
		}
		return 3, "the attacker first has to take over the upstream project or its tag"
	}
	return 2, "the attacker first has to take over a specific account"
}

// sensitivity rates the last state of a path. For a repository reached through
// a token it picks the strongest scope, and returns the edge that grants it.
func sensitivity(g *graph.Graph, p graph.Path) (int, string, *graph.Edge) {
	h := p[len(p)-1]
	n := g.Node(h.To.Node)
	switch n.Kind {
	case graph.Package:
		return 5, "can publish a new version", h.Edge
	case graph.Org:
		return 5, "can administer the organization", h.Edge
	case graph.Secret:
		return 4, "can read the secret", h.Edge
	case graph.Environment:
		if h.To.Level == graph.Affected {
			return 4, "can deploy to it", h.Edge
		}
	case graph.Action:
		return 4, "can change the action for every workflow that uses it", h.Edge
	case graph.Repo:
		switch h.To.Level {
		case graph.Control:
			return 5, "can change code and workflows", h.Edge
		case graph.Write:
			return 4, "can change code, tags and releases with the job token", h.Edge
		case graph.Poisoned:
			return 4, "installs a package that the attacker controls", h.Edge
		case graph.Affected:
			best, edge := 0, h.Edge
			for _, e := range g.Out(h.From.Node) {
				if e.Kind != graph.HasPermission || e.Dst != n.Key || e.Grants != graph.Affected {
					continue
				}
				scope, _ := e.Props["scope"].(string)
				if v := scopeSensitivity(scope); v > best {
					best, edge = v, e
				}
			}
			if best > 0 {
				return best, fmt.Sprintf("job token has %s: write", edge.Props["scope"]), edge
			}
		}
	}
	return 0, "", h.Edge
}

func scopeSensitivity(scope string) int {
	switch scope {
	case "contents", "packages":
		return 4
	case "id-token", "actions", "deployments", "pages", "attestations":
		return 3
	}
	return 2
}

// Hops turns a path into its printed form.
func Hops(g *graph.Graph, p graph.Path) []Hop {
	out := []Hop{}
	for _, h := range p {
		out = append(out, Hop{Edge: h.Edge.ID, To: ref(g.Node(h.To.Node)), How: describe(g, h), Confidence: h.Edge.Confidence, Reason: h.Edge.Reason, Evidence: h.Edge.Evidence})
	}
	return out
}

func describe(g *graph.Graph, h graph.Hop) string {
	p := h.Edge.Props
	switch h.Edge.Kind {
	case graph.UsesAction:
		if p["nested"] == true {
			return fmt.Sprintf("is called by %v and runs in", p["via"])
		}
		return "runs in"
	case graph.InjectsInto:
		return fmt.Sprintf("runs code through %v in", p["event"])
	case graph.ReadsSecret:
		return "receives"
	case graph.HasPermission:
		return fmt.Sprintf("job token has %v: write on", p["scope"])
	case graph.DeploysTo:
		return "deploys to"
	case graph.Publishes:
		return fmt.Sprintf("publishes (%v)", p["command"])
	case graph.DependsOn:
		if h.Edge.Grants == graph.Poisoned {
			return "is a dependency of"
		}
		return fmt.Sprintf("has its dependencies installed (%v) by", p["command"])
	case graph.Contains:
		if g.Node(h.To.Node).Kind == graph.Action {
			return "holds the code of"
		}
		return "contains"
	case graph.RunsJob:
		return "runs"
	case graph.MemberOf:
		return "is a member of"
	case graph.CanWrite:
		return "can push to"
	case graph.CanAdmin:
		return "administers"
	}
	return string(h.Edge.Kind)
}

// edgeText is the part of an edge that identifies a problem without its line
// number, so ids survive edits elsewhere in the file.
func edgeText(e *graph.Edge) string {
	parts := []string{string(e.Kind)}
	for _, k := range []string{"uses", "via", "expression", "how", "event"} {
		if v, ok := e.Props[k].(string); ok {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "|")
}

func fingerprint(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:8])
}
