// Package rules evaluates Rego rules against a graph snapshot.
//
// Go code extracts facts and Rego decides what is a finding. Rules cannot reach
// the network, the clock or the environment, see capabilities.go.
package rules

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"

	"blastmap/internal/graph"
)

//go:embed builtin/*.rego
var builtin embed.FS

const packagePrefix = "data.blastmap.rules."

// Rule describes a loaded rule.
type Rule struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Description string `json:"description"`
	Help        string `json:"help"`
	Builtin     bool   `json:"builtin"`
	Source      string `json:"-"`
	pkg         string
}

// Raw is what a rule returns.
type Raw struct {
	Rule string `json:"-"`
	// Edge is the first hop of the attack. Evidence, confidence and reason
	// default to those of the edge.
	Edge string `json:"edge"`
	// Node is used by findings that are not an attack step.
	Node       string           `json:"node"`
	Message    string           `json:"message"`
	Evidence   []graph.Evidence `json:"evidence"`
	Confidence graph.Confidence `json:"confidence"`
	Reason     string           `json:"reason"`
	Targets    []string         `json:"targets"`
	Scopes     []string         `json:"scopes"`
	Note       bool             `json:"note"`
}

// Engine holds compiled rules.
type Engine struct {
	rules    []Rule
	compiler *ast.Compiler
}

// Builtin returns the source of the embedded rules by file name.
func Builtin() map[string]string {
	out := map[string]string{}
	files, err := fs.Glob(builtin, "builtin/*.rego")
	if err != nil {
		panic(err) // the pattern is a constant
	}
	for _, f := range files {
		b, err := builtin.ReadFile(f)
		if err != nil {
			panic(err)
		}
		out[f] = string(b)
	}
	return out
}

// New compiles the embedded rules and any custom ones (file name to source).
func New(custom map[string]string) (*Engine, error) { return compile(Builtin(), custom) }

// NewCustom compiles only the given rules. The playground uses it.
func NewCustom(custom map[string]string) (*Engine, error) { return compile(nil, custom) }

func compile(own, custom map[string]string) (*Engine, error) {
	modules := map[string]*ast.Module{}
	e := &Engine{}
	load := func(files map[string]string, isBuiltin bool) error {
		names := make([]string, 0, len(files))
		for n := range files {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			m, err := ast.ParseModuleWithOpts(name, files[name], ast.ParserOptions{
				ProcessAnnotation: true, Capabilities: Capabilities(), RegoVersion: ast.RegoV1,
			})
			if err != nil {
				return err
			}
			r, err := describe(name, m)
			if err != nil {
				return err
			}
			r.Builtin, r.Source = isBuiltin, files[name]
			for _, have := range e.rules {
				if have.ID == r.ID || have.pkg == r.pkg {
					return fmt.Errorf("%s: rule %q or package %q is already defined", name, r.ID, r.pkg)
				}
			}
			modules[name] = m
			e.rules = append(e.rules, r)
		}
		return nil
	}
	if err := load(own, true); err != nil {
		return nil, err
	}
	if err := load(custom, false); err != nil {
		return nil, err
	}
	if len(e.rules) == 0 {
		return nil, errors.New("no rules given")
	}
	e.compiler = ast.NewCompiler().WithCapabilities(Capabilities()).WithStrict(true)
	if e.compiler.Compile(modules); e.compiler.Failed() {
		return nil, e.compiler.Errors
	}
	return e, nil
}

var ruleID = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func describe(name string, m *ast.Module) (Rule, error) {
	r := Rule{pkg: strings.TrimPrefix(m.Package.Path.String(), packagePrefix)}
	if r.pkg == m.Package.Path.String() || strings.ContainsAny(r.pkg, ".[") {
		return r, fmt.Errorf("%s: package must be blastmap.rules.<name>", name)
	}
	for _, a := range m.Annotations {
		if a.Scope != "package" {
			continue
		}
		r.Title, r.Description = a.Title, strings.TrimSpace(a.Description)
		r.ID, _ = a.Custom["id"].(string)
		r.Help, _ = a.Custom["help"].(string)
	}
	if !ruleID.MatchString(r.ID) {
		return r, fmt.Errorf("%s: metadata needs custom.id in lower-case-with-dashes", name)
	}
	if r.Title == "" {
		return r, fmt.Errorf("%s: metadata needs a title", name)
	}
	return r, nil
}

// Rules lists the loaded rules.
func (e *Engine) Rules() []Rule { return e.rules }

// Eval runs every rule. Results are ordered by rule and then by content, so
// output is stable.
func (e *Engine) Eval(ctx context.Context, s graph.Snapshot) ([]Raw, error) {
	input, err := toValue(s)
	if err != nil {
		return nil, err
	}
	var out []Raw
	for _, r := range e.rules {
		list, err := e.eval(ctx, r, input)
		if err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
		out = append(out, list...)
	}
	return out, nil
}

func (e *Engine) eval(ctx context.Context, r Rule, input ast.Value) ([]Raw, error) {
	q := rego.New(
		rego.Query(packagePrefix+r.pkg+".finding"),
		rego.Compiler(e.compiler),
		rego.ParsedInput(input),
		rego.StrictBuiltinErrors(true),
	)
	rs, err := q.Eval(ctx)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 || len(rs[0].Expressions) == 0 {
		return nil, errors.New(`the package does not define a set called "finding"`)
	}
	items, ok := rs[0].Expressions[0].Value.([]any)
	if !ok {
		return nil, errors.New(`"finding" must be a set of objects`)
	}
	out := make([]Raw, 0, len(items))
	keys := make(map[int]string, len(items))
	for i, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return nil, err
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		raw := Raw{Rule: r.ID}
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("bad finding %s: %w", b, err)
		}
		if raw.Message == "" || (raw.Edge == "") == (raw.Node == "") {
			return nil, fmt.Errorf(`bad finding %s: it needs a "message" and exactly one of "edge" and "node"`, b)
		}
		if raw.Confidence != "" && raw.Confidence != graph.Confirmed && raw.Confidence != graph.Inferred {
			return nil, fmt.Errorf(`bad finding %s: confidence must be "confirmed" or "inferred"`, b)
		}
		out = append(out, raw)
		keys[i] = string(b)
	}
	order := make([]int, len(out))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { return keys[order[a]] < keys[order[b]] })
	sorted := make([]Raw, len(out))
	for i, j := range order {
		sorted[i] = out[j]
	}
	return sorted, nil
}

// toValue converts through JSON, so rules see exactly what the JSON output and
// the database hold.
func toValue(s graph.Snapshot) (ast.Value, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return ast.InterfaceToValue(v)
}
