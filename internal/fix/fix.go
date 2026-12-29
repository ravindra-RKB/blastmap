// Package fix proposes small changes that break attack paths: it pins actions
// to commits and lowers unused permissions.
//
// A change replaces single lines and leaves every other byte alone. Each edited
// file is parsed again and must have the same meaning except for the intended
// values, otherwise the file is left out and the reason is reported.
package fix

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v4"

	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/workflow"
)

// Kinds of edits.
const (
	KindPin         = "pin"
	KindPermissions = "permissions"
)

// Edit is one changed line.
type Edit struct {
	Kind   string `json:"kind"`
	File   string `json:"file"`
	Line   int    `json:"line"`
	Before string `json:"before"` // the old value, such as some/action@v3
	After  string `json:"after"`
	Note   string `json:"note"` // the version, or why the change is safe
}

// Skip is something that has to be fixed by hand.
type Skip struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	What   string `json:"what"`
	Reason string `json:"reason"`
}

// File is a changed file.
type File struct {
	Path string `json:"path"`
	Old  []byte `json:"-"`
	New  []byte `json:"-"`
}

// Plan is a proposed change to one repo.
type Plan struct {
	Edits   []Edit `json:"edits"`
	Skipped []Skip `json:"skipped"`
	Files   []File `json:"files"`
}

// Resolver looks up what an action reference points to right now.
type Resolver interface {
	// Resolve returns the commit of a tag or branch, and the most exact version
	// name known for it.
	Resolve(ctx context.Context, repo, ref string) (sha, version string, err error)
}

// Options select what to change.
type Options struct {
	Pin         bool
	Permissions bool
	// AllActions also pins actions of GitHub and of the own organization.
	AllActions bool
}

// Make works out a plan. The graph and the findings must come from the same
// files.
func Make(ctx context.Context, files map[string][]byte, g *graph.Graph, findings []finding.Finding, r Resolver, opt Options) (*Plan, error) {
	p := &planner{files: files, plan: &Plan{Edits: []Edit{}, Skipped: []Skip{}, Files: []File{}}}
	if opt.Pin {
		if err := p.pins(ctx, g, r, opt.AllActions); err != nil {
			return nil, err
		}
	}
	if opt.Permissions {
		p.permissions(findings)
	}
	p.apply()
	return p.plan, nil
}

type planner struct {
	files map[string][]byte
	plan  *Plan
	edits []edit
}

type edit struct {
	Edit
	// replace changes one line without its line ending.
	replace func(line string) (string, error)
}

func (p *planner) skip(file string, line int, what, format string, args ...any) {
	s := Skip{file, line, what, fmt.Sprintf(format, args...)}
	for _, have := range p.plan.Skipped {
		if have == s {
			return
		}
	}
	p.plan.Skipped = append(p.plan.Skipped, s)
}

var fullSHA = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

func (p *planner) pins(ctx context.Context, g *graph.Graph, r Resolver, all bool) error {
	type place struct {
		file string
		line int
	}
	done := map[place]bool{}
	for _, e := range g.Edges() {
		if e.Kind != graph.UsesAction || e.Props["pinned"] == true || e.Props["container"] == true || len(e.Evidence) == 0 {
			continue
		}
		if e.Props["third_party"] != true && !all {
			continue
		}
		ev := e.Evidence[0]
		at := place{ev.File, ev.Line}
		written, _ := e.Props["uses"].(string)
		if e.Props["nested"] == true {
			p.skip(ev.File, ev.Line, written, "it is called inside %v; ask its author to pin it, or replace that action", e.Props["via"])
			continue
		}
		if e.Props["tag_only"] == true {
			p.skip(ev.File, ev.Line, written, "its project only allows release tags here, a commit would break the build")
			continue
		}
		if done[at] {
			continue
		}
		done[at] = true
		if _, ok := p.files[ev.File]; !ok {
			continue
		}
		name, ref, ok := strings.Cut(written, "@")
		if strings.HasPrefix(written, "docker://") {
			p.skip(ev.File, ev.Line, written, "it is a container image; pin it to a digest by hand")
			continue
		}
		parts := strings.Split(name, "/")
		if !ok || len(parts) < 2 {
			p.skip(ev.File, ev.Line, written, "the reference is not understood")
			continue
		}
		sha, version, err := r.Resolve(ctx, parts[0]+"/"+parts[1], ref)
		if err != nil {
			var no *Unresolved
			if errors.As(err, &no) {
				p.skip(ev.File, ev.Line, written, "%s", no.Reason)
				continue
			}
			return fmt.Errorf("look up %s: %w", written, err)
		}
		if !fullSHA.MatchString(sha) {
			return fmt.Errorf("look up %s: GitHub returned no full commit id", written)
		}
		version = oneLine(version)
		after := name + "@" + sha
		p.edits = append(p.edits, edit{Edit{KindPin, ev.File, ev.Line, written, after, version}, func(line string) (string, error) {
			return pinLine(line, written, after, version)
		}})
	}
	return nil
}

// Unresolved means that a reference exists in no usable form.
type Unresolved struct{ Reason string }

func (e *Unresolved) Error() string { return e.Reason }

// oneLine keeps a comment from ending early. Tag names come from strangers.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 || r == 0x2028 || r == 0x2029 || r == 0x85 {
			return -1
		}
		return r
	}, s)
}

func pinLine(line, before, after, version string) (string, error) {
	i := strings.Index(line, before)
	if i < 0 || strings.Count(line, before) != 1 {
		return "", errors.New("the line does not hold the reference as plain text")
	}
	key := strings.TrimRight(line[:i], " \t'\"")
	if !strings.HasSuffix(key, ":") {
		return "", errors.New("the line has an unusual form")
	}
	rest := line[i+len(before):]
	code, comment := splitComment(rest)
	if strings.Trim(code, " \t'\"}],") != "" {
		return "", errors.New("other settings share the line")
	}
	out := line[:i] + after + strings.TrimRight(code, " \t") + " # " + version
	if comment = strings.TrimSpace(comment); comment != "" && comment != version && !strings.HasPrefix(comment, "tag="+version) {
		out += " " + comment
	}
	return out, nil
}

// splitComment splits what follows a value into YAML and the comment text.
func splitComment(s string) (code, comment string) {
	for i := range len(s) {
		if s[i] == '#' && i > 0 && (s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i], s[i+1:]
		}
	}
	return s, ""
}

func (p *planner) permissions(findings []finding.Finding) {
	for _, f := range findings {
		if f.Rule != "excessive-permissions" || f.Ignored != nil || len(f.Evidence) == 0 {
			continue
		}
		file, line := f.Evidence[0].File, f.Evidence[0].Line
		data, ok := p.files[file]
		if !ok {
			continue
		}
		block := blockAt(file, data, line)
		if block == nil {
			p.skip(file, line, "permissions", "the block was not found")
			continue
		}
		if block.All != "" {
			p.skip(file, line, "permissions: "+block.All, "write down only the scopes that the jobs need")
			continue
		}
		for _, scope := range f.Scopes {
			n := block.Lines[scope]
			if n == 0 {
				p.skip(file, line, scope, "the scope was not found in the block")
				continue
			}
			to := "read"
			if scope == "id-token" { // knows only write and none
				to = "none"
			}
			p.edits = append(p.edits, edit{Edit{KindPermissions, file, n, scope + ": write", scope + ": " + to, "no recognized step uses it (inferred)"}, func(l string) (string, error) {
				return permissionLine(l, scope, to)
			}})
		}
	}
}

func blockAt(file string, data []byte, line int) *workflow.Permissions {
	w, err := workflow.Parse(file, data)
	if err != nil {
		return nil
	}
	if w.Permissions != nil && w.Permissions.Line == line {
		return w.Permissions
	}
	for _, j := range w.Jobs {
		if j.Permissions != nil && j.Permissions.Line == line {
			return j.Permissions
		}
	}
	return nil
}

func permissionLine(line, scope, to string) (string, error) {
	re := regexp.MustCompile(`((?:^|[\s{,'"])` + regexp.QuoteMeta(scope) + `['"]?\s*:\s*['"]?)write\b`)
	code, _ := splitComment(line)
	m := re.FindAllStringSubmatchIndex(code, -1)
	if len(m) != 1 {
		return "", errors.New("the line has an unusual form")
	}
	return line[:m[0][3]] + to + line[m[0][1]:], nil
}

// apply edits the files and checks the result.
func (p *planner) apply() {
	byFile := map[string][]edit{}
	for _, e := range p.edits {
		byFile[e.File] = append(byFile[e.File], e)
	}
	names := make([]string, 0, len(byFile))
	for n := range byFile {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		old := p.files[name]
		lines := bytes.SplitAfter(old, []byte("\n"))
		var done []Edit
		for _, e := range byFile[name] {
			if e.Line < 1 || e.Line > len(lines) {
				p.skip(name, e.Line, e.Before, "the line does not exist")
				continue
			}
			full := string(lines[e.Line-1])
			text := strings.TrimRight(full, "\r\n")
			changed, err := e.replace(text)
			if err != nil {
				p.skip(name, e.Line, e.Before, "%s", err.Error())
				continue
			}
			lines[e.Line-1] = []byte(changed + full[len(text):])
			done = append(done, e.Edit)
		}
		if len(done) == 0 {
			continue
		}
		out := bytes.Join(lines, nil)
		if err := sameMeaning(old, out, done); err != nil {
			for _, e := range done {
				p.skip(name, e.Line, e.Before, "the edited file failed its check: %s", err.Error())
			}
			continue
		}
		p.plan.Edits = append(p.plan.Edits, done...)
		p.plan.Files = append(p.plan.Files, File{name, old, out})
	}
	sort.SliceStable(p.plan.Edits, func(i, j int) bool {
		a, b := p.plan.Edits[i], p.plan.Edits[j]
		if a.File != b.File {
			return a.File < b.File
		}
		return a.Line < b.Line
	})
}

// sameMeaning compares the parsed files. Only the intended values may differ,
// and there must be exactly as many differences as edits.
func sameMeaning(before, after []byte, edits []Edit) error {
	var a, b any
	if err := yaml.Load(before, &a); err != nil {
		return err
	}
	if err := yaml.Load(after, &b); err != nil {
		return err
	}
	allowed := map[[2]string]int{}
	for _, e := range edits {
		from, to := e.Before, e.After
		if e.Kind == KindPermissions {
			_, from, _ = strings.Cut(from, ": ")
			_, to, _ = strings.Cut(to, ": ")
		}
		allowed[[2]string{from, to}]++
	}
	if err := compare(a, b, allowed); err != nil {
		return err
	}
	for _, left := range allowed {
		if left != 0 {
			return errors.New("not every edit had an effect")
		}
	}
	return nil
}

func compare(a, b any, allowed map[[2]string]int) error {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return errors.New("the structure changed")
		}
		for k, v := range x {
			w, ok := y[k]
			if !ok {
				return errors.New("the structure changed")
			}
			if err := compare(v, w, allowed); err != nil {
				return err
			}
		}
		return nil
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return errors.New("the structure changed")
		}
		for i := range x {
			if err := compare(x[i], y[i], allowed); err != nil {
				return err
			}
		}
		return nil
	}
	if reflect.DeepEqual(a, b) {
		return nil
	}
	from, ok1 := a.(string)
	to, ok2 := b.(string)
	if k := [2]string{from, to}; ok1 && ok2 && allowed[k] > 0 {
		allowed[k]--
		return nil
	}
	return errors.New("a value changed that was not meant to")
}
