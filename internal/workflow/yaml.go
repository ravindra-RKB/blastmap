package workflow

import (
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v4"
)

// Limits for hostile input.
const (
	MaxFileSize = 1 << 20 // 1 MiB; GitHub itself rejects workflows over 512 KiB
	maxDepth    = 60
	maxNodes    = 200_000
)

var (
	// ErrTooLarge is returned for files over MaxFileSize.
	ErrTooLarge = errors.New("file is larger than 1 MiB")
	errBudget   = errors.New("file has too many YAML nodes after resolving aliases")
	errDepth    = errors.New("YAML is nested too deeply")
)

// loadRoot parses data and returns the root mapping. Aliases are resolved while
// walking, against one shared budget, so alias bombs cannot expand.
func loadRoot(data []byte) (*doc, *yaml.Node, error) {
	if len(data) > MaxFileSize {
		return nil, nil, ErrTooLarge
	}
	var root yaml.Node
	if err := safeUnmarshal(data, &root); err != nil {
		return nil, nil, err
	}
	d := &doc{budget: maxNodes}
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		n, err := d.resolve(root.Content[0])
		if err != nil {
			return nil, nil, err
		}
		if err := d.check(n, 0); err != nil {
			return nil, nil, err
		}
		if n.Kind != yaml.MappingNode {
			return nil, nil, errors.New("top level is not a mapping")
		}
		return d, n, nil
	}
	return nil, nil, errors.New("file is empty")
}

func safeUnmarshal(data []byte, out *yaml.Node) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("YAML parser failed: %v", r)
		}
	}()
	return yaml.Unmarshal(data, out)
}

type doc struct {
	budget   int
	problems []Problem
}

func (d *doc) problem(line int, format string, args ...any) {
	if len(d.problems) < 200 {
		d.problems = append(d.problems, Problem{Line: line, Message: fmt.Sprintf(format, args...)})
	}
}

// resolve follows aliases.
func (d *doc) resolve(n *yaml.Node) (*yaml.Node, error) {
	for i := 0; n != nil && n.Kind == yaml.AliasNode; i++ {
		if i > 10 {
			return nil, errDepth
		}
		n = n.Alias
	}
	return n, nil
}

// check walks the tree once with aliases expanded. It bounds the work that any
// later walk can do, because later walks visit a subset of the same nodes.
func (d *doc) check(n *yaml.Node, depth int) error {
	if depth > maxDepth {
		return errDepth
	}
	d.budget--
	if d.budget < 0 {
		return errBudget
	}
	n, err := d.resolve(n)
	if err != nil || n == nil {
		return err
	}
	for _, c := range n.Content {
		if err := d.check(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func deref(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i <= 10; i++ {
		n = n.Alias
	}
	return n
}

// pair is a mapping entry.
type pair struct {
	key *yaml.Node
	val *yaml.Node
}

// pairs returns mapping entries. "<<" merge keys are expanded one level, with
// explicit keys taking priority.
func pairs(n *yaml.Node) []pair {
	n = deref(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]pair, 0, len(n.Content)/2)
	seen := map[string]bool{}
	var merged []pair
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := deref(n.Content[i]), deref(n.Content[i+1])
		if k == nil || v == nil {
			continue
		}
		if k.Value == "<<" && k.Tag != "!!str" {
			if v.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(v.Content); j += 2 {
					merged = append(merged, pair{deref(v.Content[j]), deref(v.Content[j+1])})
				}
			}
			continue
		}
		seen[k.Value] = true
		out = append(out, pair{k, v})
	}
	for _, p := range merged {
		if p.key != nil && p.val != nil && !seen[p.key.Value] {
			seen[p.key.Value] = true
			out = append(out, p)
		}
	}
	return out
}

func get(n *yaml.Node, key string) *yaml.Node {
	for _, p := range pairs(n) {
		if p.key.Value == key {
			return p.val
		}
	}
	return nil
}

func scalar(n *yaml.Node) string {
	n = deref(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	if n.Tag == "!!null" {
		return ""
	}
	return n.Value
}

// strList accepts a scalar or a list of scalars.
func strList(n *yaml.Node) []string {
	n = deref(n)
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if s := scalar(n); s != "" {
			return []string{s}
		}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			if s := scalar(c); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func kvs(n *yaml.Node) []KV {
	var out []KV
	for _, p := range pairs(n) {
		if p.val.Kind != yaml.ScalarNode {
			continue
		}
		out = append(out, KV{Key: p.key.Value, Value: scalar(p.val), Line: p.val.Line, firstLine: firstLine(p.val)})
	}
	return out
}

// firstLine returns the line where the text of a scalar starts, or 0 when
// newlines in the value do not match newlines in the file.
func firstLine(n *yaml.Node) int {
	switch {
	case n.Style&yaml.LiteralStyle != 0:
		return n.Line + 1
	case n.Style&yaml.FoldedStyle != 0:
		return 0
	case strings.Contains(n.Value, "\n"):
		return 0
	default:
		return n.Line
	}
}

func lineAt(value string, offset, line, first int) int {
	if first == 0 {
		return line
	}
	if offset > len(value) {
		offset = len(value)
	}
	if offset < 0 {
		offset = 0
	}
	return first + strings.Count(value[:offset], "\n")
}

func equalFold(a, b string) bool { return strings.EqualFold(a, b) }
