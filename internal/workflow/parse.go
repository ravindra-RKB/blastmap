package workflow

import (
	"strings"

	"go.yaml.in/yaml/v4"
)

// Parse parses a workflow file. A nil error does not mean everything was
// understood: check Workflow.Problems.
func Parse(path string, data []byte) (*Workflow, error) {
	d, root, err := loadRoot(data)
	if err != nil {
		return nil, err
	}
	w := &Workflow{Path: path}
	for _, p := range pairs(root) {
		switch p.key.Value {
		case "name":
			w.Name = scalar(p.val)
		case "on", "true": // some writers emit the YAML 1.1 boolean
			w.Triggers = d.triggers(p.val, w)
		case "permissions":
			w.Permissions = d.permissions(p.key, p.val)
		case "env":
			w.Env = kvs(p.val)
			if p.val.Kind == yaml.ScalarNode && scalar(p.val) != "" {
				d.problem(p.val.Line, "workflow env is an expression; its values were not analyzed")
			}
		case "jobs":
			if p.val.Kind != yaml.MappingNode {
				d.problem(p.val.Line, "jobs is not a mapping")
				continue
			}
			for _, jp := range pairs(p.val) {
				if jp.val.Kind != yaml.MappingNode {
					d.problem(jp.val.Line, "job %q is not a mapping", jp.key.Value)
					continue
				}
				w.Jobs = append(w.Jobs, d.job(jp.key, jp.val))
			}
		}
	}
	if len(w.Triggers) == 0 {
		d.problem(1, "no triggers found under on:")
	}
	if len(w.Jobs) == 0 {
		d.problem(1, "no jobs found")
	}
	w.Problems = d.problems
	return w, nil
}

func (d *doc) triggers(n *yaml.Node, w *Workflow) []Trigger {
	var out []Trigger
	switch n.Kind {
	case yaml.ScalarNode:
		if s := scalar(n); s != "" {
			out = append(out, Trigger{Event: s, Line: n.Line})
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if s := scalar(c); s != "" {
				out = append(out, Trigger{Event: s, Line: deref(c).Line})
			}
		}
	case yaml.MappingNode:
		for _, p := range pairs(n) {
			t := Trigger{Event: p.key.Value, Line: p.key.Line}
			t.Types = strList(get(p.val, "types"))
			t.Branches = strList(get(p.val, "branches"))
			if t.Event == "workflow_call" {
				for _, in := range pairs(get(p.val, "inputs")) {
					w.CallInputs = append(w.CallInputs, in.key.Value)
				}
			}
			out = append(out, t)
		}
	}
	return out
}

func (d *doc) permissions(key, n *yaml.Node) *Permissions {
	p := &Permissions{Line: key.Line, Scopes: map[string]string{}, Lines: map[string]int{}}
	switch n.Kind {
	case yaml.ScalarNode:
		switch v := scalar(n); v {
		case "read-all", "write-all":
			p.All = v
		case "":
		default:
			d.problem(n.Line, "unknown permissions value %q", v)
		}
	case yaml.MappingNode:
		for _, e := range pairs(n) {
			v := scalar(e.val)
			switch v {
			case "read", "write", "none":
			default:
				d.problem(e.val.Line, "unknown access level %q for permission %q", v, e.key.Value)
				continue
			}
			p.Scopes[e.key.Value] = v
			p.Lines[e.key.Value] = e.key.Line
		}
	}
	return p
}

func (d *doc) job(key, n *yaml.Node) *Job {
	j := &Job{ID: key.Value, Line: key.Line}
	for _, p := range pairs(n) {
		switch p.key.Value {
		case "name":
			j.Name = scalar(p.val)
		case "if":
			j.If, j.IfLine = scalar(p.val), p.val.Line
		case "runs-on":
			if p.val.Kind == yaml.MappingNode {
				j.RunsOn = strList(get(p.val, "labels"))
			} else {
				j.RunsOn = strList(p.val)
			}
		case "needs":
			j.Needs = strList(p.val)
		case "permissions":
			j.Permissions = d.permissions(p.key, p.val)
		case "env":
			j.Env = kvs(p.val)
			if p.val.Kind == yaml.ScalarNode && scalar(p.val) != "" {
				d.problem(p.val.Line, "env of job %q is an expression; its values were not analyzed", j.ID)
			}
		case "environment":
			j.EnvironmentLine = p.val.Line
			if p.val.Kind == yaml.MappingNode {
				j.Environment = scalar(get(p.val, "name"))
			} else {
				j.Environment = scalar(p.val)
			}
		case "strategy":
			d.matrix(j, get(p.val, "matrix"))
		case "outputs":
			j.Outputs = kvs(p.val)
		case "uses":
			j.Uses, j.UsesLine, j.UsesComment = scalar(p.val), p.val.Line, comment(p.val)
		case "with":
			j.With = kvs(p.val)
		case "secrets":
			j.SecretsLine = p.key.Line
			if scalar(p.val) == "inherit" {
				j.SecretsInherit = true
			} else {
				j.Secrets = kvs(p.val)
			}
		case "container":
			d.container(j, p.val)
		case "services":
			for _, s := range pairs(p.val) {
				j.ContainerValues = append(j.ContainerValues, kvs(get(s.val, "env"))...)
				j.ContainerValues = append(j.ContainerValues, kvs(get(s.val, "credentials"))...)
			}
		case "steps":
			j.Steps = d.steps(p.val, "job "+quote(j.ID))
		}
	}
	if j.Uses == "" && len(j.Steps) == 0 {
		d.problem(j.Line, "job %q has no steps and no uses", j.ID)
	}
	return j
}

func (d *doc) container(j *Job, n *yaml.Node) {
	j.ContainerLine = n.Line
	if n.Kind == yaml.ScalarNode {
		j.ContainerImage = scalar(n)
		return
	}
	if img := get(n, "image"); img != nil {
		j.ContainerImage, j.ContainerLine = scalar(img), img.Line
	}
	j.ContainerValues = append(j.ContainerValues, kvs(get(n, "env"))...)
	j.ContainerValues = append(j.ContainerValues, kvs(get(n, "credentials"))...)
}

// matrix records literal matrix values, so names such as
// ${{ matrix.target }} can be expanded later.
func (d *doc) matrix(j *Job, n *yaml.Node) {
	if n == nil {
		return
	}
	j.HasMatrix = true
	if n.Kind != yaml.MappingNode {
		j.MatrixDynamic = true
		return
	}
	j.Matrix = map[string][]string{}
	add := func(k, v string) {
		for _, have := range j.Matrix[k] {
			if have == v {
				return
			}
		}
		j.Matrix[k] = append(j.Matrix[k], v)
	}
	for _, p := range pairs(n) {
		switch p.key.Value {
		case "exclude":
		case "include":
			if p.val.Kind != yaml.SequenceNode {
				j.MatrixDynamic = true
				continue
			}
			for _, item := range p.val.Content {
				for _, e := range pairs(item) {
					if e.val.Kind == yaml.ScalarNode {
						add(e.key.Value, scalar(e.val))
					}
				}
			}
		default:
			if p.val.Kind != yaml.SequenceNode {
				j.MatrixDynamic = true
				continue
			}
			for _, c := range p.val.Content {
				c = deref(c)
				if c == nil {
					continue
				}
				if c.Kind == yaml.ScalarNode {
					add(p.key.Value, scalar(c))
					continue
				}
				for _, e := range pairs(c) { // matrix.target.name
					if e.val.Kind == yaml.ScalarNode {
						add(p.key.Value+"."+e.key.Value, scalar(e.val))
					}
				}
			}
		}
	}
}

func (d *doc) steps(n *yaml.Node, where string) []*Step {
	if n.Kind != yaml.SequenceNode {
		d.problem(n.Line, "steps of %s is not a list", where)
		return nil
	}
	var out []*Step
	for i, c := range n.Content {
		c = deref(c)
		if c == nil || c.Kind != yaml.MappingNode {
			line := n.Line
			if c != nil {
				line = c.Line
			}
			d.problem(line, "step %d of %s is not a mapping", i+1, where)
			continue
		}
		s := &Step{Index: i, Line: c.Line}
		for _, p := range pairs(c) {
			switch p.key.Value {
			case "id":
				s.ID = scalar(p.val)
			case "name":
				s.Name = scalar(p.val)
			case "if":
				s.If = scalar(p.val)
			case "uses":
				s.Uses, s.UsesLine, s.UsesComment = strings.TrimSpace(scalar(p.val)), p.val.Line, comment(p.val)
			case "with":
				s.With = kvs(p.val)
			case "run":
				s.Run, s.RunLine, s.runFirst = scalar(p.val), p.val.Line, firstLine(p.val)
			case "shell":
				s.Shell = scalar(p.val)
			case "working-directory":
				s.WorkingDir = scalar(p.val)
			case "env":
				s.Env = kvs(p.val)
				if p.val.Kind == yaml.ScalarNode && scalar(p.val) != "" {
					d.problem(p.val.Line, "env of step %d is an expression; its values were not analyzed", i+1)
				}
			}
		}
		out = append(out, s)
	}
	return out
}

// ParseAction parses an action.yml or action.yaml file.
func ParseAction(path string, data []byte) (*Action, error) {
	d, root, err := loadRoot(data)
	if err != nil {
		return nil, err
	}
	a := &Action{Path: path, Inputs: map[string]string{}}
	a.Name = scalar(get(root, "name"))
	for _, p := range pairs(get(root, "inputs")) {
		a.Inputs[p.key.Value] = scalar(get(p.val, "default"))
	}
	runs := get(root, "runs")
	if runs == nil {
		d.problem(1, "action has no runs section")
	} else {
		a.Using = scalar(get(runs, "using"))
		a.Image = scalar(get(runs, "image"))
		if st := get(runs, "steps"); st != nil {
			a.Steps = d.steps(st, "action")
		}
	}
	a.Problems = d.problems
	return a, nil
}

func comment(n *yaml.Node) string {
	return strings.TrimSpace(strings.TrimLeft(n.LineComment, "# "))
}

func quote(s string) string { return `"` + s + `"` }
