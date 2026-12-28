package rules

import (
	"context"
	"strings"
	"testing"

	"blastmap/internal/graph"
)

const header = `# METADATA
# title: Test
# custom:
#   id: my-rule
package blastmap.rules.my_rule
import rego.v1
`

func snapshot() graph.Snapshot {
	g := graph.New()
	g.AddNode(graph.Node{Key: "job:a", Kind: graph.Job, Name: "a"})
	g.AddNode(graph.Node{Key: "secret:s", Kind: graph.Secret, Name: "S"})
	g.AddEdge(graph.Edge{Kind: graph.ReadsSecret, Src: "job:a", Dst: "secret:s", Grants: graph.Read})
	return g.Snapshot()
}

func TestCustomRule(t *testing.T) {
	e, err := New(map[string]string{"r.rego": header + `
finding contains {"edge": e.id, "message": "seen"} if some e in input.edges`})
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.Eval(context.Background(), snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Rule != "my-rule" || got[0].Message != "seen" {
		t.Errorf("got %+v", got)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := map[string]struct{ src, want string }{
		"syntax":        {header + "finding contains", "rego_parse_error"},
		"wrong package": {strings.Replace(header, "blastmap.rules.my_rule", "other", 1), "package must be"},
		"no id":         {strings.Replace(header, "id: my-rule", "x: y", 1), "custom.id"},
		"no title":      {strings.Replace(header, "title: Test", "description: x", 1), "title"},
		"taken id":      {strings.Replace(header, "my-rule", "unpinned-action", 1), "already defined"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := New(map[string]string{"r.rego": tt.src})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
		})
	}
}

// Rules must not reach the network, the host, or a clock.
func TestForbiddenBuiltins(t *testing.T) {
	for _, call := range []string{
		`http.send({"method": "GET", "url": "http://169.254.169.254/"})`, `net.lookup_ip_addr("x")`, `opa.runtime()`,
		`time.now_ns()`, `rand.intn("x", 5)`, `io.jwt.decode("x")`, `crypto.sha256("x")`, `uuid.rfc4122("x")`,
		`strings.repeat("x", 1000000000)`, `numbers.range(1, 1000000000)`, `regex.replace("a", "b", "c")`, `trace("x")`,
	} {
		_, err := New(map[string]string{"r.rego": header + "finding contains {\"node\": \"a\", \"message\": x} if x := " + call})
		if err == nil || !strings.Contains(err.Error(), "undefined function") {
			t.Errorf("%s: got %v, want undefined function", call, err)
		}
	}
	if Capabilities().AllowNet == nil {
		t.Error("a nil AllowNet allows every host")
	}
	have := map[string]bool{}
	for _, b := range Capabilities().Builtins {
		have[b.Name] = true
	}
	for _, name := range allowed {
		if !have[name] {
			t.Errorf("allowed function %q does not exist in this OPA version", name)
		}
	}
}

func TestBadFindings(t *testing.T) {
	for name, body := range map[string]string{
		"typo":          `{"edge": "x", "mesage": "m"}`,
		"no message":    `{"edge": "x"}`,
		"edge and node": `{"edge": "x", "node": "y", "message": "m"}`,
		"neither":       `{"message": "m"}`,
		"confidence":    `{"node": "x", "message": "m", "confidence": "sure"}`,
		"not an object": `"x"`,
	} {
		t.Run(name, func(t *testing.T) {
			e, err := New(map[string]string{"r.rego": header + "finding contains " + body})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.Eval(context.Background(), snapshot()); err == nil {
				t.Error("no error")
			}
		})
	}
}

func TestBuiltinRulesHaveHelp(t *testing.T) {
	e, err := New(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.Rules()) != 5 {
		t.Errorf("got %d rules", len(e.Rules()))
	}
	for _, r := range e.Rules() {
		if r.Title == "" || r.Description == "" || r.Help == "" || !r.Builtin {
			t.Errorf("%s is not documented: %+v", r.ID, r)
		}
	}
}
