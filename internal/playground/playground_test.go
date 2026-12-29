package playground_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"blastmap/internal/graph"
	"blastmap/internal/playground"
	"blastmap/internal/racebuild"
)

// The test binary plays the role of the blastmap binary.
func TestMain(m *testing.M) {
	if len(os.Args) == 2 && os.Args[1] == playground.Arg {
		if os.Getenv("BLASTMAP_TEST_SECRET") != "" {
			os.Exit(99)
		}
		if err := playground.Child(os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const head = `# METADATA
# title: Test rule
# custom:
#   id: my-rule
package blastmap.rules.mine

`

func demo() *graph.Graph {
	g := graph.New()
	g.AddNode(graph.Node{Key: "action:a/b@v1", Kind: graph.Action, Name: "a/b@v1"})
	g.AddNode(graph.Node{Key: "job:o/r/ci.yml/x", Kind: graph.Job, Name: "ci.yml / x", Repo: "o/r"})
	g.AddNode(graph.Node{Key: "secret:repo/o/r/T", Kind: graph.Secret, Name: "T", Repo: "o/r"})
	ev := []graph.Evidence{{Repo: "o/r", File: ".github/workflows/ci.yml", Line: 5}}
	g.AddEdge(graph.Edge{Kind: graph.UsesAction, Src: "job:o/r/ci.yml/x", Dst: "action:a/b@v1", Grants: graph.Control, Confidence: graph.Confirmed, Evidence: ev})
	g.AddEdge(graph.Edge{Kind: graph.ReadsSecret, Src: "job:o/r/ci.yml/x", Dst: "secret:repo/o/r/T", Grants: graph.Control, Confidence: graph.Confirmed, Evidence: ev})
	return g
}

func TestRun(t *testing.T) {
	t.Setenv("BLASTMAP_TEST_SECRET", "x")
	r, err := playground.New(16) // more than there are cases, so none has to wait
	if err != nil {
		t.Fatal(err)
	}
	// 16^7 steps of pure work, and a string that doubles 40 times.
	loop := head + "n := [1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16]\nfinding contains {\"message\": \"x\"} if {\n" +
		strings.Repeat("\tsome _ in n\n", 9) + "\t1 == 2\n}\n"
	grow := head + "s" + itoa(0) + " := \"0123456789abcdef\"\n"
	for i := range 40 {
		grow += "s" + itoa(i+1) + " := concat(\"\", [s" + itoa(i) + ", s" + itoa(i) + "])\n"
	}
	grow += "finding contains {\"message\": s" + itoa(40) + "}\n"
	memory := "MiB of memory"
	if racebuild.On {
		memory = "and was stopped" // no kernel limit there, so the time limit can come first
	}
	for _, tt := range []struct {
		name, src, want string
		findings        int
	}{
		{"finds edges", head + `finding contains {"edge": e.id, "message": "used"} if {
	some e in input.edges
	e.kind == "uses_action"
}`, "", 1},
		{"no result", head + `finding contains {"message": "x"} if input.schema == 99`, "", 0},
		{"syntax error", head + "finding contains {", "rule.rego:", 0},
		{"network", head + `finding contains {"message": r.body} if r := http.send({"method": "get", "url": "http://127.0.0.1"})`, "http.send", 0},
		{"environment", head + `finding contains {"message": "x"} if opa.runtime().env.PATH`, "opa.runtime", 0},
		{"endless work", loop, "ran longer than", 0},
		{"memory", grow, memory, 0},
		{"too large", head + strings.Repeat("# x\n", 20000), "larger than", 0},
		{"wrong package", strings.Replace(head, "blastmap.rules.mine", "system.main", 1) + `finding contains {"message": "x"}`, "package must be", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			res, err := r.Run(ctx, tt.src, demo())
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != tt.findings || !strings.Contains(res.Error, tt.want) || (tt.want == "") != (res.Error == "") {
				t.Errorf("%d findings, error %q; want %d and %q", len(res.Findings), res.Error, tt.findings, tt.want)
			}
		})
	}
}

func itoa(i int) string { return string(rune('a'+i/10)) + string(rune('0'+i%10)) }
