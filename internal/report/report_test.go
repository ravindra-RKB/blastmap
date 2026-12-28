package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"blastmap/internal/analyze"
	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/scan"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                    "plain",
		"a\x1b[31mred\x1b[0m":      "a[31mred[0m",
		"a\nb\tc\rd":               "a b cd",
		"user\u202egpj.exe":        "usergpj.exe",
		"zero\u200bwidth":          "zerowidth",
		"hindi \u0939\u093f\u0928": "hindi \u0939\u093f\u0928",
		"\u009b31m":                "31m",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func hostile() *scan.Report {
	const evil = "x\x1b[2J\u202e\n::error::fake"
	ev := []graph.Evidence{{Repo: evil, File: evil, Line: 3}}
	ref := finding.NodeRef{Key: evil, Kind: graph.Job, Name: evil}
	return &scan.Report{
		Graph: graph.New(),
		Repos: []scan.RepoInfo{{Name: evil, Commit: evil}},
		Findings: []finding.Finding{{
			ID: "1", Rule: "r", Severity: finding.High, Message: evil, Reason: evil, Help: evil, Repo: evil, Evidence: ev, Entry: ref,
			Path:    []finding.Hop{{To: ref, How: evil, Reason: evil, Confidence: graph.Inferred, Evidence: ev}},
			Targets: []finding.Target{{NodeRef: finding.NodeRef{Key: "o", Name: evil}, Detail: evil}},
			Score:   finding.Score{Why: []string{evil}},
		}},
		Gaps:     []analyze.Gap{{File: evil, Message: evil}},
		Warnings: []string{evil},
	}
}

// Every string in a report can come from a stranger's repository.
func TestTextNeverPrintsControlCharacters(t *testing.T) {
	var b bytes.Buffer
	if err := Text(&b, hostile(), Options{Verbose: true, Min: finding.Note}); err != nil {
		t.Fatal(err)
	}
	if s := b.String(); strings.ContainsAny(s, "\x1b\u202e") {
		t.Errorf("control characters in output: %q", s)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if strings.HasPrefix(l, "::error::") {
			t.Error("a name could inject a GitHub Actions workflow command")
		}
	}
}

func TestSARIF(t *testing.T) {
	var b bytes.Buffer
	if err := SARIF(&b, hostile(), "1.0"); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(b.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	r := log.Runs[0].Results[0]
	if log.Version != "2.1.0" || r.Level != "error" || r.Fingerprints["blastmap/v1"] != "1" || len(r.CodeFlows) != 1 {
		t.Errorf("got %+v", r)
	}
	if strings.Contains(r.Locations[0].Physical.Artifact.URI, "\n") {
		t.Error("the file name is not escaped")
	}
}
