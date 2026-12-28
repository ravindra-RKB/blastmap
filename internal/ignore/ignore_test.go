package ignore

import (
	"strings"
	"testing"
	"time"

	"blastmap/internal/finding"
	"blastmap/internal/graph"
)

func TestParseRejects(t *testing.T) {
	soon := time.Now().AddDate(0, 1, 0).Format(time.DateOnly)
	tests := map[string]string{
		"no reason":    "ignore: [{rule: a, expires: " + soon + "}]",
		"no expiry":    "ignore: [{rule: a, reason: because so}]",
		"bad date":     "ignore: [{rule: a, reason: because so, expires: tomorrow}]",
		"too far away": "ignore: [{rule: a, reason: because so, expires: 2099-01-01}]",
		"no target":    "ignore: [{reason: because so, expires: " + soon + "}]",
		"typo in key":  "ignore: [{rule: a, files: x, reason: because so, expires: " + soon + "}]",
		"bad pattern":  "ignore: [{rule: a, file: '[', reason: because so, expires: " + soon + "}]",
	}
	for name, in := range tests {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if list, err := Parse([]byte("ignore: [{rule: a, reason: because so, expires: " + soon + "}]")); err != nil || len(list) != 1 {
		t.Errorf("valid entry: %v %v", list, err)
	}
}

func TestApply(t *testing.T) {
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	mk := func() []finding.Finding {
		return []finding.Finding{
			{ID: "1", Rule: "r", Entry: finding.NodeRef{Name: "a/b@v1"}, Evidence: []graph.Evidence{{File: "x/y.yml"}}},
			{ID: "2", Rule: "r", Entry: finding.NodeRef{Name: "c/d@v1"}, Evidence: []graph.Evidence{{File: "x/z.yml"}}},
		}
	}
	tests := []struct {
		name    string
		rule    Rule
		ignored string
		warning string
	}{
		{"by id", Rule{ID: "1", Expires: "2026-07-01"}, "1", ""},
		{"by rule", Rule{Rule: "r", Expires: "2026-07-01"}, "12", ""},
		{"by file", Rule{Rule: "r", File: "x/z*", Expires: "2026-07-01"}, "2", ""},
		{"by entry", Rule{Rule: "r", Entry: "a/*", Expires: "2026-07-01"}, "1", ""},
		{"last day counts", Rule{ID: "1", Expires: "2026-06-15"}, "1", ""},
		{"expired", Rule{ID: "1", Expires: "2026-06-14"}, "", "expired"},
		{"unused", Rule{ID: "9", Expires: "2026-07-01"}, "", "matches nothing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.rule.Reason = "a good reason"
			if err := tt.rule.Validate(now); err != nil {
				t.Fatal(err)
			}
			list := mk()
			warn := strings.Join(Apply(list, []Rule{tt.rule}, now), ";")
			got := ""
			for _, f := range list {
				if f.Ignored != nil {
					got += f.ID
				}
			}
			if got != tt.ignored {
				t.Errorf("ignored %q, want %q", got, tt.ignored)
			}
			if tt.warning == "" && warn != "" || !strings.Contains(warn, tt.warning) {
				t.Errorf("warning %q, want %q", warn, tt.warning)
			}
		})
	}
}

func TestParseEmpty(t *testing.T) {
	for _, in := range []string{"", "\n", "# nothing yet\n\n  # really\n", "ignore: []\n"} {
		if list, err := Parse([]byte(in)); err != nil || len(list) != 0 {
			t.Errorf("%q: %v %v", in, list, err)
		}
	}
}
