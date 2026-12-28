package workflow

import (
	"reflect"
	"strings"
	"testing"
)

func TestValueRefs(t *testing.T) {
	tests := []struct {
		expr string
		want []string
	}{
		{"github.event.issue.title", []string{"github.event.issue.title"}},
		{"GitHub.Event.Issue.Title", []string{"github.event.issue.title"}},
		{"github['event']['issue'].title", []string{"github.event.issue.title"}},
		{"github.event.commits[0].message", []string{"github.event.commits.0.message"}},
		{"github.event.commits.*.message", []string{"github.event.commits.*.message"}},
		{"format('x {0}', github.head_ref)", []string{"github.head_ref"}},
		{"toJSON(github.event)", []string{"github.event.**"}},
		{"a.b || c.d", []string{"a.b", "c.d"}},
		{"a.b && c.d", []string{"c.d"}},
		{"a.b == 'x' && 'yes' || 'no'", nil},
		{"contains(github.event.issue.title, 'x')", nil},
		{"!github.event.issue.title", nil},
		{"'github.event.issue.title'", nil},
		{"case(a.b, c.d, e.f)", []string{"c.d", "e.f"}},
		{"(github.head_ref)", []string{"github.head_ref"}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			e, err := ParseExpr(tt.expr)
			if err != nil {
				t.Fatal(err)
			}
			got := e.ValueRefs()
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestParseExprErrors(t *testing.T) {
	for _, s := range []string{"", "a.", "a..b", "'open", "f(", "f(a b)", "a[", "a b", "@", strings.Repeat("(", 1000), strings.Repeat("!", 1000) + "a"} {
		if _, err := ParseExpr(s); err == nil {
			t.Errorf("ParseExpr(%.20q) succeeded, want an error", s)
		}
	}
}

func TestFindExprs(t *testing.T) {
	s := "a ${{ x.y }} b ${{ format('}}', z) }} c ${{ open"
	got := FindExprs(s)
	if len(got) != 2 || got[0].Body != "x.y" || got[1].Body != "format('}}', z)" {
		t.Fatalf("got %+v", got)
	}
	if s[got[0].Start:got[0].End] != "${{ x.y }}" {
		t.Errorf("wrong span %q", s[got[0].Start:got[0].End])
	}
}

func TestReach(t *testing.T) {
	const pr = "github.event.pull_request."
	tests := []struct {
		name, cond, event string
		want              Tri
		guard             Guard
	}{
		{"empty", "", "issues", True, GuardNone},
		{"same event", "github.event_name == 'issues'", "issues", True, GuardNone},
		{"other event", "github.event_name == 'push'", "issues", False, GuardEvent},
		{"not other event", "github.event_name != 'push'", "issues", True, GuardNone},
		{"event list", `contains(fromJSON('["push", "issues"]'), github.event_name)`, "issues", True, GuardNone},
		{"event list without it", `contains(fromJSON('["push"]'), github.event_name)`, "issues", False, GuardEvent},
		{"same repo", pr + "head.repo.full_name == github.repository", "pull_request_target", False, GuardSameRepo},
		{"same repo reversed", "github.repository == " + pr + "head.repo.full_name", "pull_request_target", False, GuardSameRepo},
		{"forks only", pr + "head.repo.full_name != github.repository", "pull_request_target", True, GuardNone},
		{"not a fork", "!" + pr + "head.repo.fork", "pull_request_target", False, GuardEvent},
		{"fork is false", pr + "head.repo.fork == false", "pull_request_target", False, GuardSameRepo},
		{"member", "github.event.comment.author_association == 'MEMBER'", "issue_comment", False, GuardAssociation},
		{"member or contributor", "github.event.comment.author_association == 'MEMBER' || github.event.comment.author_association == 'CONTRIBUTOR'", "issue_comment", Unknown, GuardNone},
		{"association list", `contains(fromJSON('["OWNER","MEMBER"]'), github.event.comment.author_association)`, "issue_comment", False, GuardAssociation},
		{"association list with none", `contains(fromJSON('["OWNER","NONE"]'), github.event.comment.author_association)`, "issue_comment", Unknown, GuardNone},
		{"one account", "github.actor == 'dependabot[bot]'", "pull_request_target", False, GuardActor},
		{"not one account", "github.actor != 'dependabot[bot]'", "pull_request_target", True, GuardNone},
		{"label", "contains(" + pr + "labels.*.name, 'safe')", "pull_request_target", False, GuardLabel},
		{"label or member", "github.event.label.name == 'ok' || github.event.sender.login == 'me'", "pull_request_target", False, GuardLabel},
		{"label and member", "github.event.label.name == 'ok' && github.event.sender.login == 'me'", "pull_request_target", False, GuardActor},
		{"merged", pr + "merged == true", "pull_request_target", False, GuardMerged},
		{"merged bare", pr + "merged", "pull_request_target", False, GuardMerged},
		{"comment text", "startsWith(github.event.comment.body, '/x')", "issue_comment", Unknown, GuardNone},
		{"guard and unknown", "vars.ON == 'x' && github.actor == 'me'", "issues", False, GuardActor},
		{"guard or unknown", "vars.ON == 'x' || github.actor == 'me'", "issues", Unknown, GuardNone},
		{"with markers", "${{ github.event_name == 'push' }}", "issues", False, GuardEvent},
		{"partly marked", "${{ github.event_name == 'push' }} && true", "issues", False, GuardEvent},
		{"broken", "github.event_name ==", "issues", Unknown, GuardNone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, g := Reach(tt.cond, tt.event)
			if got != tt.want || g != tt.guard {
				t.Errorf("got %v %q, want %v %q", got, g, tt.want, tt.guard)
			}
		})
	}
}

func TestUntrustedEvents(t *testing.T) {
	tests := []struct {
		ref  string
		want string
	}{
		{"github.event.issue.title", "issue_comment issues"},
		{"github.event.commits.0.message", "push"},
		{"github.event.issue.number", ""},
		{"github.sha", ""},
		{"github.event", ""},
		{"github.event.issue.**", "issue_comment issues"},
		{"github.event.issue.title.**", "issue_comment issues"},
	}
	for _, tt := range tests {
		if got := strings.Join(UntrustedEvents(tt.ref), " "); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.ref, got, tt.want)
		}
	}
}

func FuzzParseExpr(f *testing.F) {
	for _, s := range []string{"a.b", "f('x', a[0].*) && !b == 1", "${{ x }}", "''''", "a[b[c]]"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if e, err := ParseExpr(s); err == nil {
			_, _, _ = e.Refs(), e.ValueRefs(), e.ValueLiterals()
		}
		for _, sp := range FindExprs(s) {
			if sp.Start < 0 || sp.End > len(s) || sp.Start >= sp.End {
				t.Fatalf("bad span %+v for %q", sp, s)
			}
		}
		Reach(s, "issues")
	})
}
