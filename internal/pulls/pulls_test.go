package pulls

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"blastmap/internal/analyze"
	"blastmap/internal/finding"
	"blastmap/internal/ghapi"
	"blastmap/internal/graph"
)

func TestWaiting(t *testing.T) {
	ok := Checks{Passed: 1}
	yes, no := Review{User: "ann", Approved: true}, Review{User: "ann"}
	yesOld, noOld := Review{User: "ann", Approved: true, Old: true}, Review{User: "ann", Old: true}
	first := &Info{Repo: "o/r", HeadRepo: "o/r", Number: 1, Author: "zoe", HeadRef: "feature", BaseRef: "main"}
	fork := &Info{Repo: "o/r", HeadRepo: "eve/r", Number: 2, Author: "eve", HeadRef: "main", BaseRef: "main"}
	for _, tt := range []struct {
		name string
		p    Info
		want []string
	}{
		{"ready", Info{Reviews: []Review{yes}, Checks: ok}, []string{"merge: approved by ann"}},
		{"ready without checks", Info{Reviews: []Review{yes}}, []string{"merge: approved by ann; it has no checks"}},
		{"unknown checks", Info{Reviews: []Review{yes}, Checks: Checks{Unknown: true}}, []string{"merge: approved by ann; the checks could not be read"}},
		{"push after approval", Info{Reviews: []Review{yesOld}, Checks: ok}, []string{"merge: approved by ann, but the author pushed after an approval"}},
		{"draft", Info{Draft: true, Reviews: []Review{yes}}, []string{"author bob: it is a draft"}},
		{"conflict", Info{Conflict: true, Reviews: []Review{yes}}, []string{"author bob: it has merge conflicts"}},
		{"new", Info{Checks: ok}, []string{"reviewer: nobody was asked for a review yet"}},
		{"asked", Info{Asked: []string{"ann"}, Teams: []string{"core"}, Checks: ok}, []string{"reviewer ann @core: a review was requested"}},
		{"changes requested", Info{Reviews: []Review{no}, Checks: ok}, []string{"author bob: ann asked for changes"}},
		{"changes made", Info{Reviews: []Review{noOld}, Checks: ok}, []string{"reviewer ann: the author answered the requested changes"}},
		{"asked again", Info{Reviews: []Review{no}, Asked: []string{"ann"}, Checks: ok}, []string{"reviewer ann: the author answered the requested changes"}},
		{"red", Info{Reviews: []Review{yes}, Checks: Checks{Failed: []string{"ci"}}}, []string{`author bob: check "ci" failed`}},
		{"red and running", Info{Reviews: []Review{yes}, Checks: Checks{Failed: []string{"a", "b"}, Running: []string{"1", "2", "3", "4"}}},
			[]string{`author bob: checks "a", "b" failed`, "ci: 4 checks did not finish yet"}},
		{"stacked", Info{BaseRef: "feature", Reviews: []Review{yes}, Checks: ok}, []string{"pull #1 zoe: it is based on the branch of #1"}},
		{"mentions", Info{Mentions: []int{1, 99}, Reviews: []Review{yes}, Checks: ok}, []string{"pull #1 zoe: its description says that it needs #1"}},
		// Everybody's fork has a branch called main. That does not make #2 the base.
		{"fork with the name of the base", Info{BaseRef: "main", Reviews: []Review{yes}, Checks: ok}, []string{"merge: approved by ann"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := tt.p
			p.Repo, p.HeadRepo, p.Number, p.Author, p.HeadRef = "o/r", "o/r", 7, "bob", "x"
			got := []string{}
			for _, w := range Waiting(&p, []*Info{first, fork, &p}) {
				s := w.On
				if w.Pull > 0 {
					s += fmt.Sprintf(" #%d", w.Pull)
				}
				for _, x := range w.Who {
					s += " " + x
				}
				for _, x := range w.Teams {
					s += " @" + x
				}
				got = append(got, s+": "+w.Why)
			}
			if strings.Join(got, "\n") != strings.Join(tt.want, "\n") {
				t.Errorf("got  %q\nwant %q", got, tt.want)
			}
		})
	}
}

func TestDecisions(t *testing.T) {
	r := func(who, state, commit string) ghapi.Review {
		return ghapi.Review{User: ghapi.Account{Login: who}, State: state, Commit: commit}
	}
	got := decisions([]ghapi.Review{
		r("ann", "CHANGES_REQUESTED", "old"), r("ann", "COMMENTED", "new"), // a comment does not withdraw it
		r("ben", "CHANGES_REQUESTED", "old"), r("ben", "APPROVED", "new"),
		r("cat", "APPROVED", "old"), r("cat", "DISMISSED", "old"),
		r("me", "APPROVED", "new"), r("", "APPROVED", "new"), // the author and a deleted account
		r("dan", "PENDING", "new"),
	}, &Info{Author: "me", HeadSHA: "new"})
	if s := fmt.Sprint(got); s != "[{ann false true} {ben true false}]" {
		t.Error(s)
	}
}

func f(id, rule, entry, job string, score int) finding.Finding {
	return finding.Finding{ID: id, Rule: rule, Entry: finding.NodeRef{Key: entry}, Score: finding.Score{Total: score}, Path: []finding.Hop{{To: finding.NodeRef{Key: job}}}}
}

func TestCompare(t *testing.T) {
	pin := f("1", "unpinned", "action:a/b@v1", "job:x", 60)
	covered := f("9", "other", "action:z/z@v1", "job:x", 90)
	covered.CoveredBy = "1"
	for _, tt := range []struct {
		name          string
		before, after []finding.Finding
		score         int
		added, fixed  string
	}{
		{"same", []finding.Finding{pin}, []finding.Finding{pin}, 0, "", ""},
		{"new", nil, []finding.Finding{pin}, 60, "1", ""},
		{"fixed", []finding.Finding{pin}, nil, 0, "", "1"},
		{"worse", []finding.Finding{pin}, []finding.Finding{f("1", "unpinned", "action:a/b@v1", "job:x", 80)}, 80, "1(60)", ""},
		{"better", []finding.Finding{pin}, []finding.Finding{f("1", "unpinned", "action:a/b@v1", "job:x", 20)}, 0, "", ""},
		{"only another version", []finding.Finding{pin}, []finding.Finding{f("2", "unpinned", "action:a/b@v2", "job:x", 60)}, 0, "", ""},
		{"another version and worse", []finding.Finding{pin}, []finding.Finding{f("2", "unpinned", "action:a/b@v2", "job:x", 70)}, 70, "2(60)", ""},
		{"another owner", []finding.Finding{pin}, []finding.Finding{f("2", "unpinned", "action:evil/b@v1", "job:x", 60)}, 60, "2", "1"},
		{"one became two", []finding.Finding{pin}, []finding.Finding{f("2", "unpinned", "action:a/b@v2", "job:x", 60), f("3", "unpinned", "action:a/b@v3", "job:x", 60)}, 60, "3", ""},
		{"covered by another", nil, []finding.Finding{pin, covered}, 60, "1", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := Compare(tt.before, tt.after)
			var added, fixed string
			for _, a := range r.Added {
				if added += a.ID; a.Before > 0 {
					added += fmt.Sprintf("(%d)", a.Before)
				}
			}
			for _, x := range r.Fixed {
				fixed += x.ID
			}
			if r.Score != tt.score || added != tt.added || fixed != tt.fixed {
				t.Errorf("score %d added %q fixed %q", r.Score, added, fixed)
			}
		})
	}
	// Accepting a finding does not accept that it gets worse.
	r := Compare([]finding.Finding{pin}, []finding.Finding{f("1", "unpinned", "action:a/b@v1", "job:x", 80), f("5", "r", "e", "j", 90)})
	if r = r.Without(func(int) bool { return true }); r.Score != 80 || len(r.Added) != 1 {
		t.Errorf("%+v", r)
	}
}

func TestSort(t *testing.T) {
	day := func(n int) time.Time { return time.Unix(int64(n)*86400, 0) }
	row := func(n int, score int, at time.Time) *Judged {
		return &Judged{Info: &Info{Number: n, CreatedAt: at}, Risk: &Risk{Score: score}}
	}
	gap := row(5, 0, day(1))
	gap.Gaps = []analyze.Gap{{Message: "x"}}
	list := []*Judged{row(1, 0, day(3)), row(2, 0, day(2)), row(3, 40, day(9)), {Info: &Info{Number: 4, CreatedAt: day(4)}}, gap, row(6, 80, day(8))}
	Sort(list)
	got := ""
	for _, j := range list {
		got += fmt.Sprint(j.Number)
	}
	if got != "635421" {
		t.Error(got)
	}
}

func TestPatchIsEmptyForUnrelatedFiles(t *testing.T) {
	if Matters([]ghapi.PullFile{{Name: "src/a.go", Status: "modified"}, {Name: "docs/x.md", Previous: ".github/workflows/x.yml", Status: "copied"}}) {
		t.Error("these files do not matter")
	}
	if !Matters([]ghapi.PullFile{{Name: "old.txt", Previous: ".github/workflows/x.yml", Status: "renamed"}}) {
		t.Error("a workflow that moves away matters")
	}
	if p := (graph.Patch{}); !p.Empty() {
		t.Error("not empty")
	}
}
