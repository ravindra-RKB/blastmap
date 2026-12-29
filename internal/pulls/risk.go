package pulls

import (
	"sort"
	"strings"

	"blastmap/internal/finding"
)

// Added is a finding that a pull request creates or makes worse.
type Added struct {
	finding.Finding
	// Before is the old score when the finding existed, otherwise 0.
	Before int `json:"before"`
}

// Risk is what changes when a pull request is merged.
type Risk struct {
	// Score is the worst finding that the pull request adds. It is not a sum,
	// so ten small problems do not hide one large one.
	Score int               `json:"score"`
	Added []Added           `json:"added"`
	Fixed []finding.Finding `json:"fixed"`
}

// Compare finds the difference between the findings before and after.
func Compare(before, after []finding.Finding) Risk {
	was, is := map[string]*finding.Finding{}, map[string]bool{}
	for i := range before {
		was[before[i].ID] = &before[i]
	}
	for i := range after {
		is[after[i].ID] = true
	}
	// A new version of the same unpinned action gets a new id, but it is not a
	// new risk. Such findings are compared with the one they replace.
	replaced := map[string][]*finding.Finding{}
	for i := range before {
		if f := &before[i]; !is[f.ID] {
			replaced[place(f)] = append(replaced[place(f)], f)
		}
	}
	r := Risk{Added: []Added{}, Fixed: []finding.Finding{}}
	for i := range after {
		f := &after[i]
		old := was[f.ID]
		if list := replaced[place(f)]; old == nil && len(list) > 0 {
			old, replaced[place(f)] = list[0], list[1:]
		}
		if f.CoveredBy != "" { // another finding says more about it
			continue
		}
		switch {
		case old == nil:
			r.Added = append(r.Added, Added{Finding: *f})
		case f.Score.Total > old.Score.Total:
			r.Added = append(r.Added, Added{Finding: *f, Before: old.Score.Total})
		}
	}
	for i := range before {
		f := &before[i]
		if f.CoveredBy == "" && contains(replaced[place(f)], f) {
			r.Fixed = append(r.Fixed, *f)
		}
	}
	r.rate()
	return r
}

func contains(list []*finding.Finding, f *finding.Finding) bool {
	for _, x := range list {
		if x == f {
			return true
		}
	}
	return false
}

// place names a finding without the version of its entry point.
func place(f *finding.Finding) string {
	entry := f.Entry.Key
	if i := strings.LastIndexByte(entry, '@'); i > 0 {
		entry = entry[:i]
	}
	landing := ""
	if len(f.Path) > 0 {
		landing = f.Path[0].To.Key
	}
	return f.Rule + "\x00" + entry + "\x00" + landing
}

func (r *Risk) rate() {
	r.Score = 0
	for _, a := range r.Added {
		r.Score = max(r.Score, a.Score.Total)
	}
}

// Without returns the risk without new findings that somebody accepted.
// accepted gets an index into Added. A finding that gets worse stays, because
// people accepted it as it was before.
func (r Risk) Without(accepted func(i int) bool) Risk {
	kept := []Added{}
	for i, a := range r.Added {
		if a.Before > 0 || !accepted(i) {
			kept = append(kept, a)
		}
	}
	r.Added = kept
	r.rate()
	return r
}

// Judged is one row of the review queue.
type Judged struct {
	*Info
	Waiting []Wait `json:"waiting"`
	Risk    *Risk  `json:"risk"` // nil when it could not be worked out
	// Why explains a missing or incomplete risk.
	Why string `json:"why,omitempty"`
}

// Unsure reports whether the risk may be higher than it looks.
func (j *Judged) Unsure() bool { return j.Risk == nil || len(j.Gaps) > 0 }

// Sort puts the largest added risk first. Pull requests that could not be
// judged come before those without risk. Between equals the oldest is first.
func Sort(list []*Judged) {
	rank := func(j *Judged) (score, unsure, added int) {
		if j.Unsure() {
			unsure = 1
		}
		if j.Risk != nil {
			score, added = j.Risk.Score, len(j.Risk.Added)
		}
		return
	}
	sort.SliceStable(list, func(i, j int) bool {
		s1, u1, a1 := rank(list[i])
		s2, u2, a2 := rank(list[j])
		switch {
		case s1 != s2:
			return s1 > s2
		case u1 != u2:
			return u1 > u2
		case a1 != a2:
			return a1 > a2
		}
		return list[i].CreatedAt.Before(list[j].CreatedAt)
	})
}
