package pulls

import (
	"fmt"
	"slices"
	"strings"
)

// Who a pull request can wait for.
const (
	OnAuthor   = "author"
	OnReviewer = "reviewer"
	OnCI       = "ci"
	OnPull     = "pull"  // another pull request
	OnMerge    = "merge" // nothing is missing, somebody has to press the button
)

// Wait is one thing that has to happen before a pull request can be merged.
type Wait struct {
	On    string   `json:"on"`
	Who   []string `json:"who"`
	Teams []string `json:"teams,omitempty"`
	Pull  int      `json:"pull,omitempty"`
	Why   string   `json:"why"`
}

// Waiting lists what blocks p, the most basic problem first. open has the other
// open pull requests of the same repo.
//
// BlastMap cannot read branch protection, so it does not know how many
// approvals a repo asks for. One approval counts as enough.
func Waiting(p *Info, open []*Info) []Wait {
	out := []Wait{}
	author := func(format string, args ...any) {
		out = append(out, Wait{On: OnAuthor, Who: []string{p.Author}, Why: fmt.Sprintf(format, args...)})
	}
	if p.Draft {
		author("it is a draft")
	}
	for _, o := range open {
		switch {
		case o.Number == p.Number:
		case o.HeadRef == p.BaseRef && !o.Fork():
			out = append(out, Wait{On: OnPull, Who: []string{o.Author}, Pull: o.Number, Why: fmt.Sprintf("it is based on the branch of #%d", o.Number)})
		case slices.Contains(p.Mentions, o.Number):
			out = append(out, Wait{On: OnPull, Who: []string{o.Author}, Pull: o.Number, Why: fmt.Sprintf("its description says that it needs #%d", o.Number)})
		}
	}
	if p.Conflict {
		author("it has merge conflicts")
	}
	var again, approved []string
	oldApproval := false
	for _, r := range p.Reviews {
		switch {
		case r.Approved:
			approved = append(approved, r.User)
			oldApproval = oldApproval || r.Old
		case r.Old || slices.Contains(p.Asked, r.User):
			again = append(again, r.User)
		default:
			author("%s asked for changes", r.User)
		}
	}
	if n := len(p.Checks.Failed); n > 0 {
		author("%s failed", names(p.Checks.Failed, "check"))
	}
	if len(p.Checks.Running) > 0 {
		out = append(out, Wait{On: OnCI, Who: []string{}, Why: names(p.Checks.Running, "check") + " did not finish yet"})
	}
	var asked []string
	for _, u := range p.Asked {
		if !slices.Contains(again, u) {
			asked = append(asked, u)
		}
	}
	reviewer := func(who, teams []string, why string) {
		out = append(out, Wait{On: OnReviewer, Who: append([]string{}, who...), Teams: teams, Why: why})
	}
	if len(again) > 0 {
		reviewer(again, nil, "the author answered the requested changes")
	}
	if len(asked)+len(p.Teams) > 0 {
		reviewer(asked, p.Teams, "a review was requested")
	} else if len(again)+len(approved) == 0 && !slices.ContainsFunc(p.Reviews, func(r Review) bool { return !r.Approved }) {
		reviewer(nil, nil, "nobody was asked for a review yet")
	}
	if len(out) == 0 {
		why := "approved by " + strings.Join(approved, ", ")
		if oldApproval {
			why += ", but the author pushed after an approval"
		}
		switch {
		case p.Checks.Unknown:
			why += "; the checks could not be read"
		case p.Checks.Passed == 0:
			why += "; it has no checks"
		}
		out = append(out, Wait{On: OnMerge, Who: []string{}, Why: why})
	}
	return out
}

func names(list []string, what string) string {
	if len(list) == 1 {
		return what + " " + quote(list[0])
	}
	if len(list) > 3 {
		return fmt.Sprintf("%d %ss", len(list), what)
	}
	q := []string{}
	for _, s := range list {
		q = append(q, quote(s))
	}
	return what + "s " + strings.Join(q, ", ")
}

func quote(s string) string { return `"` + s + `"` }
