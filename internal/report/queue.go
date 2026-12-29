package report

import (
	"io"
	"strconv"
	"strings"

	"blastmap/internal/pulls"
)

// Queue prints the review queue.
func Queue(w io.Writer, repo string, rows []*pulls.Judged, more, verbose, color bool) error {
	p := &printer{w: w, color: color}
	if len(rows) == 0 {
		p.printf("%s has no open pull requests.\n", repo)
		return p.err
	}
	risky := 0
	for _, r := range rows {
		label := "no added risk"
		switch {
		case r.Risk == nil:
			label = "risk unknown"
		case r.Risk.Score > 0:
			risky++
			label = "adds risk " + strconv.Itoa(r.Risk.Score)
		case len(r.Gaps) > 0:
			label = "not fully analyzed"
		}
		code := dim
		if r.Risk != nil && r.Risk.Score > 0 {
			code = severityColor[r.Risk.Added[0].Severity]
		}
		p.style(code, label)
		p.printf("  ")
		p.style(bold, "#"+strconv.Itoa(r.Number))
		p.printf(" %s\n  by %s", r.Title, r.Author)
		if r.Fork() {
			p.printf(" from a fork")
		}
		for i, w := range r.Waiting {
			if i == 0 {
				p.printf(", %s\n", waitText(w))
			} else {
				p.printf("  and %s\n", waitText(w))
			}
		}
		if r.Risk != nil {
			for i := range r.Risk.Added {
				a := &r.Risk.Added[i]
				if verbose {
					p.printf("\n")
					p.finding(&a.Finding, nil, false, Options{})
					continue
				}
				p.printf("  + ")
				p.style(severityColor[a.Severity], strings.ToUpper(string(a.Severity)))
				p.printf(" %s  %s", a.Rule, first(a.Evidence).String())
				if a.Before > 0 {
					p.printf(" (score %d, was %d)", a.Score.Total, a.Before)
				}
				p.printf("\n    %s\n", a.Message)
			}
			for i := range r.Risk.Fixed {
				x := &r.Risk.Fixed[i]
				p.printf("  - fixes %s  %s\n", x.Rule, first(x.Evidence).String())
			}
		}
		for i, g := range r.Gaps {
			if i == 5 && !verbose {
				p.printf("  ? and %d more\n", len(r.Gaps)-i)
				break
			}
			p.printf("  ? not analyzed: %s %s\n", g.File, g.Message)
		}
		p.printf("\n")
	}
	p.printf("%d pull %s, %d of them %s risk.", len(rows), plural(len(rows), "request", "requests"), risky, plural(risky, "adds", "add"))
	if more {
		p.printf(" There are more; use --limit to read them.")
	}
	p.printf("\n")
	return p.err
}

func waitText(w pulls.Wait) string {
	who := append([]string{}, w.Who...)
	for _, t := range w.Teams {
		who = append(who, "@"+t)
	}
	s := "ready to merge"
	switch w.On {
	case pulls.OnAuthor:
		s = "waiting for the author"
	case pulls.OnReviewer:
		s = "waiting for a reviewer"
		if len(who) > 0 {
			s += " (" + strings.Join(who, ", ") + ")"
		}
	case pulls.OnCI:
		s = "waiting for CI"
	case pulls.OnPull:
		s = "waiting for #" + strconv.Itoa(w.Pull)
	}
	return s + ": " + w.Why
}
