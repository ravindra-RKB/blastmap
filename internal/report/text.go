// Package report prints scan results as text, JSON and SARIF.
package report

import (
	"fmt"
	"io"
	"strings"
	"unicode"

	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/scan"
)

// Options control the text output.
type Options struct {
	Color   bool
	Min     finding.Severity // hide findings below this
	Verbose bool             // list every gap and target
}

// Clean removes control and direction characters. Names in a repository are
// written by strangers and must not be able to move the cursor, hide text or
// forge output.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), r == unicode.ReplacementChar:
			return -1
		}
		return r
	}, s)
}

// CleanLines is Clean for text whose line breaks and tabs matter.
func CleanLines(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if Clean(string(r)) == "" {
			return -1
		}
		return r
	}, s)
}

type printer struct {
	w     io.Writer
	color bool
	err   error
}

func (p *printer) printf(format string, args ...any) {
	if p.err != nil {
		return
	}
	for i, a := range args {
		switch v := a.(type) {
		case string:
			args[i] = Clean(v)
		case graph.Evidence:
			args[i] = Clean(v.String())
		}
	}
	_, p.err = fmt.Fprintf(p.w, format, args...)
}

const (
	bold   = "1"
	dim    = "2"
	red    = "31"
	yellow = "33"
	blue   = "34"
	cyan   = "36"
)

// style prints text in a color. The text is cleaned before codes are added.
func (p *printer) style(code, text string) {
	if p.err != nil {
		return
	}
	text = Clean(text)
	if p.color {
		text = "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	_, p.err = io.WriteString(p.w, text)
}

var severityColor = map[finding.Severity]string{
	finding.Critical: "1;" + red, finding.High: red, finding.Medium: yellow, finding.Low: blue, finding.Note: dim,
}

// Text writes a report for people.
func Text(w io.Writer, rep *scan.Report, opt Options) error {
	p := &printer{w: w, color: opt.Color}
	for _, r := range rep.Repos {
		p.style(bold, r.Name)
		if len(r.Commit) >= 7 {
			p.printf(" @ %s", r.Commit[:7])
		}
		p.printf("  %d workflows, %d jobs, %d steps\n", r.Stats.Workflows, r.Stats.Jobs, r.Stats.Steps)
	}
	p.printf("\n")
	counts := map[finding.Severity]int{}
	hidden, ignored, covered := 0, 0, 0
	many := len(rep.Repos) > 1
	groups := map[string][]*finding.Finding{}
	var order []string
	for i := range rep.Findings {
		f := &rep.Findings[i]
		if f.Ignored != nil {
			ignored++
			continue
		}
		if f.CoveredBy != "" {
			covered++
			continue
		}
		counts[f.Severity]++
		if f.Severity.Rank() < opt.Min.Rank() {
			hidden++
			continue
		}
		k := f.ID
		if !opt.Verbose && f.Severity != finding.Note {
			// One action used in twenty jobs is one thing to fix.
			k = strings.Join([]string{f.Rule, f.Repo, f.Entry.Key, string(f.Severity)}, "|")
		}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], f)
	}
	for _, k := range order {
		p.finding(groups[k][0], groups[k][1:], many, opt)
	}
	p.summary(rep, counts, hidden, ignored, covered, opt)
	return p.err
}

func (p *printer) finding(f *finding.Finding, same []*finding.Finding, many bool, opt Options) {
	p.style(severityColor[f.Severity], strings.ToUpper(string(f.Severity)))
	if f.Severity != finding.Note {
		p.printf(" %d", f.Score.Total)
	}
	p.printf("  ")
	p.style(bold, f.Rule)
	if len(f.Evidence) > 0 {
		p.printf("  ")
		if many {
			p.printf("%s ", f.Repo)
		}
		p.style(cyan, f.Evidence[0].String())
	}
	p.printf("  [%s]\n", string(f.Confidence))
	p.printf("  %s\n", f.Message)
	if len(f.Path) > 0 {
		p.printf("\n    %s\n", f.Entry.Name)
		for _, h := range f.Path {
			p.printf("      -> %s ", h.How)
			p.style(bold, h.To.Name)
			if len(h.Evidence) > 0 {
				p.printf("  ")
				p.style(dim, place(h.Evidence[0], f.Repo))
			}
			if h.Confidence == graph.Inferred {
				p.printf("  ")
				p.style(yellow, "inferred")
				p.printf("\n         because %s", h.Reason)
			}
			p.printf("\n")
		}
		p.also(f, opt)
	} else if f.Reason != "" && f.Severity != finding.Note {
		p.printf("  %s\n", f.Reason)
	}
	if f.Severity != finding.Note {
		p.printf("\n  score %d = ease %d x sensitivity %d x 4 x %.1f\n", f.Score.Total, f.Score.Ease, f.Score.Sensitivity, f.Score.Factor)
		for _, w := range f.Score.Why {
			p.printf("    %s\n", w)
		}
		p.printf("  fix: %s\n", f.Help)
	}
	if len(same) > 0 {
		p.printf("  same problem in %d more %s (--verbose shows each path):\n", len(same), plural(len(same), "place", "places"))
		for i, x := range same {
			if i == 5 {
				p.printf("    and %d more\n", len(same)-i)
				break
			}
			p.printf("    ")
			p.style(cyan, first(x.Evidence).String())
			p.printf("  id: %s\n", x.ID)
		}
	}
	p.printf("  id: %s\n\n", f.ID)
}

func first(list []graph.Evidence) graph.Evidence {
	if len(list) == 0 {
		return graph.Evidence{}
	}
	return list[0]
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func place(e graph.Evidence, repo string) string {
	if e.Repo != "" && !strings.EqualFold(e.Repo, repo) {
		return e.Repo + " " + e.String()
	}
	return e.String()
}

// also lists targets that are not on the main path.
func (p *printer) also(f *finding.Finding, opt Options) {
	onPath := map[string]bool{}
	for _, h := range f.Path {
		onPath[h.To.Key] = true
	}
	var rest []finding.Target
	for _, t := range f.Targets {
		if !onPath[t.Key] {
			rest = append(rest, t)
		}
	}
	if len(rest) == 0 {
		return
	}
	limit := 5
	if opt.Verbose {
		limit = len(rest)
	}
	p.printf("    also reaches:\n")
	for i, t := range rest {
		if i == limit {
			p.printf("      and %d more (--verbose lists them)\n", len(rest)-limit)
			break
		}
		p.printf("      %s %s: %s", string(t.Kind), t.Name, t.Detail)
		if t.Confidence == graph.Inferred {
			p.printf(" (inferred)")
		}
		p.printf("\n")
	}
}

func (p *printer) summary(rep *scan.Report, counts map[finding.Severity]int, hidden, ignored, covered int, opt Options) {
	p.style(bold, "Summary: ")
	total := 0
	for _, s := range []finding.Severity{finding.Critical, finding.High, finding.Medium, finding.Low, finding.Note} {
		if total > 0 || s != finding.Critical {
			p.printf(", ")
		}
		p.printf("%d %s", counts[s], string(s))
		total++
	}
	p.printf("\n")
	if covered > 0 {
		p.printf("%d unpinned-action %s a step that is already listed above.\n", covered, plural(covered, "finding is about", "findings are about"))
	}
	if hidden > 0 {
		p.printf("%d below --min-severity %s are hidden.\n", hidden, string(opt.Min))
	}
	if ignored > 0 {
		p.printf("%d ignored by .blastmap.yml in the scanned repository.\n", ignored)
	}
	for _, w := range rep.Warnings {
		p.style(yellow, "warning: ")
		p.printf("%s\n", w)
	}
	if len(rep.Gaps) == 0 {
		return
	}
	p.printf("\n")
	p.style(bold, "Not analyzed")
	p.printf(" (%d):\n", len(rep.Gaps))
	limit := 10
	if opt.Verbose {
		limit = len(rep.Gaps)
	}
	for i, g := range rep.Gaps {
		if i == limit {
			p.printf("  and %d more (--verbose lists them)\n", len(rep.Gaps)-limit)
			break
		}
		where := g.File
		if g.Line > 0 {
			where = fmt.Sprintf("%s:%d", g.File, g.Line)
		}
		if where == "" {
			where = g.Repo
		}
		if where != "" {
			where += ": "
		}
		p.printf("  %s%s\n", where, g.Message)
	}
}
