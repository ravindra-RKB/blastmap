package analyze

import (
	"regexp"
	"strings"

	"blastmap/internal/workflow"
)

// A here-document with a quoted word: the shell does not look inside it.
var quotedHeredoc = regexp.MustCompile(`^\s*(?:cat|tee)\b[^|;&` + "`" + `()]*<<(-?)\s*(?:'([^'\n]+)'|"([^"\n]+)"|\\(\w+))[^|;&` + "`" + `()]*$`)

// isInert reports whether an expression sits in text that cat or tee only
// copies, in a way that an outside user cannot break out of:
//
//	cat > event.json << 'EOF'
//	${{ toJSON(github.event) }}
//	EOF
//
// Text with line breaks, such as an issue body, could contain the closing word
// and is therefore never inert. JSON escapes line breaks.
func isInert(script string, sp workflow.Span, ref string) bool {
	json := sp.Expr.Op == workflow.OpCall && sp.Expr.Name == "tojson"
	if !json && multiline(ref) {
		return false
	}
	end, tabs := "", false
	pos := 0
	for line := range strings.Lines(script) {
		next := pos + len(line)
		text := strings.TrimRight(line, "\r\n")
		switch {
		case end != "":
			if sp.Start >= pos && sp.Start < next {
				return true
			}
			if tabs {
				text = strings.TrimLeft(text, "\t")
			}
			if text == end {
				end = ""
			}
		default:
			if m := quotedHeredoc.FindStringSubmatch(text); m != nil {
				end, tabs = m[2]+m[3]+m[4], m[1] == "-"
			}
		}
		pos = next
	}
	return false
}

// multiline reports whether an outside user can put line breaks into a value.
func multiline(ref string) bool {
	for _, suffix := range []string{".body", ".message", ".**"} {
		if strings.HasSuffix(ref, suffix) {
			return true
		}
	}
	return false
}
