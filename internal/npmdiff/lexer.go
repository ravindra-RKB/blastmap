package npmdiff

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

type tokenKind byte

const (
	tEOF tokenKind = iota
	tIdent
	tString
	tNumber
	tPunct
	tRegex
)

type token struct {
	kind tokenKind
	text string // the decoded value of a string
	pos  int
	line int
	// hidden is the share of a string that was written as escapes although the
	// characters are plain ASCII, in percent.
	hidden int
	// open marks a template with ${...}, whose value is not known.
	open bool
}

// lexer splits JavaScript or TypeScript into tokens. It has to be right about
// strings, comments and regular expressions, so that text is never taken for
// code. It never fails: broken input only gives odd tokens.
type lexer struct {
	src                string
	pos                int
	line               int
	prev               token
	before             token  // the token before prev
	braces             []bool // for each open brace, whether it belongs to a template
	parens             []bool // for each open parenthesis, whether it follows if, for, while or with
	cond               bool   // the last ")" closed such a parenthesis
	longest, lineStart int
	maybe              hiddenCode
}

// hiddenCode is called with text that is code in one reading and not in
// another. See regexAllowed.
type hiddenCode func(text string, pos, line int)

func newLexer(src string, maybe hiddenCode) *lexer { return &lexer{src: src, line: 1, maybe: maybe} }

func (l *lexer) newline(at int) {
	l.longest = max(l.longest, at-l.lineStart)
	l.lineStart = at + 1
	l.line++
}

func identStart(r rune) bool {
	return r == '$' || r == '_' || r == '#' || r == '\\' || unicode.IsLetter(r)
}
func identPart(r rune) bool {
	return identStart(r) || unicode.IsDigit(r) || r == '\u200c' || r == '\u200d'
}

func (l *lexer) next() token {
	t := l.scan()
	switch {
	case t.is("("):
		word := l.prev.kind == tIdent && !l.before.is(".") && (l.prev.text == "if" || l.prev.text == "while" || l.prev.text == "for" || l.prev.text == "with")
		l.parens = append(l.parens, word)
	case t.is(")") && len(l.parens) > 0:
		l.cond = l.parens[len(l.parens)-1]
		l.parens = l.parens[:len(l.parens)-1]
	}
	l.before, l.prev = l.prev, t
	return t
}

// lineEnd returns the end of a line comment. JavaScript knows four line ends.
func (l *lexer) lineEnd() int {
	if i := strings.IndexAny(l.src[l.pos:], "\n\r\u2028\u2029"); i >= 0 {
		return l.pos + i
	}
	return len(l.src)
}

func (l *lexer) scan() token {
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		start := l.pos
		switch {
		case c == '\n':
			l.newline(l.pos)
			l.pos++
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
		case c == '/' && strings.HasPrefix(l.src[l.pos:], "//"), c == '#' && l.pos == 0 && strings.HasPrefix(l.src, "#!"):
			l.pos = l.lineEnd()
		case c == '<' && strings.HasPrefix(l.src[l.pos:], "<!--"), c == '-' && strings.HasPrefix(l.src[l.pos:], "-->") && strings.TrimSpace(l.src[l.lineStart:l.pos]) == "":
			// A comment in scripts, operators in modules.
			end := l.lineEnd()
			l.maybe(l.src[l.pos+3:end], l.pos+3, l.line)
			l.pos = end
		case c == '/' && strings.HasPrefix(l.src[l.pos:], "/*"):
			end := strings.Index(l.src[l.pos+2:], "*/")
			stop := len(l.src)
			if end >= 0 {
				stop = l.pos + 2 + end + 2
			}
			for ; l.pos < stop; l.pos++ {
				if l.src[l.pos] == '\n' {
					l.newline(l.pos)
				}
			}
		case c == '"' || c == '\'':
			return l.quoted(c)
		case c == '`':
			l.pos++
			return l.template(start)
		case c == '/' && l.regexAllowed():
			if t, ok := l.regex(); ok {
				return t
			}
			l.pos++
			return token{kind: tPunct, text: "/", pos: start, line: l.line}
		case c >= '0' && c <= '9':
			for l.pos < len(l.src) && (l.src[l.pos] == '.' || l.src[l.pos] == '_' || l.src[l.pos] >= '0' && l.src[l.pos] <= '9' ||
				l.src[l.pos]|0x20 >= 'a' && l.src[l.pos]|0x20 <= 'z') {
				l.pos++
			}
			return token{kind: tNumber, text: l.src[start:l.pos], pos: start, line: l.line}
		case c == '{':
			l.braces = append(l.braces, false)
			l.pos++
			return token{kind: tPunct, text: "{", pos: start, line: l.line}
		case c == '}':
			l.pos++
			if n := len(l.braces); n > 0 {
				inTemplate := l.braces[n-1]
				l.braces = l.braces[:n-1]
				if inTemplate {
					return l.template(start)
				}
			}
			return token{kind: tPunct, text: "}", pos: start, line: l.line}
		case strings.HasPrefix(l.src[l.pos:], "?.") && !l.digitAt(l.pos+2):
			l.pos += 2
			return token{kind: tPunct, text: ".", pos: start, line: l.line}
		default:
			r, size := utf8.DecodeRuneInString(l.src[l.pos:])
			if identStart(r) {
				for l.pos < len(l.src) {
					r, size := utf8.DecodeRuneInString(l.src[l.pos:])
					escape := r == '{' && strings.HasSuffix(l.src[:l.pos], `\u`)
					if !identPart(r) && !escape {
						break
					}
					if r == '{' { // \u{61}
						end := strings.IndexByte(l.src[l.pos:min(len(l.src), l.pos+10)], '}')
						if end < 0 {
							break
						}
						l.pos += end + 1
						continue
					}
					l.pos += size
				}
				text := l.src[start:l.pos]
				if strings.IndexByte(text, '\\') >= 0 {
					text, _ = unescape(text)
				}
				return token{kind: tIdent, text: text, pos: start, line: l.line}
			}
			l.pos += size
			if unicode.IsSpace(r) || r == '\ufeff' {
				continue
			}
			return token{kind: tPunct, text: l.src[start:l.pos], pos: start, line: l.line}
		}
	}
	l.longest = max(l.longest, len(l.src)-l.lineStart)
	return token{kind: tEOF, pos: l.pos, line: l.line}
}

func (l *lexer) quoted(q byte) token {
	start, line := l.pos, l.line
	l.pos++
	for l.pos < len(l.src) {
		switch c := l.src[l.pos]; c {
		case '\\':
			if l.pos+1 < len(l.src) && l.src[l.pos+1] == '\n' {
				l.newline(l.pos + 1)
			}
			l.pos += 2
			continue
		case '\n', '\r': // not closed
			return token{kind: tPunct, text: string(q), pos: start, line: line}
		case q:
			raw := l.src[start+1 : l.pos]
			l.pos++
			v, hidden := unescape(raw)
			return token{kind: tString, text: v, pos: start, line: line, hidden: hidden}
		}
		l.pos++
	}
	l.pos = len(l.src)
	return token{kind: tPunct, text: string(q), pos: start, line: line}
}

// template reads up to the closing backtick or the next ${. The parts between
// come out as normal tokens.
func (l *lexer) template(start int) token {
	line, from := l.line, l.pos
	for l.pos < len(l.src) {
		switch c := l.src[l.pos]; {
		case c == '\\':
			if l.pos+1 < len(l.src) && l.src[l.pos+1] == '\n' {
				l.newline(l.pos + 1)
			}
			l.pos += 2
		case c == '\n':
			l.newline(l.pos)
			l.pos++
		case c == '`':
			v, hidden := unescape(l.src[from:l.pos])
			l.pos++
			return token{kind: tString, text: v, pos: start, line: line, hidden: hidden, open: l.src[start] == '}'}
		case c == '$' && strings.HasPrefix(l.src[l.pos:], "${"):
			v, hidden := unescape(l.src[from:l.pos])
			l.pos += 2
			l.braces = append(l.braces, true)
			return token{kind: tString, text: v, pos: start, line: line, hidden: hidden, open: true}
		default:
			l.pos++
		}
	}
	l.pos = len(l.src)
	return token{kind: tString, text: "", pos: start, line: line, open: true}
}

// regexAllowed decides whether a slash starts a regular expression. After a
// value it is a division.
func (l *lexer) regexAllowed() bool {
	switch l.prev.kind {
	case tNumber, tString, tRegex:
		return false
	case tIdent:
		switch l.prev.text {
		case "return", "typeof", "case", "in", "of", "delete", "void", "throw", "new", "else", "do", "instanceof", "yield", "await":
			return true
		}
		return false
	case tPunct:
		// After "}" it can be both, and after "a++" too. The regular expression
		// wins, and its text is also checked as code.
		return l.prev.text != "]" && (l.prev.text != ")" || l.cond)
	}
	return true
}

func (l *lexer) regex() (token, bool) {
	inClass := false
	for i := l.pos + 1; i < len(l.src); i++ {
		switch l.src[i] {
		case '\\':
			i++
		case '\n':
			return token{}, false
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if inClass {
				continue
			}
			start := l.pos
			l.maybe(l.src[start+1:i], start+1, l.line)
			for i++; i < len(l.src) && l.src[i]|0x20 >= 'a' && l.src[i]|0x20 <= 'z'; i++ {
			}
			l.pos = i
			return token{kind: tRegex, text: l.src[start:i], pos: start, line: l.line}, true
		}
	}
	return token{}, false
}

// unescape decodes a string literal. hidden is the share of the source that
// spells plain ASCII characters as escapes, in percent.
func unescape(s string) (value string, hidden int) {
	if strings.IndexByte(s, '\\') < 0 {
		return s, 0
	}
	var b strings.Builder
	b.Grow(len(s))
	odd := 0
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		n, r := 2, rune(s[i+1])
		switch s[i+1] {
		case 'n':
			r = '\n'
		case 't':
			r = '\t'
		case 'r':
			r = '\r'
		case 'b', 'f', 'v', '0':
			r = ' '
		case '\n':
			i += 2
			continue
		case 'x':
			if v, ok := hexValue(s, i+2, 2); ok {
				n, r = 4, v
			}
		case 'u':
			if i+2 < len(s) && s[i+2] == '{' {
				end := strings.IndexByte(s[i:min(len(s), i+12)], '}')
				if end > 3 {
					if v, ok := hexValue(s, i+3, end-3); ok {
						n, r = end+1, v
					}
				}
			} else if v, ok := hexValue(s, i+2, 4); ok {
				n, r = 6, v
			}
		default:
			if s[i+1] >= utf8.RuneSelf {
				r, n = utf8.DecodeRuneInString(s[i+1:])
				n++
			}
		}
		if n >= 4 && r >= ' ' && r < 0x7f {
			odd += n
		}
		b.WriteRune(r)
		i += n
	}
	return b.String(), odd * 100 / len(s)
}

func hexValue(s string, at, n int) (rune, bool) {
	if at+n > len(s) || n > 6 {
		return 0, false
	}
	v := rune(0)
	for _, c := range []byte(s[at : at+n]) {
		switch {
		case c >= '0' && c <= '9':
			v = v<<4 | rune(c-'0')
		case c|0x20 >= 'a' && c|0x20 <= 'f':
			v = v<<4 | rune(c|0x20-'a'+10)
		default:
			return 0, false
		}
	}
	return v, true
}

// stream adds lookahead and joins strings that are only written in pieces.
type stream struct {
	lx   *lexer
	q    []token
	last token
}

func (s *stream) peek(n int) token {
	for len(s.q) <= n {
		s.q = append(s.q, s.lx.next())
	}
	return s.q[n]
}

func (s *stream) pop() token {
	t := s.peek(0)
	s.q, s.last = s.q[1:], t
	return t
}

const maxJoined = 4096

func (t token) is(p string) bool { return t.kind == tPunct && t.text == p }

func (s *stream) next() token {
	before := s.last
	t := s.join()
	// process['binding'] is process.binding.
	if t.is("[") && (before.kind == tIdent || before.is(")") || before.is("]")) && s.peek(0).kind == tString {
		name := s.join()
		if name.kind == tString && !name.open && s.peek(0).is("]") {
			s.pop()
			name.kind = tIdent
			t = token{kind: tPunct, text: ".", pos: t.pos, line: t.line}
		}
		s.q = append([]token{name}, s.q...)
	}
	s.last = t
	return t
}

func (s *stream) join() token {
	before := s.last
	t := s.pop()
	// 'child_' + 'process'
	for t.kind == tString && !t.open && s.peek(0).is("+") {
		n := s.peek(1)
		if n.kind != tString || n.open || len(t.text)+len(n.text) > maxJoined {
			break
		}
		s.pop()
		s.pop()
		t.text += n.text
		t.hidden = max(t.hidden, n.hidden)
	}
	// ['child_', 'process'].join('')
	if t.is("[") && before.kind != tIdent && s.peek(0).kind == tString {
		var parts []string
		i := 0
		for ; i < 64 && s.peek(i).kind == tString && !s.peek(i).open; i += 2 {
			parts = append(parts, s.peek(i).text)
			if !s.peek(i + 1).is(",") {
				i++
				break
			}
		}
		if len(parts) > 1 && s.peek(i).is("]") && s.peek(i+1).is(".") && s.peek(i+2).text == "join" && s.peek(i+3).is("(") &&
			s.peek(i+4).kind == tString && s.peek(i+5).is(")") {
			if v := strings.Join(parts, s.peek(i+4).text); len(v) <= maxJoined {
				s.q = s.q[i+6:]
				return token{kind: tString, text: v, pos: t.pos, line: t.line}
			}
		}
	}
	return t
}

func (l *lexer) digitAt(i int) bool { return i < len(l.src) && l.src[i] >= '0' && l.src[i] <= '9' }
