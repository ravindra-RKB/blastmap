package workflow

import (
	"errors"
	"sort"
	"strings"
)

// Expr is a parsed GitHub Actions expression.
type Expr struct {
	Op   Op
	Name string // Ref: normalized path; Call: function name; Lit: value; Bin: operator
	Kind LitKind
	Args []*Expr
}

// Op is the kind of an expression node.
type Op int

// Expression node kinds.
const (
	OpLit Op = iota
	OpRef
	OpCall
	OpBin
	OpNot
)

// LitKind is the type of a literal.
type LitKind int

// Literal kinds.
const (
	LitString LitKind = iota
	LitNumber
	LitBool
	LitNull
)

// Span is one ${{ ... }} block inside a string.
type Span struct {
	Start, End int // byte offsets of the whole block
	Body       string
	Expr       *Expr // nil if it did not parse
	Err        error
}

var errExpr = errors.New("cannot parse expression")

const maxExprDepth = 50

// FindExprs returns every ${{ }} block in s.
func FindExprs(s string) []Span {
	var out []Span
	pos := 0
	for {
		i := strings.Index(s[pos:], "${{")
		if i < 0 {
			return out
		}
		start := pos + i
		end := exprEnd(s, start+3)
		if end < 0 {
			return out
		}
		body := strings.TrimSpace(s[start+3 : end])
		e, err := ParseExpr(body)
		out = append(out, Span{Start: start, End: end + 2, Body: body, Expr: e, Err: err})
		pos = end + 2
	}
}

// exprEnd finds the closing "}}", skipping string literals.
func exprEnd(s string, from int) int {
	inStr := false
	for i := from; i < len(s); i++ {
		switch {
		case s[i] == '\'':
			inStr = !inStr
		case !inStr && s[i] == '}' && i+1 < len(s) && s[i+1] == '}':
			return i
		}
	}
	return -1
}

// ParseCondition parses the value of "if:", where ${{ }} is optional.
func ParseCondition(s string) (*Expr, error) {
	s = strings.TrimSpace(s)
	if spans := FindExprs(s); len(spans) > 0 {
		if len(spans) == 1 && spans[0].Start == 0 && spans[0].End == len(s) {
			return spans[0].Expr, spans[0].Err
		}
		// "${{ a }} && b" is a common mistake; strip the markers.
		s = strings.NewReplacer("${{", "(", "}}", ")").Replace(s)
	}
	return ParseExpr(s)
}

type token struct {
	kind byte // 'i' ident, 's' string, 'n' number, 'o' operator, 0 end
	text string
}

type exprParser struct {
	toks  []token
	pos   int
	depth int
}

// ParseExpr parses the text between ${{ and }}.
func ParseExpr(s string) (*Expr, error) {
	toks, err := lex(s)
	if err != nil {
		return nil, err
	}
	p := &exprParser{toks: toks}
	e, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.peek().kind != 0 {
		return nil, errExpr
	}
	return e, nil
}

func lex(s string) ([]token, error) {
	var out []token
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '\'':
			var b strings.Builder
			i++
			closed := false
			for i < len(s) {
				if s[i] == '\'' {
					if i+1 < len(s) && s[i+1] == '\'' {
						b.WriteByte('\'')
						i += 2
						continue
					}
					closed = true
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			if !closed {
				return nil, errExpr
			}
			out = append(out, token{'s', b.String()})
		case isIdentStart(c):
			j := i
			for j < len(s) && isIdent(s[j]) {
				j++
			}
			out = append(out, token{'i', s[i:j]})
			i = j
		case c >= '0' && c <= '9' || (c == '-' && i+1 < len(s) && s[i+1] >= '0' && s[i+1] <= '9'):
			j := i + 1
			for j < len(s) && (isIdent(s[j]) || s[j] == '.') {
				j++
			}
			out = append(out, token{'n', s[i:j]})
			i = j
		default:
			if i+1 < len(s) {
				switch two := s[i : i+2]; two {
				case "&&", "||", "==", "!=", "<=", ">=":
					out = append(out, token{'o', two})
					i += 2
					continue
				}
			}
			if !strings.ContainsRune("()[].,!<>*", rune(c)) {
				return nil, errExpr
			}
			out = append(out, token{'o', string(c)})
			i++
		}
	}
	return out, nil
}

func isIdentStart(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_'
}
func isIdent(c byte) bool { return isIdentStart(c) || c >= '0' && c <= '9' || c == '-' }

func (p *exprParser) peek() token {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return token{}
}

func (p *exprParser) accept(op string) bool {
	if t := p.peek(); t.kind == 'o' && t.text == op {
		p.pos++
		return true
	}
	return false
}

func (p *exprParser) enter() error {
	p.depth++
	if p.depth > maxExprDepth {
		return errExpr
	}
	return nil
}

func (p *exprParser) binary(ops []string, next func() (*Expr, error)) (*Expr, error) {
	left, err := next()
	if err != nil {
		return nil, err
	}
	for {
		matched := ""
		for _, op := range ops {
			if p.accept(op) {
				matched = op
				break
			}
		}
		if matched == "" {
			return left, nil
		}
		right, err := next()
		if err != nil {
			return nil, err
		}
		left = &Expr{Op: OpBin, Name: matched, Args: []*Expr{left, right}}
	}
}

func (p *exprParser) or() (*Expr, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	return p.binary([]string{"||"}, p.and)
}
func (p *exprParser) and() (*Expr, error) { return p.binary([]string{"&&"}, p.eq) }
func (p *exprParser) eq() (*Expr, error)  { return p.binary([]string{"==", "!="}, p.cmp) }
func (p *exprParser) cmp() (*Expr, error) {
	return p.binary([]string{"<=", ">=", "<", ">"}, p.unary)
}

func (p *exprParser) unary() (*Expr, error) {
	if p.accept("!") {
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer func() { p.depth-- }()
		e, err := p.unary()
		if err != nil {
			return nil, err
		}
		return &Expr{Op: OpNot, Args: []*Expr{e}}, nil
	}
	return p.primary()
}

func (p *exprParser) primary() (*Expr, error) {
	t := p.peek()
	switch t.kind {
	case 's':
		p.pos++
		return &Expr{Op: OpLit, Name: t.text, Kind: LitString}, nil
	case 'n':
		p.pos++
		return &Expr{Op: OpLit, Name: t.text, Kind: LitNumber}, nil
	case 'i':
		p.pos++
		switch strings.ToLower(t.text) {
		case "true", "false":
			return &Expr{Op: OpLit, Name: strings.ToLower(t.text), Kind: LitBool}, nil
		case "null":
			return &Expr{Op: OpLit, Name: "null", Kind: LitNull}, nil
		}
		if p.accept("(") {
			call := &Expr{Op: OpCall, Name: strings.ToLower(t.text)}
			for !p.accept(")") {
				if len(call.Args) > 0 && !p.accept(",") {
					return nil, errExpr
				}
				a, err := p.or()
				if err != nil {
					return nil, err
				}
				call.Args = append(call.Args, a)
			}
			return p.trailers(call)
		}
		return p.trailers(&Expr{Op: OpRef, Name: strings.ToLower(t.text)})
	case 'o':
		if p.accept("(") {
			e, err := p.or()
			if err != nil {
				return nil, err
			}
			if !p.accept(")") {
				return nil, errExpr
			}
			return p.trailers(e)
		}
	}
	return nil, errExpr
}

// trailers reads .name, .*, ['name'] and [expr]. On a Ref they extend the path.
// A dynamic index becomes "*", with the index expression kept in Args.
func (p *exprParser) trailers(e *Expr) (*Expr, error) {
	extend := func(seg string) {
		if e.Op == OpRef {
			e.Name += "." + strings.ToLower(seg)
		}
	}
	for {
		switch {
		case p.accept("."):
			t := p.peek()
			switch {
			case t.kind == 'i':
				p.pos++
				extend(t.text)
			case p.accept("*"):
				extend("*")
			default:
				return nil, errExpr
			}
		case p.accept("["):
			if p.accept("*") {
				extend("*")
			} else {
				idx, err := p.or()
				if err != nil {
					return nil, err
				}
				if idx.Op == OpLit {
					extend(idx.Name)
				} else {
					extend("*")
					e.Args = append(e.Args, idx)
				}
			}
			if !p.accept("]") {
				return nil, errExpr
			}
		default:
			return e, nil
		}
	}
}

// Refs returns every context reference anywhere in the expression.
func (e *Expr) Refs() []string {
	set := map[string]bool{}
	e.walk(func(x *Expr) {
		if x.Op == OpRef {
			set[x.Name] = true
		}
	})
	return sortedKeys(set)
}

func (e *Expr) walk(f func(*Expr)) {
	if e == nil {
		return
	}
	f(e)
	for _, a := range e.Args {
		a.walk(f)
	}
}

// ValueRefs returns the references whose text can end up in the result.
// Comparisons and functions such as contains() return booleans, so references
// inside them do not count.
func (e *Expr) ValueRefs() []string {
	set := map[string]bool{}
	e.valueRefs(set, false)
	return sortedKeys(set)
}

func (e *Expr) valueRefs(set map[string]bool, whole bool) {
	if e == nil {
		return
	}
	switch e.Op {
	case OpRef:
		name := e.Name
		if whole {
			name += ".**" // toJSON(github.event) includes every child
		}
		set[name] = true
	case OpBin:
		if e.Name == "&&" {
			// a && b yields b, or a when a is falsy, and falsy strings are empty.
			e.Args[1].valueRefs(set, whole)
			return
		}
		if e.Name == "||" {
			e.Args[0].valueRefs(set, whole)
			e.Args[1].valueRefs(set, whole)
		}
	case OpCall:
		switch e.Name {
		case "format", "join", "fromjson":
			for _, a := range e.Args {
				a.valueRefs(set, whole)
			}
		case "tojson":
			for _, a := range e.Args {
				a.valueRefs(set, true)
			}
		case "case": // case(pred, value, ..., default)
			for i, a := range e.Args {
				if i%2 == 1 || i == len(e.Args)-1 {
					a.valueRefs(set, whole)
				}
			}
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ValueLiterals returns the string literals that can be the result, such as
// 'prod' and 'staging' in "x && 'prod' || 'staging'".
func (e *Expr) ValueLiterals() []string {
	if e == nil {
		return nil
	}
	switch {
	case e.Op == OpLit && e.Kind == LitString && e.Name != "":
		return []string{e.Name}
	case e.Op == OpBin && e.Name == "&&":
		return e.Args[1].ValueLiterals()
	case e.Op == OpBin && e.Name == "||":
		return append(e.Args[0].ValueLiterals(), e.Args[1].ValueLiterals()...)
	}
	return nil
}
