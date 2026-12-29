package npmdiff

import (
	"math"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Kinds of signals.
const (
	Process    = "process"     // starts other programs
	Network    = "network"     // can send or receive data
	Address    = "address"     // mentions a host
	CodeGen    = "generated"   // runs code that is made at run time
	Hidden     = "obfuscation" // hides what it does
	Secrets    = "credentials" // looks at places where credentials are
	NativeCode = "native"      // loads machine code
)

// Signal is something that a file can do. Detail names it, so that two
// versions can be compared.
type Signal struct {
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
	Line    int    `json:"line"`
	Snippet string `json:"snippet"`
	Count   int    `json:"count"`
}

var modules = map[string][2]string{
	"child_process": {Process, "child_process"}, "cluster": {Process, "cluster"},
	"execa": {Process, "execa"}, "cross-spawn": {Process, "cross-spawn"}, "shelljs": {Process, "shelljs"}, "zx": {Process, "zx"}, "tinyexec": {Process, "tinyexec"}, "node-pty": {Process, "node-pty"},
	"http": {Network, "http"}, "https": {Network, "https"}, "http2": {Network, "http2"}, "net": {Network, "net"}, "tls": {Network, "tls"},
	"dgram": {Network, "dgram"}, "dns": {Network, "dns"}, "dns/promises": {Network, "dns"}, "quic": {Network, "quic"}, "undici": {Network, "undici"},
	"axios": {Network, "axios"}, "got": {Network, "got"}, "node-fetch": {Network, "node-fetch"}, "ws": {Network, "ws"}, "request": {Network, "request"},
	"superagent": {Network, "superagent"}, "ky": {Network, "ky"}, "follow-redirects": {Network, "follow-redirects"},
	"vm": {CodeGen, "vm"},
}

type collector struct {
	src  string
	list map[[2]string]*Signal
}

const maxSignals = 500 // per file

// mentions starts the detail of a signal that only names something. It catches
// a require that was renamed, and also harmless lists of module names.
const mentions = "the name "

func (c *collector) add(kind, detail string, t token) {
	k := [2]string{kind, detail}
	if s := c.list[k]; s != nil {
		s.Count++
		return
	}
	if len(c.list) < maxSignals {
		c.list[k] = &Signal{kind, detail, t.line, snippet(c.src, t.pos), 1}
	}
}

func (c *collector) signals() []Signal {
	out := []Signal{}
	for _, s := range c.list {
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b Signal) int {
		if a.Line != b.Line {
			return a.Line - b.Line
		}
		return strings.Compare(a.Kind+a.Detail, b.Kind+b.Detail)
	})
	return out
}

// snippet returns the code around a position, on one line.
func snippet(src string, pos int) string {
	from := pos
	for from > 0 && src[from-1] != '\n' && pos-from < 40 {
		from--
	}
	to := pos
	for to < len(src) && src[to] != '\n' && to-pos < 100 {
		to++
	}
	return strings.TrimSpace(strings.ToValidUTF8(src[from:to], ""))
}

type scanned struct {
	signals []Signal
	local   []string // relative modules that the file loads
	longest int      // length of the longest line
}

// scanJS finds signals in JavaScript or TypeScript.
func scanJS(src string) scanned {
	c := &collector{src: src, list: map[[2]string]*Signal{}}
	x := &jsScan{collector: c, odd: map[string]bool{}}
	longest := x.code(src, 0, 1, 0)
	if len(x.odd) >= 5 {
		c.add(Hidden, "names made by an obfuscator (_0x...)", x.oddAt)
	}
	invisible(c)
	return scanned{c.signals(), x.local, longest}
}

type jsScan struct {
	*collector
	local []string
	odd   map[string]bool
	oddAt token
}

// code scans a part of the file that starts at the given position. It calls
// itself for text that may be code, once.
func (x *jsScan) code(src string, pos, line, depth int) (longest int) {
	c := x.collector
	var again []func()
	lx := newLexer(src, func(text string, p, l int) {
		if depth == 0 && len(text) > 8 && len(again) < 10000 {
			again = append(again, func() { x.code(text, p, l, 1) })
		}
	})
	s := &stream{lx: lx}
	load := func(name string, t token) {
		if strings.HasPrefix(name, ".") {
			if len(x.local) < maxSignals && !slices.Contains(x.local, name) {
				x.local = append(x.local, name)
			}
			if strings.HasSuffix(name, ".node") {
				c.add(NativeCode, "a .node file", t)
			}
			return
		}
		if m, ok := modules[strings.TrimPrefix(name, "node:")]; ok {
			c.add(m[0], m[1], t)
		}
	}
	var prev, prev2 token
	for {
		t := s.next()
		if t.kind == tEOF {
			break
		}
		t.pos, t.line = t.pos+pos, t.line+line-1
		switch t.kind {
		case tString:
			if prev.text != "from" && prev.text != "import" {
				text(c, t)
			}
		case tIdent:
			if len(x.odd) < 50 && obfuscated.MatchString(t.text) {
				if x.odd[t.text] = true; len(x.odd) == 1 {
					x.oddAt = t
				}
			}
			ident(c, s, t, prev, prev2, load)
		}
		prev, prev2 = t, prev
	}
	for _, f := range again {
		f()
	}
	return lx.longest
}

var (
	obfuscated = regexp.MustCompile(`^_0x[0-9a-f]{3,}$`)
	// Bundlers rename require, for example to __require or require$1.
	loader = regexp.MustCompile(`(?i)require[0-9_$]*$`)
)

func ident(c *collector, s *stream, t, prev, prev2 token, load func(string, token)) {
	member := prev.is(".")
	next := s.peek(0)
	if loader.MatchString(t.text) && next.is("(") && prev.text != "function" && (!member || prev2.text == "module") {
		call(c, s, t, t.text, load)
		return
	}
	switch t.text {
	case "import":
		switch {
		case next.kind == tString:
			load(next.text, t)
		case next.is("(") && !member:
			call(c, s, t, "import", load)
		}
	case "from":
		if !member && next.kind == tString {
			load(next.text, t)
		}
	case "getBuiltinModule":
		if member && next.is("(") {
			call(c, s, t, "getBuiltinModule", load)
		}
	case "eval": // also (0, eval)(x) and const e = eval
		if (!member || global(prev2)) && prev.text != "function" && !next.is(":") {
			c.add(CodeGen, "eval", t)
		}
	case "constructor":
		if member && prev2.text == "constructor" && next.is("(") {
			c.add(CodeGen, "new Function", t)
		}
	case "Function":
		if next.is("(") && (!member || global(prev2)) && prev.text != "function" {
			c.add(CodeGen, "new Function", t)
		}
	case "fetch":
		if next.is("(") && (!member || global(prev2)) && prev.text != "function" && !definition(s) {
			c.add(Network, "fetch", t)
		}
	case "XMLHttpRequest", "WebSocket", "EventSource":
		if prev.text == "new" || member && global(prev2) {
			c.add(Network, t.text, t)
		}
	case "sendBeacon":
		if member {
			c.add(Network, "sendBeacon", t)
		}
	case "binding", "_linkedBinding", "dlopen":
		if member && prev2.text == "process" && next.is("(") {
			c.add(NativeCode, "process."+t.text, t)
		}
	case "env":
		if member && prev2.text == "process" {
			env(c, s, t)
		}
	}
}

// call handles require(x) and its relatives. The next token is "(".
func call(c *collector, s *stream, t token, name string, load func(string, token)) {
	s.pop()
	switch arg := s.peek(0); {
	case arg.kind == tString, arg.is("["):
		if arg = s.next(); arg.kind != tString {
			return
		}
		if arg.open || s.peek(0).is("+") {
			c.add(CodeGen, name+"() of a computed name", t)
			return
		}
		load(arg.text, t)
	case arg.kind == tIdent && (name == "require" || name == "import"):
		c.add(CodeGen, name+"() of a computed name", t)
	}
}

func global(t token) bool {
	switch t.text {
	case "globalThis", "window", "self", "global":
		return true
	}
	return false
}

// definition reports whether name(...) is followed by a body, as in a class.
func definition(s *stream) bool {
	depth := 0
	for i := range 64 {
		switch t := s.peek(i); {
		case t.kind == tEOF:
			return false
		case t.is("("):
			depth++
		case t.is(")"):
			if depth--; depth == 0 {
				return s.peek(i+1).is("{") || s.peek(i+1).is(":")
			}
		}
	}
	return false
}

var secretName = regexp.MustCompile(`(?i)(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE_KEY|API_KEY|ACCESS_KEY)`)

func env(c *collector, s *stream, t token) {
	var name string
	switch next := s.peek(0); {
	case next.is("."):
		name = s.peek(1).text
	case next.is("["):
		if s.peek(1).kind != tString {
			return // one variable, whose name is not known
		}
		name = s.peek(1).text
	case next.is("="), next.is("&"), next.is("?"), next.is("|"):
		return
	default:
		c.add(Secrets, "all environment variables", t)
		return
	}
	if secretName.MatchString(name) {
		c.add(Secrets, "environment variable "+name, t)
	}
}

var (
	hostInText = regexp.MustCompile(`(?i)\b(?:https?|wss?)://(?:[^\s/@"'<>]*@)?([a-z0-9.-]+|\[[0-9a-f:.]+\])`)
	places     = []struct{ text, name string }{
		{".npmrc", "the npm configuration (.npmrc)"}, {".ssh/", "SSH keys"}, {"id_rsa", "SSH keys"}, {"id_ed25519", "SSH keys"},
		{".aws/credentials", "AWS credentials"}, {".config/gcloud", "Google Cloud credentials"}, {".kube/config", "Kubernetes credentials"},
		{".git-credentials", "git credentials"}, {".docker/config.json", "Docker credentials"}, {"169.254.169.254", "cloud metadata service"},
		{"metadata.google.internal", "cloud metadata service"}, {"Login Data", "browser passwords"}, {"wallet.dat", "crypto wallets"}, {".gnupg", "GPG keys"},
		{"/proc/self/environ", "all environment variables"},
	}
	encoded = regexp.MustCompile(`^(?:[A-Za-z0-9+/_-]{800,}={0,2}|(?:[0-9a-fA-F]{2}){400,})$`)
)

func text(c *collector, t token) {
	if len(t.text) < 4 {
		return
	}
	if strings.TrimPrefix(t.text, "node:") == "child_process" {
		c.add(Process, mentions+"child_process", t)
	}
	if t.hidden >= 50 && len(t.text) >= 8 {
		c.add(Hidden, "plain text written as escape codes", t)
	}
	if len(t.text) < 1<<16 {
		for i, m := range hostInText.FindAllStringSubmatch(t.text, 20) {
			if host := strings.Trim(strings.ToLower(m[1]), ".[]"); host != "" && i < 20 && (strings.Contains(host, ".") || strings.Contains(host, ":")) {
				c.add(Address, host, t)
			}
		}
	}
	if len(t.text) < 4096 {
		for _, p := range places {
			if strings.Contains(t.text, p.text) {
				c.add(Secrets, p.name, t)
			}
		}
	}
	if len(t.text) >= 800 && encoded.MatchString(t.text) && entropy(t.text) > 3.5 {
		switch {
		case strings.HasPrefix(t.text, "AGFzbQ"), strings.HasPrefix(t.text, "0061736d"):
			c.add(NativeCode, "embedded WebAssembly", t)
		default:
			c.add(Hidden, "a long encoded text", t)
		}
	}
}

func entropy(s string) float64 {
	if len(s) > 4096 {
		s = s[:4096]
	}
	var n [256]float64
	for i := range len(s) {
		n[s[i]]++
	}
	e := 0.0
	for _, x := range n {
		if x > 0 {
			p := x / float64(len(s))
			e -= p * math.Log2(p)
		}
	}
	return e
}

// invisible finds code or data hidden in characters that editors do not show.
func invisible(c *collector) {
	run := 0
	for i, r := range c.src {
		switch {
		case r >= 0xfe00 && r <= 0xfe0f, r >= 0xe0100 && r <= 0xe01ef, r >= 0xe0000 && r <= 0xe007f, r == 0x200b, r == 0x2060, r == 0x3164, r == 0xffa0:
			if run++; run == 8 {
				c.add(Hidden, "a run of invisible characters", token{pos: i, line: 1 + strings.Count(c.src[:i], "\n")})
				return
			}
		case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			c.add(Hidden, "characters that change the reading direction", token{pos: i, line: 1 + strings.Count(c.src[:i], "\n")})
			run = 0
		default:
			run = 0
		}
	}
}

var shellCommands = []struct {
	re           *regexp.Regexp
	kind, detail string
}{
	{regexp.MustCompile(`(?i)\b(?:curl|wget|ncat|nc|socat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|certutil|bitsadmin|scp|ftp)(?:\.exe)?\s+[-\w"'$/<h]`), Network, ""},
	{regexp.MustCompile(`(?i)\b(?:powershell|pwsh)(?:\.exe)?\b|\b(?:ba|z|da)?sh\s+-c\b|\bpython3?\s+-c\b|\bperl\s+-e\b`), Process, ""},
	{regexp.MustCompile(`(?i)\bnode\s+(?:-e|--eval|-p|--print)\b|\beval\s+["$]`), CodeGen, ""},
	{regexp.MustCompile(`(?i)\bbase64\s+(?:-d|--decode|-D)\b|\bxxd\s+-r\b|-EncodedCommand\b|\s-enc\s`), Hidden, "decodes hidden text"},
}

// scanShell finds signals in shell scripts and in the scripts of package.json.
func scanShell(src string) []Signal {
	c := &collector{src: src, list: map[[2]string]*Signal{}}
	at := func(pos int) token { return token{pos: pos, line: 1 + strings.Count(src[:pos], "\n")} }
	for _, x := range shellCommands {
		for _, m := range x.re.FindAllStringIndex(src, 100) {
			start := src[strings.LastIndexByte(src[:m[0]], '\n')+1 : m[0]]
			if strings.HasPrefix(strings.TrimSpace(start), "#") {
				continue
			}
			detail := x.detail
			if detail == "" {
				detail = strings.ToLower(strings.TrimSuffix(strings.Fields(src[m[0]:m[1]])[0], ".exe"))
			}
			c.add(x.kind, detail, at(m[0]))
		}
	}
	for _, m := range hostInText.FindAllStringSubmatchIndex(src, 100) {
		c.add(Address, strings.Trim(strings.ToLower(src[m[2]:m[3]]), ".[]"), at(m[0]))
	}
	for _, p := range places {
		if i := strings.Index(src, p.text); i >= 0 {
			c.add(Secrets, p.name, at(i))
		}
	}
	return c.signals()
}

// Hosts that people use to collect stolen data, or to hide where it goes.
var dropHosts = []string{
	"webhook.site", "requestbin.com", "pipedream.net", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "oast.fun", "oast.pro",
	"oast.live", "oast.site", "oast.online", "oast.me", "interact.sh", "burpcollaborator.net", "pastebin.com", "transfer.sh", "file.io", "api.telegram.org",
	"discord.com", "discordapp.com", "hooks.slack.com", "ipinfo.io", "ifconfig.me", "api.ipify.org", "dnslog.cn", "beeceptor.com",
}

func suspicious(host string) (why string) {
	if a, err := netip.ParseAddr(host); err == nil {
		if a.IsLoopback() || a.IsUnspecified() || a.IsPrivate() {
			return ""
		}
		return "a bare IP address"
	}
	for _, d := range dropHosts {
		if host == d || strings.HasSuffix(host, "."+d) {
			return "a service that is often used to collect stolen data"
		}
	}
	return ""
}
