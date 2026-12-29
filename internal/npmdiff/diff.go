// Package npmdiff compares two published versions of an npm package and points
// out what an attacker who took over the package would add: install scripts,
// network access, new processes, hidden code and new maintainers.
//
// The package is never installed and its code never runs.
package npmdiff

import (
	"context"
	"fmt"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
)

// Finding is one change that deserves a look.
type Finding struct {
	Severity string `json:"severity"` // high, medium or low
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Why      string `json:"why"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
}

// Report is the result of a comparison.
type Report struct {
	Package  string    `json:"package"`
	Old      string    `json:"old"`
	New      string    `json:"new"`
	Findings []Finding `json:"findings"`
	Added    int       `json:"files_added"`
	Removed  int       `json:"files_removed"`
	Changed  int       `json:"files_changed"`
	// NewHosts are addresses that only the new version mentions.
	NewHosts []string `json:"new_addresses"`
	Gaps     []Note   `json:"not_analyzed"`
}

// Severity levels.
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// Rank orders severities.
func Rank(s string) int {
	return map[string]int{High: 3, Medium: 2, Low: 1}[s]
}

// Unpacker turns an archive into facts. The real one runs in a container.
type Unpacker interface {
	Unpack(ctx context.Context, archive []byte) (*Contents, error)
}

// Run downloads and compares two versions.
func Run(ctx context.Context, r *Registry, u Unpacker, name, oldV, newV string) (*Report, error) {
	var meta [2]*Version
	var data [2]*Contents
	for i, v := range []string{oldV, newV} {
		m, err := r.Version(ctx, name, v)
		if err != nil {
			return nil, err
		}
		archive, err := r.Tarball(ctx, m)
		if err != nil {
			return nil, err
		}
		if data[i], err = u.Unpack(ctx, archive); err != nil {
			return nil, fmt.Errorf("%s@%s: %w", name, m.Version, err)
		}
		meta[i] = m
	}
	return Compare(meta[0], meta[1], data[0], data[1]), nil
}

type comparer struct {
	old, new   *Version
	was, is    *Contents
	oldFiles   map[string]File
	newFiles   map[string]File
	atInstall  map[string]bool // files that run while the new version is installed
	wasInstall map[string]bool
	loaded     map[string]bool // files that other files of the new version load
	wasLoaded  map[string]bool
	rep        *Report
}

// Compare finds the differences that matter.
func Compare(oldV, newV *Version, was, is *Contents) *Report {
	c := &comparer{old: oldV, new: newV, was: was, is: is, oldFiles: map[string]File{}, newFiles: map[string]File{}}
	c.rep = &Report{Package: newV.Name, Old: oldV.Version, New: newV.Version, Findings: []Finding{}, NewHosts: []string{}, Gaps: []Note{}}
	for _, f := range was.Files {
		c.oldFiles[f.Path] = f
	}
	for _, f := range is.Files {
		c.newFiles[f.Path] = f
	}
	c.loaded, c.wasLoaded = loaded(c.newFiles), loaded(c.oldFiles)
	c.atInstall = closure(c.newFiles, installScripts(is))
	c.wasInstall = closure(c.oldFiles, installScripts(was))
	c.count()
	c.install()
	c.signals()
	c.people()
	c.manifest()
	c.dependencies()
	c.binaries()
	for _, b := range is.Blocked {
		if !slices.Contains(was.Blocked, b) {
			c.add(High, "archive", fmt.Sprintf("Suspicious archive entry: %s %s", b.Path, b.Reason), "npm does not create such entries, so the archive was made with another tool", b.Path, nil)
		}
	}
	for i, x := range []*Contents{was, is} {
		for _, g := range x.Gaps {
			g.Path = strings.TrimSpace([]string{oldV.Version, newV.Version}[i] + " " + g.Path)
			c.rep.Gaps = append(c.rep.Gaps, g)
		}
	}
	slices.SortStableFunc(c.rep.Findings, func(a, b Finding) int { return Rank(b.Severity) - Rank(a.Severity) })
	return c.rep
}

func (c *comparer) add(severity, kind, title, why, file string, s *Signal) {
	f := Finding{Severity: severity, Kind: kind, Title: title, Why: why, File: file}
	if s != nil {
		f.Line, f.Snippet = s.Line, s.Snippet
	}
	c.rep.Findings = append(c.rep.Findings, f)
}

func (c *comparer) count() {
	for p, f := range c.newFiles {
		if o, ok := c.oldFiles[p]; !ok {
			c.rep.Added++
		} else if o.SHA256 != f.SHA256 {
			c.rep.Changed++
		}
	}
	for p := range c.oldFiles {
		if _, ok := c.newFiles[p]; !ok {
			c.rep.Removed++
		}
	}
}

// installScripts returns what npm runs when it installs the package.
func installScripts(x *Contents) map[string]string {
	out := map[string]string{}
	if x.Manifest == nil {
		return out
	}
	for _, k := range []string{"preinstall", "install", "postinstall"} {
		if v := strings.TrimSpace(x.Manifest.Scripts[k]); v != "" {
			out[k] = v
		}
	}
	// npm runs node-gyp by itself when this file exists.
	if out["install"] == "" && out["preinstall"] == "" && slices.ContainsFunc(x.Files, func(f File) bool { return f.Path == "binding.gyp" }) {
		out["install"] = "node-gyp rebuild"
	}
	return out
}

func resolve(files map[string]File, p string) (string, bool) {
	p = path.Clean(p)
	for _, try := range []string{p, p + ".js", p + ".cjs", p + ".mjs", p + ".json", p + ".ts", p + "/index.js", p + "/index.cjs", p + "/index.mjs"} {
		if _, ok := files[strings.TrimPrefix(try, "/")]; ok {
			return try, true
		}
	}
	return "", false
}

// loaded returns the files that some JavaScript file loads by name.
func loaded(files map[string]File) map[string]bool {
	out := map[string]bool{}
	for p, f := range files {
		if f.Type != "js" {
			continue
		}
		for _, l := range f.Local {
			if t, ok := resolve(files, path.Join(path.Dir(p), l)); ok {
				out[t] = true
			}
		}
	}
	return out
}

var word = regexp.MustCompile(`[^\s'"` + "`" + `=;|&()<>]+`)

// closure returns the files that scripts name, and the files that those load.
func closure(files map[string]File, scripts map[string]string) map[string]bool {
	out := map[string]bool{}
	var queue []string
	visit := func(p string) {
		if t, ok := resolve(files, p); ok && !out[t] {
			out[t] = true
			queue = append(queue, t)
		}
	}
	for _, s := range scripts {
		for _, w := range word.FindAllString(s, 200) {
			visit(w)
		}
	}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		for _, l := range files[p].Local {
			visit(path.Join(path.Dir(p), l))
		}
	}
	return out
}

func (c *comparer) install() {
	was, is := installScripts(c.was), installScripts(c.is)
	for _, k := range slices.Sorted(maps.Keys(is)) {
		s := &Signal{Snippet: is[k]}
		for _, x := range scanShell(is[k]) {
			if x.Kind == Network || x.Kind == Hidden || x.Kind == CodeGen {
				if !slices.ContainsFunc(scanShell(was[k]), func(o Signal) bool { return o.Kind == x.Kind && o.Detail == x.Detail }) {
					c.add(High, "install-script", fmt.Sprintf("The %s script uses %s", k, x.Detail), "it downloads or hides what it runs on every machine that installs the package", "package.json", s)
				}
			}
		}
		switch old, ok := was[k]; {
		case !ok:
			c.add(High, "install-script", fmt.Sprintf("New %s script", k), "it runs on every machine that installs the package, before anyone looks at the code", "package.json", s)
		case old != is[k]:
			c.add(Medium, "install-script", fmt.Sprintf("The %s script changed", k), "before: "+old, "package.json", s)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(c.atInstall)) {
		f := c.newFiles[p]
		if o, ok := c.oldFiles[p]; ok && c.wasInstall[p] && o.SHA256 != f.SHA256 {
			c.add(Low, "install-script", "A file that runs during installation changed", "it was also part of the installation before", p, nil)
		}
		if f.Type == "other" {
			c.add(High, "install-script", "The installation runs a file that does not look like code", "node runs any file as JavaScript, whatever its name is", p, nil)
		}
	}
}

func effective(f File, loaded bool) []Signal {
	if f.Type == "other" && loaded {
		return f.IfLoaded
	}
	return f.Signals
}

var kindTitles = map[string]string{ //nolint:gosec // titles, not credentials
	Process: "Starts other programs", Network: "Uses the network", CodeGen: "Runs code that is made at run time",
	Hidden: "Hides something", Secrets: "Looks for credentials", NativeCode: "Loads machine code",
}

func (c *comparer) signals() {
	// What the old version could do, anywhere. Code that only moved to another
	// file is not news.
	knownKind, known := map[string]bool{}, map[[2]string]bool{}
	for p, f := range c.oldFiles {
		for _, s := range effective(f, c.wasInstall[p] || c.wasLoaded[p]) {
			known[[2]string{s.Kind, s.Detail}] = true
			if !strings.HasPrefix(s.Detail, mentions) {
				knownKind[s.Kind] = true
			}
		}
	}
	type group struct {
		first  Signal
		file   string
		others int
	}
	groups := map[[3]string]*group{}
	var order [][3]string
	hosts := map[string]bool{}
	hiding := map[string]bool{}
	for _, p := range slices.Sorted(maps.Keys(c.newFiles)) {
		f := c.newFiles[p]
		running := c.atInstall[p]
		for _, s := range effective(f, running || c.loaded[p]) {
			if s.Kind == Hidden && !known[[2]string{s.Kind, s.Detail}] {
				hiding[p] = true
			}
			if running && !c.wasInstall[p] || !known[[2]string{s.Kind, s.Detail}] {
				k := [3]string{s.Kind, s.Detail, ""}
				if running {
					k[2] = "install"
				}
				if s.Kind == Address {
					hosts[s.Detail] = hosts[s.Detail] || !known[[2]string{s.Kind, s.Detail}]
				}
				if g := groups[k]; g != nil {
					g.others++
				} else {
					groups[k] = &group{first: s, file: p}
					order = append(order, k)
				}
			}
		}
	}
	for _, k := range order {
		g := groups[k]
		s, atInstall, isNew := g.first, k[2] != "", !known[[2]string{k[0], k[1]}]
		if s.Kind == Address {
			if why := suspicious(s.Detail); why != "" && isNew {
				severity := Medium
				if atInstall || hiding[g.file] {
					severity = High
				}
				c.add(severity, Network, "Mentions a new address: "+s.Detail, "it is "+why, g.file, &s)
			}
			continue
		}
		title := kindTitles[s.Kind] + ": " + s.Detail
		if g.others > 0 {
			title += fmt.Sprintf(" (and in %d more files)", g.others)
		}
		severity, why := Medium, "the old version did nothing of this kind"
		switch {
		case s.Kind == Hidden:
			severity, why = High, "normal code has no reason to hide text or names"
			if s.Detail == "a long encoded text" {
				severity, why = Medium, "it can be an embedded picture or font, or a hidden program"
			}
		case atInstall && s.Kind != NativeCode && !strings.HasPrefix(s.Detail, "require()") && !strings.HasPrefix(s.Detail, "import()"):
			severity, why = High, "it is in code that runs while the package is installed"
		case hiding[g.file]:
			severity, why = High, "the same file also hides something"
		case strings.HasPrefix(s.Detail, mentions):
			severity, why = Low, "it can be a list of module names, or a way to load the module indirectly"
		case strings.HasSuffix(s.Detail, "() of a computed name"):
			severity, why = Low, "which module it loads cannot be read from the code"
		case knownKind[s.Kind]:
			severity, why = Low, "the old version already did something of this kind"
		}
		c.add(severity, s.Kind, title, why, g.file, &s)
	}
	for _, h := range slices.Sorted(maps.Keys(hosts)) {
		if hosts[h] && len(c.rep.NewHosts) < 100 {
			c.rep.NewHosts = append(c.rep.NewHosts, h)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(c.newFiles)) {
		f, o := c.newFiles[p], c.oldFiles[p]
		if f.Longest > 10_000 && o.Longest > 0 && o.Longest < 1000 && o.Size > 500 {
			c.add(Medium, Hidden, "Readable code became one long line", "a change in such a file is hard to review", p, nil)
		}
	}
}

func names(list []Person) map[string]bool {
	out := map[string]bool{}
	for _, p := range list {
		if p.Name != "" {
			out[p.Name] = true
		}
	}
	return out
}

func (c *comparer) people() {
	was, is := names(c.old.Maintainers), names(c.new.Maintainers)
	for _, n := range slices.Sorted(maps.Keys(is)) {
		if !was[n] {
			c.add(Medium, "maintainers", "New maintainer: "+n, "maintainers can publish new versions", "", nil)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(was)) {
		if !is[n] {
			c.add(Low, "maintainers", "Maintainer removed: "+n, "a take-over often removes the previous owners", "", nil)
		}
	}
	o, n := c.old.Publisher, c.new.Publisher
	switch {
	case o.Trusted != nil && n.Trusted == nil:
		c.add(High, "maintainers", fmt.Sprintf("Published by the account %s instead of the project's CI", n.Name), "the old version came from a trusted publisher; a stolen token looks exactly like this", "", nil)
	case o.Trusted != nil && n.Trusted != nil && o.Trusted.ID != n.Trusted.ID:
		c.add(Medium, "maintainers", fmt.Sprintf("The trusted publisher changed from %s to %s", o.Trusted.ID, n.Trusted.ID), "another CI system published this version", "", nil)
	case n.Trusted == nil && o.Name != n.Name && was[n.Name]:
		c.add(Low, "maintainers", fmt.Sprintf("Published by %s, before by %s", n.Name, o.Name), "both were maintainers before", "", nil)
	case n.Trusted == nil && o.Name != n.Name:
		c.add(Medium, "maintainers", fmt.Sprintf("Published by %s, before by %s", n.Name, o.Name), "this account was no maintainer of the old version", "", nil)
	}
	if o.Trusted == nil && len(c.old.Dist.Attestations) > 0 && len(c.new.Dist.Attestations) == 0 {
		c.add(High, "maintainers", "The provenance statement is gone", "the old version could be traced to a build of its source code, the new one cannot", "", nil)
	}
}

// manifest compares package.json in the archive with what the registry shows.
// npm installs from the archive, while people and many tools read the registry.
func (c *comparer) manifest() {
	m := c.is.Manifest
	if m == nil {
		return
	}
	for _, k := range []string{"preinstall", "install", "postinstall"} {
		inside, shown := strings.TrimSpace(m.Scripts[k]), strings.TrimSpace(c.new.Scripts[k])
		if inside != "" && inside != shown {
			c.add(High, "manifest", fmt.Sprintf("The %s script is not what the registry shows", k), fmt.Sprintf("the registry shows %q", shown), "package.json", &Signal{Snippet: inside})
		}
	}
	var hidden []string
	for _, d := range slices.Sorted(maps.Keys(m.Dependencies)) {
		if _, ok := c.new.Dependencies[d]; !ok && m.Optional[d] == "" {
			hidden = append(hidden, d)
		}
	}
	if len(hidden) > 0 {
		c.add(High, "manifest", "The archive has dependencies that the registry does not show: "+strings.Join(hidden, ", "), "tools that read the registry miss them", "package.json", nil)
	}
}

func (c *comparer) dependencies() {
	if c.is.Manifest == nil || c.was.Manifest == nil {
		return
	}
	all := func(m *Manifest) map[string]string {
		out := maps.Clone(m.Dependencies)
		if out == nil {
			out = map[string]string{}
		}
		maps.Copy(out, m.Optional)
		return out
	}
	was, is := all(c.was.Manifest), all(c.is.Manifest)
	for _, d := range slices.Sorted(maps.Keys(is)) {
		spec, old := is[d], was[d]
		if spec == old {
			continue
		}
		direct := strings.Contains(spec, "://") || strings.HasPrefix(spec, "git") || strings.HasPrefix(spec, "file:") || strings.Contains(spec, "/") && !strings.HasPrefix(spec, "npm:")
		switch {
		case direct:
			c.add(Medium, "dependencies", fmt.Sprintf("The dependency %s comes from %s", d, spec), "it does not come from the registry, so its content can change without a new version", "package.json", nil)
		case strings.HasPrefix(spec, "npm:"):
			c.add(Medium, "dependencies", fmt.Sprintf("The dependency %s is really %s", d, spec), "the code gets another package under this name", "package.json", nil)
		case old == "":
			c.add(Low, "dependencies", fmt.Sprintf("New dependency: %s %s", d, spec), "its code and its own dependencies come along", "package.json", nil)
		}
	}
}

func (c *comparer) binaries() {
	for _, p := range slices.Sorted(maps.Keys(c.newFiles)) {
		f := c.newFiles[p]
		if _, ok := c.oldFiles[p]; !ok && (f.Type == "native" || f.Type == "wasm") {
			c.add(Medium, NativeCode, "New binary file", fmt.Sprintf("%d bytes of %s code cannot be reviewed as text", f.Size, f.Type), p, nil)
		}
	}
}
