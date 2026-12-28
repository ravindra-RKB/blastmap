package npmdiff

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits for one package. They are far above what normal packages need.
type Limits struct {
	Unpacked int64         // bytes in all files together
	Files    int           // entries of the archive
	Scan     int64         // bytes of one file that is searched for signals
	Time     time.Duration // for everything
}

// DefaultLimits are used by the sandbox.
var DefaultLimits = Limits{Unpacked: 512 << 20, Files: 50_000, Scan: 8 << 20, Time: 60 * time.Second}

const (
	maxPath  = 1000
	maxOther = 256 << 10 // size up to which other files are searched
)

// File describes one file of a package.
type File struct {
	Path    string   `json:"path"`
	Size    int64    `json:"size"`
	SHA256  string   `json:"sha256"`
	Type    string   `json:"type"` // js, shell, native, wasm, types, json or other
	Longest int      `json:"longest_line,omitempty"`
	Signals []Signal `json:"signals,omitempty"`
	Local   []string `json:"local,omitempty"`
	// IfLoaded are the signals of a file that does not look like code. They
	// count only when other code loads it: node runs any file as JavaScript.
	IfLoaded []Signal `json:"if_loaded,omitempty"`
}

// Note is something odd, or something that was not looked at.
type Note struct {
	Path   string `json:"path,omitempty"`
	Reason string `json:"reason"`
}

// Manifest is the part of package.json that matters here.
type Manifest struct {
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
}

// Contents is what the sandbox reports about one package.
type Contents struct {
	Files    []File    `json:"files"`
	Manifest *Manifest `json:"manifest"`
	Blocked  []Note    `json:"blocked"` // entries that npm pack never creates
	Gaps     []Note    `json:"gaps"`
}

const maxNotes = 200

func (c *Contents) block(name, format string, args ...any) {
	if len(c.Blocked) < maxNotes {
		c.Blocked = append(c.Blocked, Note{shorten(name), fmt.Sprintf(format, args...)})
	}
}

func (c *Contents) gap(name, reason string) {
	if len(c.Gaps) < maxNotes {
		c.Gaps = append(c.Gaps, Note{shorten(name), reason})
	}
}

func shorten(s string) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) > 300 {
		s = strings.ToValidUTF8(s[:300], "") + "..."
	}
	return s
}

// Unpack reads a package archive as a stream. No file is ever written, linked
// or run: every entry is hashed, searched for signals and forgotten.
func Unpack(r io.Reader, lim Limits) (*Contents, error) {
	c := &Contents{Files: []File{}, Blocked: []Note{}, Gaps: []Note{}}
	deadline := time.Now().Add(lim.Time)
	zr, err := gzip.NewReader(bufio.NewReader(r))
	if err != nil {
		return nil, fmt.Errorf("the package is not a gzip file: %w", err)
	}
	count := &counter{r: zr, left: lim.Unpacked + int64(lim.Files)*2048, deadline: deadline}
	tr := tar.NewReader(count)
	seen, folded := map[string]int{}, map[string]string{}
	entries, total := 0, int64(0)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read the archive: %w", err)
		}
		if entries++; entries > lim.Files {
			return nil, fmt.Errorf("the package has more than %d files", lim.Files)
		}
		if total += h.Size; total > lim.Unpacked {
			return nil, errTooLarge
		}
		name, ok := c.checkName(h)
		if !ok {
			continue
		}
		f, data, err := readFile(tr, name, h.Size, lim.Scan)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", shorten(name), err)
		}
		if f.Size > lim.Scan && f.Type != "other" && f.Type != "native" {
			c.gap(name, "is too large to be searched and was only compared")
		}
		if data != nil {
			examine(&f, string(data))
		}
		// npm keeps the last one of two entries with the same name. Scanners
		// that look at the first one can be fooled, so signals of both count.
		if i, ok := seen[name]; ok {
			c.block(name, "is in the archive twice")
			f.Signals = append(f.Signals, c.Files[i].Signals...)
			c.Files[i] = f
		} else {
			if other, ok := folded[strings.ToLower(name)]; ok {
				c.block(name, "differs from %s only in upper and lower case", shorten(other))
			}
			folded[strings.ToLower(name)] = name
			seen[name] = len(c.Files)
			c.Files = append(c.Files, f)
		}
		if name == "package.json" {
			c.Manifest = nil
			if m := (&Manifest{}); data == nil {
				c.gap(name, "is too large to be read")
			} else if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), m); err != nil {
				c.gap(name, "is not valid JSON")
			} else {
				c.Manifest = m
			}
		}
	}
	if c.Manifest == nil && len(c.Gaps) == 0 {
		c.gap("package.json", "was not found")
	}
	slices.SortFunc(c.Files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	return c, nil
}

// checkName returns the path inside the package. npm drops the first folder.
func (c *Contents) checkName(h *tar.Header) (string, bool) {
	name := h.Name
	switch h.Typeflag {
	case tar.TypeDir, tar.TypeXGlobalHeader:
		return "", false
	case tar.TypeReg:
	case tar.TypeSymlink, tar.TypeLink:
		c.block(name, "is a link to %s and was not followed", shorten(h.Linkname))
		return "", false
	default:
		c.block(name, "is a special file (type %q) and was skipped", h.Typeflag)
		return "", false
	}
	bad := ""
	switch {
	case name == "", len(name) > maxPath:
		bad = "has no usable name"
	case !utf8.ValidString(name), strings.ContainsFunc(name, func(r rune) bool { return r < 0x20 || r == 0x7f }):
		bad = "has control characters in its name"
	case strings.Contains(name, "\\"), len(name) > 1 && name[1] == ':':
		bad = "has a Windows path"
	case strings.HasPrefix(name, "/"):
		bad = "has an absolute path"
	case slices.Contains(strings.Split(name, "/"), ".."):
		bad = "leaves the package folder"
	}
	if bad != "" {
		c.block(name, "%s and was skipped", bad)
		return "", false
	}
	_, rest, ok := strings.Cut(path.Clean(name), "/")
	if !ok {
		c.block(name, "is outside of the package folder and was skipped")
		return "", false
	}
	return rest, true
}

func readFile(r io.Reader, name string, size, limit int64) (File, []byte, error) {
	f := File{Path: name}
	h := sha256.New()
	head := make([]byte, 4)
	n, err := io.ReadFull(r, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return f, nil, err
	}
	head = head[:n]
	f.Type = kindOf(name, head)
	r = io.TeeReader(io.MultiReader(bytes.NewReader(head), r), h)
	var data []byte
	if f.Type == "other" && size <= maxOther || f.Type != "other" && f.Type != "native" && f.Type != "wasm" && f.Type != "types" && size <= limit {
		if data, err = io.ReadAll(io.LimitReader(r, limit+1)); err != nil {
			return f, nil, err
		}
		if data == nil {
			data = []byte{}
		}
	}
	rest, err := io.Copy(io.Discard, r)
	if err != nil {
		return f, nil, err
	}
	f.Size = int64(len(data)) + rest
	f.SHA256 = hex.EncodeToString(h.Sum(nil))
	return f, data, nil
}

func kindOf(name string, head []byte) string {
	base := strings.ToLower(path.Base(name))
	switch {
	case bytes.HasPrefix(head, []byte("\x7fELF")), bytes.HasPrefix(head, []byte("MZ")),
		bytes.Equal(head, []byte("\xcf\xfa\xed\xfe")), bytes.Equal(head, []byte("\xce\xfa\xed\xfe")), bytes.Equal(head, []byte("\xca\xfe\xba\xbe")):
		return "native"
	case bytes.Equal(head, []byte("\x00asm")):
		return "wasm"
	case strings.HasSuffix(base, ".d.ts"), strings.HasSuffix(base, ".d.mts"), strings.HasSuffix(base, ".d.cts"):
		return "types"
	}
	switch path.Ext(base) {
	case ".js", ".cjs", ".mjs", ".ts", ".cts", ".mts", ".jsx", ".tsx":
		return "js"
	case ".sh", ".bash", ".ps1", ".bat", ".cmd":
		return "shell"
	case ".json", ".gyp", ".gypi":
		return "json"
	case ".node", ".exe", ".dll", ".so", ".dylib":
		return "native"
	case ".wasm":
		return "wasm"
	case "":
		if bytes.HasPrefix(head, []byte("#!")) {
			return "script"
		}
	}
	return "other"
}

func examine(f *File, src string) {
	if f.Type == "script" {
		first, _, _ := strings.Cut(src, "\n")
		f.Type = "shell"
		if strings.Contains(first, "node") || strings.Contains(first, "bun") || strings.Contains(first, "deno") {
			f.Type = "js"
		}
	}
	switch f.Type {
	case "js":
		s := scanJS(src)
		f.Signals, f.Local, f.Longest = s.signals, s.local, s.longest
	case "other":
		if utf8.ValidString(src) && strings.IndexByte(src, 0) < 0 {
			s := scanJS(src)
			f.IfLoaded, f.Local = s.signals, s.local
		}
	case "shell":
		f.Signals = scanShell(src)
	case "json":
		if strings.HasSuffix(f.Path, "binding.gyp") {
			// <!(command) runs while the build is prepared.
			for i := 0; ; {
				j := strings.Index(src[i:], "<!")
				if j < 0 {
					break
				}
				f.Signals = append(f.Signals, Signal{Process, "a command in binding.gyp", 1 + strings.Count(src[:i+j], "\n"), snippet(src, i+j), 1})
				if i += j + 2; len(f.Signals) >= 50 {
					break
				}
			}
		}
	}
}

// counter stops zip bombs: it limits the bytes after decompression and the time.
type counter struct {
	r        io.Reader
	left     int64
	deadline time.Time
	calls    int
}

var errTooLarge = errors.New("the unpacked package is too large")

func (c *counter) Read(p []byte) (int, error) {
	if c.calls++; c.calls%64 == 0 && time.Now().After(c.deadline) {
		return 0, errors.New("reading the package takes too long")
	}
	if c.left <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
