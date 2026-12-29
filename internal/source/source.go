// Package source loads the few files that BlastMap needs from a local folder or
// from GitHub. Repository content is hostile: paths, sizes and counts are
// bounded, and symlinks are never followed.
package source

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"blastmap/internal/analyze"
	"blastmap/internal/ignore"
	"blastmap/internal/lockfile"
	"blastmap/internal/workflow"
)

// Limits for one repository.
const (
	maxFiles     = 2000
	maxEntries   = 400_000
	maxManifests = 200
	maxLockSize  = 32 << 20
	maxDepth     = 12
)

// Files is the content of one repository.
type Files struct {
	Repo   string
	Commit string
	Data   map[string][]byte
	Gaps   []analyze.Gap
}

func (f *Files) gap(file, msg string) {
	f.Gaps = append(f.Gaps, analyze.Gap{Repo: f.Repo, File: file, Message: msg})
}

var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, ".git": true, "testdata": true, "fixtures": true, "__fixtures__": true,
	"test": true, "tests": true, "__tests__": true, "examples": true, "example": true, "dist": true, "third_party": true,
}

// Wanted reports whether a path should be loaded, and how large it may be.
func Wanted(p string) (int64, bool) {
	base := path.Base(p)
	switch {
	case p == lockfile.Path:
		return 4 << 20, true
	case p == ignore.File:
		return 1 << 20, true
	case analyze.IsWorkflow(p), analyze.IsAction(p):
		return workflow.MaxFileSize, true
	}
	if inSkipped(p) {
		return 0, false
	}
	switch base {
	case "package.json", "pyproject.toml":
		return 2 << 20, true
	case "package-lock.json":
		return maxLockSize, true
	case "yarn.lock", "pnpm-lock.yaml", "bun.lock", "uv.lock", "poetry.lock", "pdm.lock":
		return 0, true // only its presence matters
	}
	return 0, false
}

func inSkipped(p string) bool {
	for _, seg := range strings.Split(path.Dir(p), "/") {
		if skipDirs[seg] {
			return true
		}
	}
	return false
}

func isManifest(p string) bool {
	b := path.Base(p)
	return b == "package.json" || b == "pyproject.toml"
}

// Local loads a repository from a folder.
func Local(dir string) (*Files, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close() //nolint:errcheck // only read from
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	f := &Files{Repo: "local/" + cleanName(filepath.Base(abs)), Data: map[string][]byte{}}
	origin, commit := gitInfo(root)
	if f.Commit = commit; origin != "" {
		f.Repo = origin
	}
	entries, manifests := 0, 0
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == "." {
				return err
			}
			f.gap(p, "could not be read: "+err.Error())
			return nil
		}
		if entries++; entries > maxEntries {
			f.gap("", "the folder has too many files; the rest was not looked at")
			return fs.SkipAll
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" || strings.Count(p, "/") > maxDepth {
				return fs.SkipDir
			}
			return nil
		}
		limit, ok := Wanted(p)
		if !ok {
			return nil
		}
		if !d.Type().IsRegular() {
			f.gap(p, "is not a regular file and was skipped")
			return nil
		}
		if isManifest(p) {
			if manifests++; manifests > maxManifests {
				if manifests == maxManifests+1 {
					f.gap("", "the repository has more than 200 manifests; the rest was not read")
				}
				return nil
			}
		}
		if len(f.Data) >= maxFiles {
			f.gap("", "too many matching files; the rest was not read")
			return fs.SkipAll
		}
		if limit == 0 {
			f.Data[p] = nil
			return nil
		}
		file, err := root.Open(filepath.FromSlash(p))
		if err != nil {
			f.gap(p, "could not be opened")
			return nil
		}
		defer file.Close() //nolint:errcheck // only read from
		data, err := io.ReadAll(io.LimitReader(file, limit+1))
		switch {
		case err != nil:
			f.gap(p, "could not be read: "+err.Error())
		case int64(len(data)) > limit:
			f.gap(p, "is too large and was not read")
		default:
			f.Data[p] = data
		}
		return nil
	})
	return f, err
}

var remoteRe = regexp.MustCompile(`github\.com[:/]([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

// gitInfo reads the origin remote and the current commit without running git,
// because a repository can configure git to run programs.
func gitInfo(root *os.Root) (repo, commit string) {
	read := func(p string) []byte {
		file, err := root.Open(filepath.FromSlash(p))
		if err != nil {
			return nil
		}
		defer file.Close() //nolint:errcheck // only read from
		b, _ := io.ReadAll(io.LimitReader(file, 4<<20))
		return b
	}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(read(".git/config")))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			section = line
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok && section == `[remote "origin"]` && strings.TrimSpace(k) == "url" {
			if m := remoteRe.FindStringSubmatch(strings.TrimSpace(v)); m != nil {
				repo = m[1] + "/" + m[2]
			}
		}
	}
	head := strings.TrimSpace(string(read(".git/HEAD")))
	ref, ok := strings.CutPrefix(head, "ref: ")
	if !ok {
		return repo, sha(head)
	}
	if !fs.ValidPath(ref) {
		return repo, ""
	}
	if c := sha(strings.TrimSpace(string(read(".git/" + ref)))); c != "" {
		return repo, c
	}
	for _, line := range strings.Split(string(read(".git/packed-refs")), "\n") {
		if h, name, ok := strings.Cut(strings.TrimSpace(line), " "); ok && name == ref {
			return repo, sha(h)
		}
	}
	return repo, ""
}

var shaRe = regexp.MustCompile(`^[0-9a-f]{40}$|^[0-9a-f]{64}$`)

func sha(s string) string {
	if shaRe.MatchString(s) {
		return s
	}
	return ""
}

var unsafeName = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func cleanName(s string) string {
	if s = strings.Trim(unsafeName.ReplaceAllString(s, "-"), "-"); s == "" {
		return "repo"
	}
	return s
}

// ErrNotRepo means the argument is neither a folder nor owner/repo.
var ErrNotRepo = errors.New("not a folder and not owner/repo")

var slugRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9_.-]+)(?:@([A-Za-z0-9_./-]+))?$`)

// ParseSlug splits owner/repo or owner/repo@ref.
func ParseSlug(s string) (repo, ref string, ok bool) {
	m := slugRe.FindStringSubmatch(s)
	if m == nil || strings.Contains(m[3], "..") {
		return "", "", false
	}
	return m[1] + "/" + m[2], m[3], true
}
