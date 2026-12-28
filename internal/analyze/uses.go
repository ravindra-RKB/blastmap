package analyze

import (
	"path"
	"regexp"
	"strings"
)

type usesKind int

const (
	usesInvalid usesKind = iota
	usesRemote
	usesLocal // ./path or $/path
	usesDocker
)

// uses is a parsed "uses:" value.
type uses struct {
	raw   string
	kind  usesKind
	owner string
	repo  string
	path  string // inside the repository
	ref   string
}

var (
	fullSHA  = regexp.MustCompile(`^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$`)
	nameRe   = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	digestRe = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	majorRe  = regexp.MustCompile(`^(?:v|tag=v|tag:\s*v|@v)?(\d+)(?:\.\d+)*\b`)
)

func parseUses(s string) uses {
	u := uses{raw: s}
	switch {
	case strings.HasPrefix(s, "docker://"):
		u.kind = usesDocker
		return u
	case strings.HasPrefix(s, "./"), strings.HasPrefix(s, "$/"):
		p := path.Clean(s[2:])
		if strings.HasPrefix(p, "..") {
			return u
		}
		if p == "." {
			p = ""
		}
		u.kind, u.path = usesLocal, p
		return u
	case strings.Contains(s, "${{"):
		return u
	}
	name, ref, ok := strings.Cut(s, "@")
	if !ok || ref == "" {
		return u
	}
	parts := strings.SplitN(name, "/", 3)
	if len(parts) < 2 || !nameRe.MatchString(parts[0]) || !nameRe.MatchString(parts[1]) {
		return u
	}
	u.kind, u.owner, u.repo, u.ref = usesRemote, parts[0], parts[1], ref
	if len(parts) == 3 {
		u.path = strings.Trim(parts[2], "/")
	}
	return u
}

// imageOwner returns the namespace of an image on Docker Hub or ghcr.io in lower
// case. official is true for images that Docker itself curates, such as alpine.
func imageOwner(raw string) (owner string, official bool) {
	name := strings.ToLower(strings.TrimPrefix(raw, "docker://"))
	name, _, _ = strings.Cut(name, "@")
	parts := strings.Split(name, "/")
	if len(parts) > 1 && strings.ContainsAny(parts[0], ".:") {
		host := parts[0]
		if parts = parts[1:]; host != "docker.io" && host != "index.docker.io" {
			if host == "ghcr.io" && len(parts) > 1 {
				return parts[0], false
			}
			return "", false
		}
	}
	switch {
	case len(parts) == 1, len(parts) == 2 && parts[0] == "library":
		return "", true
	case len(parts) == 2:
		return parts[0], false
	}
	return "", false
}

func (u uses) slug() string { return strings.ToLower(u.owner + "/" + u.repo) }

// full is owner/repo or owner/repo/path, in lower case except the path.
func (u uses) full() string {
	if u.path != "" {
		return u.slug() + "/" + u.path
	}
	return u.slug()
}

func (u uses) key() string {
	if u.kind == usesDocker {
		return "action:" + u.raw
	}
	return "action:" + u.full() + "@" + u.ref
}

// major returns the major version named by a tag, a pin comment or a locked ref.
func major(refs ...string) int {
	for _, r := range refs {
		if m := majorRe.FindStringSubmatch(strings.TrimSpace(r)); m != nil && !fullSHA.MatchString(r) {
			n := 0
			for _, c := range m[1] {
				n = n*10 + int(c-'0')
				if n > 100000 {
					return 0
				}
			}
			return n
		}
	}
	return 0
}
