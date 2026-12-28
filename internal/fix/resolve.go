package fix

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"blastmap/internal/ghapi"
)

// GitHub resolves references with the GitHub API.
type GitHub struct {
	API *ghapi.Client

	mu   sync.Mutex
	seen map[string]answer
}

type answer struct {
	sha, version string
	err          error
}

// Resolve implements Resolver.
func (r *GitHub) Resolve(ctx context.Context, repo, ref string) (sha, version string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	k := strings.ToLower(repo) + "@" + ref
	if a, ok := r.seen[k]; ok {
		return a.sha, a.version, a.err
	}
	sha, version, err = r.resolve(ctx, repo, ref)
	var no *Unresolved
	if err == nil || errors.As(err, &no) {
		if r.seen == nil {
			r.seen = map[string]answer{}
		}
		r.seen[k] = answer{sha, version, err}
	}
	return sha, version, err
}

func (r *GitHub) resolve(ctx context.Context, repo, ref string) (string, string, error) {
	if shortSHA.MatchString(ref) {
		return "", "", &Unresolved{"the reference looks like a short commit id; check which commit is meant"}
	}
	tag, err := r.commit(ctx, repo, "tags/"+ref)
	if err != nil {
		return "", "", err
	}
	branch, err := r.commit(ctx, repo, "heads/"+ref)
	if err != nil {
		return "", "", err
	}
	switch {
	case tag == "" && branch == "":
		return "", "", &Unresolved{fmt.Sprintf("%s has no tag or branch called %s, or it is not public", repo, ref)}
	case tag != "" && branch != "" && tag != branch:
		return "", "", &Unresolved{fmt.Sprintf("%s has a tag and a branch called %s that differ", repo, ref)}
	case tag == "":
		v, err := r.exact(ctx, repo, branch, "")
		if v == "" {
			v = ref + " branch"
		}
		return branch, v, err
	}
	v, err := r.exact(ctx, repo, tag, ref)
	return tag, v, err
}

var (
	shortSHA = regexp.MustCompile(`^[0-9a-f]{7,39}$`)
	semver   = regexp.MustCompile(`^v?\d+(\.\d+)*$`)
)

func (r *GitHub) commit(ctx context.Context, repo, ref string) (string, error) {
	sha, err := r.API.CommitSHA(ctx, repo, ref)
	var e *ghapi.Error
	if errors.As(err, &e) && (e.Status == http.StatusNotFound || e.Status == http.StatusUnprocessableEntity) {
		return "", nil
	}
	return sha, err
}

// exact finds the longest version tag on the same commit, so that v3 becomes
// v3.1.0. It looks at the newest 300 tags at most.
func (r *GitHub) exact(ctx context.Context, repo, sha, ref string) (string, error) {
	best := ref
	for page := 1; page <= 3; page++ {
		tags, err := ghapi.Get[[]struct {
			Name   string `json:"name"`
			Commit struct {
				SHA string `json:"sha"`
			} `json:"commit"`
		}](ctx, r.API, fmt.Sprintf("repos/%s/tags?per_page=100&page=%d", repo, page))
		if err != nil {
			return "", err
		}
		for _, t := range tags {
			if t.Commit.SHA == sha && semver.MatchString(t.Name) && (best == "" || strings.Count(t.Name, ".") > strings.Count(best, ".")) {
				best = t.Name
			}
		}
		if len(tags) < 100 || strings.Count(best, ".") >= 2 {
			break
		}
	}
	return best, nil
}
