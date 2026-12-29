package source

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"blastmap/internal/ghapi"
	"blastmap/internal/workflow"
)

const (
	rawHost        = "https://raw.githubusercontent.com"
	defaultActions = 300
	fetchParallel  = 8
)

// Remote loads files from GitHub.
type Remote struct {
	API *ghapi.Client
	// Anonymous reads file contents from raw.githubusercontent.com, which does
	// not count against the 60 requests per hour that anonymous callers get.
	Anonymous bool
	// RawBase overrides the raw host in tests.
	RawBase string
	HTTP    *http.Client
	// Blobs keeps file contents between loads. It may be nil.
	Blobs *BlobCache
	// Strict fails when GitHub does not answer, instead of reporting a gap. It is
	// for callers that can try again later and would replace a good result.
	Strict bool
	// MaxActions limits how many definitions of remote actions are kept. The
	// default is 300.
	MaxActions int

	mu      sync.Mutex
	actions map[string]*workflow.Action
	skipped int
}

// Load reads one repository at a ref. An empty ref means the default branch.
func (r *Remote) Load(ctx context.Context, repo, ref string) (*Files, error) {
	if ref == "" {
		ref = "HEAD"
	}
	sha, err := r.API.CommitSHA(ctx, repo, ref)
	if err != nil {
		return nil, err
	}
	return r.LoadCommit(ctx, repo, sha)
}

// LoadCommit reads one repository at a known commit.
func (r *Remote) LoadCommit(ctx context.Context, repo, sha string) (*Files, error) {
	tree, err := r.API.GetTree(ctx, repo, sha)
	if err != nil {
		return nil, err
	}
	f := &Files{Repo: repo, Commit: sha, Data: map[string][]byte{}}
	if tree.Truncated {
		f.gap("", "GitHub truncated the file list, so some files were not looked at")
	}
	type job struct {
		entry ghapi.TreeEntry
		limit int64
	}
	var list []job
	manifests := 0
	for _, e := range tree.Entries {
		limit, ok := Wanted(e.Path)
		if e.Type != "blob" || !ok {
			continue
		}
		if e.Mode == "120000" {
			f.gap(e.Path, "is a symlink and was skipped")
			continue
		}
		if isManifest(e.Path) {
			if manifests++; manifests > maxManifests {
				if manifests == maxManifests+1 {
					f.gap("", "the repository has more than 200 manifests; the rest was not read")
				}
				continue
			}
		}
		if limit == 0 {
			f.Data[e.Path] = nil
			continue
		}
		if e.Size > limit {
			f.gap(e.Path, "is too large and was not read")
			continue
		}
		if len(list) >= maxFiles {
			f.gap("", "too many matching files; the rest was not read")
			break
		}
		list = append(list, job{e, limit})
	}
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		fail error
		sem  = make(chan struct{}, fetchParallel)
	)
	for _, j := range list {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			data, err := r.read(ctx, repo, sha, j.entry, j.limit)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				f.Data[j.entry.Path] = data
			case r.temporary(ctx, err):
				fail = err
			default:
				f.gap(j.entry.Path, "could not be downloaded: "+err.Error())
			}
		}()
	}
	wg.Wait()
	return f, fail
}

// temporary reports whether a later try can have another result, so that the
// whole load has to stop.
func (r *Remote) temporary(ctx context.Context, err error) bool {
	var rl *ghapi.RateLimitError
	if ctx.Err() != nil || errors.As(err, &rl) {
		return true
	}
	var answer *ghapi.Error
	var network net.Error
	return r.Strict && (errors.As(err, &answer) && answer.Status >= 500 || errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF))
}

func (r *Remote) read(ctx context.Context, repo, sha string, e ghapi.TreeEntry, limit int64) ([]byte, error) {
	if !r.Anonymous {
		if b, ok := r.Blobs.get(e.SHA); ok {
			return b, nil
		}
		b, err := r.API.Blob(ctx, repo, e.SHA)
		if err == nil {
			r.Blobs.put(e.SHA, b)
		}
		return b, err
	}
	return r.raw(ctx, repo, sha, e.Path, limit)
}

var errMissing = errors.New("not found")

func (r *Remote) raw(ctx context.Context, repo, ref, p string, limit int64) ([]byte, error) {
	base := r.RawBase
	if base == "" {
		base = rawHost
	}
	hc := r.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	addr := base + "/" + repo + "/" + ghapi.EscapePath(ref) + "/" + ghapi.EscapePath(p)
	var last error
	for attempt := range 3 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "blastmap")
		resp, err := hc.Do(req)
		if err != nil {
			last = errors.New("connection failed")
			continue
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		_ = resp.Body.Close()
		switch {
		case err != nil:
			last = errors.New("connection failed")
		case resp.StatusCode == http.StatusNotFound:
			return nil, errMissing
		case resp.StatusCode != http.StatusOK:
			last = fmt.Errorf("status %d", resp.StatusCode)
		case int64(len(data)) > limit:
			return nil, errors.New("file is too large")
		default:
			return data, nil
		}
	}
	return nil, last
}

// Actions returns a function that loads and parses the definition of a remote
// action. It fits analyze.Input.Actions. The second function returns the last
// temporary error. With one, the analysis is not complete.
func (r *Remote) Actions(ctx context.Context) (func(owner, repo, dir, ref string) (*workflow.Action, bool), func() error) {
	var failed error
	return func(owner, repo, dir, ref string) (*workflow.Action, bool) {
		slug := owner + "/" + repo
		key := strings.ToLower(slug) + "/" + dir + "@" + ref
		r.mu.Lock()
		defer r.mu.Unlock()
		if a, ok := r.actions[key]; ok {
			return a, a != nil
		}
		if r.actions == nil {
			r.actions = map[string]*workflow.Action{}
		}
		limit := r.MaxActions
		if limit <= 0 {
			limit = defaultActions
		}
		if len(r.actions) >= limit {
			r.skipped++
			return nil, false
		}
		r.actions[key] = nil
		for _, name := range []string{"action.yml", "action.yaml"} {
			p := path.Join(dir, name)
			var data []byte
			var err error
			if r.Anonymous {
				data, err = r.raw(ctx, slug, ref, p, workflow.MaxFileSize)
			} else {
				data, err = r.API.File(ctx, slug, p, ref)
			}
			if err != nil {
				if errors.Is(err, errMissing) || ghapi.IsNotFound(err) {
					continue
				}
				r.skipped++
				if r.temporary(ctx, err) {
					failed = err
					delete(r.actions, key) // the next caller tries again
				}
				return nil, false
			}
			a, err := workflow.ParseAction(p, data)
			if err != nil {
				r.skipped++
				return nil, false
			}
			r.actions[key] = a
			return a, true
		}
		r.skipped++
		return nil, false
	}, func() error { return failed }
}

// Skipped counts actions whose definition could not be read.
func (r *Remote) Skipped() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.skipped
}
