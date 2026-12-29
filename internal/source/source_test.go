package source

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"blastmap/internal/ghapi"
)

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for p, s := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLocal(t *testing.T) {
	dir := t.TempDir()
	const sha = "0123456789abcdef0123456789abcdef01234567"
	write(t, dir, map[string]string{
		".github/workflows/ci.yml":           "on: push",
		".github/workflows/notes.txt":        "x",
		".github/workflows/sub/no.yml":       "x",
		"package.json":                       "{}",
		"node_modules/a/package.json":        "{}",
		"testdata/package.json":              "{}",
		"yarn.lock":                          "content is not loaded",
		"src/main.go":                        "x",
		".git/config":                        "[remote \"other\"]\n\turl = https://github.com/no/no\n[remote \"origin\"]\n\turl = git@github.com:acme/api.git\n",
		".git/HEAD":                          "ref: refs/heads/main\n",
		".git/packed-refs":                   "# pack-refs\n" + sha + " refs/heads/main\n",
		".github/workflows/huge.yml":         strings.Repeat("#", 1<<20+1),
		"packages/a/.github/workflows/x.yml": "x",
	})
	f, err := Local(dir)
	if err != nil {
		t.Fatal(err)
	}
	if f.Repo != "acme/api" || f.Commit != sha {
		t.Errorf("repo %q commit %q", f.Repo, f.Commit)
	}
	want := map[string]bool{".github/workflows/ci.yml": true, "package.json": true, "yarn.lock": true}
	for p := range f.Data {
		if !want[p] {
			t.Errorf("loaded %s", p)
		}
		delete(want, p)
	}
	if len(want) != 0 {
		t.Errorf("not loaded: %v", want)
	}
	if len(f.Gaps) != 1 || !strings.Contains(f.Gaps[0].Message, "too large") {
		t.Errorf("gaps: %v", f.Gaps)
	}
}

func TestLocalDoesNotFollowSymlinks(t *testing.T) {
	outside, dir := t.TempDir(), t.TempDir()
	write(t, outside, map[string]string{"secret.yml": "on: push"})
	write(t, dir, map[string]string{".github/workflows/ok.yml": "on: push"})
	link := filepath.Join(dir, ".github", "workflows", "link.yml")
	if err := os.Symlink(filepath.Join(outside, "secret.yml"), link); err != nil {
		t.Skipf("this system does not allow symlinks (CI on Linux runs this test): %v", err)
	}
	f, err := Local(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f.Data[".github/workflows/link.yml"]; ok {
		t.Error("a symlink out of the repository was read")
	}
	if len(f.Gaps) != 1 {
		t.Errorf("the skipped link must be reported: %v", f.Gaps)
	}
}

func TestParseSlug(t *testing.T) {
	for in, want := range map[string]string{
		"a/b": "a/b|", "a/b@v1.2": "a/b|v1.2", "a/b@feat/x": "a/b|feat/x", "a": "", "a/b/c": "", "../x": "", "a/b@..": "", "a/b@x y": "", "-a/b": "",
	} {
		repo, ref, ok := ParseSlug(in)
		got := ""
		if ok {
			got = repo + "|" + ref
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestRemote(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	tree := ghapi.Tree{SHA: sha, Truncated: true, Entries: []ghapi.TreeEntry{
		{Path: ".github/workflows/ci.yml", Type: "blob", Mode: "100644", SHA: "b1", Size: 8},
		{Path: ".github/workflows/link.yml", Type: "blob", Mode: "120000", SHA: "b2", Size: 8},
		{Path: ".github/workflows/big.yml", Type: "blob", Mode: "100644", SHA: "b3", Size: 5 << 20},
		{Path: ".github/workflows/gone.yml", Type: "blob", Mode: "100644", SHA: "b4", Size: 8},
		{Path: "main.go", Type: "blob", Mode: "100644", SHA: "b5", Size: 8},
	}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/acme/api/commits/HEAD", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, sha) })
	mux.HandleFunc("GET /repos/acme/api/git/trees/"+sha, func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(tree) })
	mux.HandleFunc("GET /repos/acme/api/git/blobs/b1", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "on: push") })
	mux.HandleFunc("GET /acme/api/"+sha+"/.github/workflows/ci.yml", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "on: push") })
	mux.HandleFunc("GET /x/composite/v1/action.yaml", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "runs: {using: composite, steps: [{uses: y/z@main}]}")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, anonymous := range []bool{true, false} {
		api, err := ghapi.New(srv.URL, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		r := &Remote{API: api, Anonymous: anonymous, RawBase: srv.URL}
		f, err := r.Load(context.Background(), "acme/api", "")
		if err != nil {
			t.Fatal(err)
		}
		if len(f.Data) != 1 || string(f.Data[".github/workflows/ci.yml"]) != "on: push" || f.Commit != sha {
			t.Errorf("anonymous=%v: %+v", anonymous, f)
		}
		if len(f.Gaps) != 4 { // truncated, link, big, gone
			t.Errorf("anonymous=%v gaps: %v", anonymous, f.Gaps)
		}
		if anonymous {
			load, _ := r.Actions(context.Background())
			a, ok := load("x", "composite", "", "v1")
			if !ok || a.Using != "composite" || len(a.Steps) != 1 {
				t.Errorf("action: %+v", a)
			}
			if _, ok := load("x", "none", "", "v1"); ok || r.Skipped() != 1 {
				t.Error("a missing action must be counted")
			}
		}
	}
}

// A result that was cut short by an outage must not be kept or look complete.
func TestTemporaryErrorsOfActions(t *testing.T) {
	for _, tt := range []struct {
		status int
		strict bool
		failed bool
		again  bool // a second try can work
	}{
		{http.StatusInternalServerError, true, true, true},
		{http.StatusInternalServerError, false, false, false},
		{http.StatusNotFound, true, false, false},
		{http.StatusForbidden, true, false, false},
	} {
		t.Run(fmt.Sprint(tt.status, tt.strict), func(t *testing.T) {
			t.Parallel()
			var up atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if !up.Load() {
					http.Error(w, "{}", tt.status)
					return
				}
				fmt.Fprint(w, "runs: {using: composite, steps: [{uses: y/z@main}]}")
			}))
			defer srv.Close()
			api, err := ghapi.New(srv.URL, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			r := &Remote{API: api, Strict: tt.strict}
			load, failed := r.Actions(context.Background())
			if _, ok := load("x", "y", "", "v1"); ok || (failed() != nil) != tt.failed || r.Skipped() != 1 {
				t.Errorf("ok=%v failed=%v skipped=%d", ok, failed(), r.Skipped())
			}
			up.Store(true)
			load, failed = r.Actions(context.Background())
			if _, ok := load("x", "y", "", "v1"); ok != tt.again || failed() != nil {
				t.Errorf("the second try: ok=%v failed=%v", ok, failed())
			}
		})
	}
}
