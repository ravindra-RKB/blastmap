package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"blastmap/internal/fakegithub"
	"blastmap/internal/ghapi"
)

var update = flag.Bool("update", false, "rewrite golden files")

func exec(args ...string) (code int, stdout, stderr string) {
	var out, errs bytes.Buffer
	code = Main(args, &out, &errs)
	return code, out.String(), errs.String()
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs. Run \"go test ./internal/cli -update\" and review the diff.\ngot:\n%s", name, got)
	}
}

const repos = "../../testdata/repos/"

func TestGolden(t *testing.T) {
	old := Version
	Version = "test"
	defer func() { Version = old }()
	tests := []struct {
		name string
		code int
		args []string
	}{
		{"cross-repo.txt", 1, []string{"scan", repos + "vulnerable-release", repos + "consumer"}},
		{"cross-repo.json", 1, []string{"scan", repos + "vulnerable-release", repos + "consumer", "-f", "json"}},
		{"cross-repo.sarif", 1, []string{"scan", repos + "vulnerable-release", repos + "consumer", "-f", "sarif"}},
		{"notes.txt", 0, []string{"scan", repos + "safe-pr", "--min-severity", "note", "--repo", "acme/safe-pr"}},
		{"permissions.txt", 1, []string{"scan", repos + "permissions", "--default-permissions", "write"}},
		{"hostile.txt", 0, []string{"scan", repos + "hostile", "-v"}},
		{"rules.txt", 0, []string{"rules"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errs := exec(tt.args...)
			if code != tt.code {
				t.Errorf("exit code %d, want %d: %s", code, tt.code, errs)
			}
			golden(t, tt.name, out)
		})
	}
}

func TestExitCodesAndErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		code int
		want string // in stderr
	}{
		{"never fail", []string{"scan", repos + "pwn-request", "--fail-on", "never"}, 0, ""},
		{"fail on medium", []string{"scan", repos + "hostile", "--fail-on", "medium"}, 1, ""},
		{"no target", []string{"scan"}, 2, "requires at least 1 arg"},
		{"bad target", []string{"scan", "no such thing"}, 2, "not a folder"},
		{"bad format", []string{"scan", ".", "-f", "xml"}, 2, "unknown format"},
		{"bad severity", []string{"scan", ".", "--fail-on", "huge"}, 2, "unknown severity"},
		{"bad permissions", []string{"scan", ".", "--default-permissions", "all"}, 2, "read or write"},
		{"bad repo", []string{"scan", ".", "--repo", "x"}, 2, "owner/name"},
		{"no rules", []string{"scan", ".", "--rules", t.TempDir()}, 2, "no .rego files"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, errs := exec(tt.args...)
			if code != tt.code || !strings.Contains(errs, tt.want) {
				t.Errorf("code %d, stderr %q", code, errs)
			}
		})
	}
}

func TestOutputFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "out.json")
	code, out, errs := exec("scan", repos+"consumer", "-f", "json", "--graph", "-o", p)
	if code != 0 || out != "" {
		t.Fatalf("code %d, stdout %q, stderr %q", code, out, errs)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Graph struct{ Nodes, Edges []any }
	}
	if err := json.Unmarshal(b, &v); err != nil || len(v.Graph.Nodes) == 0 || len(v.Graph.Edges) == 0 {
		t.Errorf("no graph in output: %v", err)
	}
}

// A GitHub target against a local fake server.
func TestScanGitHub(t *testing.T) {
	const sha = "0123456789abcdef0123456789abcdef01234567"
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/acme/api/commits/main", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		fmt.Fprint(w, sha)
	})
	mux.HandleFunc("GET /repos/acme/api/git/trees/"+sha, func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(ghapi.Tree{Entries: []ghapi.TreeEntry{{Path: ".github/workflows/w.yml", Type: "blob", SHA: "b"}}})
	})
	mux.HandleFunc("GET /repos/acme/api/git/blobs/b", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "on: push\njobs:\n  a:\n    runs-on: x\n    steps:\n      - uses: x/outer@0123456789abcdef0123456789abcdef01234567\n      - run: echo ${{ secrets.S }}\n")
	})
	mux.HandleFunc("GET /repos/x/outer/contents/action.yml", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "runs:\n  using: composite\n  steps:\n    - uses: y/inner@main\n")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	t.Setenv("GITHUB_API_URL", srv.URL)
	t.Setenv("GITHUB_TOKEN", "test-token")
	code, out, errs := exec("scan", "acme/api@main", "--fail-on", "never")
	if code != 0 {
		t.Fatalf("code %d: %s", code, errs)
	}
	if strings.Contains(out+errs, "test-token") {
		t.Error("the token was printed")
	}
	// The outer action is pinned, but it calls an unpinned one.
	for _, want := range []string{"acme/api @ 0123456", "y/inner@main runs in a job that receives S", "receives S", "is called by x/outer@0123456789abcdef0123456789abcdef01234567 and runs in w.yml / a"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	code, _, errs = exec("scan", "acme/none")
	if code != 2 || !strings.Contains(errs, "not found") {
		t.Errorf("missing repository: code %d, %s", code, errs)
	}
}

func TestReachAndWho(t *testing.T) {
	both := []string{repos + "vulnerable-release", repos + "consumer"}
	code, out, errs := exec(append([]string{"reach", "some/action@v3"}, both...)...)
	if code != 0 {
		t.Fatal(errs)
	}
	golden(t, "reach.txt", out)
	code, out, errs = exec(append([]string{"who-can-reach", "AWS_DEPLOY_KEY"}, both...)...)
	if code != 0 {
		t.Fatal(errs)
	}
	golden(t, "who.txt", out)
	code, out, _ = exec(append([]string{"reach", "NPM_TOKEN", "--json", "--depth", "1"}, both...)...)
	var v struct {
		Reached   []struct{ Name string }
		Truncated string
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || code != 0 || len(v.Reached) != 1 || v.Reached[0].Name != "@acme/sdk" || v.Truncated != "depth" {
		t.Errorf("code %d, %v, %+v", code, err, v)
	}
	for _, tt := range []struct {
		want string
		args []string
	}{
		{"no node matches", []string{"reach", "nothing/here@v1", both[0]}},
		{"use one of these keys", []string{"reach", "release", both[0]}},
		{"--depth must be", []string{"reach", "x", "--depth", "99"}},
		{"BLASTMAP_DATABASE_URL is not set", []string{"reach", "x", "--org", "acme"}},
		{"BLASTMAP_APP_CLIENT_ID is not set", []string{"worker"}},
	} {
		t.Setenv("BLASTMAP_DATABASE_URL", "")
		if code, _, errs := exec(tt.args...); code != 2 || !strings.Contains(errs, tt.want) {
			t.Errorf("%v: code %d, stderr %q, want %q", tt.args, code, errs, tt.want)
		}
	}
}

// The fake GitHub must never be part of the product.
func TestBinaryDoesNotLinkTestCode(t *testing.T) {
	out, err := osexec.Command("go", "list", "-deps", "blastmap/cmd/blastmap").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"blastmap/internal/fakegithub", "blastmap/internal/testdb", "testing"} {
		if strings.Contains("\n"+strings.ReplaceAll(string(out), "\r", ""), "\n"+bad+"\n") {
			t.Errorf("the binary links %s", bad)
		}
	}
}

func TestRateLimitHint(t *testing.T) {
	reset := time.Now().Add(time.Hour)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
		http.Error(w, `{"message":"API rate limit exceeded"}`, http.StatusForbidden)
	}))
	defer srv.Close()
	t.Setenv("GITHUB_API_URL", srv.URL)
	t.Setenv("GH_TOKEN", "")
	for token, hint := range map[string]bool{"": true, "some-token": false} {
		t.Setenv("GITHUB_TOKEN", token)
		code, _, errs := exec("scan", "acme/sdk")
		if code != 2 || !strings.Contains(errs, "resets at "+reset.Add(time.Second).UTC().Format(time.RFC3339)) {
			t.Errorf("token %q: %d %s", token, code, errs)
		}
		if strings.Contains(errs, "GITHUB_TOKEN") != hint {
			t.Errorf("token %q: %s", token, errs)
		}
	}
}

func TestFix(t *testing.T) {
	d := fakegithub.NewDemo()
	srv := httptest.NewServer(d)
	defer srv.Close()
	t.Setenv("GITHUB_API_URL", srv.URL)
	t.Setenv("GITHUB_TOKEN", "")
	t.Setenv("GH_TOKEN", "")
	dir := t.TempDir()
	file := filepath.Join(dir, ".github", "workflows", "release.yml")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	before := strings.ReplaceAll(d.Read(d.SDK, "main", ".github/workflows/release.yml"), "\n", "\r\n")
	if err := os.WriteFile(file, []byte(before), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	sha := d.Ref(d.Upstream, "refs/tags/v3.1.0")
	line := "      - uses: cool-actions/publish-helper@" + sha + " # v3.1.0\r\n"

	code, diff, errs := exec("fix", dir)
	if code != 0 || !strings.Contains(diff, "\n+"+line) || !strings.Contains(errs, "1 line in 1 file would change") {
		t.Errorf("%d\n%s\n%s", code, diff, errs)
	}
	if read() != before {
		t.Fatal("the file changed without --write")
	}
	if code, _, errs = exec("fix", dir, "--write"); code != 0 {
		t.Fatal(errs)
	}
	if want := strings.Replace(before, "      - uses: cool-actions/publish-helper@v3\r\n", line, 1); read() != want {
		t.Errorf("got\n%s", read())
	}
	if code, diff, errs = exec("fix", dir); code != 0 || diff != "" || !strings.Contains(errs, "nothing to change") {
		t.Errorf("second run: %d %q %s", code, diff, errs)
	}
	// A repo on GitHub is only shown.
	if code, _, _ = exec("fix", "acme/sdk", "--write"); code != 2 {
		t.Errorf("--write on GitHub: %d", code)
	}
	if code, diff, errs = exec("fix", "acme/sdk"); code != 0 || !strings.Contains(diff, sha) {
		t.Errorf("%d %s %s", code, diff, errs)
	}
}

func TestReview(t *testing.T) {
	d := fakegithub.NewDemo()
	d.AddRepo("acme", "quiet", false, map[string]string{"README.md": "Test data\n"})
	srv := httptest.NewServer(d)
	defer srv.Close()
	t.Setenv("GITHUB_API_URL", srv.URL)
	t.Setenv("GITHUB_TOKEN", d.UserToken("olivia"))
	t.Setenv("GH_TOKEN", "")
	for name, args := range map[string][]string{
		"review-web.txt": {"acme/web"}, "review-sdk.txt": {"acme/sdk"}, "review-limit.txt": {"acme/web", "--limit", "1", "--verbose"},
	} {
		code, out, errs := exec(append([]string{"review"}, args...)...)
		if code != 0 {
			t.Fatalf("%s: %s", name, errs)
		}
		golden(t, name, out)
	}
	code, out, _ := exec("review", "acme/web", "--format", "json")
	var v struct {
		Pulls []struct {
			Number int
			Risk   struct{ Score int }
		}
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil || code != 0 || len(v.Pulls) != 3 || v.Pulls[0].Number != 1 || v.Pulls[0].Risk.Score == 0 {
		t.Errorf("%v %d %+v", err, code, v)
	}
	if code, out, _ = exec("review", "acme/quiet"); code != 0 || out != "acme/quiet has no open pull requests.\n" {
		t.Errorf("%d %q", code, out)
	}
	for _, bad := range [][]string{{"."}, {"acme/web@main"}, {"acme/web", "--limit", "0"}, {"acme/web", "-f", "xml"}, {"acme/none"}} {
		if code, _, errs := exec(append([]string{"review"}, bad...)...); code != 2 || errs == "" {
			t.Errorf("%v: %d %q", bad, code, errs)
		}
	}
}
