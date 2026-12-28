package lockfile

import (
	"errors"
	"os"
	"testing"
)

func read(t testing.TB) []byte {
	b, err := os.ReadFile("../../testdata/repos/pinning/.github/workflows/actions.lock")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestLookup(t *testing.T) {
	f, err := Parse(read(t))
	if err != nil {
		t.Fatal(err)
	}
	const locked = ".github/workflows/locked.yml"
	tests := []struct {
		workflow, uses string
		want           bool
	}{
		{locked, "third/by-tag@v1", true},
		{locked, "Third/By-Tag@v1", true},
		{locked, "third/by-tag/sub/dir@v1", true},
		{locked, "third/by-tag@V1", false},
		{locked, "third/by-tag@v2", false},
		{".github/workflows/unlocked.yml", "third/by-tag@v1", false},
	}
	for _, tt := range tests {
		if _, ok := f.Lookup(tt.workflow, tt.uses); ok != tt.want {
			t.Errorf("Lookup(%s, %s) = %v, want %v", tt.workflow, tt.uses, ok, tt.want)
		}
	}
	var none *File
	if none.Onboarded(locked) {
		t.Error("a missing lockfile must not lock anything")
	}
}

func TestParseRejects(t *testing.T) {
	if _, err := Parse([]byte("version: v1.0.0\n")); !errors.Is(err, ErrVersion) {
		t.Errorf("new version: %v", err)
	}
	for _, s := range []string{"", "[", "version: v0.0.3\ndependencies: {a/b@v1: {commit: main}}"} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("Parse(%q) succeeded", s)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(read(f))
	f.Fuzz(func(_ *testing.T, b []byte) {
		if l, err := Parse(b); err == nil {
			l.Lookup("a", "b/c@d")
		}
	})
}
