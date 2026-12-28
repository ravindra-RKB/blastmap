package workflow

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const sample = `name: Sample
"on":
  push:
    branches: [main]
  pull_request_target:
    types: [labeled]
permissions: read-all
env:
  A: ${{ secrets.A }}
jobs:
  build:
    strategy:
      matrix:
        os: [linux, windows]
        include:
          - os: mac
            env: prod
    runs-on: ${{ matrix.os }}
    environment:
      name: ${{ matrix.env }}
    steps:
      - uses: actions/checkout@v7 # v7.0.1
      - name: literal
        run: |
          one
          two
      - run: >
          folded
          text
      - run: single line
`

func TestParse(t *testing.T) {
	w, err := Parse("w.yml", []byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Problems) != 0 {
		t.Errorf("problems: %v", w.Problems)
	}
	if len(w.Triggers) != 2 || w.Triggers[1].Event != "pull_request_target" || w.Triggers[1].Types[0] != "labeled" || w.Triggers[1].Line != 5 {
		t.Errorf("triggers: %+v", w.Triggers)
	}
	if w.Permissions == nil || w.Permissions.All != "read-all" || w.Permissions.Line != 7 {
		t.Errorf("permissions: %+v", w.Permissions)
	}
	j := w.Jobs[0]
	if j.Line != 11 || !j.HasMatrix || strings.Join(j.Matrix["os"], ",") != "linux,windows,mac" || j.Matrix["env"][0] != "prod" {
		t.Errorf("job: %+v", j)
	}
	if j.Steps[0].UsesComment != "v7.0.1" || j.Steps[0].UsesLine != 22 {
		t.Errorf("uses: %+v", j.Steps[0])
	}
	lit := j.Steps[1]
	if got := lit.RunLineAt(strings.Index(lit.Run, "two")); got != 26 {
		t.Errorf("literal block line = %d, want 26", got)
	}
	if got := j.Steps[2].RunLineAt(8); got != 27 {
		t.Errorf("folded block line = %d, want the line of the key, 27", got)
	}
	if got := j.Steps[3].RunLineAt(3); got != 30 {
		t.Errorf("plain line = %d, want 30", got)
	}
}

func TestParseAnchors(t *testing.T) {
	w, err := Parse("w.yml", []byte("on: push\njobs:\n  a: &a\n    runs-on: x\n    steps: &s\n      - run: echo\n  b: *a\n  c:\n    <<: *a\n    steps: *s\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(w.Jobs) != 3 || len(w.Jobs[1].Steps) != 1 || w.Jobs[2].RunsOn[0] != "x" {
		t.Errorf("anchors were not resolved: %+v", w.Jobs)
	}
}

func TestParseHostile(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x,x]\n"
	for c := 'b'; c <= 'i'; c++ {
		p := string(c - 1)
		bomb += string(c) + ": &" + string(c) + " [" + strings.TrimSuffix(strings.Repeat("*"+p+",", 10), ",") + "]\n"
	}
	tests := []struct {
		name, in string
		want     error
	}{
		{"alias bomb", bomb, errBudget},
		{"deep nesting", strings.Repeat("[", 5000), nil},
		{"self alias", "a: &a [*a]", nil},
		{"too large", strings.Repeat("#", MaxFileSize+1), ErrTooLarge},
		{"empty", "", nil},
		{"list", "- a", nil},
		{"binary", "\x00\x01\x02", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse("w.yml", []byte(tt.in))
			if err == nil {
				t.Fatal("no error")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func seeds(f *testing.F, pattern string) {
	files, _ := filepath.Glob(filepath.Join("..", "..", "testdata", "repos", pattern))
	if len(files) == 0 {
		f.Fatal("no seed files for " + pattern)
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
}

func FuzzParse(f *testing.F) {
	seeds(f, "*/.github/workflows/*.yml")
	f.Fuzz(func(t *testing.T, b []byte) {
		w, err := Parse("w.yml", b)
		if err != nil {
			return
		}
		for _, j := range w.Jobs {
			for _, s := range j.Steps {
				for _, sp := range FindExprs(s.Run) {
					if s.RunLineAt(sp.Start) < 1 {
						t.Fatal("line below 1")
					}
				}
			}
		}
	})
}

func FuzzParseAction(f *testing.F) {
	seeds(f, "*/.github/actions/*/action.yml")
	f.Fuzz(func(_ *testing.T, b []byte) { _, _ = ParseAction("action.yml", b) })
}
