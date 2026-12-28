package manifest

import (
	"reflect"
	"testing"
)

func TestParseNPM(t *testing.T) {
	p, err := ParseNPM([]byte(`{
  "name": "@a/b",
  "private": "true",
  "dependencies": {
    "x": "^1.0.0",
    "local": "workspace:*",
    "odd": 5
  },
  "devDependencies": { "y": "2.0.0" },
  "scripts": { "release": "npm publish" }
}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Dependency{{"x", "^1.0.0", false, 5}, {"y", "2.0.0", true, 9}}
	if p.Name != "@a/b" || !p.Private || p.NameLine != 2 || !reflect.DeepEqual(p.Deps, want) || p.Scripts["release"] != "npm publish" {
		t.Errorf("got %+v", p)
	}
	if _, err := ParseNPM([]byte(`{"dependencies": ["x"], "name": "n"}`)); err != nil {
		t.Errorf("a wrong type in one field must not lose the file: %v", err)
	}
}

func TestParseNPMLock(t *testing.T) {
	got, err := ParseNPMLock([]byte(`{"lockfileVersion": 3, "packages": {
  "": {"dependencies": {"a": "^1"}},
  "packages/w": {"devDependencies": {"c": "1"}},
  "node_modules/a": {"version": "1.2.3"},
  "node_modules/a/node_modules/b": {"version": "2.0.0"},
  "node_modules/b": {"version": "1.0.0"},
  "node_modules/c": {"version": "1.0.0"},
  "node_modules/w": {"link": true}
}}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Locked{{"a", "1.2.3", true}, {"b", "1.0.0", false}, {"b", "2.0.0", false}, {"c", "1.0.0", true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if _, err := ParseNPMLock([]byte(`{"lockfileVersion": 1, "dependencies": {}}`)); err == nil {
		t.Error("version 1 must be reported, not read as empty")
	}
}

func TestParsePyProject(t *testing.T) {
	p, err := ParsePyProject([]byte("[project]\nname = \"My_Pkg.x\"\ndependencies = [\n  \"requests[socks]>=2\",\n  \"NumPy\",\n]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "my-pkg-x" || len(p.Deps) != 2 || p.Deps[0].Name != "requests" || p.Deps[0].Line != 4 || p.Deps[1].Name != "numpy" {
		t.Errorf("got %+v", p)
	}
}

func FuzzManifests(f *testing.F) {
	f.Add([]byte(`{"name":"a","dependencies":{"b":"1"}}`))
	f.Add([]byte(`{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1"}}}`))
	f.Add([]byte("[project]\nname='a'\n"))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = ParseNPM(b)
		_, _ = ParseNPMLock(b)
		_, _ = ParsePyProject(b)
	})
}
