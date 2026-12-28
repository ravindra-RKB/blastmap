package npmdiff

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"strings"
	"testing"
	"time"
)

type entry struct {
	name, body, link string
	kind             byte
}

// archive builds a package. All packages in these tests are made up, and the
// code in them does nothing because nobody runs it.
func archive(t testing.TB, list ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, e := range list {
		h := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: tar.TypeReg, Linkname: e.link}
		if e.kind != 0 {
			h.Typeflag, h.Size = e.kind, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			if _, err := io.WriteString(tw, e.body); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func pkg(files ...string) []entry {
	var out []entry
	for i := 0; i < len(files); i += 2 {
		out = append(out, entry{name: "package/" + files[i], body: files[i+1]})
	}
	return out
}

func TestUnpackBlocks(t *testing.T) {
	ok := entry{name: "package/package.json", body: `{"name": "x"}`}
	for _, tt := range []struct {
		name string
		e    entry
		want string
	}{
		{"parent folder", entry{name: "package/../../etc/passwd", body: "x"}, "leaves the package folder"},
		{"only parents", entry{name: "../x", body: "x"}, "leaves the package folder"},
		{"absolute", entry{name: "/etc/passwd", body: "x"}, "absolute path"},
		{"windows drive", entry{name: "C:/Windows/x", body: "x"}, "Windows path"},
		{"backslash", entry{name: `package/..\..\x`, body: "x"}, "Windows path"},
		{"symlink", entry{name: "package/a", kind: tar.TypeSymlink, link: "/etc/passwd"}, "is a link to /etc/passwd"},
		{"hard link", entry{name: "package/a", kind: tar.TypeLink, link: "package/package.json"}, "is a link"},
		{"device", entry{name: "package/a", kind: tar.TypeChar}, "special file"},
		{"pipe", entry{name: "package/a", kind: tar.TypeFifo}, "special file"},
		{"control characters", entry{name: "package/a\x1b[2Jb", body: "x"}, "control characters"},
		{"no folder", entry{name: "loose", body: "x"}, "outside of the package folder"},
		{"long name", entry{name: "package/" + strings.Repeat("a", 2000), body: "x"}, "no usable name"},
		{"same name twice", entry{name: "package/package.json", body: `{}`}, "twice"},
		{"same name twice, other spelling", entry{name: "package/./package.json", body: `{}`}, "twice"},
		{"upper case", entry{name: "package/Package.json", body: `{}`}, "only in upper and lower case"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, err := Unpack(bytes.NewReader(archive(t, ok, tt.e)), DefaultLimits)
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Blocked) != 1 || !strings.Contains(c.Blocked[0].Reason, tt.want) {
				t.Errorf("blocked = %+v, want %q", c.Blocked, tt.want)
			}
			for _, f := range c.Files {
				if strings.Contains(f.Path, "..") || strings.HasPrefix(f.Path, "/") {
					t.Errorf("file %q", f.Path)
				}
			}
		})
	}
}

func TestUnpackLimits(t *testing.T) {
	small := Limits{Unpacked: 1 << 20, Files: 10, Scan: 1000, Time: time.Minute}
	many := []entry{}
	for i := range 20 {
		many = append(many, entry{name: "package/f" + strings.Repeat("x", i), body: "x"})
	}
	var endless bytes.Buffer
	zw := gzip.NewWriter(&endless)
	if _, err := zw.Write(make([]byte, 64<<20)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	good := archive(t, pkg("package.json", "{}", "a.js", "x")...)
	for _, tt := range []struct {
		name string
		data []byte
		lim  Limits
		want string
	}{
		{"zip bomb", archive(t, entry{name: "package/a.js", body: strings.Repeat("\x00", 40<<20)}), small, "too large"},
		{"just above the limit", archive(t, entry{name: "package/a.bin", body: strings.Repeat("\x00", 1<<20)}, entry{name: "package/b.bin", body: "x"}), small, "too large"},
		{"many files", archive(t, many...), small, "more than 10 files"},
		{"time", archive(t, entry{name: "package/a", body: strings.Repeat("x", 1<<20)}), Limits{1 << 30, 10, 1000, -1}, "too long"},
		{"not gzip", []byte("hello"), small, "not a gzip file"},
		{"cut off", good[:len(good)/2], small, "read"},
		{"empty", nil, small, "not a gzip file"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Unpack(bytes.NewReader(tt.data), tt.lim); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
	// Zeros are an empty archive. That is odd, but it ends quickly.
	if c, err := Unpack(&endless, small); err != nil || len(c.Files) != 0 || len(c.Gaps) == 0 {
		t.Errorf("%+v %v", c, err)
	}
	c, err := Unpack(bytes.NewReader(archive(t, pkg("package.json", "{}", "big.js", strings.Repeat("eval(1);", 1000))...)), small)
	if err != nil || len(c.Gaps) != 1 || c.Files[0].Size != 8000 || len(c.Files[0].Signals) != 0 {
		t.Errorf("%+v %v", c, err)
	}
}

func TestUnpackKinds(t *testing.T) {
	c, err := Unpack(bytes.NewReader(archive(t, pkg(
		"package.json", "\xef\xbb\xbf"+`{"scripts": {"postinstall": "node x"}}`,
		"cli", "#!/usr/bin/env node\neval(1)",
		"run", "#!/bin/sh\ncurl -s http://a.example\n",
		"lib/a.d.ts", "declare function eval(x: string): any; eval(1)",
		"lib/a.node", "whatever",
		"tool", "\x7fELF....",
		"readme.md", "eval(1)",
		"binding.gyp", "{'x': '<!(node -p 1)'}",
		"m.wasm", "\x00asm....",
	)...)), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range c.Files {
		s := f.Path + "=" + f.Type
		for _, x := range f.Signals {
			s += "+" + x.Kind
		}
		got = append(got, s)
	}
	want := "binding.gyp=json+process cli=js+generated lib/a.d.ts=types lib/a.node=native m.wasm=wasm package.json=json readme.md=other run=shell+address+network tool=native"
	if strings.Join(got, " ") != want {
		t.Errorf("got  %s\nwant %s", strings.Join(got, " "), want)
	}
	for _, f := range c.Files {
		if f.Path == "readme.md" && (len(f.IfLoaded) != 1 || len(f.Signals) != 0) {
			t.Errorf("node runs any file name as JavaScript, so it needs a look: %+v", f)
		}
	}
	if c.Manifest == nil || c.Manifest.Scripts["postinstall"] != "node x" {
		t.Errorf("manifest = %+v", c.Manifest)
	}
}

func FuzzUnpack(f *testing.F) {
	f.Add(archive(f, pkg("package.json", "{}", "a.js", "eval(1)")...))
	f.Add(archive(f, entry{name: "package/a", kind: tar.TypeSymlink, link: "/x"}))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Unpack(bytes.NewReader(data), Limits{1 << 20, 100, 1 << 16, 5 * time.Second})
		if err != nil {
			return
		}
		for _, x := range c.Files {
			if strings.HasPrefix(x.Path, "/") || strings.Contains("/"+x.Path+"/", "/../") {
				t.Errorf("path %q", x.Path)
			}
		}
	})
}
