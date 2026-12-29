package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const mit = "Copyright (c) A\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof this software"

func write(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestTexts(t *testing.T) {
	dir := write(t, map[string]string{
		"LICENSE": "one  \r\ntwo\r\n", "License-MIT.txt": "three", "LICENCE.md": "four", "NOTICE": "five", "COPYING": "one\ntwo",
		"license.go": "package x", "licenses.js": "x", "license-update.mjs.txt.go": "x", "README.md": "x", "NOTICE.txt/x": "x",
	})
	got, err := texts(dir)
	if err != nil || strings.Join(got, "|") != "one\ntwo|four|three|five" {
		t.Errorf("%q %v", got, err)
	}
}

func TestComments(t *testing.T) {
	copied := "package x\n\n// Taken from y.\n//\n// Copyright (c) A\n//\n// Permission is hereby granted, free of charge, to any person obtaining a copy\n// of this software\n\nimport \"fmt\"\n"
	for name, tt := range map[string]struct {
		src  string
		have []string
		want string
	}{
		"copied code":   {copied, []string{"Apache"}, "Taken from y.\n\n" + mit},
		"known already": {strings.Replace(copied, "// Taken from y.\n//\n", "", 1), []string{"MIT\n\n" + strings.ReplaceAll(mit, "\n", "\n  ")}, ""},
		"in a string":   {"package x\n\nconst s = `Permission is hereby granted`\n", nil, ""},
		"no licence":    {"package x\n\n// Copyright (c) A\n", nil, ""},
	} {
		got, err := comments([]byte(tt.src), tt.have)
		if err != nil || strings.Join(got, "|") != tt.want {
			t.Errorf("%s: %q %v, want %q", name, got, err, tt.want)
		}
	}
	if _, err := comments([]byte("Permission is hereby granted"), nil); err == nil {
		t.Error("a file that cannot be read must not be skipped")
	}
}

func TestLicences(t *testing.T) {
	for _, tt := range []struct{ text, want, err string }{
		{mit, "MIT", ""},
		{"Redistribution and use in source\nand binary forms, with or without", "BSD", ""},
		{"covered by two licenses\n" + mit + "\nLicensed under the Apache License, Version 2.0 (the", "Apache-2.0, MIT", ""},
		{"                  GNU GENERAL PUBLIC\n LICENSE Version 3", "", "GNU GENERAL PUBLIC LICENSE"},
		{mit + "\nparts are under the Mozilla Public License", "", "Mozilla Public License"},
		{"All rights reserved.", "", "no known licence"},
		{"", "", "no known licence"},
	} {
		got, err := licences([]string{tt.text})
		if got != tt.want || (err == nil) != (tt.err == "") || err != nil && !strings.Contains(err.Error(), tt.err) {
			t.Errorf("%.40q: %q %v, want %q and an error with %q", tt.text, got, err, tt.want, tt.err)
		}
	}
}

func TestWebLibraries(t *testing.T) {
	lock := `{"packages": {"": {}, "node_modules/a": {"version": "2.0.0"}, "node_modules/a/node_modules/@x/b": {"version": "1.0.0"},
		"node_modules/tool": {"dev": true}, "node_modules/types": {"devOptional": true}}}`
	web := write(t, map[string]string{"package-lock.json": lock, "node_modules/a/LICENSE": mit, "node_modules/a/node_modules/@x/b/LICENSE": mit})
	for name, tt := range map[string]struct{ file, want, err string }{
		"checked version": {"a@2.0.0/inner.txt", "@x/b (npm), a (npm), inner (inside a)", ""},
		"new version":     {"a@1.9.0/inner.txt", "", "a changed from 1.9.0 to 2.0.0"},
		"gone":            {"c@1.0.0/inner.txt", "", "c is not used any more"},
		"bad name":        {"a/inner.txt", "", "package@version"},
	} {
		t.Run(name, func(t *testing.T) {
			libs, err := webLibraries(web, write(t, map[string]string{tt.file: mit}))
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Errorf("error %v, want %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			text, err := render(libs)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range strings.Split(tt.want, ", ") {
				if !strings.Contains(text, w) {
					t.Errorf("%q is missing in\n%s", w, text)
				}
			}
			if len(libs) != 3 || strings.Count(text, "Copyright (c) A") != 1 {
				t.Errorf("%d libraries, and a shared text must appear once:\n%s", len(libs), text)
			}
		})
	}
}

func TestRenderNeedsALicence(t *testing.T) {
	if _, err := render([]library{{"good", []string{mit}}, {"bad", nil}}); err == nil || !strings.Contains(err.Error(), "bad: no known licence") {
		t.Errorf("%v", err)
	}
}
