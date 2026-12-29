// Command notices writes THIRD_PARTY_NOTICES.txt: the licences of everything
// that is part of a released binary. MIT, BSD and Apache-2.0 ask for that.
//
//	go run ./scripts/notices          writes the file
//	go run ./scripts/notices -check   fails when the file is out of date
//
// Run it in the root of the repository, after "npm --prefix web ci". It fails
// when a library has no licence text, or one that is not on the list below, so
// that a person looks at it.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const output = "THIRD_PARTY_NOTICES.txt"

// targets are the systems of .goreleaser.yaml. Some libraries are only used on one.
var targets = []string{"linux/amd64", "linux/arm64", "darwin/amd64", "darwin/arm64", "windows/amd64", "windows/arm64"}

func main() {
	check := flag.Bool("check", false, "only compare with the existing file")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	err := run(ctx, *check)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, check bool) error {
	libs, err := goLibraries(ctx)
	if err != nil {
		return err
	}
	web, err := webLibraries("web", "scripts/notices/embedded")
	if err != nil {
		return err
	}
	text, err := render(append(libs, web...))
	if err != nil {
		return err
	}
	if !check {
		return os.WriteFile(output, []byte(text), 0o644) //nolint:gosec // a public file
	}
	old, err := os.ReadFile(output)
	if err != nil {
		return err
	}
	if clean(old) != clean([]byte(text)) {
		return errors.New(output + " is out of date; run: go run ./scripts/notices")
	}
	return nil
}

// library is one Go module or npm package with its licence and notice texts.
type library struct {
	name  string
	texts []string
}

func goLibraries(ctx context.Context) ([]library, error) {
	root, err := exec.CommandContext(ctx, "go", "env", "GOROOT").Output()
	if err != nil {
		return nil, err
	}
	std, err := texts(strings.TrimSpace(string(root)))
	if err != nil {
		return nil, err
	}
	if len(std) == 0 {
		return nil, errors.New("this Go installation has no LICENSE file")
	}
	lists := make([]string, len(targets))
	errs := make([]error, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() {
			system, arch, _ := strings.Cut(t, "/")
			cmd := exec.CommandContext(ctx, "go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Dir}}\t{{$.Dir}}\t{{join $.GoFiles \"|\"}}{{end}}{{end}}", "./cmd/blastmap") //nolint:gosec // fixed arguments
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+system, "GOARCH="+arch)
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			lists[i], errs[i] = string(out), err
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	dirs := map[string][]string{} // folders with code that is used, by module
	files := map[string][]string{}
	for _, l := range lists {
		for line := range strings.Lines(l) {
			f := strings.Split(strings.TrimSpace(line), "\t")
			if len(f) != 4 {
				continue
			}
			for name := range strings.SplitSeq(f[3], "|") {
				if p := filepath.Join(f[2], name); name != "" && !slices.Contains(files[f[0]], p) {
					files[f[0]] = append(files[f[0]], p)
				}
			}
			// A library can contain code of others, with a licence of its own next
			// to it. So every folder from the package up to the module counts.
			for d := f[2]; ; d = filepath.Dir(d) {
				if !slices.Contains(dirs[f[0]], d) {
					dirs[f[0]] = append(dirs[f[0]], d)
				}
				if d == f[1] || len(d) < len(f[1]) {
					break
				}
			}
		}
	}
	libs := []library{{"The Go standard library", std}}
	for name, ds := range dirs {
		slices.Sort(ds)
		t, err := texts(ds...)
		if err != nil {
			return nil, err
		}
		slices.Sort(files[name])
		for _, f := range files[name] {
			b, err := os.ReadFile(f) //nolint:gosec // named by go list
			if err != nil {
				return nil, err
			}
			more, err := comments(b, t)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f, err)
			}
			t = append(t, more...)
		}
		libs = append(libs, library{name, t})
	}
	return libs, nil
}

var whole = regexp.MustCompile(`Redistribution and use in source and binary forms|Permission is hereby granted`)

// comments returns licences that are written in the comments of a Go file and
// are not part of the texts already. That is how code copied from another
// project usually says where it is from.
func comments(src []byte, have []string) ([]string, error) {
	if !whole.Match(src) {
		return nil, nil // most files, and parsing is slow
	}
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, c := range f.Comments {
		t := clean([]byte(c.Text()))
		covers := func(h string) bool { return strings.Contains(oneLine(h), oneLine(t)) }
		if whole.MatchString(oneLine(t)) && !slices.ContainsFunc(have, covers) && !slices.ContainsFunc(out, covers) {
			out = append(out, t)
		}
	}
	return out, nil
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// webLibraries returns the packages that npm installs for production. All
// others only build or test the web UI, or contain only types.
//
// Some packages contain code of other projects and do not say so in their own
// licence file. A person looked for it, and the folder embedded has the texts
// that were found, by package and version. A new version has to be looked at
// again.
func webLibraries(dir, embedded string) ([]library, error) {
	b, err := os.ReadFile(filepath.Join(dir, "package-lock.json")) //nolint:gosec // a file of this repo
	if err != nil {
		return nil, err
	}
	var lock struct {
		Packages map[string]struct {
			Version          string
			Dev, DevOptional bool
		}
	}
	if err := json.Unmarshal(b, &lock); err != nil {
		return nil, err
	}
	checked := map[string]string{} // version by package
	found, err := os.ReadDir(embedded)
	if err != nil {
		return nil, err
	}
	for _, f := range found {
		i := strings.LastIndex(f.Name(), "@")
		if i < 1 {
			return nil, fmt.Errorf("%s/%s: the name has to be package@version", embedded, f.Name())
		}
		checked[f.Name()[:i]] = f.Name()[i+1:]
	}
	var libs []library
	for path, p := range lock.Packages {
		if path == "" || p.Dev || p.DevOptional {
			continue
		}
		name := path[strings.LastIndex(path, "node_modules/")+len("node_modules/"):]
		t, err := texts(filepath.Join(dir, filepath.FromSlash(path)))
		if err != nil {
			return nil, fmt.Errorf("%w (run \"npm --prefix web ci --ignore-scripts\" first)", err)
		}
		libs = append(libs, library{name + " (npm)", t})
		if v, ok := checked[name]; ok {
			if v != p.Version {
				return nil, fmt.Errorf("%s changed from %s to %s: look for code of other projects in it, then rename its folder in %s", name, v, p.Version, embedded)
			}
			inside, err := parts(name, filepath.Join(embedded, name+"@"+v))
			if err != nil {
				return nil, err
			}
			libs = append(libs, inside...)
			delete(checked, name)
		}
	}
	for name := range checked {
		return nil, fmt.Errorf("%s is not used any more, remove its folder in %s", name, embedded)
	}
	return libs, nil
}

// parts are the projects whose code is inside a package, one file each.
func parts(name, dir string) ([]library, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var libs []library
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(dir, f.Name())) //nolint:gosec // a file of this repo
		if err != nil {
			return nil, err
		}
		libs = append(libs, library{strings.TrimSuffix(f.Name(), ".txt") + " (inside " + name + ")", []string{clean(b)}})
	}
	return libs, nil
}

var legal = regexp.MustCompile(`(?i)^(licen[cs]es?|copying|notices?|copyright|patents)([-._][a-z0-9._-]*)?$`)

// texts reads the licence and notice files in the folders themselves.
func texts(dirs ...string) ([]string, error) {
	var out []string
	for _, d := range dirs {
		files, err := os.ReadDir(d)
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			ext := strings.ToLower(filepath.Ext(f.Name()))
			if f.IsDir() || !legal.MatchString(f.Name()) || ext == ".go" || ext == ".js" || ext == ".ts" {
				continue
			}
			b, err := os.ReadFile(filepath.Join(d, f.Name())) //nolint:gosec // folders come from go list and the lockfile
			if err != nil {
				return nil, err
			}
			if t := clean(b); t != "" && !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
	}
	return out, nil
}

// clean makes the result the same on every system.
func clean(b []byte) string {
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t\f")
	}
	return strings.Trim(strings.Join(lines, "\n"), "\n")
}

// known are the licences that fit a binary under Apache-2.0 without more work
// than repeating their text. Others need a decision, so they stop the program.
var known = []struct{ name, part string }{
	{"Apache-2.0", "Apache License Version 2.0"},
	{"Apache-2.0", "Licensed under the Apache License, Version 2.0"},
	{"BSD", "Redistribution and use in source and binary forms"},
	{"MIT", "Permission is hereby granted, free of charge, to any person obtaining a copy"},
	{"ISC", "Permission to use, copy, modify, and/or distribute this software for any purpose"},
	{"ISC", "Permission to use, copy, modify, and distribute this software for any purpose"},
}

var other = regexp.MustCompile(`GNU (AFFERO |LESSER |LIBRARY )?GENERAL PUBLIC LICENSE|Mozilla Public License|Eclipse Public License|Creative Commons|Business Source License|Server Side Public License`)

// licences names the licences in the texts of a library.
func licences(texts []string) (string, error) {
	var names []string
	for _, t := range texts {
		words := oneLine(t)
		if m := other.FindString(words); m != "" {
			return "", fmt.Errorf("it mentions %q", m)
		}
		for _, k := range known {
			if strings.Contains(words, k.part) && !slices.Contains(names, k.name) {
				names = append(names, k.name)
			}
		}
	}
	if len(names) == 0 {
		return "", errors.New("no known licence was found")
	}
	slices.Sort(names)
	return strings.Join(names, ", "), nil
}

const line = "================================================================================"

func render(libs []library) (string, error) {
	slices.SortFunc(libs, func(a, b library) int { return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name)) })
	var b strings.Builder
	b.WriteString("THIRD-PARTY NOTICES\n\n" +
		"BlastMap is licensed under the Apache License 2.0, see LICENSE. Its binaries also\n" +
		"contain the software below, which belongs to its authors and has its own licences.\n\n" +
		"This file is made by \"go run ./scripts/notices\". Do not edit it by hand.\n\n")
	var errs []error
	users := map[string][]string{} // libraries by text, because many share one
	var order []string
	for _, l := range libs {
		kind, err := licences(l.texts)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", l.name, err))
			continue
		}
		fmt.Fprintf(&b, "  %-52s %s\n", l.name, kind)
		for _, t := range l.texts {
			if users[t] == nil {
				order = append(order, t)
			}
			users[t] = append(users[t], l.name)
		}
	}
	for _, t := range order {
		fmt.Fprintf(&b, "\n%s\n%s\n%s\n\n%s\n", line, strings.Join(users[t], "\n"), line, t)
	}
	return b.String(), errors.Join(errs...)
}
