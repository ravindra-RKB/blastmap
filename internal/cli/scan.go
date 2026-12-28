package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"blastmap/internal/analyze"
	"blastmap/internal/finding"
	"blastmap/internal/report"
	"blastmap/internal/rules"
	"blastmap/internal/scan"
	"blastmap/internal/source"
)

type scanFlags struct {
	format, output string
	min, failOn    string
	rulesDir, repo string
	defaultPerms   string
	transitive     bool
	verbose        bool
	withGraph      bool
	noColor        bool
	followActions  bool
}

func scanCmd() *cobra.Command {
	var f scanFlags
	c := &cobra.Command{
		Use:   "scan <path or owner/repo> [more...]",
		Short: "Scan one or more repositories and print attack paths",
		Long: `Scan reads workflow files, local actions and package manifests, and prints the
paths an attacker could take, each step with its file and line.

A target is a local folder, or owner/repo (optionally owner/repo@ref) on GitHub.
Public repositories work without a token. Set GITHUB_TOKEN for private ones and
for a higher rate limit. When several targets are given, paths can cross them.

Exit codes: 0 no finding at or above --fail-on, 1 at least one, 2 error.`,
		Example: "  blastmap scan .\n  blastmap scan cli/cli --format sarif --output blastmap.sarif\n  blastmap scan ./api ./sdk",
		Args:    cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args, f)
		},
	}
	fl := c.Flags()
	fl.StringVarP(&f.format, "format", "f", "text", "output format: text, json or sarif")
	fl.StringVarP(&f.output, "output", "o", "", "write to a file instead of standard output")
	fl.StringVar(&f.min, "min-severity", "low", "hide findings below: critical, high, medium, low or note (text output)")
	fl.StringVar(&f.failOn, "fail-on", "high", "exit with 1 at or above: critical, high, medium, low, note or never")
	fl.StringVar(&f.rulesDir, "rules", "", "folder with extra .rego rules")
	fl.StringVar(&f.repo, "repo", "", "owner/name of a local folder, when it has no GitHub remote")
	fl.StringVar(&f.defaultPerms, "default-permissions", "", "token scope of jobs without a permissions block: read or write (default: unknown)")
	fl.BoolVar(&f.transitive, "transitive", false, "include indirect npm dependencies")
	fl.BoolVarP(&f.verbose, "verbose", "v", false, "list every target and everything that was not analyzed")
	fl.BoolVar(&f.withGraph, "graph", false, "include the whole graph in JSON output")
	fl.BoolVar(&f.noColor, "no-color", false, "disable colors")
	fl.BoolVar(&f.followActions, "follow-actions", false, "for local folders: download the definition of each remote action to find the actions it calls (always on for GitHub targets)")
	return c
}

func runScan(ctx context.Context, stdout, stderr io.Writer, args []string, f scanFlags) (err error) {
	minSev, err := parseSeverity(f.min)
	if err != nil {
		return fmt.Errorf("--min-severity: %w", err)
	}
	failSev := finding.Severity("")
	if f.failOn != "never" {
		if failSev, err = parseSeverity(f.failOn); err != nil {
			return fmt.Errorf("--fail-on: %w", err)
		}
	}
	switch f.defaultPerms {
	case "", "read", "write":
	default:
		return fmt.Errorf("--default-permissions must be read or write")
	}
	switch f.format {
	case "text", "json", "sarif":
	default:
		return fmt.Errorf("unknown format %q", f.format)
	}
	if f.repo != "" {
		if len(args) != 1 {
			return fmt.Errorf("--repo works with a single folder")
		}
		if _, ref, ok := source.ParseSlug(f.repo); !ok || ref != "" {
			return fmt.Errorf("--repo must look like owner/name")
		}
	}
	custom, err := readRules(f.rulesDir)
	if err != nil {
		return err
	}
	engine, err := rules.New(custom)
	if err != nil {
		return err
	}

	l := &loader{stderr: stderr, follow: f.followActions}
	var inputs []analyze.Input
	var gaps []analyze.Gap
	for _, target := range args {
		files, resolve, err := l.load(ctx, target)
		if err != nil {
			return fmt.Errorf("%s: %w", target, err)
		}
		if f.repo != "" {
			files.Repo = f.repo
		}
		gaps = append(gaps, files.Gaps...)
		inputs = append(inputs, analyze.Input{
			Repo: files.Repo, Commit: files.Commit, Files: files.Data, Actions: resolve,
			DefaultPermissions: f.defaultPerms, Transitive: f.transitive,
		})
	}
	evalCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rep, err := scan.Run(evalCtx, inputs, engine)
	if err != nil {
		return err
	}
	rep.Gaps = l.unopened(append(gaps, rep.Gaps...), inputs, rep)

	out, color := stdout, false
	if f.output != "" {
		file, err := os.Create(f.output)
		if err != nil {
			return err
		}
		defer func() {
			if cerr := file.Close(); err == nil {
				err = cerr
			}
		}()
		out = file
	} else {
		color = !f.noColor && os.Getenv("NO_COLOR") == "" && isTerminal(stdout)
	}
	switch f.format {
	case "text":
		err = report.Text(out, rep, report.Options{Color: color, Min: minSev, Verbose: f.verbose})
	case "json":
		err = report.JSON(out, rep, version(), f.withGraph)
	case "sarif":
		err = report.SARIF(out, rep, version())
	}
	if err != nil {
		return err
	}
	if failSev != "" {
		for i := range rep.Findings {
			if rep.Findings[i].Ignored == nil && rep.Findings[i].Severity.Rank() >= failSev.Rank() {
				return errFindings
			}
		}
	}
	return nil
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func parseSeverity(s string) (finding.Severity, error) {
	v := finding.Severity(strings.ToLower(s))
	if v.Rank() == 0 {
		return "", fmt.Errorf("unknown severity %q", s)
	}
	return v, nil
}

func readRules(dir string) (map[string]string, error) {
	if dir == "" {
		return nil, nil
	}
	names, err := filepath.Glob(filepath.Join(dir, "*.rego"))
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, n := range names {
		if strings.HasSuffix(n, "_test.rego") {
			continue
		}
		b, err := os.ReadFile(n) //nolint:gosec // the user names this folder on the command line
		if err != nil {
			return nil, err
		}
		out[filepath.ToSlash(n)] = string(b)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no .rego files in %s", dir)
	}
	return out, nil
}

func rulesCmd() *cobra.Command {
	return &cobra.Command{
		Use: "rules", Short: "List the built-in rules", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			e, err := rules.New(nil)
			if err != nil {
				return err
			}
			list := append([]rules.Rule{}, e.Rules()...)
			sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
			for _, r := range list {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n  %s\n  fix: %s\n", r.ID, r.Title, r.Help); err != nil {
					return err
				}
			}
			return nil
		},
	}
}
