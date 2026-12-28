package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"blastmap/internal/analyze"
	"blastmap/internal/fix"
	"blastmap/internal/report"
	"blastmap/internal/rules"
	"blastmap/internal/scan"
)

type fixFlags struct {
	opt   fix.Options
	write bool
}

func fixCmd() *cobra.Command {
	var f fixFlags
	c := &cobra.Command{
		Use:   "fix <path or owner/repo>",
		Short: "Show a diff that pins actions and removes unused write permissions",
		Long: `Fix prints a diff and changes nothing. With --write it edits the files of a local
folder. It never commits, pushes or opens a pull request.

Third-party actions are pinned to the commit that their tag points to right now,
with the version in a comment. BlastMap does not review that commit.

GitHub is asked for the commits, about three requests per action. Without
GITHUB_TOKEN it allows 60 requests per hour.`,
		Example: "  blastmap fix .\n  blastmap fix . --write\n  blastmap fix . --permissions=false --all-actions",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFix(cmd.Context(), cmd.OutOrStdout(), cmd.ErrOrStderr(), args[0], f)
		},
	}
	c.Flags().BoolVar(&f.opt.Pin, "pin", true, "pin actions to full commit SHAs")
	c.Flags().BoolVar(&f.opt.Permissions, "permissions", true, "lower write permissions that no recognized step uses")
	c.Flags().BoolVar(&f.opt.AllActions, "all-actions", false, "also pin actions of GitHub and of the own organization")
	c.Flags().BoolVar(&f.write, "write", false, "edit the files of a local folder")
	return c
}

func runFix(ctx context.Context, stdout, stderr io.Writer, target string, f fixFlags) error {
	if !f.opt.Pin && !f.opt.Permissions {
		return errors.New("nothing to do: both --pin and --permissions are off")
	}
	st, err := os.Stat(target)
	local := err == nil && st.IsDir()
	if f.write && !local {
		return errors.New("--write works only with a local folder")
	}
	l := &loader{stderr: stderr}
	files, _, err := l.load(ctx, target)
	if err != nil {
		return fmt.Errorf("%s: %w", target, err)
	}
	engine, err := rules.New(nil)
	if err != nil {
		return err
	}
	evalCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	rep, err := scan.Run(evalCtx, []analyze.Input{{Repo: files.Repo, Commit: files.Commit, Files: files.Data}}, engine)
	if err != nil {
		return err
	}
	remote, err := l.github()
	if err != nil {
		return err
	}
	plan, err := fix.Make(ctx, files.Data, rep.Graph, rep.Findings, &fix.GitHub{API: remote.API}, f.opt)
	if err != nil {
		return err
	}
	diff := plan.Diff()
	if isTerminal(stdout) { // a file or "git apply" needs every byte as it is
		diff = report.CleanLines(diff)
	}
	if _, err := io.WriteString(stdout, diff); err != nil {
		return err
	}
	if f.write {
		if err := writeFiles(target, plan); err != nil {
			return err
		}
	}
	say := func(format string, args ...any) { fmt.Fprintln(stderr, report.Clean(fmt.Sprintf(format, args...))) }
	for _, s := range plan.Skipped {
		say("by hand: %s:%d %s: %s", s.File, s.Line, s.What, s.Reason)
	}
	for _, g := range append(files.Gaps, rep.Gaps...) {
		say("not analyzed: %s %s", g.File, g.Message)
	}
	size := count(len(plan.Edits), "line") + " in " + count(len(plan.Files), "file")
	switch {
	case len(plan.Edits) == 0:
		say("nothing to change")
	case f.write:
		say("changed %s; review with git diff", size)
	default:
		say("%s would change; run again with --write to apply", size)
	}
	return nil
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}

// writeFiles replaces the content of files that did not change since they were
// read. It cannot leave the folder, not even through a symlink.
func writeFiles(dir string, plan *fix.Plan) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close() //nolint:errcheck // nothing is buffered
	for _, f := range plan.Files {
		name := filepath.FromSlash(f.Path)
		now, err := root.ReadFile(name)
		if err != nil {
			return err
		}
		if !bytes.Equal(now, f.Old) {
			return fmt.Errorf("%s changed while the diff was made; run the command again", f.Path)
		}
	}
	for _, f := range plan.Files {
		name := filepath.FromSlash(f.Path)
		st, err := root.Stat(name)
		if err != nil {
			return err
		}
		if err := root.WriteFile(name, f.New, st.Mode().Perm()); err != nil {
			return err
		}
	}
	return nil
}
