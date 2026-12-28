package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"blastmap/internal/npmdiff"
	"blastmap/internal/report"
)

type diffFlags struct {
	format, failOn, registry, image string
}

func diffCmd() *cobra.Command {
	var f diffFlags
	npm := &cobra.Command{
		Use:   "npm <package> <old version> <new version>",
		Short: "Compare two published versions of an npm package",
		Long: `Compare two versions and show what an attacker would add: install scripts, network
access, new processes, hidden code, new maintainers.

The package is never installed and its code never runs. Its archive is checked
against the registry's checksum and read inside a container without network,
so this command needs Docker and the BlastMap image.`,
		Example: "  blastmap diff npm chalk 5.6.0 latest\n  blastmap diff npm @scope/name 1.0.0 1.0.1 --format json",
		Args:    cobra.ExactArgs(3),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDiff(cmd.Context(), cmd.OutOrStdout(), args, f, &npmdiff.Docker{Image: f.image})
		},
	}
	image := os.Getenv("BLASTMAP_SANDBOX_IMAGE")
	if image == "" {
		image = "blastmap:local"
	}
	npm.Flags().StringVarP(&f.format, "format", "f", "text", "output format: text or json")
	npm.Flags().StringVar(&f.failOn, "fail-on", "high", "exit with 1 at or above: high, medium, low or never")
	npm.Flags().StringVar(&f.registry, "registry", npmdiff.DefaultRegistry, "address of the npm registry")
	npm.Flags().StringVar(&f.image, "image", image, "container image that opens the archives (BLASTMAP_SANDBOX_IMAGE)")
	c := &cobra.Command{Use: "diff", Short: "Compare two versions of a dependency"}
	c.AddCommand(npm)
	return c
}

func runDiff(ctx context.Context, stdout io.Writer, args []string, f diffFlags, u npmdiff.Unpacker) error {
	if f.format != "text" && f.format != "json" {
		return fmt.Errorf("unknown format %q", f.format)
	}
	if f.failOn != "never" && npmdiff.Rank(f.failOn) == 0 {
		return fmt.Errorf("--fail-on: unknown severity %q", f.failOn)
	}
	rep, err := npmdiff.Run(ctx, &npmdiff.Registry{Base: f.registry}, u, args[0], args[1], args[2])
	if err != nil {
		return err
	}
	if f.format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(rep)
	} else {
		err = diffText(stdout, rep)
	}
	if err != nil {
		return err
	}
	for _, x := range rep.Findings {
		if f.failOn != "never" && npmdiff.Rank(x.Severity) >= npmdiff.Rank(f.failOn) {
			return errFindings
		}
	}
	return nil
}

func diffText(w io.Writer, r *npmdiff.Report) (err error) {
	say := func(format string, args ...any) {
		for i, a := range args {
			if s, ok := a.(string); ok {
				args[i] = report.Clean(s)
			}
		}
		if err == nil {
			_, err = fmt.Fprintf(w, format, args...)
		}
	}
	say("%s %s -> %s: %d files added, %d changed, %d removed\n", r.Package, r.Old, r.New, r.Added, r.Changed, r.Removed)
	for _, f := range r.Findings {
		say("\n%-6s %s\n", f.Severity, f.Title)
		if f.File != "" && f.Line > 0 {
			say("       %s:%d\n", f.File, f.Line)
		} else if f.File != "" {
			say("       %s\n", f.File)
		}
		if f.Snippet != "" {
			say("       > %s\n", f.Snippet)
		}
		say("       %s\n", f.Why)
	}
	if len(r.Findings) == 0 {
		say("\nNothing suspicious was added. This is a check for known patterns, not proof that the code is good.\n")
	}
	if len(r.NewHosts) > 0 {
		say("\nNew addresses in the code (often only documentation):\n")
		for _, h := range r.NewHosts {
			say("  %s\n", h)
		}
	}
	if len(r.Gaps) > 0 {
		say("\nNot analyzed:\n")
		for _, g := range r.Gaps {
			say("  %s: %s\n", g.Path, g.Reason)
		}
	}
	return err
}
