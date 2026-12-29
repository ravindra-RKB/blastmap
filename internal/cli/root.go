// Package cli defines the blastmap commands.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/spf13/cobra"

	"blastmap/internal/npmdiff"
	"blastmap/internal/playground"
	"blastmap/internal/report"
)

// Version is set at build time with -ldflags "-X blastmap/internal/cli.Version=...".
var Version = ""

func version() string {
	if Version != "" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 12 {
				return "dev-" + s.Value[:12]
			}
		}
	}
	return "dev"
}

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

// errFindings makes the process exit with 1 without printing an error.
var errFindings = errors.New("findings at or above the --fail-on level")

// Main runs the command line and returns the exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The sandboxes must not depend on anything else, so they come first.
	if len(args) == 1 && args[0] == playground.Arg {
		if err := playground.Child(os.Stdin, stdout); err != nil {
			return exitError
		}
		return exitOK
	}
	if len(args) == 1 && args[0] == npmdiff.Arg {
		if err := npmdiff.Child(os.Stdin, stdout); err != nil {
			return exitError
		}
		return exitOK
	}
	root := &cobra.Command{
		Use:           "blastmap",
		Short:         "Shows what an attacker can reach from a compromised action, dependency or account",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version(),
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetArgs(args)
	root.AddCommand(scanCmd(), fixCmd(), diffCmd(), reviewCmd(), rulesCmd(), reachCmd(), whoCmd(), serveCmd(), workerCmd(), migrateCmd())
	switch err := root.ExecuteContext(ctx); {
	case err == nil:
		return exitOK
	case errors.Is(err, errFindings):
		return exitFindings
	default:
		fmt.Fprintln(stderr, "error:", report.Clean(err.Error()))
		return exitError
	}
}
