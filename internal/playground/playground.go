// Package playground runs a rule that a user wrote, in a process of its own.
//
// The rule language is already cut down to pure functions (see
// rules.Capabilities). The process adds hard limits on top: it starts with an
// empty environment, so it knows no secrets, it is killed when it runs too long,
// and it ends itself when it uses too much memory. The server survives all of it.
package playground

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime/debug"
	"runtime/metrics"
	"time"

	"blastmap/internal/finding"
	"blastmap/internal/graph"
	"blastmap/internal/rules"
)

// Limits for one run.
const (
	MaxSource  = 64 << 10
	MaxOutput  = 8 << 20
	MaxMemory  = 768 << 20
	MaxResults = 500
	EvalTime   = 5 * time.Second
	killAfter  = EvalTime + 3*time.Second
)

// Arg is the hidden command that the blastmap binary uses for the child.
const Arg = "rule-sandbox"

const memoryExit = 77

// Result is what a run gives back. Error is a problem in the rule, in words
// that help its author.
type Result struct {
	Findings  []finding.Finding `json:"findings"`
	Error     string            `json:"error,omitempty"`
	Truncated bool              `json:"truncated,omitempty"`
	Millis    int64             `json:"ms"`
}

type request struct {
	Source   string         `json:"source"`
	Snapshot graph.Snapshot `json:"snapshot"`
}

// Runner starts children. Its zero value is not usable, call New.
type Runner struct {
	exe  string
	slot chan struct{}
}

// New returns a runner that allows a few runs at the same time.
func New(parallel int) (*Runner, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return &Runner{exe, make(chan struct{}, parallel)}, nil
}

// ErrBusy means that all slots are taken.
var ErrBusy = errors.New("the playground is busy, please try again in a few seconds")

// Run evaluates one rule on a graph.
func (r *Runner) Run(ctx context.Context, source string, g *graph.Graph) (*Result, error) {
	if len(source) > MaxSource {
		return &Result{Error: fmt.Sprintf("the rule is larger than %d KiB", MaxSource>>10)}, nil
	}
	select {
	case r.slot <- struct{}{}:
		defer func() { <-r.slot }()
	case <-time.After(2 * time.Second):
		return nil, ErrBusy
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	in, err := json.Marshal(request{source, g.Snapshot()})
	if err != nil {
		return nil, err
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, killAfter)
	defer cancel()
	cmd := exec.CommandContext(ctx, r.exe, Arg) //nolint:gosec // our own binary with a fixed argument
	cmd.Env = []string{"GOTRACEBACK=none", "GOMAXPROCS=1"}
	cmd.Dir = os.TempDir()
	cmd.Stdin = bytes.NewReader(in)
	out := &capped{max: MaxOutput}
	cmd.Stdout = out
	cmd.WaitDelay = time.Second
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case ctx.Err() != nil && errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &Result{Error: tooSlow, Millis: time.Since(start).Milliseconds()}, nil
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case out.full:
		return &Result{Error: "the rule returned too much data"}, nil
	case errors.As(err, &exit):
		// The Go runtime ends with 2 when the system refuses it more memory.
		if c := exit.ExitCode(); c == memoryExit || c == 2 {
			return &Result{Error: tooBig, Millis: time.Since(start).Milliseconds()}, nil
		}
		return nil, fmt.Errorf("rule process: %w", err)
	case err != nil:
		return nil, fmt.Errorf("rule process: %w", err)
	}
	res := &Result{}
	if err := json.Unmarshal(out.Bytes(), res); err != nil {
		return nil, fmt.Errorf("rule process: %w", err)
	}
	res.Millis = time.Since(start).Milliseconds()
	return res, nil
}

var (
	tooSlow = "the rule ran longer than " + EvalTime.String() + " and was stopped"
	tooBig  = fmt.Sprintf("the rule used more than %d MiB of memory and was stopped", MaxMemory>>20)
)

type capped struct {
	bytes.Buffer
	max  int
	full bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > c.max {
		c.full = true
		return 0, errors.New("too much output")
	}
	return c.Buffer.Write(p)
}

// Child is the main function of the child process.
func Child(stdin io.Reader, stdout io.Writer) error {
	limitMemory()
	debug.SetMemoryLimit(MaxMemory / 2) // collect garbage harder before the limit is near
	go watchMemory()
	var req request
	if err := json.NewDecoder(stdin).Decode(&req); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), EvalTime)
	defer cancel()
	return json.NewEncoder(stdout).Encode(evaluate(ctx, req))
}

func evaluate(ctx context.Context, req request) Result {
	res := Result{Findings: []finding.Finding{}}
	fail := func(err error) Result {
		if res.Error = err.Error(); ctx.Err() != nil {
			res.Error = tooSlow
		}
		return res
	}
	engine, err := rules.NewCustom(map[string]string{"rule.rego": req.Source})
	if err != nil {
		return fail(err)
	}
	g, err := graph.FromSnapshot(req.Snapshot)
	if err != nil {
		return fail(err)
	}
	raws, err := engine.Eval(ctx, g.Snapshot())
	if err != nil {
		return fail(err)
	}
	if len(raws) > MaxResults {
		raws, res.Truncated = raws[:MaxResults], true
	}
	list, err := finding.Build(ctx, g, raws, engine.Rules())
	if err != nil {
		return fail(err)
	}
	if list != nil {
		res.Findings = list
	}
	return res
}

// watchMemory ends the process when it grows too much. On Linux the kernel
// enforces the limit as well, see limitMemory.
func watchMemory() {
	s := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
	for {
		metrics.Read(s)
		if s[0].Value.Uint64()-s[1].Value.Uint64() > MaxMemory {
			os.Exit(memoryExit)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
