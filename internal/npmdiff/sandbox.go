package npmdiff

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Arg is the hidden command that runs inside the container.
const Arg = "npm-sandbox"

type answer struct {
	Contents *Contents `json:"contents,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// Child reads an archive from r and writes the facts to w. It runs inside the
// container.
func Child(r io.Reader, w io.Writer) error {
	c, err := Unpack(r, DefaultLimits)
	a := answer{Contents: c}
	if err != nil {
		a = answer{Error: err.Error()}
	}
	return json.NewEncoder(w).Encode(a)
}

// Docker runs Child in a container that has no network, no writable files, no
// capabilities and little memory.
type Docker struct {
	Image string
}

const maxAnswer = 64 << 20

func (d *Docker) args(name string) []string {
	return []string{
		"run", "--rm", "--interactive", "--name", name, "--pull", "never", "--log-driver", "none",
		"--network", "none", "--ipc", "none", "--read-only", "--user", "65534:65534",
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", "768m", "--memory-swap", "768m", "--cpus", "2", "--pids-limit", "64", "--ulimit", "nofile=64:64",
		"--env", "GOMEMLIMIT=600MiB", "--entrypoint", "/blastmap", d.Image, Arg,
	}
}

// Unpack implements Unpacker. There is no way to run it without a container.
func (d *Docker) Unpack(ctx context.Context, archive []byte) (*Contents, error) {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	name := "blastmap-npm-" + hex.EncodeToString(id)
	ctx, cancel := context.WithTimeout(ctx, DefaultLimits.Time+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "docker", d.args(name)...) //nolint:gosec // fixed arguments, and the image is chosen by the user
	out, errs := &capped{max: maxAnswer}, &capped{max: 4096}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(archive), out, errs
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil {
		// Ending the docker command does not end the container.
		stop, done := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer done()
		_ = exec.CommandContext(stop, "docker", "kill", name).Run() //nolint:gosec // the name is made above
		return nil, fmt.Errorf("the sandbox was stopped: %w", ctx.Err())
	}
	if err != nil {
		return nil, d.explain(err, errs.String())
	}
	var a answer
	if out.full || json.Unmarshal(out.Bytes(), &a) != nil || a.Error == "" && a.Contents == nil {
		return nil, errors.New("the sandbox gave no usable answer")
	}
	if a.Error != "" {
		return nil, errors.New(a.Error)
	}
	return a.Contents, nil
}

func (d *Docker) explain(err error, output string) error {
	var exit *exec.ExitError
	switch {
	case errors.Is(err, exec.ErrNotFound):
		return errors.New("packages are only opened inside a container, and docker was not found")
	case strings.Contains(output, "No such image"):
		return fmt.Errorf("the image %s does not exist; build it with \"docker build -t %s .\"", d.Image, d.Image)
	case errors.As(err, &exit) && exit.ExitCode() == 137:
		return errors.New("the package needs more memory than the sandbox has")
	}
	return fmt.Errorf("the sandbox failed: %w: %s", err, strings.TrimSpace(output))
}

// capped keeps the first bytes and drops the rest.
type capped struct {
	bytes.Buffer
	max  int
	full bool
}

func (c *capped) Write(p []byte) (int, error) {
	if room := c.max - c.Len(); len(p) > room {
		c.full = true
		c.Buffer.Write(p[:max(0, room)])
		return len(p), nil
	}
	return c.Buffer.Write(p)
}
