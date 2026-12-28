//go:build sandbox

package npmdiff

import (
	"archive/tar"
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// These tests need Docker and the image. Run scripts/sandbox-test.sh.

func image() string {
	if v := os.Getenv("BLASTMAP_SANDBOX_IMAGE"); v != "" {
		return v
	}
	return "blastmap:local"
}

func TestSandboxReadsPackages(t *testing.T) {
	d := &Docker{Image: image()}
	c, err := d.Unpack(t.Context(), archive(t, append(pkg("package.json", plain, "a.js", "eval(1)"), entry{name: "package/l", kind: tar.TypeSymlink, link: "/etc/passwd"})...))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Files) != 2 || len(c.Files[0].Signals) != 1 || len(c.Blocked) != 1 {
		t.Errorf("%+v", c)
	}
	if _, err := d.Unpack(t.Context(), []byte("not an archive")); err == nil || !strings.Contains(err.Error(), "not a gzip file") {
		t.Errorf("err = %v", err)
	}
	if _, err := (&Docker{Image: "blastmap:does-not-exist"}).Unpack(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "docker build") {
		t.Errorf("err = %v", err)
	}
}

func TestSandboxStopsBombs(t *testing.T) {
	d := &Docker{Image: image()}
	start := time.Now()
	bomb := archive(t, entry{name: "package/a.bin", body: strings.Repeat("\x00", 600<<20)})
	if _, err := d.Unpack(t.Context(), bomb); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("err = %v", err)
	}
	t.Logf("%d bytes were stopped after %s", len(bomb), time.Since(start))
}

// A container must not stay behind when the caller gives up.
func TestSandboxEndsWithTheCaller(t *testing.T) {
	d := &Docker{Image: image()}
	ctx, cancel := context.WithCancel(t.Context())
	reader := make(chan error, 1)
	go func() {
		// A large archive keeps the container busy for some seconds.
		_, err := d.Unpack(ctx, archive(t, entry{name: "package/a.js", body: strings.Repeat("a=b/c;'x'+", 700_000)}, entry{name: "package/b.js", body: strings.Repeat("a=b/c;'x'+", 700_000)}))
		reader <- err
	}()
	running := func() string {
		out, err := exec.Command("docker", "ps", "--quiet", "--filter", "name=blastmap-npm-").Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	for i := 0; running() == ""; i++ {
		if i > 200 {
			t.Fatal("the container did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-reader; err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("err = %v", err)
	}
	for i := 0; running() != ""; i++ {
		if i > 50 {
			t.Fatal("the container is still running")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// The settings that isolate the container are checked from the outside, with
// the same arguments and a program that tries to break out.
func TestSandboxIsolation(t *testing.T) {
	d := &Docker{Image: image()}
	args := d.args("blastmap-npm-isolation-test")
	at := len(args) - 4 // --entrypoint /blastmap image command
	run := func(script string) (string, error) {
		a := append(append([]string{}, args[:at]...), "--entrypoint", "/bin/sh", probe, "-c", script)
		out, err := exec.Command("docker", a...).CombinedOutput()
		return string(out), err
	}
	if out, err := run("id -u; cat /sys/class/net/*/address | wc -l; grep -E 'CapEff|NoNewPrivs' /proc/self/status"); err != nil ||
		!strings.HasPrefix(out, "65534\n1\n") || !strings.Contains(out, "CapEff:\t0000000000000000") || !strings.Contains(out, "NoNewPrivs:\t1") {
		t.Errorf("user, interfaces, capabilities: %v %s", err, out)
	}
	for name, script := range map[string]string{
		"write a file":  "echo x > /tmp/x",
		"write to dev":  "echo x > /dev/shm/x",
		"use the net":   "wget -T 3 -q -O- http://1.1.1.1/",
		"many programs": "i=0; while [ $i -lt 100 ]; do sleep 5 & i=$((i+1)); done; wait",
	} {
		if out, err := run(script); err == nil {
			t.Errorf("%s worked: %s", name, out)
		}
	}
}

// Alpine has a shell for the isolation test. The real image has none.
const probe = "alpine:3.23"
