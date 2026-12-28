package analyze

import (
	"testing"

	"blastmap/internal/workflow"
)

func TestIsInert(t *testing.T) {
	for _, tt := range []struct {
		name, script, ref string
		want              bool
	}{
		{"json in a quoted here-document", "set -e\ncat > x.json << 'EOF'\n${{ toJson(github) }}\nEOF\n", "github.**", true},
		{"title in a quoted here-document", "cat <<\"EOF\" > t\n${{ github.event.issue.title }}\nEOF\n", "github.event.issue.title", true},
		{"indented end", "cat <<-'EOF'\n\t${{ github.head_ref }}\n\tEOF\n", "github.head_ref", true},
		{"backslash word", "tee t <<\\EOF\n${{ github.head_ref }}\nEOF\n", "github.head_ref", true},
		{"body can close it", "cat > b << 'EOF'\n${{ github.event.issue.body }}\nEOF\n", "github.event.issue.body", false},
		{"unquoted word expands", "cat > x << EOF\n${{ github.event.issue.title }}\nEOF\n", "github.event.issue.title", false},
		{"a shell runs the text", "bash << 'EOF'\necho ${{ github.event.issue.title }}\nEOF\n", "github.event.issue.title", false},
		{"piped into a shell", "cat << 'EOF' | bash\necho ${{ github.event.issue.title }}\nEOF\n", "github.event.issue.title", false},
		{"after the end", "cat << 'EOF'\nx\nEOF\necho ${{ github.event.issue.title }}\n", "github.event.issue.title", false},
		{"on the first line", "cat ${{ github.head_ref }} << 'EOF'\nx\nEOF\n", "github.head_ref", false},
		{"no here-document", "echo '${{ toJson(github) }}'\n", "github.**", false},
	} {
		sp := workflow.FindExprs(tt.script)
		if len(sp) != 1 {
			t.Fatalf("%s: %d expressions", tt.name, len(sp))
		}
		if got := isInert(tt.script, sp[0], tt.ref); got != tt.want {
			t.Errorf("%s: got %v", tt.name, got)
		}
	}
}

func TestImageOwner(t *testing.T) {
	for in, want := range map[string]struct {
		owner    string
		official bool
	}{
		"docker://alpine:3":                           {"", true},
		"docker://library/debian:buster":              {"", true},
		"docker://docker.io/library/debian":           {"", true},
		"docker://HuggingFace/transformers:x":         {"huggingface", false},
		"docker://docker.io/acme/x@sha256:00":         {"acme", false},
		"docker://ghcr.io/acme/tools/x:1":             {"acme", false},
		"docker://ghcr.io/alpine":                     {"", false},
		"docker://quay.io/acme/x:1":                   {"", false},
		"docker://vault.example.ai/acme/pytorch:late": {"", false},
		"docker://localhost:5000/acme":                {"", false},
	} {
		if o, off := imageOwner(in); o != want.owner || off != want.official {
			t.Errorf("%s: %q %v", in, o, off)
		}
	}
}
