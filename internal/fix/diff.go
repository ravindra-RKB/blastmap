package fix

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const context3 = 3

// Diff returns the plan as a unified diff that "git apply" accepts.
func (p *Plan) Diff() string {
	var b strings.Builder
	for _, f := range p.Files {
		fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", f.Path, f.Path)
		hunks(&b, bytes.SplitAfter(f.Old, []byte("\n")), bytes.SplitAfter(f.New, []byte("\n")))
	}
	return b.String()
}

// Hash identifies the exact result: which repo state it starts from, which
// files change and every byte of them. An approval is bound to it.
func (p *Plan) Hash(repo, base string) string {
	h := sha256.New()
	part := func(b []byte) { fmt.Fprintf(h, "%d:", len(b)); h.Write(b) }
	part([]byte(repo))
	part([]byte(base))
	for _, f := range p.Files {
		part([]byte(f.Path))
		part(f.New)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// hunks works for edits that keep the number of lines.
func hunks(b *strings.Builder, before, after [][]byte) {
	if n := len(before); n > 0 && len(before[n-1]) == 0 { // the file ends with a line break
		before, after = before[:n-1], after[:n-1]
	}
	var changed []int
	for i := range before {
		if !bytes.Equal(before[i], after[i]) {
			changed = append(changed, i)
		}
	}
	write := func(sign byte, line []byte) {
		b.WriteByte(sign)
		b.Write(line)
		if !bytes.HasSuffix(line, []byte("\n")) {
			b.WriteString("\n\\ No newline at end of file\n")
		}
	}
	for i := 0; i < len(changed); {
		j := i
		for j+1 < len(changed) && changed[j+1]-changed[j] <= 2*context3 {
			j++
		}
		from, to := max(0, changed[i]-context3), min(len(before), changed[j]+context3+1)
		fmt.Fprintf(b, "@@ -%d,%d +%d,%d @@\n", from+1, to-from, from+1, to-from)
		for k := from; k < to; k++ {
			if bytes.Equal(before[k], after[k]) {
				write(' ', before[k])
				continue
			}
			end := k
			for end < to && !bytes.Equal(before[end], after[end]) {
				write('-', before[end])
				end++
			}
			for ; k < end; k++ {
				write('+', after[k])
			}
			k--
		}
		i = j + 1
	}
}
