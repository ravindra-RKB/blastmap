package store

import (
	"bytes"
	"encoding/json"
)

// JSON encodes a value for a jsonb column. PostgreSQL refuses the character
// U+0000, which hostile YAML can produce with "\0", so it becomes U+FFFD.
// Without this, one strange name would stop the sync of a whole repo.
func JSON(v any) (json.RawMessage, error) {
	b, err := json.Marshal(v)
	if err != nil || !bytes.Contains(b, []byte(`\u0000`)) {
		return b, err
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 >= len(b) {
			out = append(out, b[i])
			continue
		}
		if bytes.HasPrefix(b[i:], []byte(`\u0000`)) {
			out = append(out, `\ufffd`...)
			i += 5
			continue
		}
		out = append(out, b[i], b[i+1]) // an escaped backslash is not the start of another escape
		i++
	}
	return out, nil
}
