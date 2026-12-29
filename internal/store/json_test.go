package store

import "testing"

func TestJSONWithoutNull(t *testing.T) {
	for in, want := range map[string]string{
		"a\x00b": `"a\ufffdb"`, `a\u0000`: `"a\\u0000"`, `\` + "\x00": `"\\\ufffd"`, "\x00\x00": `"\ufffd\ufffd"`, "plain": `"plain"`,
	} {
		b, err := JSON(in)
		if err != nil || string(b) != want {
			t.Errorf("%q: %s %v, want %s", in, b, err, want)
		}
	}
}
