package auth

import (
	"bytes"
	"testing"
)

func TestSeal(t *testing.T) {
	s, err := NewSealer(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	box := s.Seal("ghu_token", "sessions/1/access")
	if bytes.Contains(box, []byte("ghu_")) || bytes.Equal(box, s.Seal("ghu_token", "sessions/1/access")) {
		t.Error("the value is readable, or two values look the same")
	}
	if v, err := s.Open(box, "sessions/1/access"); err != nil || v.Reveal() != "ghu_token" {
		t.Errorf("%v %v", v, err)
	}
	other, err := NewSealer(bytes.Repeat([]byte{2}, 32))
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(box)
	flipped[len(flipped)-1] ^= 1
	for name, open := range map[string]func() error{
		"another row":    func() error { _, err := s.Open(box, "sessions/2/access"); return err },
		"another column": func() error { _, err := s.Open(box, "sessions/1/refresh"); return err },
		"another key":    func() error { _, err := other.Open(box, "sessions/1/access"); return err },
		"changed":        func() error { _, err := s.Open(flipped, "sessions/1/access"); return err },
		"cut off":        func() error { _, err := s.Open(box[:5], "sessions/1/access"); return err },
	} {
		if open() == nil {
			t.Errorf("%s: the value opens", name)
		}
	}
	if _, err := NewSealer([]byte("short")); err == nil {
		t.Error("a short key is accepted")
	}
}
