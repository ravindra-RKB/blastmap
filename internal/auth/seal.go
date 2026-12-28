// Package auth signs people in with GitHub and finds out what they may see.
package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"

	"blastmap/internal/ghapi"
)

// Sealer encrypts tokens with AES-256-GCM.
type Sealer struct{ aead cipher.AEAD }

// NewSealer takes a key of 32 bytes.
func NewSealer(key []byte) (*Sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("the encryption key must have 32 bytes")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCMWithRandomNonce(b)
	if err != nil {
		return nil, err
	}
	return &Sealer{g}, nil
}

// Seal encrypts a token. place names the row and column, so a value that was
// copied to another row does not open.
func (s *Sealer) Seal(t ghapi.Secret, place string) []byte {
	return s.aead.Seal(nil, nil, []byte(t.Reveal()), []byte(place)) //nolint:gosec // this AEAD creates a random nonce itself and requires nil
}

// Open decrypts a token.
func (s *Sealer) Open(data []byte, place string) (ghapi.Secret, error) {
	b, err := s.aead.Open(nil, nil, data, []byte(place))
	if err != nil {
		return "", errors.New("a stored token could not be decrypted; was the encryption key changed?")
	}
	return ghapi.Secret(b), nil
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b) // never fails since Go 1.24
	return b
}
