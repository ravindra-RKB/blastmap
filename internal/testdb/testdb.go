// Package testdb gives each test its own PostgreSQL database.
package testdb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"blastmap/internal/store"
)

// Env names the server that tests use. Each test creates and drops its own
// database there.
const Env = "BLASTMAP_TEST_DATABASE_URL"

// New returns a migrated store on a fresh database. Tests fail, and are not
// skipped, when there is no server, so nobody mistakes a partial run for a
// full one. "go test -short" leaves them out on purpose.
func New(t testing.TB) *store.Store {
	t.Helper()
	if testing.Short() {
		t.Skip("needs PostgreSQL")
	}
	base := os.Getenv(Env)
	if base == "" {
		t.Fatalf("set %s, for example with: docker compose --profile test up -d testdb (see docs/SETUP.md)", Env)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name := "blastmap_test_" + hex.EncodeToString(b)
	run := func(q string) {
		c, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		conn, err := pgx.Connect(c, base)
		if err != nil {
			t.Fatalf("connect to %s: %v", Env, err)
		}
		defer conn.Close(c) //nolint:errcheck // test helper
		if _, err := conn.Exec(c, q); err != nil {
			t.Fatal(err)
		}
	}
	run("CREATE DATABASE " + name)
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	s, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.Close()
		run("DROP DATABASE " + name + " WITH (FORCE)")
	})
	if _, err := s.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}
