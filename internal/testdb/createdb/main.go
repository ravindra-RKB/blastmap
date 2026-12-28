// Command createdb creates an empty test database and prints its URL, or drops
// one that it created. The browser tests use it.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const prefix = "blastmap_e2e_"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "createdb:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	base := os.Getenv("BLASTMAP_TEST_DATABASE_URL")
	u, err := url.Parse(base)
	if err != nil || base == "" {
		return fmt.Errorf("BLASTMAP_TEST_DATABASE_URL is not set or not a URL")
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	name, query := prefix+hex.EncodeToString(b), "CREATE DATABASE %s"
	if len(args) == 2 && args[0] == "--drop" {
		old, err := url.Parse(args[1])
		if err != nil {
			return err
		}
		if name = strings.TrimPrefix(old.Path, "/"); !strings.HasPrefix(name, prefix) {
			return fmt.Errorf("%q was not created by this command", name)
		}
		query = "DROP DATABASE %s WITH (FORCE)"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := pgx.Connect(ctx, base)
	if err != nil {
		return err
	}
	defer c.Close(ctx) //nolint:errcheck // the process ends here
	if _, err := c.Exec(ctx, fmt.Sprintf(query, pgx.Identifier{name}.Sanitize())); err != nil {
		return err
	}
	u.Path = "/" + name
	fmt.Println(u.String())
	return nil
}
