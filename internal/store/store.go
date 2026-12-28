// Package store keeps the graph in PostgreSQL and answers path questions with
// recursive queries. Every read on behalf of a person takes a Viewer.
package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"blastmap/internal/store/db"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store is a connection pool with typed queries.
type Store struct {
	*db.Queries
	Pool *pgxpool.Pool
}

// Open connects to PostgreSQL.
func Open(ctx context.Context, url string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database URL: %w", hidePassword(err))
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect to PostgreSQL: %w", err)
	}
	return &Store{Queries: db.New(pool), Pool: pool}, nil
}

type parseError struct{}

func (parseError) Error() string {
	return "not a valid PostgreSQL URL (the value is not shown because it can hold a password)"
}

func hidePassword(error) error { return parseError{} }

// Close releases all connections.
func (s *Store) Close() { s.Pool.Close() }

// Migrate brings the schema up to date. Concurrent calls wait for each other.
func (s *Store) Migrate(ctx context.Context) (int, error) {
	dir, err := fs.Sub(migrations, "migrations")
	if err != nil {
		return 0, err
	}
	conn := stdlib.OpenDBFromPool(s.Pool)
	defer conn.Close() //nolint:errcheck // the pool stays open
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // only holds a lock
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7203114)"); err != nil {
		return 0, err
	}
	p, err := goose.NewProvider(goose.DialectPostgres, conn, dir)
	if err != nil {
		return 0, err
	}
	done, err := p.Up(ctx)
	return len(done), err
}

// Tx runs f in a transaction.
func (s *Store) Tx(ctx context.Context, f func(q *db.Queries) error) error {
	return pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error { return f(s.WithTx(tx)) })
}

// Purge removes finished jobs, old webhook ids and sessions that ended. Facts are never purged.
func (s *Store) Purge(ctx context.Context) error {
	old := time.Now().Add(-7 * 24 * time.Hour)
	_, err1 := s.PurgeJobs(ctx, &old)
	// GitHub lets people redeliver for 3 days, so 30 days is a wide margin.
	_, err2 := s.PurgeDeliveries(ctx, time.Now().Add(-30*24*time.Hour))
	_, err3 := s.PurgeSessions(ctx)
	return errors.Join(err1, err2, err3)
}
