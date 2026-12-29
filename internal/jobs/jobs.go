// Package jobs is a small work queue on top of PostgreSQL.
//
// A job is claimed with FOR UPDATE SKIP LOCKED and held with a lease. When a
// worker dies, the lease runs out and another worker takes the job, so every
// handler must be safe to run twice.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"runtime/debug"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"blastmap/internal/store/db"
)

// MaxAttempts is how often a job is tried before it is set aside as dead.
const MaxAttempts = 6

// Add queues work that starts after the delay. When the same key is already
// waiting, nothing happens.
func Add(ctx context.Context, q *db.Queries, kind, key string, payload any, delay time.Duration) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = q.Enqueue(ctx, db.EnqueueParams{Kind: kind, DedupeKey: kind + ":" + key, Payload: b, DelaySeconds: delay.Seconds()})
	return err
}

// Later is an error that asks to run the job again at a given time. It does not
// count as a failed attempt.
type Later struct {
	At     time.Time
	Reason error
}

func (l *Later) Error() string {
	return fmt.Sprintf("try again at %s: %v", l.At.Format(time.RFC3339), l.Reason)
}

// Unwrap returns the reason.
func (l *Later) Unwrap() error { return l.Reason }

type permanent struct{ error }

func (p permanent) Unwrap() error { return p.error }

// Permanent marks an error that a retry cannot fix.
func Permanent(err error) error { return permanent{err} }

// Handler does the work of one kind of job.
type Handler func(ctx context.Context, payload json.RawMessage) error

// Worker runs jobs until its context ends.
type Worker struct {
	Queries  *db.Queries
	Handlers map[string]Handler
	Log      *slog.Logger
	// Parallel is the number of jobs to run at once.
	Parallel int
	// Lease is how long a job is held without a sign of life.
	Lease time.Duration
	// Poll is the wait between looks at an empty queue.
	Poll time.Duration
	// Backoff returns the wait after a failed attempt.
	Backoff func(attempt int) time.Duration
}

func (w *Worker) defaults() {
	if w.Parallel <= 0 {
		w.Parallel = 4
	}
	if w.Lease <= 0 {
		w.Lease = time.Minute
	}
	if w.Poll <= 0 {
		w.Poll = time.Second
	}
	if w.Backoff == nil {
		w.Backoff = func(n int) time.Duration {
			d := 5 * time.Second << (2 * (n - 1)) // 5s, 20s, 80s, 5m, 21m
			return d + rand.N(d/4)                //nolint:gosec // jitter
		}
	}
}

// Run works until ctx ends, then waits for running jobs to stop.
func (w *Worker) Run(ctx context.Context) {
	w.defaults()
	var wg sync.WaitGroup
	for range w.Parallel {
		wg.Go(func() {
			for ctx.Err() == nil {
				did, err := w.One(ctx)
				if err != nil && ctx.Err() == nil {
					w.Log.Error("job queue", "error", err)
				}
				if did && err == nil {
					continue
				}
				select {
				case <-ctx.Done():
				case <-time.After(w.Poll):
				}
			}
		})
	}
	wg.Wait()
}

// Drain runs jobs until none is ready. Tests and "worker --once" use it.
func (w *Worker) Drain(ctx context.Context) error {
	for {
		did, err := w.One(ctx)
		if err != nil || !did {
			return err
		}
	}
}

// One claims and runs a single job. It reports whether there was one.
func (w *Worker) One(ctx context.Context) (bool, error) {
	w.defaults()
	job, err := w.Queries.ClaimJob(ctx, int32(max(w.Lease.Seconds(), 1)))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	log := w.Log.With("job", job.ID, "kind", job.Kind, "key", job.DedupeKey, "attempt", job.Attempts)
	start := time.Now()
	err = w.run(ctx, job)
	// The result must be saved even when the worker is shutting down.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return true, w.settle(sctx, log.With("ms", time.Since(start).Milliseconds()), job, err, ctx.Err() != nil)
}

func (w *Worker) run(ctx context.Context, job db.Job) (err error) {
	h := w.Handlers[job.Kind]
	if h == nil {
		return Permanent(fmt.Errorf("no handler for %q", job.Kind))
	}
	if job.Attempts > MaxAttempts {
		// Only a job whose worker keeps dying gets here.
		return Permanent(errors.New("the worker stopped during every attempt"))
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		t := time.NewTicker(w.Lease / 3)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				n, err := w.Queries.ExtendLease(ctx, db.ExtendLeaseParams{ID: job.ID, Token: job.LeaseToken, LeaseSeconds: int32(max(w.Lease.Seconds(), 1))})
				if err == nil && n == 0 {
					cancel(errors.New("another worker took over the job"))
					return
				}
			}
		}
	}()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
			w.Log.Error("job panic", "kind", job.Kind, "panic", r, "stack", string(debug.Stack()))
		}
	}()
	return h(ctx, job.Payload)
}

func (w *Worker) settle(ctx context.Context, log *slog.Logger, job db.Job, err error, stopping bool) error {
	retry := func(delay time.Duration, refund int32) error {
		_, e := w.Queries.RetryJob(ctx, db.RetryJobParams{ID: job.ID, Token: job.LeaseToken, DedupeKey: job.DedupeKey, DelaySeconds: max(delay, 0).Seconds(), Refund: refund, Error: short(err)})
		return e
	}
	var later *Later
	var perm permanent
	switch {
	case err == nil:
		log.Info("job done")
		_, e := w.Queries.FinishJob(ctx, db.FinishJobParams{ID: job.ID, Token: job.LeaseToken})
		return e
	case stopping:
		return retry(0, 1)
	case errors.As(err, &later):
		log.Info("job postponed", "until", later.At, "reason", short(later.Reason))
		return retry(time.Until(later.At), 1)
	case errors.As(err, &perm), int(job.Attempts) >= MaxAttempts:
		log.Error("job failed for good", "error", short(err))
		_, e := w.Queries.BuryJob(ctx, db.BuryJobParams{ID: job.ID, Token: job.LeaseToken, Error: short(err)})
		return e
	}
	delay := w.Backoff(int(job.Attempts))
	log.Warn("job failed, will retry", "error", short(err), "in", delay)
	return retry(delay, 0)
}

func short(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 1000 {
		s = s[:1000]
	}
	return s
}
