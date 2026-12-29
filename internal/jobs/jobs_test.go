package jobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"blastmap/internal/jobs"
	"blastmap/internal/store"
	"blastmap/internal/testdb"
)

func worker(s *store.Store, h jobs.Handler) *jobs.Worker {
	return &jobs.Worker{
		Queries: s.Queries, Handlers: map[string]jobs.Handler{"t": h}, Log: slog.New(slog.DiscardHandler),
		Poll: 5 * time.Millisecond, Backoff: func(int) time.Duration { return 0 },
	}
}

func add(t *testing.T, s *store.Store, key string) {
	t.Helper()
	if err := jobs.Add(context.Background(), s.Queries, "t", key, map[string]string{"key": key}, 0); err != nil {
		t.Fatal(err)
	}
}

func counts(t *testing.T, s *store.Store) map[string]int64 {
	t.Helper()
	rows, err := s.JobCounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, r := range rows {
		out[r.State] += r.N
	}
	return out
}

func TestEachJobRunsOnce(t *testing.T) {
	t.Parallel()
	s := testdb.New(t)
	const n = 200
	for i := range n {
		add(t, s, string(rune('a'+i%26))+time.Duration(i).String())
	}
	var mu sync.Mutex
	ran := map[string]int{}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h := func(_ context.Context, p json.RawMessage) error {
		mu.Lock()
		defer mu.Unlock()
		ran[string(p)]++
		if len(ran) == n {
			cancel()
		}
		return nil
	}
	var wg sync.WaitGroup
	for range 3 {
		w := worker(s, h)
		w.Parallel = 8
		wg.Go(func() { w.Run(ctx) })
	}
	wg.Wait()
	if len(ran) != n {
		t.Fatalf("%d of %d jobs ran", len(ran), n)
	}
	for k, c := range ran {
		if c != 1 {
			t.Errorf("%s ran %d times", k, c)
		}
	}
}

func TestSameKeyWaitsOnceAndNeverOverlaps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	for range 5 {
		add(t, s, "k")
	}
	if c := counts(t, s); c["queued"] != 1 {
		t.Fatalf("queue: %v", c)
	}
	var running, runs atomic.Int32
	w := worker(s, func(context.Context, json.RawMessage) error {
		if running.Add(1) > 1 {
			t.Error("two jobs with the same key at the same time")
		}
		defer running.Add(-1)
		if runs.Add(1) == 1 {
			add(t, s, "k") // a change arrives while the job runs
			if did, err := worker(s, nil).One(ctx); did || err != nil {
				t.Errorf("a second worker got the same key: %v %v", did, err)
			}
		}
		return nil
	})
	if err := w.Drain(ctx); err != nil {
		t.Fatal(err)
	}
	if runs.Load() != 2 {
		t.Errorf("ran %d times, want 2", runs.Load())
	}
}

// The clock of a virtual machine is sometimes set back by some seconds. Work
// that has no delay must not wait for the clock to catch up.
func TestClockSetBack(t *testing.T) {
	t.Parallel()
	s := testdb.New(t)
	setBack := func() {
		t.Helper()
		if _, err := s.Pool.Exec(context.Background(), "UPDATE jobs SET run_at = run_at + interval '5 seconds'"); err != nil {
			t.Fatal(err)
		}
	}
	runs := 0
	w := worker(s, func(context.Context, json.RawMessage) error {
		if runs++; runs == 1 {
			return errors.New("try again")
		}
		return nil
	})
	add(t, s, "a")
	for want := 1; want <= 2; want++ {
		setBack()
		if did, err := w.One(context.Background()); err != nil || !did || runs != want {
			t.Fatalf("run %d: did %v, %v, %d runs", want, did, err, runs)
		}
	}
	if err := jobs.Add(context.Background(), s.Queries, "t", "later", nil, 3*time.Second); err != nil {
		t.Fatal(err)
	}
	if did, err := w.One(context.Background()); err != nil || did {
		t.Errorf("a job with a delay ran at once: %v, %v", did, err)
	}
}

func TestFailures(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		err   func(n int32) error
		runs  int32
		state string
	}{
		{"works on the third try", func(n int32) error {
			if n < 3 {
				return errors.New("flaky")
			}
			return nil
		}, 3, "done"},
		{"always fails", func(int32) error { return errors.New("broken") }, jobs.MaxAttempts, "dead"},
		{"permanent", func(int32) error { return jobs.Permanent(errors.New("no")) }, 1, "dead"},
		{"panics", func(int32) error { panic("boom") }, jobs.MaxAttempts, "dead"},
		{"postponing does not use up attempts", func(n int32) error {
			if n < 20 {
				return &jobs.Later{At: time.Now().Add(-time.Second), Reason: errors.New("rate limit")}
			}
			return nil
		}, 20, "done"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := testdb.New(t)
			add(t, s, "k")
			var n atomic.Int32
			w := worker(s, func(context.Context, json.RawMessage) error { return tt.err(n.Add(1)) })
			if err := w.Drain(context.Background()); err != nil {
				t.Fatal(err)
			}
			if n.Load() != tt.runs || counts(t, s)[tt.state] != 1 {
				t.Errorf("ran %d times, want %d; states %v", n.Load(), tt.runs, counts(t, s))
			}
		})
	}
}

func TestDeadWorkerLosesItsJob(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	s := testdb.New(t)
	add(t, s, "k")
	// A worker claims the job and dies.
	old, err := s.ClaimJob(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	var ran atomic.Int32
	w := worker(s, func(context.Context, json.RawMessage) error { ran.Add(1); return nil })
	if did, _ := w.One(ctx); did {
		t.Fatal("the lease was ignored")
	}
	time.Sleep(1100 * time.Millisecond)
	if did, err := w.One(ctx); !did || err != nil || ran.Load() != 1 {
		t.Fatalf("the job was not taken over: %v %v", did, err)
	}
	// The old worker wakes up. Its token no longer works.
	if n, err := s.ExtendLease(ctx, extend(old.ID, old.LeaseToken)); n != 0 || err != nil {
		t.Errorf("the old lease still works: %d %v", n, err)
	}
}

func TestShutdownReturnsTheJob(t *testing.T) {
	t.Parallel()
	s := testdb.New(t)
	add(t, s, "k")
	ctx, cancel := context.WithCancel(context.Background())
	w := worker(s, func(ctx context.Context, _ json.RawMessage) error {
		cancel()
		<-ctx.Done()
		return ctx.Err()
	})
	w.Parallel = 1
	w.Run(ctx)
	if c := counts(t, s); c["queued"] != 1 {
		t.Errorf("states %v, want the job back in the queue", c)
	}
}
