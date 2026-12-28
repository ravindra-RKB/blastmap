package ghapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func client(t *testing.T, h http.HandlerFunc) (*Client, *[]time.Duration) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, Static("tok"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var slept []time.Duration
	c.sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	return c, &slept
}

func TestPagination(t *testing.T) {
	c, _ := client(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.Header.Get("X-GitHub-Api-Version") == "" {
			t.Errorf("headers: %v", r.Header)
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 3 {
			w.Header().Set("Link", fmt.Sprintf(`<http://%s%s?per_page=100&page=%d>; rel="next", <http://x>; rel="last"`, r.Host, r.URL.Path, max(page, 1)+1))
		}
		fmt.Fprintf(w, `{"total_count": 3, "items": [%d]}`, page)
	})
	got, err := List[int](context.Background(), c, "things", "items")
	if err != nil || fmt.Sprint(got) != "[0 2 3]" {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestPaginationStaysOnHost(t *testing.T) {
	c, _ := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Link", `<http://evil.example/steal>; rel="next"`)
		fmt.Fprint(w, `[1]`)
	})
	if _, err := List[int](context.Background(), c, "x", ""); err == nil || !strings.Contains(err.Error(), "another host") {
		t.Errorf("got %v", err)
	}
}

func TestRetries(t *testing.T) {
	now := time.Now()
	reset := strconv.FormatInt(now.Add(10*time.Second).Unix(), 10)
	tests := []struct {
		name    string
		method  string
		status  int
		headers map[string]string
		body    string
		calls   int           // requests until success, or in total when it fails
		wait    time.Duration // smallest first wait
		wantErr bool
	}{
		{name: "server error", method: "GET", status: 502, calls: 2, wait: 250 * time.Millisecond},
		{name: "server error on a write", method: "POST", status: 502, calls: 1, wantErr: true},
		{name: "retry after", method: "POST", status: 429, headers: map[string]string{"Retry-After": "7"}, calls: 2, wait: 7 * time.Second},
		{name: "primary limit", method: "GET", status: 403, headers: map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset}, calls: 2, wait: 9 * time.Second},
		{name: "secondary limit", method: "GET", status: 403, body: `{"message":"You have exceeded a secondary rate limit"}`, calls: 2, wait: time.Minute},
		{name: "forbidden", method: "GET", status: 403, headers: map[string]string{"X-RateLimit-Remaining": "10"}, calls: 1, wantErr: true},
		{name: "not found", method: "GET", status: 404, calls: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := 0
			c, slept := client(t, func(w http.ResponseWriter, _ *http.Request) {
				calls++
				if calls == 1 {
					for k, v := range tt.headers {
						w.Header().Set(k, v)
					}
					w.WriteHeader(tt.status)
					fmt.Fprint(w, tt.body)
					return
				}
				fmt.Fprint(w, `{}`)
			})
			_, err := c.Do(context.Background(), tt.method, "x", "", nil)
			if (err != nil) != tt.wantErr || calls != tt.calls {
				t.Errorf("err %v, %d calls, want %d", err, calls, tt.calls)
			}
			if tt.wait > 0 && (len(*slept) != 1 || (*slept)[0] < tt.wait) {
				t.Errorf("slept %v, want at least %v", *slept, tt.wait)
			}
		})
	}
}

func TestLongRateLimitIsReturned(t *testing.T) {
	c, slept := client(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
		w.WriteHeader(http.StatusForbidden)
	})
	_, err := c.Do(context.Background(), "GET", "x", "", nil)
	var rl *RateLimitError
	if !errors.As(err, &rl) || len(*slept) != 0 || time.Until(rl.Until) < 50*time.Minute {
		t.Errorf("got %v after %v", err, *slept)
	}
}

func TestSecretIsNeverPrinted(t *testing.T) {
	s := struct{ T Secret }{"ghs_hunter2"}
	var log strings.Builder
	slog.New(slog.NewJSONHandler(&log, nil)).Info("x", "token", s.T, "struct", s)
	js, _ := json.Marshal(s)
	for _, out := range []string{fmt.Sprint(s), fmt.Sprintf("%v %+v %#v %s %q", s, s, s, s.T, s.T), string(js), log.String()} {
		if strings.Contains(out, "hunter2") {
			t.Errorf("token leaked: %s", out)
		}
	}
	if s.T.Reveal() != "ghs_hunter2" {
		t.Error("Reveal must return the token")
	}
}
