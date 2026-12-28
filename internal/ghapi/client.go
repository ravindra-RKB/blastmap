// Package ghapi is a small GitHub REST client. It handles pagination, rate
// limits and retries, and bounds the size of every response.
package ghapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultBase is the public API.
const DefaultBase = "https://api.github.com"

const (
	apiVersion  = "2022-11-28"
	maxBody     = 64 << 20
	maxAttempts = 5
	maxPages    = 1000
)

// Secret is a token that cannot be printed or serialized by accident.
type Secret string

const redacted = "[redacted]"

// String implements fmt.Stringer.
func (Secret) String() string { return redacted }

// GoString implements fmt.GoStringer.
func (Secret) GoString() string { return redacted }

// LogValue implements slog.LogValuer.
func (Secret) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON implements json.Marshaler.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// Reveal returns the token. Call it only where the token is sent or encrypted.
func (s Secret) Reveal() string { return string(s) }

// TokenSource returns a token for each request. An empty token means anonymous.
type TokenSource interface {
	Token(ctx context.Context) (Secret, error)
}

// Static is a fixed token.
type Static Secret

// Token implements TokenSource.
func (s Static) Token(context.Context) (Secret, error) { return Secret(s), nil }

// Client calls the GitHub API. It is safe for concurrent use.
type Client struct {
	base *url.URL
	http *http.Client
	auth TokenSource
	// MaxWait is the longest time to sleep for a rate limit. Longer waits
	// return a RateLimitError so that the caller can come back later.
	MaxWait time.Duration
	sleep   func(context.Context, time.Duration) error
	now     func() time.Time
}

// New returns a client. A nil auth means anonymous.
func New(base string, auth TokenSource, hc *http.Client) (*Client, error) {
	u, err := url.Parse(strings.TrimSuffix(base, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad API address %q", base)
	}
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	if auth == nil {
		auth = Static("")
	}
	return &Client{base: u, http: hc, auth: auth, MaxWait: 60 * time.Second, sleep: sleepCtx, now: time.Now}, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Error is an API error response.
type Error struct {
	Status  int
	Method  string
	Path    string
	Message string
}

func (e *Error) Error() string {
	return fmt.Sprintf("GitHub API %s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
}

// RateLimitError means that the limit resets later than MaxWait.
type RateLimitError struct{ Until time.Time }

func (e *RateLimitError) Error() string {
	return "GitHub rate limit reached, it resets at " + e.Until.UTC().Format(time.RFC3339)
}

// IsNotFound reports a 404 or 410.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Status == http.StatusNotFound || e.Status == http.StatusGone)
}

// IsForbidden reports a 403 that is not a rate limit, or a 401.
func IsForbidden(err error) bool {
	var e *Error
	return errors.As(err, &e) && (e.Status == http.StatusForbidden || e.Status == http.StatusUnauthorized)
}

// Response is a finished response.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Do sends a request. path is relative to the API root, or an absolute URL on
// the same host as returned by pagination links.
func (c *Client) Do(ctx context.Context, method, path, accept string, body any) (*Response, error) {
	target, err := c.resolve(path)
	if err != nil {
		return nil, err
	}
	var payload []byte
	if body != nil {
		if payload, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	idempotent := method == http.MethodGet || method == http.MethodHead
	for attempt := 1; ; attempt++ {
		resp, err := c.once(ctx, method, target, accept, payload)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if !idempotent || attempt >= maxAttempts {
				return nil, fmt.Errorf("GitHub API %s %s: %w", method, target.Path, stripURL(err))
			}
			if err := c.sleep(ctx, backoff(attempt)); err != nil {
				return nil, err
			}
			continue
		}
		if resp.Status < 300 || resp.Status == http.StatusNotModified {
			return resp, nil
		}
		apiErr := &Error{Status: resp.Status, Method: method, Path: target.Path, Message: message(resp.Body)}
		wait, limited := c.limited(resp, attempt)
		switch {
		case limited:
			// A rate limited request was not processed, so any method can retry.
			if wait > c.MaxWait {
				return nil, &RateLimitError{Until: c.now().Add(wait)}
			}
		case resp.Status >= 500 && idempotent:
			wait = backoff(attempt)
		default:
			return nil, apiErr
		}
		if attempt >= maxAttempts {
			return nil, apiErr
		}
		if err := c.sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func (c *Client) resolve(path string) (*url.URL, error) {
	if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
		u, err := url.Parse(path)
		if err != nil || u.Host != c.base.Host || u.Scheme != c.base.Scheme {
			return nil, fmt.Errorf("refusing to follow a link to another host")
		}
		return u, nil
	}
	return url.Parse(c.base.String() + "/" + strings.TrimPrefix(path, "/"))
}

func (c *Client) once(ctx context.Context, method string, u *url.URL, accept string, payload []byte) (*Response, error) {
	var body io.Reader
	if payload != nil {
		body = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "blastmap")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok, err := c.auth.Token(ctx)
	if err != nil {
		return nil, err
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok.Reveal())
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // only read from
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxBody {
		return nil, errors.New("response is larger than 64 MiB")
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: data}, nil
}

// limited detects primary and secondary rate limits.
// https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
func (c *Client) limited(r *Response, attempt int) (time.Duration, bool) {
	if r.Status != http.StatusForbidden && r.Status != http.StatusTooManyRequests {
		return 0, false
	}
	if s := r.Header.Get("Retry-After"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			return time.Duration(n) * time.Second, true
		}
	}
	if r.Header.Get("X-RateLimit-Remaining") == "0" {
		if reset, err := strconv.ParseInt(r.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			return max(time.Unix(reset, 0).Sub(c.now()), 0) + time.Second, true
		}
	}
	if r.Status == http.StatusTooManyRequests || strings.Contains(strings.ToLower(message(r.Body)), "secondary rate limit") {
		// GitHub asks for at least one minute, growing with each try.
		return time.Minute * time.Duration(1<<(attempt-1)), true
	}
	return 0, false
}

func backoff(attempt int) time.Duration {
	base := 250 * time.Millisecond << (attempt - 1)
	return base + rand.N(base) //nolint:gosec // jitter does not need to be unpredictable
}

func message(body []byte) string {
	var m struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &m) == nil && m.Message != "" {
		if len(m.Message) > 300 {
			return m.Message[:300]
		}
		return m.Message
	}
	return "no message"
}

// stripURL drops the address from net/http errors, since a query string could
// hold something private.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// Get decodes a JSON object.
func Get[T any](ctx context.Context, c *Client, path string) (T, error) {
	return Send[T](ctx, c, http.MethodGet, path, nil)
}

// Send sends a request with an optional body and decodes the answer.
func Send[T any](ctx context.Context, c *Client, method, path string, body any) (T, error) {
	var out T
	resp, err := c.Do(ctx, method, path, "", body)
	if err != nil {
		return out, err
	}
	if len(resp.Body) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return out, fmt.Errorf("GitHub API %s %s: bad JSON: %w", method, path, err)
	}
	return out, nil
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// List reads every page. field names the array inside the response object, or
// is empty when the response itself is the array.
func List[T any](ctx context.Context, c *Client, path, field string) ([]T, error) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	next := path + sep + "per_page=100"
	out := []T{}
	for page := 0; next != ""; page++ {
		if page >= maxPages {
			return nil, fmt.Errorf("GitHub API GET %s: more than %d pages", path, maxPages)
		}
		resp, err := c.Do(ctx, http.MethodGet, next, "", nil)
		if err != nil {
			return nil, err
		}
		raw := json.RawMessage(resp.Body)
		if field != "" {
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(raw, &obj); err != nil {
				return nil, fmt.Errorf("GitHub API GET %s: bad JSON: %w", path, err)
			}
			raw = obj[field]
		}
		var items []T
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &items); err != nil {
				return nil, fmt.Errorf("GitHub API GET %s: bad JSON: %w", path, err)
			}
		}
		out = append(out, items...)
		next = ""
		if m := nextLink.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
			next = m[1]
		}
	}
	return out, nil
}

// Raw returns a body without decoding it.
func (c *Client) Raw(ctx context.Context, path, accept string) ([]byte, error) {
	resp, err := c.Do(ctx, http.MethodGet, path, accept, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}
