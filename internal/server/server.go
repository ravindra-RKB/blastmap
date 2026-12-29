// Package server is the HTTP side of BlastMap: webhooks, API and web UI.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"time"

	"blastmap/internal/auth"
	"blastmap/internal/config"
	"blastmap/internal/finding"
	"blastmap/internal/ghapi"
	"blastmap/internal/playground"
	"blastmap/internal/pulls"
	"blastmap/internal/rules"
	"blastmap/internal/store"
	"blastmap/internal/webhook"
	"blastmap/internal/webui"
)

// Deps is what the server needs.
type Deps struct {
	Config *config.Config
	Store  *store.Store
	App    *ghapi.App
	Log    *slog.Logger
	// AccessRetry replaces the default RetryTTL of [auth.Auth].
	AccessRetry time.Duration
}

type server struct {
	Deps
	auth   *auth.Auth
	engine *rules.Engine
	play   *playground.Runner
	found  *cache[[]finding.Finding] // by graph version and access
	risks  *cache[pulls.Risk]
	fixer  *ghapi.App    // nil when pull requests are not set up
	fixes  chan struct{} // limits how many changes are prepared at once
}

// New returns the handler for all routes.
func New(d Deps) (http.Handler, error) {
	s := &server{Deps: d, found: newCache[[]finding.Finding](64), risks: newCache[pulls.Risk](1000), fixes: make(chan struct{}, 3)}
	var err error
	if f := d.Config.Fixer; f != nil {
		if s.fixer, err = ghapi.NewApp(d.Config.APIURL, f.ClientID, []byte(f.Key.Reveal()), nil); err != nil {
			return nil, fmt.Errorf("BlastMap Fixer app: %w", err)
		}
	}
	if s.auth, err = auth.New(d.Config, d.Store, d.Log); err != nil {
		return nil, err
	}
	if d.AccessRetry > 0 {
		s.auth.RetryTTL = d.AccessRetry
	}
	if s.engine, err = rules.New(nil); err != nil {
		return nil, err
	}
	if s.play, err = playground.New(2); err != nil {
		return nil, err
	}
	ui, err := webui.Handler()
	if err != nil {
		return nil, err
	}
	// Browsers must send writes from our own pages. This also covers logout.
	csrf := http.NewCrossOriginProtection()
	if err := csrf.AddTrustedOrigin(origin(d.Config.URL)); err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.Handle("POST /webhooks/github", &webhook.Handler{Store: d.Store, Secret: d.Config.WebhookSecret, Log: d.Log, Delay: 2 * time.Second})
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /auth/login", s.auth.Login)
	mux.HandleFunc("GET /auth/callback", s.auth.Callback)
	mux.HandleFunc("POST /auth/logout", s.auth.Logout)
	s.routes(mux)
	mux.Handle("/", ui)
	return s.recover(s.headers(csrf.Handler(mux))), nil
}

func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Scheme + "://" + u.Host
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.Store.Pool.Ping(ctx); err != nil {
		http.Error(w, "database is not reachable", http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write([]byte("ok\n"))
}

// The UI needs no inline script, no other host and no frames.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; " +
	"form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

func (s *server) headers(next http.Handler) http.Handler {
	https := strings.HasPrefix(s.Config.URL, "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if https {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/auth/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) recover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(v)
				}
				s.Log.Error("panic", "path", r.URL.Path, "error", v, "stack", string(debug.Stack()))
				http.Error(w, "internal error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}
