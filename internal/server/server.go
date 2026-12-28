// Package server is the HTTP side of BlastMap: webhooks, API and web UI.
package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"blastmap/internal/config"
	"blastmap/internal/ghapi"
	"blastmap/internal/store"
	"blastmap/internal/webhook"
)

// Deps is what the server needs.
type Deps struct {
	Config *config.Config
	Store  *store.Store
	App    *ghapi.App
	Log    *slog.Logger
}

// New returns the handler for all routes.
func New(d Deps) (http.Handler, error) {
	mux := http.NewServeMux()
	mux.Handle("POST /webhooks/github", &webhook.Handler{Store: d.Store, Secret: d.Config.WebhookSecret, Log: d.Log, Delay: 2 * time.Second})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := d.Store.Pool.Ping(ctx); err != nil {
			http.Error(w, "database is not reachable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux, nil
}
