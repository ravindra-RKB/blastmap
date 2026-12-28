package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"blastmap/internal/config"
	"blastmap/internal/ghapi"
	"blastmap/internal/jobs"
	"blastmap/internal/orgsync"
	"blastmap/internal/server"
	"blastmap/internal/store"
)

// withEnvFile adds the --env-file flag to a command that needs settings.
func withEnvFile(c *cobra.Command) *cobra.Command {
	name := c.Flags().String("env-file", "", "read settings from a file with NAME=value lines")
	c.PreRunE = func(*cobra.Command, []string) error {
		if *name == "" {
			return nil
		}
		return config.ReadFile(*name)
	}
	return c
}

func migrateCmd() *cobra.Command {
	return withEnvFile(&cobra.Command{
		Use:   "migrate",
		Short: "Create or update the database schema",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := config.DatabaseURL()
			if err != nil {
				return err
			}
			st, err := store.Open(cmd.Context(), url.Reveal())
			if err != nil {
				return err
			}
			defer st.Close()
			n, err := st.Migrate(cmd.Context())
			if err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "database is up to date (%d new migrations)\n", n)
			return nil
		},
	})
}

// parts is what serve and worker share.
type parts struct {
	cfg *config.Config
	st  *store.Store
	app *ghapi.App
	log *slog.Logger
}

func open(ctx context.Context, cmd *cobra.Command) (*parts, error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, err
	}
	app, err := ghapi.NewApp(cfg.APIURL, cfg.App.ClientID, []byte(cfg.App.Key.Reveal()), nil)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(ctx, cfg.DatabaseURL.Reveal())
	if err != nil {
		return nil, err
	}
	if _, err := st.Migrate(ctx); err != nil {
		st.Close()
		return nil, err
	}
	return &parts{cfg: cfg, st: st, app: app, log: slog.New(slog.NewTextHandler(cmd.ErrOrStderr(), nil))}, nil
}

func (p *parts) worker() (*jobs.Worker, *orgsync.Syncer) {
	s := &orgsync.Syncer{Store: p.st, App: p.app, Log: p.log}
	return &jobs.Worker{Queries: p.st.Queries, Handlers: s.Handlers(), Log: p.log}, s
}

func workerCmd() *cobra.Command {
	var once bool
	var every time.Duration
	c := &cobra.Command{
		Use:   "worker",
		Short: "Sync organizations and run background jobs",
		Long:  "Worker reads GitHub and updates the graph. Several workers can run at the same time.\nSettings come from the environment, see .env.example.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			p, err := open(ctx, cmd)
			if err != nil {
				return err
			}
			defer p.st.Close()
			w, s := p.worker()
			if err := orgsync.QueueInstallations(ctx, p.st.Queries); err != nil {
				return err
			}
			if once {
				return w.Drain(ctx)
			}
			p.log.Info("worker started")
			runWorker(ctx, p, w, s, every)
			return nil
		},
	}
	c.Flags().BoolVar(&once, "once", false, "sync everything one time and exit")
	c.Flags().DurationVar(&every, "resync", 24*time.Hour, "full sync of each organization, in case a webhook was lost")
	return withEnvFile(c)
}

func runWorker(ctx context.Context, p *parts, w *jobs.Worker, s *orgsync.Syncer, every time.Duration) {
	var wg sync.WaitGroup
	wg.Go(func() { w.Run(ctx) })
	wg.Go(func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			if err := errors.Join(s.QueueDue(ctx, every), p.st.Purge(ctx)); err != nil && ctx.Err() == nil {
				p.log.Error("housekeeping", "error", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	wg.Wait()
	p.log.Info("worker stopped")
}

func serveCmd() *cobra.Command {
	var withWorker bool
	c := &cobra.Command{
		Use:   "serve",
		Short: "Run the web server: webhooks, API and web UI",
		Long:  "Serve answers the browser and receives GitHub webhooks. Settings come from the\nenvironment, see .env.example.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			p, err := open(ctx, cmd)
			if err != nil {
				return err
			}
			defer p.st.Close()
			h, err := server.New(server.Deps{Config: p.cfg, Store: p.st, App: p.app, Log: p.log})
			if err != nil {
				return err
			}
			srv := &http.Server{
				Addr: p.cfg.Listen, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second,
				WriteTimeout: 90 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10,
			}
			var wg sync.WaitGroup
			if withWorker {
				w, s := p.worker()
				if err := orgsync.QueueInstallations(ctx, p.st.Queries); err != nil {
					return err
				}
				wg.Go(func() { runWorker(ctx, p, w, s, 24*time.Hour) })
			}
			wg.Go(func() {
				<-ctx.Done()
				sctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
				defer stop()
				if err := srv.Shutdown(sctx); err != nil {
					p.log.Error("shutdown", "error", err)
				}
			})
			p.log.Info("listening", "address", p.cfg.Listen, "url", p.cfg.URL)
			err = srv.ListenAndServe()
			cancel()
			wg.Wait()
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return err
		},
	}
	c.Flags().BoolVar(&withWorker, "with-worker", false, "also run a worker in this process (small setups)")
	return withEnvFile(c)
}
