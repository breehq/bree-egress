// Command bree-gitgw is Bree's git gateway: git's smart HTTP protocol for
// sandboxes, forwarded to providers with the credential bree-core chooses.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/breehq/bree-egress/internal/gitgw"
	"github.com/breehq/bree-egress/internal/shutdown"
)

func main() {
	listen := flag.String("listen", ":8080", "git HTTP address")
	healthAddr := flag.String("health", ":9091", "health address")
	coreURL := flag.String("core-url", "", "bree-core's base URL")
	tokenFile := flag.String("core-token-file", "/run/bree-core-token/token", "projected service-account token for bree-core")
	slots := flag.Int("max-requests", 64, "concurrent requests served")
	delay := flag.Duration("shutdown-delay", 5*time.Second, "how long the listener stays open after readiness fails")
	drain := flag.Duration("drain-timeout", 15*time.Minute, "how long clones and pushes in flight may take after the listener closes")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if *coreURL == "" {
		slog.Error("--core-url is required")
		os.Exit(2)
	}

	gw := &gitgw.Gateway{
		CoreURL:   *coreURL,
		TokenFile: *tokenFile,
		Core:      &http.Client{Timeout: 10 * time.Second},
		Upstream:  gitgw.NewUpstreamClient(),
		Slots:     make(chan struct{}, *slots),
	}
	server := &http.Server{Addr: *listen, Handler: gw, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}

	health := &shutdown.Health{}
	go func() {
		if err := http.ListenAndServe(*healthAddr, health.Handler()); err != nil {
			slog.Error("health server failed", "error", err)
			os.Exit(1)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	served := make(chan error, 1)
	go func() { served <- server.ListenAndServe() }()
	slog.Info("serving", "address", *listen, "core", *coreURL)
	select {
	case err := <-served:
		slog.Error("serve failed", "error", err)
		os.Exit(1)
	case <-ctx.Done():
	}
	stop()
	health.Shutdown(shutdown.Plan{
		Delay: *delay,
		Drain: *drain,
		Begin: func() { server.SetKeepAlivesEnabled(false) },
		Stop: func(ctx context.Context) error {
			if err := server.Shutdown(ctx); err != nil {
				return err
			}
			return gw.Wait(ctx)
		},
		Force: func() { server.Close() },
	})
}
