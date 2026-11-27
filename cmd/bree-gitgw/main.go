// Command bree-gitgw is Bree's git gateway: git's smart HTTP protocol for
// sandboxes, forwarded to providers with the credential bree-core chooses.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/benjaminwood/bree-egress/internal/gitgw"
)

func main() {
	listen := flag.String("listen", ":8080", "git HTTP address")
	health := flag.String("health", ":9091", "health address")
	coreURL := flag.String("core-url", "", "bree-core's base URL")
	tokenFile := flag.String("core-token-file", "/run/bree-core-token/token", "projected service-account token for bree-core")
	slots := flag.Int("max-requests", 64, "concurrent requests served")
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

	go func() {
		mux := http.NewServeMux()
		ok := func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) }
		mux.HandleFunc("/readyz", ok)
		mux.HandleFunc("/healthz", ok)
		if err := http.ListenAndServe(*health, mux); err != nil {
			slog.Error("health server failed", "error", err)
			os.Exit(1)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		server.Shutdown(shutdown)
	}()
	slog.Info("serving", "address", *listen, "core", *coreURL)
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("serve failed", "error", err)
		os.Exit(1)
	}
}
