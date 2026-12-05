// Package shutdown stops a server without cutting off work in flight.
// Readiness fails first, the listener stays open while endpoints are removed,
// then in-flight work has a drain period before what's left is ended.
package shutdown

import (
	"context"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"google.golang.org/grpc"
)

// Health serves /readyz, which fails once shutdown starts, and /healthz.
type Health struct{ draining atomic.Bool }

func (h *Health) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if h.draining.Load() {
			http.Error(w, "shutting down", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
	return mux
}

type Plan struct {
	// Delay keeps the listener open after readiness fails, so endpoints are
	// removed before it closes.
	Delay time.Duration
	// Drain is how long in-flight work may take once the listener closes.
	Drain time.Duration
	// Begin runs as readiness fails.
	Begin func()
	// Stop closes the listener and returns when in-flight work is done or ctx ends.
	Stop func(ctx context.Context) error
	// Force ends what's left after Drain.
	Force func()
}

// Shutdown runs p, reporting whether in-flight work finished within Drain.
func (h *Health) Shutdown(p Plan) bool {
	start := time.Now()
	h.draining.Store(true)
	slog.Info("shutdown started", "phase", "unready", "delay_seconds", p.Delay.Seconds())
	if p.Begin != nil {
		p.Begin()
	}
	time.Sleep(p.Delay)

	slog.Info("shutdown draining", "phase", "draining", "drain_seconds", p.Drain.Seconds())
	ctx, cancel := context.WithTimeout(context.Background(), p.Drain)
	defer cancel()
	if err := p.Stop(ctx); err != nil {
		slog.Warn("shutdown forced: in-flight work outlasted the drain", "phase", "forced", "seconds", time.Since(start).Seconds(), "error", err)
		p.Force()
		return false
	}
	slog.Info("shutdown finished", "phase", "stopped", "seconds", time.Since(start).Seconds())
	return true
}

// GRPC stops s gracefully: GOAWAY to clients, then in-flight RPCs finish.
func GRPC(s *grpc.Server) func(ctx context.Context) error {
	return func(ctx context.Context) error {
		done := make(chan struct{})
		go func() {
			s.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
