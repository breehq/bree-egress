// Command bree-egress is Bree's credential provider for Substrate's egress
// gateway: it resolves ate-secret://bree.bot/... URIs by asking bree-core.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	pb "github.com/breehq/bree-egress/internal/credprovider/substrate/credprovider/v1"
	"github.com/breehq/bree-egress/internal/provider"
	"github.com/breehq/bree-egress/internal/shutdown"
	"github.com/breehq/bree-egress/internal/tlsconf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	listen := flag.String("listen-address", ":50051", "gRPC address")
	healthAddr := flag.String("health-address", ":9091", "readiness address")
	bundle := flag.String("server-cred-bundle", "/run/servicedns.podcert.ate.dev/credential-bundle.pem", "server certificate chain and key")
	clientCA := flag.String("client-ca-file", "/run/podidentity.podcert.ate.dev/trust-bundle.pem", "CAs callers must chain to")
	gateway := flag.String("gateway-identity", "spiffe://cluster.local/ns/ate-system/sa/atenet-egress", "the only caller accepted")
	coreURL := flag.String("core-url", "", "bree-core's base URL")
	tokenFile := flag.String("token-file", "/run/bree-core-token/token", "projected service-account token for bree-core")
	delay := flag.Duration("shutdown-delay", 5*time.Second, "how long the listener stays open after readiness fails")
	drain := flag.Duration("drain-timeout", 25*time.Second, "how long in-flight requests may take after the listener closes")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if *coreURL == "" {
		slog.Error("--core-url is required")
		os.Exit(2)
	}

	tlsConfig, err := tlsconf.Server(*bundle, *clientCA, *gateway)
	if err != nil {
		slog.Error("TLS setup failed", "error", err)
		os.Exit(1)
	}

	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsConfig)))
	pb.RegisterCredentialProviderServer(server, &provider.Provider{
		CoreURL:   *coreURL,
		TokenFile: *tokenFile,
		HTTP:      &http.Client{Timeout: 10 * time.Second},
	})

	lis, err := net.Listen("tcp", *listen)
	if err != nil {
		slog.Error("listen failed", "error", err)
		os.Exit(1)
	}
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
	go func() { served <- server.Serve(lis) }()
	slog.Info("serving", "address", *listen, "core", *coreURL, "gateway", *gateway)
	select {
	case err := <-served:
		slog.Error("serve failed", "error", err)
		os.Exit(1)
	case <-ctx.Done():
	}
	stop()
	health.Shutdown(shutdown.Plan{Delay: *delay, Drain: *drain, Stop: shutdown.GRPC(server), Force: server.Stop})
}
