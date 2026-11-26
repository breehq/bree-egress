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

	pb "github.com/benjaminwood/bree-egress/internal/credprovider/substrate/credprovider/v1"
	"github.com/benjaminwood/bree-egress/internal/provider"
	"github.com/benjaminwood/bree-egress/internal/tlsconf"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	listen := flag.String("listen-address", ":50051", "gRPC address")
	health := flag.String("health-address", ":9091", "readiness address")
	bundle := flag.String("server-cred-bundle", "/run/servicedns.podcert.ate.dev/credential-bundle.pem", "server certificate chain and key")
	clientCA := flag.String("client-ca-file", "/run/podidentity.podcert.ate.dev/trust-bundle.pem", "CAs callers must chain to")
	gateway := flag.String("gateway-identity", "spiffe://cluster.local/ns/ate-system/sa/atenet-egress", "the only caller accepted")
	coreURL := flag.String("core-url", "", "bree-core's base URL")
	tokenFile := flag.String("token-file", "/run/bree-core-token/token", "projected service-account token for bree-core")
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
	go func() {
		mux := http.NewServeMux()
		mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })
		if err := http.ListenAndServe(*health, mux); err != nil {
			slog.Error("health server failed", "error", err)
			os.Exit(1)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		server.GracefulStop()
	}()
	slog.Info("serving", "address", *listen, "core", *coreURL, "gateway", *gateway)
	if err := server.Serve(lis); err != nil {
		slog.Error("serve failed", "error", err)
		os.Exit(1)
	}
}
