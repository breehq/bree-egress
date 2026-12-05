// Package provider implements Substrate's CredentialProvider for
// ate-secret://bree.bot/... URIs by asking bree-core (ADRs 0006, 0012). It
// holds no secrets and caches none: every request is the core's decision, so
// revoking a credential takes effect at once.
package provider

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/breehq/bree-egress/internal/corecall"
	pb "github.com/breehq/bree-egress/internal/credprovider/substrate/credprovider/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// URIPrefix is the class of credential URIs this provider serves.
const URIPrefix = "ate-secret://bree.bot/"

type Provider struct {
	pb.UnimplementedCredentialProviderServer

	// CoreURL is bree-core's base URL, e.g. http://core.bree-system.svc.
	CoreURL string
	// TokenFile holds this pod's projected service-account token (audience bree-core).
	TokenFile string
	HTTP      *http.Client
}

func (p *Provider) FetchSecret(ctx context.Context, req *pb.FetchSecretRequest) (*pb.FetchSecretResponse, error) {
	uri, actor := req.GetUri(), req.GetActorSpiffeId()
	log := slog.With("uri", uri, "actor", actor)
	if !strings.HasPrefix(uri, URIPrefix) {
		log.WarnContext(ctx, "refused: not a bree.bot credential URI")
		return nil, status.Error(codes.InvalidArgument, "not a bree.bot credential URI")
	}

	secret, err := p.ask(ctx, uri, actor)
	if err != nil {
		log.WarnContext(ctx, "refused", "error", err)
		return nil, err
	}
	log.InfoContext(ctx, "resolved")
	return &pb.FetchSecretResponse{OpaqueBytes: secret}, nil
}

func (p *Provider) ask(ctx context.Context, uri, actor string) ([]byte, error) {
	token, err := os.ReadFile(p.TokenFile)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "reading the service-account token: %v", err)
	}
	body, _ := json.Marshal(map[string]string{"uri": uri, "actor_spiffe_id": actor})
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.CoreURL+"/internal/v0/credentials", bytes.NewReader(body))
	if err != nil {
		return nil, status.Errorf(codes.Internal, "building the request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))

	// Safe to repeat: the core only reads and audits each resolution.
	resp, err := corecall.Do(p.client(), req, corecall.OnRefusedOrReset)
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "bree-core unreachable: %v", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, status.Errorf(codes.Unavailable, "reading bree-core's reply: %v", err)
	}

	switch {
	case resp.StatusCode == http.StatusOK:
		var r struct {
			Secret string `json:"secret"`
		}
		if err := json.Unmarshal(data, &r); err != nil || r.Secret == "" {
			return nil, status.Error(codes.Internal, "bree-core's reply has no secret")
		}
		secret, err := base64.StdEncoding.DecodeString(r.Secret)
		if err != nil {
			return nil, status.Error(codes.Internal, "bree-core's secret isn't base64")
		}
		return secret, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, status.Error(codes.NotFound, coreMessage(data))
	case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusBadRequest:
		return nil, status.Error(codes.PermissionDenied, coreMessage(data))
	case resp.StatusCode == http.StatusUnauthorized:
		// The core doesn't recognize this service: a deployment error, not the actor's.
		return nil, status.Error(codes.PermissionDenied, "bree-core refused bree-egress's identity")
	default:
		return nil, status.Errorf(codes.Unavailable, "bree-core answered %d", resp.StatusCode)
	}
}

func (p *Provider) client() *http.Client {
	if p.HTTP != nil {
		return p.HTTP
	}
	return http.DefaultClient
}

func coreMessage(data []byte) string {
	var r struct {
		Message string `json:"message"`
	}
	if json.Unmarshal(data, &r) == nil && r.Message != "" {
		return r.Message
	}
	return fmt.Sprintf("bree-core refused: %.200s", data)
}
