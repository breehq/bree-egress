package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	pb "github.com/benjaminwood/bree-egress/internal/credprovider/substrate/credprovider/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const actor = "spiffe://substrate-actor.local/actor/bree-acme/f-abc"

func setup(t *testing.T, reply func(w http.ResponseWriter, body map[string]string)) *Provider {
	t.Helper()
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/internal/v0/credentials" || r.Header.Get("Authorization") != "Bearer sa-token" {
			w.WriteHeader(401)
			return
		}
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		reply(w, body)
	}))
	t.Cleanup(core.Close)
	token := filepath.Join(t.TempDir(), "token")
	os.WriteFile(token, []byte("sa-token\n"), 0o600)
	return &Provider{CoreURL: core.URL, TokenFile: token}
}

func fetch(p *Provider, uri string) (*pb.FetchSecretResponse, error) {
	return p.FetchSecret(context.Background(), &pb.FetchSecretRequest{Uri: uri, ActorSpiffeId: actor})
}

func TestResolvesThroughTheCore(t *testing.T) {
	p := setup(t, func(w http.ResponseWriter, body map[string]string) {
		if body["uri"] != "ate-secret://bree.bot/org/anthropic" || body["actor_spiffe_id"] != actor {
			w.WriteHeader(400)
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"secret": base64.StdEncoding.EncodeToString([]byte("sk-live"))})
	})
	resp, err := fetch(p, "ate-secret://bree.bot/org/anthropic")
	if err != nil || string(resp.OpaqueBytes) != "sk-live" {
		t.Fatalf("got %v, %v", resp, err)
	}
}

func TestFailuresFailClosed(t *testing.T) {
	cases := map[int]codes.Code{403: codes.PermissionDenied, 404: codes.NotFound, 400: codes.PermissionDenied, 500: codes.Unavailable, 503: codes.Unavailable}
	for code, want := range cases {
		p := setup(t, func(w http.ResponseWriter, _ map[string]string) {
			w.WriteHeader(code)
			w.Write([]byte(`{"error":"x","message":"nope"}`))
		})
		if _, err := fetch(p, "ate-secret://bree.bot/org/anthropic"); status.Code(err) != want {
			t.Errorf("core %d: got %v, want %v", code, status.Code(err), want)
		}
	}

	p := setup(t, nil)
	p.TokenFile = "/nonexistent"
	if _, err := fetch(p, "ate-secret://bree.bot/org/anthropic"); status.Code(err) != codes.Unavailable {
		t.Errorf("missing token: %v", err)
	}
	if _, err := fetch(p, "ate-secret://k8s.io/default/ns/s/k"); status.Code(err) != codes.InvalidArgument {
		t.Errorf("other class: %v", err)
	}

	token := filepath.Join(t.TempDir(), "token")
	os.WriteFile(token, []byte("t"), 0o600)
	p = &Provider{CoreURL: "http://127.0.0.1:1", TokenFile: token}
	if _, err := fetch(p, "ate-secret://bree.bot/org/anthropic"); status.Code(err) != codes.Unavailable {
		t.Errorf("core down: %v", err)
	}
}
