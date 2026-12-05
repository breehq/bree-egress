package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	pb "github.com/breehq/bree-egress/internal/credprovider/substrate/credprovider/v1"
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

func TestRetriesOnceWhenTheCoreResets(t *testing.T) {
	var calls atomic.Int32
	p := setup(t, func(w http.ResponseWriter, _ map[string]string) {
		if calls.Add(1) == 1 {
			conn, _, _ := http.NewResponseController(w).Hijack()
			conn.(*net.TCPConn).SetLinger(0)
			conn.Close()
			return
		}
		json.NewEncoder(w).Encode(map[string]string{"secret": base64.StdEncoding.EncodeToString([]byte("sk-live"))})
	})
	resp, err := fetch(p, "ate-secret://bree.bot/org/anthropic")
	if err != nil || string(resp.OpaqueBytes) != "sk-live" || calls.Load() != 2 {
		t.Fatalf("got %v, %v after %d calls", resp, err, calls.Load())
	}
}

func TestNeverRetriesARefusal(t *testing.T) {
	var calls atomic.Int32
	p := setup(t, func(w http.ResponseWriter, _ map[string]string) {
		calls.Add(1)
		w.WriteHeader(403)
		w.Write([]byte(`{"error":"forbidden","message":"no"}`))
	})
	if _, err := fetch(p, "ate-secret://bree.bot/org/anthropic"); status.Code(err) != codes.PermissionDenied || calls.Load() != 1 {
		t.Fatalf("got %v after %d calls", err, calls.Load())
	}
}
