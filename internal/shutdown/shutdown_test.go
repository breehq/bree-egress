package shutdown

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	pb "github.com/breehq/bree-egress/internal/credprovider/substrate/credprovider/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type logs struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logs) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logs) phases() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	dec := json.NewDecoder(bytes.NewReader(l.buf.Bytes()))
	for {
		var e map[string]any
		if dec.Decode(&e) != nil {
			return out
		}
		if p, ok := e["phase"].(string); ok {
			out = append(out, p)
		}
	}
}

func captureLogs(t *testing.T) *logs {
	l := &logs{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return l
}

func status(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func dialable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err == nil {
		c.Close()
	}
	return err == nil
}

func TestHTTPDrain(t *testing.T) {
	l := captureLogs(t)
	h := &Health{}
	hs := httptest.NewServer(h.Handler())
	defer hs.Close()
	if status(t, hs.URL+"/readyz") != 200 {
		t.Fatal("not ready before shutdown")
	}

	started, release := make(chan struct{}), make(chan struct{})
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := lis.Addr().String()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			close(started)
			<-release
		}
		w.Write([]byte("done"))
	})}
	go srv.Serve(lis)

	inFlight := make(chan string, 1)
	go func() {
		resp, err := http.Get("http://" + addr + "/slow")
		if err != nil {
			inFlight <- err.Error()
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		inFlight <- string(b)
	}()
	<-started

	begun := make(chan struct{})
	result := make(chan bool, 1)
	go func() {
		result <- h.Shutdown(Plan{
			Delay: 300 * time.Millisecond, Drain: 5 * time.Second,
			Begin: func() { close(begun) },
			Stop:  srv.Shutdown, Force: func() { srv.Close() },
		})
	}()
	<-begun
	if status(t, hs.URL+"/readyz") != 503 || status(t, hs.URL+"/healthz") != 200 {
		t.Fatal("readiness didn't fail, or liveness did, as shutdown began")
	}
	if !dialable(addr) {
		t.Fatal("the listener closed before the delay ended")
	}
	time.Sleep(500 * time.Millisecond)
	if dialable(addr) {
		t.Fatal("the listener is open after the delay")
	}
	select {
	case <-result:
		t.Fatal("shutdown returned with a request in flight")
	default:
	}
	close(release)
	if got := <-inFlight; got != "done" {
		t.Fatalf("the in-flight request got %q", got)
	}
	if !<-result {
		t.Fatal("a drained shutdown reported forced")
	}
	if got := l.phases(); len(got) != 3 || got[0] != "unready" || got[1] != "draining" || got[2] != "stopped" {
		t.Fatalf("phases %v", got)
	}
}

func TestDrainEndsWhatOutlastsIt(t *testing.T) {
	l := captureLogs(t)
	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()
	errc := make(chan error, 1)
	go func() {
		resp, err := http.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		errc <- err
	}()
	<-started
	forced := false
	ok := (&Health{}).Shutdown(Plan{Drain: 100 * time.Millisecond, Stop: srv.Config.Shutdown, Force: func() { forced = true; srv.Config.Close() }})
	if ok || !forced {
		t.Fatalf("ok %v, forced %v", ok, forced)
	}
	if <-errc == nil {
		t.Fatal("the request outlasting the drain wasn't ended")
	}
	if got := l.phases(); len(got) != 3 || got[2] != "forced" {
		t.Fatalf("phases %v", got)
	}
}

type slowProvider struct {
	pb.UnimplementedCredentialProviderServer
	started, release chan struct{}
}

func (p *slowProvider) FetchSecret(ctx context.Context, _ *pb.FetchSecretRequest) (*pb.FetchSecretResponse, error) {
	close(p.started)
	<-p.release
	return &pb.FetchSecretResponse{OpaqueBytes: []byte("v")}, nil
}

func TestGRPCDrain(t *testing.T) {
	captureLogs(t)
	p := &slowProvider{started: make(chan struct{}), release: make(chan struct{})}
	s := grpc.NewServer()
	pb.RegisterCredentialProviderServer(s, p)
	lis, _ := net.Listen("tcp", "127.0.0.1:0")
	go s.Serve(lis)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	type reply struct {
		resp *pb.FetchSecretResponse
		err  error
	}
	replies := make(chan reply, 1)
	go func() {
		r, err := pb.NewCredentialProviderClient(conn).FetchSecret(context.Background(), &pb.FetchSecretRequest{Uri: "u"})
		replies <- reply{r, err}
	}()
	<-p.started

	result := make(chan bool, 1)
	go func() { result <- (&Health{}).Shutdown(Plan{Drain: 5 * time.Second, Stop: GRPC(s), Force: s.Stop}) }()
	time.Sleep(100 * time.Millisecond)
	if dialable(lis.Addr().String()) {
		t.Fatal("the listener is open while draining")
	}
	close(p.release)
	if r := <-replies; r.err != nil || string(r.resp.OpaqueBytes) != "v" {
		t.Fatalf("the in-flight RPC got %v, %v", r.resp, r.err)
	}
	if !<-result {
		t.Fatal("a drained shutdown reported forced")
	}
}
