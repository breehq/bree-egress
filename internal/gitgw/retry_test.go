package gitgw

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// flakyCore counts calls per path; the first `resets` calls have their
// connection reset after the request is read, and the first `refusals` dials
// are refused.
func flakyCore(t *testing.T, resets, refusals int32, reply func(w http.ResponseWriter, r *http.Request)) (*Gateway, map[string]*atomic.Int32) {
	t.Helper()
	calls := map[string]*atomic.Int32{"/internal/v0/git/authorize": {}, "/internal/v0/git/report": {}}
	var seen atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		calls[r.URL.Path].Add(1)
		if seen.Add(1) <= resets {
			conn, _, _ := http.NewResponseController(w).Hijack()
			conn.(*net.TCPConn).SetLinger(0)
			conn.Close()
			return
		}
		reply(w, r)
	}))
	t.Cleanup(srv.Close)
	var dials atomic.Int32
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	var d net.Dialer
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) <= refusals {
			return nil, &net.OpError{Op: "dial", Net: network, Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
		}
		return d.DialContext(ctx, network, addr)
	}
	token := filepath.Join(t.TempDir(), "token")
	os.WriteFile(token, []byte("sa"), 0o600)
	return &Gateway{CoreURL: srv.URL, TokenFile: token, Core: &http.Client{Transport: tr}}, calls
}

func granted(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/internal/v0/git/report" {
		w.WriteHeader(204)
		return
	}
	w.Write([]byte(`{"upstream":"https://example.test/r.git","username":"u","token":"t","decision_id":"d-1"}`))
}

var fetchRoute = route{repository: "example.test/acme/repo", op: "info/refs", service: UploadPack}

func TestAuthorizeRetriesOnceAfterARefusedOrResetConnection(t *testing.T) {
	for name, g := range map[string]func() (*Gateway, map[string]*atomic.Int32){
		"refused": func() (*Gateway, map[string]*atomic.Int32) { return flakyCore(t, 0, 1, granted) },
		"reset":   func() (*Gateway, map[string]*atomic.Int32) { return flakyCore(t, 1, 0, granted) },
	} {
		gw, calls := g()
		d, err := gw.authorize(context.Background(), "actor", fetchRoute, nil)
		if err != nil || d.DecisionID != "d-1" {
			t.Errorf("%s: got %v, %v", name, d, err)
		}
		if name == "reset" && calls["/internal/v0/git/authorize"].Load() != 2 {
			t.Errorf("reset: the core was asked %d times", calls["/internal/v0/git/authorize"].Load())
		}
	}

	gw, calls := flakyCore(t, 2, 0, granted)
	if _, err := gw.authorize(context.Background(), "actor", fetchRoute, nil); err == nil {
		t.Fatal("two resets were let through")
	}
	if n := calls["/internal/v0/git/authorize"].Load(); n != 2 {
		t.Errorf("the core was asked %d times", n)
	}
}

func TestAuthorizeNeverRetriesARefusal(t *testing.T) {
	for _, code := range []int{401, 403} {
		gw, calls := flakyCore(t, 0, 0, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			w.Write([]byte(`{"error":"forbidden","message":"no"}`))
		})
		_, err := gw.authorize(context.Background(), "actor", fetchRoute, nil)
		var d *denial
		if !errors.As(err, &d) || d.status != code {
			t.Errorf("%d: got %v", code, err)
		}
		if n := calls["/internal/v0/git/authorize"].Load(); n != 1 {
			t.Errorf("%d: the core was asked %d times", code, n)
		}
	}
}

func TestReportRetriesOnlyARefusedConnection(t *testing.T) {
	gw, calls := flakyCore(t, 0, 1, granted)
	gw.report("d-1", 200)
	if n := calls["/internal/v0/git/report"].Load(); n != 1 {
		t.Errorf("refused: the report reached the core %d times", n)
	}

	gw, calls = flakyCore(t, 1, 0, granted)
	gw.report("d-1", 200)
	if n := calls["/internal/v0/git/report"].Load(); n != 1 {
		t.Errorf("reset: the report was sent %d times", n)
	}
}

func TestWaitHoldsShutdownForPushReports(t *testing.T) {
	release := make(chan struct{})
	gw, calls := flakyCore(t, 0, 0, func(w http.ResponseWriter, r *http.Request) {
		<-release
		w.WriteHeader(204)
	})
	gw.reports.Go(func() { gw.report("d-1", 200) })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := gw.Wait(ctx); err == nil {
		t.Fatal("Wait returned with a report in flight")
	}
	close(release)
	if err := gw.Wait(context.Background()); err != nil || calls["/internal/v0/git/report"].Load() != 1 {
		t.Fatalf("got %v", err)
	}
}
