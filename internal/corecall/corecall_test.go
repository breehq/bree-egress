package corecall

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func init() { Pause = time.Millisecond }

// refusingClient refuses its first n dials, then dials for real.
func refusingClient(n int32) (*http.Client, *atomic.Int32) {
	var dials atomic.Int32
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableKeepAlives = true
	var d net.Dialer
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) <= n {
			return nil, &net.OpError{Op: "dial", Net: network, Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
		}
		return d.DialContext(ctx, network, addr)
	}
	return &http.Client{Transport: t}, &dials
}

// resettingServer resets the connection of its first n requests, after reading them.
func resettingServer(t *testing.T, n int32, reply func(w http.ResponseWriter)) (*httptest.Server, *atomic.Int32) {
	var hits atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		if hits.Add(1) <= n {
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.(*net.TCPConn).SetLinger(0)
			conn.Close()
			return
		}
		reply(w)
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

func post(t *testing.T, ctx context.Context, url string) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader([]byte(`{"a":1}`)))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func ok(w http.ResponseWriter) { w.Write([]byte("ok")) }

func TestRetriesARefusedConnectionOnce(t *testing.T) {
	var bodies []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
	}))
	defer s.Close()
	for _, retry := range []Retry{OnRefused, OnRefusedOrReset} {
		bodies = nil
		c, dials := refusingClient(1)
		resp, err := Do(c, post(t, context.Background(), s.URL), retry)
		if err != nil {
			t.Fatalf("retry %d: %v", retry, err)
		}
		resp.Body.Close()
		if dials.Load() != 2 || len(bodies) != 1 || bodies[0] != `{"a":1}` {
			t.Errorf("retry %d: %d dials, bodies %q", retry, dials.Load(), bodies)
		}
	}
}

func TestRetriesOnlyOnce(t *testing.T) {
	c, dials := refusingClient(5)
	if _, err := Do(c, post(t, context.Background(), "http://127.0.0.1:9"), OnRefusedOrReset); !Refused(err) {
		t.Fatalf("got %v", err)
	}
	if dials.Load() != 2 {
		t.Errorf("%d dials", dials.Load())
	}
}

func TestRetriesAResetOnlyWhenAllowed(t *testing.T) {
	s, hits := resettingServer(t, 1, ok)
	c := &http.Client{}
	resp, err := Do(c, post(t, context.Background(), s.URL), OnRefusedOrReset)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hits.Load() != 2 {
		t.Errorf("%d requests", hits.Load())
	}

	s, hits = resettingServer(t, 1, ok)
	if _, err := Do(c, post(t, context.Background(), s.URL), OnRefused); err == nil || !Reset(err) {
		t.Fatalf("got %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("a call unsafe to repeat was sent %d times", hits.Load())
	}
}

func TestNeverRetriesAReply(t *testing.T) {
	for _, code := range []int{400, 401, 403, 404, 500, 503} {
		var hits atomic.Int32
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			w.WriteHeader(code)
		}))
		resp, err := Do(&http.Client{}, post(t, context.Background(), s.URL), OnRefusedOrReset)
		s.Close()
		if err != nil || resp.StatusCode != code || hits.Load() != 1 {
			t.Errorf("%d: got %v, %v after %d requests", code, resp, err, hits.Load())
		}
	}
}

func TestRetryStaysWithinTheBudget(t *testing.T) {
	Pause = time.Second
	defer func() { Pause = time.Millisecond }()
	c, dials := refusingClient(1)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Do(c, post(t, ctx, "http://127.0.0.1:9"), OnRefusedOrReset); !Refused(err) {
		t.Fatalf("got %v", err)
	}
	if dials.Load() != 1 || time.Since(start) > 500*time.Millisecond {
		t.Errorf("%d dials in %v", dials.Load(), time.Since(start))
	}
}
