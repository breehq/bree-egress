// Command bree-router-bridge serves plain HTTP on loopback and forwards it to
// Substrate's router over mTLS. It runs beside the core in its pod.
//
// The router asks for a client certificate but doesn't list Ed25519 among its
// signature algorithms, while Substrate's pod-identity CA signs with Ed25519.
// Go's TLS client sends the certificate anyway; Erlang/OTP's refuses to. It
// listens on loopback only: anything that can reach it can reach every actor.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"sync"
	"time"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18446", "loopback address to serve plain HTTP on")
	router := flag.String("router", "atenet-router.ate-system.svc:443", "the router's address")
	serverName := flag.String("server-name", "atenet-router.ate-system.svc", "the router's TLS name")
	certFile := flag.String("cert-file", "/run/podidentity.podcert.ate.dev/credential-bundle.pem", "this pod's identity: its key and certificate chain")
	caFile := flag.String("ca-file", "/run/servicedns.podcert.ate.dev/trust-bundle.pem", "the CAs the router's certificate is checked against")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		log.Error("-listen must be a loopback address", "listen", *listen)
		os.Exit(2)
	}

	cert := &reloading{file: *certFile}
	roots := &reloadingPool{file: *caFile}
	transport := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			ServerName: *serverName,
			// The router's chain is checked by hand, against CAs read again as they rotate.
			InsecureSkipVerify: true,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				return roots.verify(raw, *serverName)
			},
			GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return cert.get()
			},
		},
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "https", Host: *router})
			r.Out.Host = *serverName
		},
		Transport:     transport,
		FlushInterval: -1,
	}
	log.Info("bridging to the router", "listen", *listen, "router", *router)
	srv := &http.Server{Addr: *listen, Handler: proxy, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Error("serving", "err", err)
		os.Exit(1)
	}
}

// Pod certificates rotate on disk; each is read again once a minute.
const refresh = time.Minute

type reloading struct {
	file string
	mu   sync.Mutex
	at   time.Time
	cert *tls.Certificate
}

func (r *reloading) get() (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cert != nil && time.Since(r.at) < refresh {
		return r.cert, nil
	}
	c, err := tls.LoadX509KeyPair(r.file, r.file)
	if err != nil {
		return nil, err
	}
	r.cert, r.at = &c, time.Now()
	return r.cert, nil
}

type reloadingPool struct {
	file string
	mu   sync.Mutex
	at   time.Time
	pool *x509.CertPool
}

func (r *reloadingPool) verify(raw [][]byte, name string) error {
	r.mu.Lock()
	if r.pool == nil || time.Since(r.at) >= refresh {
		pem, err := os.ReadFile(r.file)
		if err != nil {
			r.mu.Unlock()
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			r.mu.Unlock()
			return errNoCerts
		}
		r.pool, r.at = pool, time.Now()
	}
	pool := r.pool
	r.mu.Unlock()

	certs := make([]*x509.Certificate, 0, len(raw))
	for _, b := range raw {
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return errNoCerts
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{DNSName: name, Roots: pool, Intermediates: inter})
	return err
}

type certError string

func (e certError) Error() string { return string(e) }

const errNoCerts = certError("no certificates")
