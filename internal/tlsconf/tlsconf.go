// Package tlsconf builds the mutual TLS bree-egress serves with: its servicedns
// pod certificate to the gateway, and only the gateway's podidentity
// certificate accepted in return. Both are reread per connection, so rotated
// certificates and newly published CAs work without a restart.
package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
)

// Server returns the TLS config. bundle holds the server's certificate chain
// and key (a pod certificate credential bundle); clientCA holds the CAs callers
// must chain to; caller is the URI SAN the caller's certificate must carry.
func Server(bundle, clientCA, caller string) (*tls.Config, error) {
	if _, err := pool(clientCA); err != nil {
		return nil, err
	}
	if _, err := tls.LoadX509KeyPair(bundle, bundle); err != nil {
		return nil, fmt.Errorf("loading %s: %w", bundle, err)
	}
	return &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			cas, err := pool(clientCA)
			if err != nil {
				return nil, err
			}
			return &tls.Config{
				MinVersion: tls.VersionTLS13,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					c, err := tls.LoadX509KeyPair(bundle, bundle)
					return &c, err
				},
				ClientAuth:       tls.RequireAndVerifyClientCert,
				ClientCAs:        cas,
				VerifyConnection: RequireURISAN(caller),
			}, nil
		},
	}, nil
}

// RequireURISAN accepts a connection only when the caller's certificate carries want.
func RequireURISAN(want string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("a client certificate is required")
		}
		for _, u := range state.PeerCertificates[0].URIs {
			if u.String() == want {
				return nil
			}
		}
		return fmt.Errorf("caller %v isn't %s", state.PeerCertificates[0].URIs, want)
	}
}

func pool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s has no certificates", path)
	}
	return p, nil
}
