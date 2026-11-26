package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T) *ca {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	return &ca{cert, key}
}

func (c *ca) issue(t *testing.T, dns string, uri string, usage x509.ExtKeyUsage) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{usage}, KeyUsage: x509.KeyUsageDigitalSignature}
	if dns != "" {
		tmpl.DNSNames = []string{dns}
	}
	if uri != "" {
		u, _ := url.Parse(uri)
		tmpl.URIs = []*url.URL{u}
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func writePEM(t *testing.T, path string, blocks ...*pem.Block) {
	f, _ := os.Create(path)
	defer f.Close()
	for _, b := range blocks {
		pem.Encode(f, b)
	}
}

const gateway = "spiffe://cluster.local/ns/ate-system/sa/atenet-egress"

func TestOnlyTheGatewayGetsIn(t *testing.T) {
	dir := t.TempDir()
	serverCA, clientCA := newCA(t), newCA(t)
	server := serverCA.issue(t, "bree-egress.bree-system.svc", "", x509.ExtKeyUsageServerAuth)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(server.PrivateKey)
	bundle := filepath.Join(dir, "bundle.pem")
	writePEM(t, bundle, &pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[0]}, &pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	cas := filepath.Join(dir, "cas.pem")
	writePEM(t, cas, &pem.Block{Type: "CERTIFICATE", Bytes: clientCA.cert.Raw})

	cfg, err := Server(bundle, cas, gateway)
	if err != nil {
		t.Fatal(err)
	}
	lis, _ := tls.Listen("tcp", "127.0.0.1:0", cfg)
	defer lis.Close()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() { c.(*tls.Conn).Handshake(); c.Write([]byte("ok")); c.Close() }()
		}
	}()

	roots := x509.NewCertPool()
	roots.AddCert(serverCA.cert)
	dial := func(cert *tls.Certificate) error {
		cfg := &tls.Config{RootCAs: roots, ServerName: "bree-egress.bree-system.svc", MinVersion: tls.VersionTLS13}
		if cert != nil {
			cfg.Certificates = []tls.Certificate{*cert}
		}
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", lis.Addr().String(), cfg)
		if err != nil {
			return err
		}
		defer conn.Close()
		buf := make([]byte, 2)
		_, err = conn.Read(buf)
		return err
	}

	good := clientCA.issue(t, "", gateway, x509.ExtKeyUsageClientAuth)
	if err := dial(&good); err != nil {
		t.Fatalf("gateway refused: %v", err)
	}
	impostor := clientCA.issue(t, "", "spiffe://cluster.local/ns/ate-system/sa/impostor", x509.ExtKeyUsageClientAuth)
	if err := dial(&impostor); err == nil {
		t.Fatal("impostor accepted")
	}
	foreign := newCA(t).issue(t, "", gateway, x509.ExtKeyUsageClientAuth)
	if err := dial(&foreign); err == nil {
		t.Fatal("certificate from another CA accepted")
	}
	if err := dial(nil); err == nil {
		t.Fatal("no client certificate accepted")
	}
}
