package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func issue(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, tmpl *x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func ca(t *testing.T, name string) (*x509.Certificate, *ecdsa.PrivateKey) {
	return issue(t, nil, nil, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	})
}

func leaf(t *testing.T, root *x509.Certificate, key *ecdsa.PrivateKey, dns string) *x509.Certificate {
	c, _ := issue(t, root, key, &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{dns},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return c
}

func writePEM(t *testing.T, path string, certs ...*x509.Certificate) {
	t.Helper()
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyChecksTheRoutersNameAndIssuer(t *testing.T) {
	dir := t.TempDir()
	root, rootKey := ca(t, "service CA")
	other, otherKey := ca(t, "another CA")
	bundle := filepath.Join(dir, "trust-bundle.pem")
	writePEM(t, bundle, root)
	pool := &reloadingPool{file: bundle}
	name := "atenet-router.ate-system.svc"

	if err := pool.verify([][]byte{leaf(t, root, rootKey, name).Raw}, name); err != nil {
		t.Fatalf("the router's own certificate: %v", err)
	}
	if err := pool.verify([][]byte{leaf(t, root, rootKey, "elsewhere.svc").Raw}, name); err == nil {
		t.Fatal("a certificate for another name was accepted")
	}
	if err := pool.verify([][]byte{leaf(t, other, otherKey, name).Raw}, name); err == nil {
		t.Fatal("a certificate from another CA was accepted")
	}
	if err := pool.verify(nil, name); err == nil {
		t.Fatal("no certificate was accepted")
	}
}

func TestTrustBundleIsReadAgainAfterItRotates(t *testing.T) {
	dir := t.TempDir()
	old, _ := ca(t, "old CA")
	next, nextKey := ca(t, "next CA")
	bundle := filepath.Join(dir, "trust-bundle.pem")
	writePEM(t, bundle, old)
	pool := &reloadingPool{file: bundle}
	name := "atenet-router.ate-system.svc"
	cert := leaf(t, next, nextKey, name)

	if err := pool.verify([][]byte{cert.Raw}, name); err == nil {
		t.Fatal("a CA not yet in the bundle was trusted")
	}
	writePEM(t, bundle, old, next)
	pool.at = time.Now().Add(-2 * refresh)
	if err := pool.verify([][]byte{cert.Raw}, name); err != nil {
		t.Fatalf("after the bundle rotated: %v", err)
	}
}
