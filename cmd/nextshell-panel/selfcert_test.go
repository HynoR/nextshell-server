package main

import (
	"crypto/tls"
	"crypto/x509"
	"os"
	"path/filepath"
	"testing"
)

func TestSelfcertServesItsNamesAndOverwritesNothing(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if e := run([]string{"selfcert", cert, key, "panel.example.com", "10.0.0.8"}); e != nil {
		t.Fatal(e)
	}
	if st, _ := os.Stat(key); st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode())
	}
	c, e := tls.LoadX509KeyPair(cert, key)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(c.Certificate[0])
	if e != nil {
		t.Fatal(e)
	}
	for _, n := range []string{"localhost", "panel.example.com", "10.0.0.8"} {
		if e := leaf.VerifyHostname(n); e != nil {
			t.Error(e)
		}
	}
	before, _ := os.ReadFile(cert)
	if run([]string{"selfcert", cert, key}) == nil {
		t.Error("wrote over an existing certificate")
	}
	// A certificate there without its key: refused, and no stray key left behind.
	os.Remove(key)
	if run([]string{"selfcert", cert, key}) == nil {
		t.Error("wrote over an existing certificate")
	}
	if _, e := os.Stat(key); e == nil {
		t.Error("left a key that is not the certificate's")
	}
	if after, _ := os.ReadFile(cert); string(after) != string(before) {
		t.Error("the certificate changed")
	}
}
