package main

import (
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"strings"
)

// certFingerprint is the SHA-256 of the certificate's leaf, as NextShell's 证书指纹 field takes it
// (AB:CD:…): with a self-signed certificate the operator copies it from the panel's log.
func certFingerprint(certFile, keyFile string) (string, error) {
	c, e := tls.LoadX509KeyPair(certFile, keyFile)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(c.Certificate[0])
	parts := make([]string, len(sum))
	for k, b := range sum {
		parts[k] = fmt.Sprintf("%02X", b)
	}
	return strings.Join(parts, ":"), nil
}
