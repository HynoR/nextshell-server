package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"time"
)

// selfcert writes a self-signed certificate and its key, for a panel without a public certificate:
// NextShell pins its fingerprint, so the names in it only matter to browsers. It overwrites nothing:
// a new certificate means checking the fingerprint again on every device.
func selfcert(args []string) error {
	if len(args) < 2 {
		return errors.New("用法：nextshell-panel selfcert <证书文件> <私钥文件> [域名或 IP …]")
	}
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		return e
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if e != nil {
		return e
	}
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "NextShell Panel"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range append([]string{"localhost", "127.0.0.1"}, args[2:]...) {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}
	der, e := x509.CreateCertificate(rand.Reader, t, t, &k.PublicKey, k)
	if e != nil {
		return e
	}
	kd, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		return e
	}
	// The key first: a certificate without its key would look finished and keep the panel from starting.
	if e = writeNew(args[1], "PRIVATE KEY", kd, 0o600); e != nil {
		return e
	}
	if e = writeNew(args[0], "CERTIFICATE", der, 0o644); e != nil {
		os.Remove(args[1])
		return e
	}
	fp, e := certFingerprint(args[0], args[1])
	if e != nil {
		return e
	}
	fmt.Fprintf(os.Stderr, "已生成自签名证书 %s，十年有效。指纹（SHA-256）：%s\n", args[0], fp)
	return nil
}

func writeNew(path, kind string, der []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if e != nil {
		return fmt.Errorf("%w（不会覆盖已有的文件）", e)
	}
	if e = pem.Encode(f, &pem.Block{Type: kind, Bytes: der}); e != nil {
		f.Close()
		return e
	}
	return f.Close()
}
