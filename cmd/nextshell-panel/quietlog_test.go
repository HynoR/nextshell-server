package main

import (
	"bytes"
	"log"
	"testing"
)

func TestServerLogDropsStrangersNoiseOnly(t *testing.T) {
	var out bytes.Buffer
	l := log.New(quietWriter{&out}, "", 0)
	l.Print("http: TLS handshake error from 49.72.181.249:5440: EOF")
	l.Print(`http2: server: error reading preface from client 220.197.236.67:48684: bogus greeting "y\a"`)
	l.Print("http: panic serving 1.2.3.4:5: boom")
	if got := out.String(); got != "http: panic serving 1.2.3.4:5: boom\n" {
		t.Fatalf("%q", got)
	}
}
