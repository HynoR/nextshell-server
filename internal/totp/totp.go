// Package totp is RFC 6238 as authenticator apps speak it: SHA-1, 6 digits, 30 seconds.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"time"
)

const (
	Period = 30
	skew   = 1 // steps either side that are still accepted: clocks differ, and typing takes time
)

// NewSecret returns 160 random bits, the length RFC 4226 recommends.
func NewSecret() []byte {
	b := make([]byte, 20)
	rand.Read(b)
	return b
}

// Text is the secret as people type it into an app.
func Text(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// Step is the time step t falls in.
func Step(t time.Time) int64 { return t.Unix() / Period }

// Code is the code of one time step.
func Code(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	o := sum[len(sum)-1] & 0xf
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[o:])&0x7fffffff)%1000000)
}

// Check finds the time step code belongs to, around t. Whether that step was used before is for the
// caller to know.
func Check(secret []byte, code string, t time.Time) (step int64, ok bool) {
	now := Step(t)
	for s := now - skew; s <= now+skew; s++ {
		if subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1 {
			step, ok = s, true
		}
	}
	return step, ok
}

// URL is what the QR code says.
func URL(secret []byte, issuer, account string) string {
	// Some apps show "+" as it is, so spaces are written %20.
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?secret=" + Text(secret) + "&issuer=" + url.PathEscape(issuer) + "&algorithm=SHA1&digits=6&period=30"
}
