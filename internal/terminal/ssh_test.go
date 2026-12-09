package terminal

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The pins NextShell accepts are accepted here too, so a host pinned in either works in both.
func TestMatchFingerprintForms(t *testing.T) {
	key := []byte("host key bytes")
	sha := sha256.Sum256(key)
	md := md5.Sum(key)
	mh := hex.EncodeToString(md[:])
	var colon []string
	for i := 0; i < 32; i += 2 {
		colon = append(colon, mh[i:i+2])
	}
	for _, want := range []string{Fingerprint(key), Fingerprint(key) + "=", "sha256:" + Fingerprint(key)[7:], hex.EncodeToString(sha[:]), mh, strings.ToUpper(strings.Join(colon, ":"))} {
		if !MatchFingerprint(want, key) {
			t.Error("rejected", want)
		}
	}
	for _, want := range []string{"", Fingerprint([]byte("other")), "SHA256:", mh[:30]} {
		if MatchFingerprint(want, key) {
			t.Error("accepted", want)
		}
	}
	if Encoding("utf-8") != nil || Encoding("") != nil || Encoding("gbk") == nil || Encoding("no-such") != nil {
		t.Error("encodings")
	}
}
