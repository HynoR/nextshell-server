package terminal

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestParseKeyCatchesWhatWouldFailAtConnectTime(t *testing.T) {
	private, gen, e := GenerateKey("ed25519", "ops laptop")
	if e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(gen.Public, "ssh-ed25519 AAAA") || !strings.HasSuffix(gen.Public, " ops_laptop") || gen.Bits != 256 || !strings.HasPrefix(gen.Fingerprint, "SHA256:") {
		t.Fatalf("%+v", gen)
	}
	got, e := ParseKey(private, "", "")
	if e != nil || got.Fingerprint != gen.Fingerprint {
		t.Fatal(got, e)
	}
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte("right"))
	locked := string(pem.EncodeToMemory(block))
	if _, e := ParseKey(locked, "right", ""); e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct{ key, pass, want string }{
		{"", "", "请粘贴"},
		{gen.Public, "", "这是公钥"},
		{private[:120], "", "无法解析"},
		{"hello", "", "无法解析"},
		{"PuTTY-User-Key-File-3: ssh-ed25519\n", "", "PuTTY"},
		{locked, "", "密码保护"},
		{locked, "wrong", "密码不对"},
	} {
		if _, e := ParseKey(c.key, c.pass, ""); e == nil || !strings.Contains(e.Error(), c.want) {
			t.Errorf("%.20q with %q: %v, want %q", c.key, c.pass, e, c.want)
		}
	}
	if _, _, e := GenerateKey("dsa", ""); e == nil {
		t.Error("dsa generated")
	}
}
