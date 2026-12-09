package terminal

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

// KeyInfo is what a private key shows about itself; it is kept in the key record beside the sealed key.
type KeyInfo struct {
	Type, Fingerprint, Public string // Public is the authorized_keys line
	Bits                      int
}

// ParseKey checks a private key before it is stored: a public key, a truncated file or a wrong
// passphrase fails here rather than at connect time (NextShell v1 learned this the hard way).
func ParseKey(private, passphrase, comment string) (KeyInfo, error) {
	private = strings.TrimSpace(private)
	switch {
	case private == "":
		return KeyInfo{}, errors.New("请粘贴私钥")
	case strings.HasPrefix(private, "PuTTY-User-Key-File"):
		return KeyInfo{}, errors.New("这是 PuTTY 格式（.ppk）：请先用 PuTTYgen 导出为 OpenSSH 格式")
	}
	if _, _, _, _, e := ssh.ParseAuthorizedKey([]byte(private)); e == nil {
		return KeyInfo{}, errors.New("这是公钥，这里要的是私钥（通常是 id_ed25519 或 id_rsa，不带 .pub）")
	}
	signer, e := ssh.ParsePrivateKey([]byte(private))
	var missing *ssh.PassphraseMissingError
	if errors.As(e, &missing) {
		if passphrase == "" {
			return KeyInfo{}, errors.New("这把私钥有密码保护，请填写它的密码")
		}
		signer, e = ssh.ParsePrivateKeyWithPassphrase([]byte(private), []byte(passphrase))
		if errors.Is(e, x509.IncorrectPasswordError) {
			return KeyInfo{}, errors.New("私钥密码不对")
		}
	}
	if e != nil {
		if b, _ := pem.Decode([]byte(private)); b == nil {
			return KeyInfo{}, errors.New("无法解析私钥：内容不完整，或不是 OpenSSH/PEM 格式")
		}
		return KeyInfo{}, errors.New("无法解析私钥：" + e.Error())
	}
	return info(signer.PublicKey(), comment), nil
}

func info(pub ssh.PublicKey, comment string) KeyInfo {
	k := KeyInfo{Type: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub), Public: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))}
	if comment = strings.Join(strings.Fields(comment), "_"); comment != "" {
		k.Public += " " + comment
	}
	if c, ok := pub.(ssh.CryptoPublicKey); ok {
		switch v := c.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			k.Bits = v.N.BitLen()
		case *ecdsa.PublicKey:
			k.Bits = v.Curve.Params().BitSize
		case ed25519.PublicKey:
			k.Bits = len(v) * 8
		}
	}
	return k
}

// GenerateKey makes a new key pair, ed25519 or rsa-4096, in OpenSSH format.
func GenerateKey(algorithm, comment string) (private string, k KeyInfo, err error) {
	var key any
	switch algorithm {
	case "ed25519":
		_, key, err = ed25519.GenerateKey(rand.Reader)
	case "rsa-4096":
		key, err = rsa.GenerateKey(rand.Reader, 4096)
	default:
		return "", k, errors.New("不支持的密钥类型")
	}
	if err != nil {
		return "", k, err
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		return "", k, err
	}
	block, err := ssh.MarshalPrivateKey(key, comment)
	if err != nil {
		return "", k, err
	}
	return string(pem.EncodeToMemory(block)), info(signer.PublicKey(), comment), nil
}
