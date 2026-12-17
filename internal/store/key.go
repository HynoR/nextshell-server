package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The master key seals every record's data and secret on disk. It lives in a file of its own that
// must not sit inside the data directory: a copy or backup of the data alone opens nothing.

// NewKey returns a fresh master key, hex-encoded, as a key file holds it.
func NewKey() string {
	b := make([]byte, 32)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return hex.EncodeToString(b)
}

// LoadKey reads the master key file at path, refusing one inside dataDir or readable by others.
func LoadKey(path, dataDir string) ([]byte, error) {
	if path == "" {
		return nil, errors.New("需要 --master-key：主密钥文件（用 `nextshell-panel keygen` 生成），放在数据目录之外")
	}
	abs, e := filepath.Abs(path)
	if e != nil {
		return nil, e
	}
	if dataDir != "" {
		dir, e := filepath.Abs(dataDir)
		if e != nil {
			return nil, e
		}
		if rel, e := filepath.Rel(dir, abs); e == nil && !strings.HasPrefix(rel, "..") {
			return nil, errors.New("主密钥文件不能放在数据目录里：备份或拷走数据目录就等于带走了密钥")
		}
	}
	st, e := os.Stat(abs)
	if e != nil {
		return nil, e
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("主密钥文件 %s 的权限是 %v，只能是本账号可读（chmod 600）", path, st.Mode().Perm())
	}
	raw, e := os.ReadFile(abs)
	if e != nil {
		return nil, e
	}
	k, e := hex.DecodeString(strings.TrimSpace(string(raw)))
	if e != nil || len(k) != 32 {
		return nil, errors.New("主密钥文件内容无效：应为 64 位十六进制")
	}
	return k, nil
}

// macKey derives the key for keyed hashes from the master key, so that neither key does both jobs.
func macKey(master []byte) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("nextshell-panel:mac"))
	return m.Sum(nil)
}

type sealer struct{ aead cipher.AEAD }

func newSealer(key []byte) (*sealer, error) {
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	g, e := cipher.NewGCM(b)
	if e != nil {
		return nil, e
	}
	return &sealer{g}, nil
}

func (s *sealer) seal(plain []byte, aad string) []byte {
	nonce := make([]byte, s.aead.NonceSize())
	if _, e := rand.Read(nonce); e != nil {
		panic(e)
	}
	return s.aead.Seal(nonce, nonce, plain, []byte(aad))
}

func (s *sealer) open(box []byte, aad string) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(box) < n {
		return nil, errors.New("sealed value too short")
	}
	return s.aead.Open(nil, box[:n], box[n:], []byte(aad))
}
