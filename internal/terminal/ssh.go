// Package terminal opens interactive SSH sessions from the panel. It follows NextShell's own client
// (v2/internal/sshclient) where the two meet: the same fingerprint formats, LANG for UTF-8 hosts,
// keepalives, host encodings and SOCKS proxies, so a host behaves the same in both.
package terminal

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/net/proxy"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/htmlindex"
	"golang.org/x/text/transform"
)

// Target is everything needed to reach one host; secrets live only in memory for the dial.
type Target struct {
	Host     string
	Port     int
	User     string
	Auth     string // password, key, keyboard (agent is refused: the panel has no agent)
	Password string
	Key      string // private key, PEM or OpenSSH format
	KeyPass  string
	// Fingerprint pins the host key (SHA256:…, hex SHA-256 or MD5, as NextShell accepts). Empty: the
	// dial fails with a HostKeyError carrying what the server presented, for a person to confirm.
	Fingerprint string
	Proxy       *Proxy
	Encoding    string
	Keepalive   int // seconds; 0 turns keepalives off
}

type Proxy struct {
	Kind, Host, User, Password string // Kind: socks5 or socks4
	Port                       int
}

func (t Target) Address() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// HostKeyError is a host key the panel cannot accept on its own.
type HostKeyError struct {
	Fingerprint string
	Changed     bool // a pin exists and the key does not match it
}

func (e *HostKeyError) Error() string {
	if e.Changed {
		return "主机密钥和记录的指纹不一致，拒绝连接：" + e.Fingerprint
	}
	return "还没确认过这台主机的指纹：" + e.Fingerprint
}

func Fingerprint(key []byte) string {
	s := sha256.Sum256(key)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(s[:])
}

// MatchFingerprint accepts the forms NextShell does, legacy MD5 pins included.
func MatchFingerprint(want string, key []byte) bool {
	want = strings.TrimSpace(want)
	if want == "" {
		return false
	}
	sha := sha256.Sum256(key)
	md := md5.Sum(key)
	mhex := hex.EncodeToString(md[:])
	parts := make([]string, 16)
	for i := range parts {
		parts[i] = mhex[2*i : 2*i+2]
	}
	if strings.EqualFold(want[:min(len(want), 7)], "sha256:") {
		return strings.TrimRight(want[7:], "=") == base64.RawStdEncoding.EncodeToString(sha[:])
	}
	return strings.EqualFold(want, hex.EncodeToString(sha[:])) || strings.EqualFold(want, mhex) || strings.EqualFold(want, strings.Join(parts, ":"))
}

// Encoding returns a host's text encoding, nil for UTF-8 (or an unknown name).
func Encoding(name string) encoding.Encoding {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || n == "utf-8" || n == "utf8" {
		return nil
	}
	e, err := htmlindex.Get(n)
	if err != nil {
		return nil
	}
	return e
}

// Session is one interactive shell.
type Session struct {
	client  *ssh.Client
	session *ssh.Session
	in      io.WriteCloser
	out     io.Reader
	pipe    *io.PipeReader
	done    chan struct{}
	once    sync.Once
	writeMu sync.Mutex
}

func (s *Session) Read(b []byte) (int, error) { return s.out.Read(b) }
func (s *Session) Write(b []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return s.in.Write(b)
}
func (s *Session) Resize(cols, rows int) error { return s.session.WindowChange(rows, cols) }
func (s *Session) Done() <-chan struct{}       { return s.done }
func (s *Session) Close() error {
	var e error
	s.once.Do(func() {
		close(s.done)
		e = s.client.Close()
		s.session.Close()
		s.pipe.Close()
	})
	return e
}

type encodedWriter struct {
	io.Writer
	closer io.Closer
}

func (w *encodedWriter) Close() error {
	if c, ok := w.Writer.(io.Closer); ok {
		c.Close()
	}
	return w.closer.Close()
}

// Dial connects and starts a shell with a cols×rows terminal.
func Dial(ctx context.Context, t Target, cols, rows int, timeout time.Duration) (*Session, error) {
	if t.Host == "" || t.Port < 1 || t.Port > 65535 {
		return nil, errors.New("主机地址或端口无效")
	}
	var auth []ssh.AuthMethod
	switch t.Auth {
	case "password":
		auth = append(auth, ssh.Password(t.Password))
	case "keyboard":
		pw := t.Password
		auth = append(auth, ssh.KeyboardInteractive(func(_, _ string, questions []string, echo []bool) ([]string, error) {
			// Only a single hidden prompt can be answered for the user: the stored password.
			if len(questions) == 0 {
				return nil, nil
			}
			if len(questions) != 1 || echo[0] {
				return nil, errors.New("服务器要求的交互验证网页终端无法代答，请在 NextShell 里连接")
			}
			return []string{pw}, nil
		}))
	case "key":
		if t.Key == "" {
			return nil, errors.New("这台主机用密钥认证，但空间里没有对应的私钥")
		}
		var signer ssh.Signer
		var e error
		if t.KeyPass != "" {
			signer, e = ssh.ParsePrivateKeyWithPassphrase([]byte(t.Key), []byte(t.KeyPass))
		} else {
			signer, e = ssh.ParsePrivateKey([]byte(t.Key))
		}
		if e != nil {
			return nil, fmt.Errorf("私钥无法使用：%w", e)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	case "agent":
		return nil, errors.New("这台主机用 SSH Agent 认证，面板上没有你的 Agent，请在 NextShell 里连接")
	default:
		return nil, errors.New("不支持的认证方式")
	}
	cfg := &ssh.ClientConfig{User: t.User, Auth: auth, Timeout: timeout, ClientVersion: "SSH-2.0-NextShellPanel",
		HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error {
			fp := Fingerprint(k.Marshal())
			if t.Fingerprint == "" {
				return &HostKeyError{Fingerprint: fp}
			}
			if !MatchFingerprint(t.Fingerprint, k.Marshal()) {
				return &HostKeyError{Fingerprint: fp, Changed: true}
			}
			return nil
		}}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, e := dialTransport(ctx, t.Address(), t.Proxy)
	if e != nil {
		return nil, e
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	cc, chans, reqs, e := ssh.NewClientConn(conn, t.Address(), cfg)
	stopped := stop()
	if e != nil {
		conn.Close()
		var hk *HostKeyError
		if errors.As(e, &hk) {
			return nil, hk
		}
		if !stopped {
			return nil, fmt.Errorf("连接 %s 超时", t.Address())
		}
		return nil, e
	}
	client := ssh.NewClient(cc, chans, reqs)
	ss, e := client.NewSession()
	if e != nil {
		client.Close()
		return nil, e
	}
	fail := func(e error) (*Session, error) {
		ss.Close()
		client.Close()
		return nil, e
	}
	in, e := ss.StdinPipe()
	if e != nil {
		return fail(e)
	}
	r, w := io.Pipe()
	ss.Stdout, ss.Stderr = w, w
	enc := Encoding(t.Encoding)
	if enc == nil {
		// Without it many servers start the shell in the POSIX locale and CJK names show as ?.
		_ = ss.Setenv("LANG", "en_US.UTF-8")
	}
	if cols < 2 || rows < 2 {
		cols, rows = 80, 24
	}
	if e = ss.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}); e != nil {
		return fail(e)
	}
	if e = ss.Shell(); e != nil {
		return fail(e)
	}
	s := &Session{client: client, session: ss, in: in, out: r, pipe: r, done: make(chan struct{})}
	if enc != nil {
		s.out = transform.NewReader(r, enc.NewDecoder())
		s.in = &encodedWriter{Writer: transform.NewWriter(in, enc.NewEncoder()), closer: in}
	}
	go func() {
		w.CloseWithError(ss.Wait())
		s.Close()
	}()
	if t.Keepalive > 0 {
		go s.keepalive(time.Duration(t.Keepalive)*time.Second, timeout)
	}
	return s, nil
}

func (s *Session) keepalive(every, wait time.Duration) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-tk.C:
		}
		reply := make(chan error, 1)
		go func() { _, _, err := s.client.SendRequest("keepalive@openssh.com", true, nil); reply <- err }()
		timer := time.NewTimer(wait)
		select {
		case <-s.done:
			timer.Stop()
			return
		case <-timer.C:
			s.Close()
			return
		case err := <-reply:
			timer.Stop()
			if err != nil {
				s.Close()
				return
			}
		}
	}
}

func dialTransport(ctx context.Context, address string, p *Proxy) (net.Conn, error) {
	d := &net.Dialer{}
	if p == nil {
		return d.DialContext(ctx, "tcp", address)
	}
	pa := net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	switch p.Kind {
	case "socks5":
		var a *proxy.Auth
		if p.User != "" {
			a = &proxy.Auth{User: p.User, Password: p.Password}
		}
		pd, e := proxy.SOCKS5("tcp", pa, a, d)
		if e != nil {
			return nil, e
		}
		return pd.(proxy.ContextDialer).DialContext(ctx, "tcp", address)
	case "socks4":
		return socks4(ctx, d, pa, address, p.User)
	}
	return nil, fmt.Errorf("不支持的代理类型 %q", p.Kind)
}

func socks4(ctx context.Context, d *net.Dialer, proxyAddr, address, user string) (net.Conn, error) {
	conn, e := d.DialContext(ctx, "tcp", proxyAddr)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	if dl, has := ctx.Deadline(); has {
		conn.SetDeadline(dl)
	}
	h, ps, e := net.SplitHostPort(address)
	if e != nil {
		return nil, e
	}
	port, e := strconv.Atoi(ps)
	if e != nil {
		return nil, e
	}
	if strings.ContainsRune(h, 0) || strings.ContainsRune(user, 0) {
		return nil, errors.New("SOCKS4 NUL input")
	}
	ip := net.ParseIP(h).To4()
	domain := ip == nil
	if domain {
		ip = net.IPv4(0, 0, 0, 1).To4()
	}
	req := append([]byte{4, 1, byte(port >> 8), byte(port)}, ip...)
	req = append(append(req, user...), 0)
	if domain {
		req = append(append(req, h...), 0)
	}
	if _, e = conn.Write(req); e != nil {
		return nil, e
	}
	reply := make([]byte, 8)
	if _, e = io.ReadFull(conn, reply); e != nil {
		return nil, e
	}
	if reply[0] != 0 || reply[1] != 90 {
		return nil, fmt.Errorf("SOCKS4 代理拒绝：%d", reply[1])
	}
	conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}
