package web

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/terminal"
	"nextshell.dev/v2/syncapi"
)

// sshd is a small SSH server: it accepts one password and one public key, and its shell echoes
// what it is sent. It records the terminal size and LANG it was asked for.
type sshd struct {
	addr     string
	hostKey  ssh.Signer
	password string
	userKey  ssh.PublicKey
	mu       sync.Mutex
	cols     int
	rows     int
	lang     string
	sessions int
}

func (d *sshd) size() (int, int, string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cols, d.rows, d.lang
}

func newSSHD(t *testing.T) *sshd {
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hk)
	d := &sshd{hostKey: signer, password: "host-password"}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == d.password {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if d.userKey != nil && string(k.Marshal()) == string(d.userKey.Marshal()) {
				return nil, nil
			}
			return nil, ssh.ErrNoAuth
		},
	}
	cfg.AddHostKey(signer)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	d.addr = l.Addr().String()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go d.serve(c, cfg)
		}
	}()
	return d
}

func (d *sshd) serve(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, e := ssh.NewServerConn(c, cfg)
	if e != nil {
		c.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, in, e := nc.Accept()
		if e != nil {
			continue
		}
		d.mu.Lock()
		d.sessions++
		d.mu.Unlock()
		go func() {
			for r := range in {
				switch r.Type {
				case "pty-req":
					var p struct {
						Term          string
						Cols, Rows    uint32
						Width, Height uint32
						Modes         string
					}
					ssh.Unmarshal(r.Payload, &p)
					d.mu.Lock()
					d.cols, d.rows = int(p.Cols), int(p.Rows)
					d.mu.Unlock()
				case "window-change":
					var p struct{ Cols, Rows, W, H uint32 }
					ssh.Unmarshal(r.Payload, &p)
					d.mu.Lock()
					d.cols, d.rows = int(p.Cols), int(p.Rows)
					d.mu.Unlock()
				case "env":
					var p struct{ Name, Value string }
					ssh.Unmarshal(r.Payload, &p)
					if p.Name == "LANG" {
						d.mu.Lock()
						d.lang = p.Value
						d.mu.Unlock()
					}
				case "shell":
					go func() {
						ch.Write([]byte("welcome 你好\r\n"))
						buf := make([]byte, 1024)
						for {
							n, e := ch.Read(buf)
							if n > 0 {
								if strings.Contains(string(buf[:n]), "exit") {
									ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
									ch.Close()
									return
								}
								ch.Write(buf[:n])
							}
							if e != nil {
								return
							}
						}
					}()
				}
				if r.WantReply {
					r.Reply(true, nil)
				}
			}
		}()
	}
}

type termFixture struct {
	st     *store.Store
	srv    *Server
	base   string
	sshd   *sshd
	shared store.Space
	host   string // connection ID in shared
}

// pageTimeout leaves a sign-in (scrypt, under -race on a slow CI machine) time to finish.
const pageTimeout = 3 * time.Second

func newTermFixture(t *testing.T) *termFixture {
	st, e := store.Open(":memory:", make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	for _, a := range [][3]string{{"alice", "alice-password", "admin"}, {"bob", "bob-password", "member"}} {
		st.AddAccount(a[0], a[1], a[2])
	}
	srv := New(st)
	srv.Terminal.recheckPeriod = 50 * time.Millisecond
	// A real http.Server with page timeouts shorter than a session, as serve sets them.
	ts := httptest.NewUnstartedServer(srv)
	ts.Config.ReadTimeout, ts.Config.WriteTimeout = pageTimeout, pageTimeout
	ts.Start()
	t.Cleanup(ts.Close)
	f := &termFixture{st: st, srv: srv, base: ts.URL, sshd: newSSHD(t)}
	f.shared, _ = st.CreateSpace("ops")
	st.SetViewers(f.shared.ID, []string{account(st, "bob").ID})
	f.host = f.addHost(t, f.shared.ID, "password", nil)
	return f
}

func (f *termFixture) addHost(t *testing.T, space, auth string, extra map[string]any) string {
	h, p, _ := net.SplitHostPort(f.sshd.addr)
	port, _ := strconv.Atoi(p)
	id := uuid.NewString()
	d := map[string]any{"id": id, "name": "echo", "host": h, "port": port, "user": "u", "auth": auth, "keepalive": 30}
	for k, v := range extra {
		d[k] = v
	}
	raw, _ := json.Marshal(d)
	pw := f.sshd.password
	res, _, e := f.st.Push(space, account(f.st, "alice"), []syncapi.Change{{Kind: "connection", ID: id, Data: raw, Secret: &pw}})
	if e != nil || res[0].Status != syncapi.StatusOK {
		t.Fatal(res, e)
	}
	return id
}

func (f *termFixture) pin(t *testing.T, space, id string) {
	r, _, _ := f.st.Record(space, "connection", id)
	var m map[string]any
	json.Unmarshal(r.Data, &m)
	m["fingerprint"] = terminal.Fingerprint(f.sshd.hostKey.PublicKey().Marshal())
	raw, _ := json.Marshal(m)
	f.st.Push(space, account(f.st, "alice"), []syncapi.Change{{Kind: "connection", ID: id, BaseRevision: r.Revision, Data: raw, Secret: r.Secret}})
}

type wsClient struct {
	t    *testing.T
	c    *websocket.Conn
	ctx  context.Context
	text []notice
	out  strings.Builder
}

func (b *browser) cookieHeader() string {
	u, _ := url.Parse(b.base)
	var parts []string
	for _, c := range b.c.Jar.Cookies(u) {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func (b *browser) dial(space, id, csrf string, origin string) (*wsClient, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	b.t.Cleanup(cancel)
	h := http.Header{"Cookie": {b.cookieHeader()}}
	if origin == "" {
		origin = b.base
	}
	h.Set("Origin", origin)
	c, _, e := websocket.Dial(ctx, strings.Replace(b.base, "http", "ws", 1)+"/s/"+space+"/hosts/"+id+"/terminal/ws", &websocket.DialOptions{HTTPHeader: h})
	if e != nil {
		return nil, e
	}
	hi, _ := json.Marshal(map[string]any{"csrf": csrf, "cols": 120, "rows": 40})
	c.Write(ctx, websocket.MessageText, hi)
	return &wsClient{t: b.t, c: c, ctx: ctx}, nil
}

// until reads until a control message of type typ arrives (or output containing typ, when out).
func (w *wsClient) until(typ string, out bool) notice {
	w.t.Helper()
	for {
		k, b, e := w.c.Read(w.ctx)
		if e != nil {
			w.t.Fatalf("waiting for %q: %v (output %q, notices %+v)", typ, e, w.out.String(), w.text)
		}
		if k == websocket.MessageBinary {
			w.out.Write(b)
			if out && strings.Contains(w.out.String(), typ) {
				return notice{}
			}
			continue
		}
		var n notice
		json.Unmarshal(b, &n)
		w.text = append(w.text, n)
		if !out && n.Type == typ {
			return n
		}
	}
}

func (w *wsClient) send(s string) { w.c.Write(w.ctx, websocket.MessageBinary, []byte(s)) }

func TestTerminalTrustThenConnect(t *testing.T) {
	f := newTermFixture(t)
	admin := open(t, f.base)
	admin.login("alice", "alice-password")
	tok := admin.csrf()
	want := terminal.Fingerprint(f.sshd.hostKey.PublicKey().Marshal())

	// A member meets an unpinned host and may not pin it.
	bob := open(t, f.base)
	bob.login("bob", "bob-password")
	w, e := bob.dial(f.shared.ID, f.host, bob.csrf(), "")
	if e != nil {
		t.Fatal(e)
	}
	if n := w.until("hostkey", false); n.Fingerprint != want || n.CanTrust || n.Changed {
		t.Fatalf("member hostkey notice %+v", n)
	}
	if code, _ := bob.post("/s/"+f.shared.ID+"/hosts/"+f.host+"/trust", url.Values{"csrf": {bob.csrf()}, "fingerprint": {want}}); code != http.StatusForbidden {
		t.Fatal("member pinned a host key", code)
	}

	w, _ = admin.dial(f.shared.ID, f.host, tok, "")
	if n := w.until("hostkey", false); !n.CanTrust {
		t.Fatalf("admin hostkey notice %+v", n)
	}
	admin.post("/s/"+f.shared.ID+"/hosts/"+f.host+"/trust", url.Values{"csrf": {tok}, "fingerprint": {want}})
	rec, _, _ := f.st.Record(f.shared.ID, "connection", f.host)
	if !strings.Contains(string(rec.Data), want) || rec.Secret == nil || *rec.Secret != f.sshd.password {
		t.Fatalf("pin not recorded, or the password lost: %s", rec.Data)
	}

	// Now the member connects, and the session outlives the server's page timeouts.
	w, _ = bob.dial(f.shared.ID, f.host, bob.csrf(), "")
	w.until("ready", false)
	w.until("你好", true)
	time.Sleep(pageTimeout + 300*time.Millisecond)
	w.send("ping-123")
	w.until("ping-123", true)
	w.c.Write(w.ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":30}`))
	deadline := time.Now().Add(3 * time.Second)
	for {
		if c, r, lang := f.sshd.size(); c == 100 && r == 30 && lang == "en_US.UTF-8" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal(f.sshd.size())
		}
		time.Sleep(20 * time.Millisecond)
	}
	if strings.Contains(w.out.String(), f.sshd.password) {
		t.Fatal("the stored password reached the browser")
	}
	w.send("exit\r")
	w.until("closed", false)

	log, _ := f.st.TerminalLog(10)
	if len(log) < 3 || log[0].AccountName != "bob" || log[0].Result != "正常结束" || log[0].Host != "echo" || log[0].EndedAt == "" {
		t.Fatalf("terminal log %+v", log)
	}
	if code, html := admin.get("/admin/terminal"); code != 200 || !strings.Contains(html, "主机指纹未确认") {
		t.Fatal("log page", code)
	}
}

func TestTerminalRefusesChangedKeysAndStrangers(t *testing.T) {
	f := newTermFixture(t)
	admin := open(t, f.base)
	admin.login("alice", "alice-password")
	tok := admin.csrf()

	// A pin that does not match: refused, and not offered for trust.
	other := f.addHost(t, f.shared.ID, "password", map[string]any{"fingerprint": "SHA256:" + strings.Repeat("A", 43)})
	w, _ := admin.dial(f.shared.ID, other, tok, "")
	if n := w.until("hostkey", false); !n.Changed || n.CanTrust {
		t.Fatalf("%+v", n)
	}
	if _, html := admin.post("/s/"+f.shared.ID+"/hosts/"+other+"/trust", url.Values{"csrf": {tok}, "fingerprint": {terminal.Fingerprint(f.sshd.hostKey.PublicKey().Marshal())}}); !strings.Contains(html, "已经记录了指纹") {
		t.Fatal("a pinned fingerprint was replaced through trust")
	}

	// No form token in the hello: the socket closes without dialing.
	f.pin(t, f.shared.ID, f.host)
	before := f.sshd.sessions
	w, _ = admin.dial(f.shared.ID, f.host, "wrong", "")
	if _, _, e := w.c.Read(w.ctx); websocket.CloseStatus(e) != websocket.StatusPolicyViolation {
		t.Fatal("hello without token", e)
	}
	if f.sshd.sessions != before {
		t.Fatal("dialed without a token")
	}
	// Another site's page cannot open the socket with the user's cookie.
	if _, e := admin.dial(f.shared.ID, f.host, tok, "https://evil.example"); e == nil {
		t.Fatal("cross-origin handshake accepted")
	}

	// A member's private space: no web terminal (the panel would dial whatever they typed in).
	bob := open(t, f.base)
	bob.login("bob", "bob-password")
	priv := spaceOf(t, f.st, account(f.st, "bob").ID)
	h, p, _ := net.SplitHostPort(f.sshd.addr)
	raw, _ := json.Marshal(map[string]any{"id": "", "name": "x", "host": h, "port": p, "auth": "password"})
	_ = raw
	pid := uuid.NewString()
	data, _ := json.Marshal(map[string]any{"id": pid, "name": "mine", "host": h, "port": 22, "user": "u", "auth": "password"})
	f.st.Push(priv.ID, account(f.st, "bob"), []syncapi.Change{{Kind: "connection", ID: pid, Data: data}})
	w, _ = bob.dial(priv.ID, pid, bob.csrf(), "")
	if n := w.until("error", false); !strings.Contains(n.Message, "私人空间") {
		t.Fatalf("%+v", n)
	}
	if code, _ := bob.get("/s/" + priv.ID + "/hosts/" + pid + "/terminal"); code != http.StatusForbidden {
		t.Fatal("terminal page for a member's private host", code)
	}
	// A space bob cannot see.
	hidden, _ := f.st.CreateSpace("hidden")
	hid := f.addHost(t, hidden.ID, "password", nil)
	if _, e := bob.dial(hidden.ID, hid, bob.csrf(), ""); e == nil {
		t.Fatal("socket to a hidden space")
	}
	f.srv.Terminal.Enabled = false
	w, _ = admin.dial(f.shared.ID, f.host, tok, "")
	if n := w.until("error", false); !strings.Contains(n.Message, "关闭了网页终端") {
		t.Fatalf("%+v", n)
	}
}

func TestTerminalEndsWithTheAccess(t *testing.T) {
	f := newTermFixture(t)
	f.pin(t, f.shared.ID, f.host)
	bob := open(t, f.base)
	bob.login("bob", "bob-password")
	w, _ := bob.dial(f.shared.ID, f.host, bob.csrf(), "")
	w.until("ready", false)
	f.st.SetViewers(f.shared.ID, nil) // taken off the space
	if n := w.until("closed", false); !strings.Contains(n.Message, "看不到这个空间") {
		t.Fatalf("%+v", n)
	}

	f.st.SetViewers(f.shared.ID, []string{account(f.st, "bob").ID})
	w, _ = bob.dial(f.shared.ID, f.host, bob.csrf(), "")
	w.until("ready", false)
	f.st.SetPassword("bob", "bob-password-2") // signs every browser out
	if n := w.until("closed", false); !strings.Contains(n.Message, "登录已失效") {
		t.Fatalf("%+v", n)
	}

	bob = open(t, f.base)
	bob.login("bob", "bob-password-2")
	f.srv.Terminal.Idle = 150 * time.Millisecond
	w, _ = bob.dial(f.shared.ID, f.host, bob.csrf(), "")
	w.until("ready", false)
	if n := w.until("closed", false); !strings.Contains(n.Message, "没有输入") {
		t.Fatalf("%+v", n)
	}
	f.srv.Terminal.Idle = time.Hour
	f.srv.Terminal.PerAccount = 1
	w, _ = bob.dial(f.shared.ID, f.host, bob.csrf(), "")
	w.until("ready", false)
	w2, _ := bob.dial(f.shared.ID, f.host, bob.csrf(), "")
	if n := w2.until("error", false); !strings.Contains(n.Message, "太多") {
		t.Fatalf("%+v", n)
	}
}

func TestTerminalKeyAuthThroughCredential(t *testing.T) {
	f := newTermFixture(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.sshd.userKey, _ = ssh.NewPublicKey(pub)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	pemKey := string(pem.EncodeToMemory(block))
	alice := account(f.st, "alice")
	kid, cid := uuid.NewString(), uuid.NewString()
	kd, _ := json.Marshal(map[string]any{"id": kid, "name": "deploy-key"})
	ks, _ := json.Marshal(map[string]string{"Private": pemKey, "Passphrase": ""})
	kss := string(ks)
	cd, _ := json.Marshal(map[string]any{"id": cid, "name": "deploy", "user": "deploy", "auth": "key", "keyId": kid})
	res, _, _ := f.st.Push(f.shared.ID, alice, []syncapi.Change{{Kind: "key", ID: kid, Data: kd, Secret: &kss}, {Kind: "credential", ID: cid, Data: cd}})
	if res[0].Status != "ok" || res[1].Status != "ok" {
		t.Fatal(res)
	}
	id := f.addHost(t, f.shared.ID, "password", map[string]any{"credentialId": cid, "fingerprint": terminal.Fingerprint(f.sshd.hostKey.PublicKey().Marshal())})
	f.sshd.password = "something-else" // the connection's own password no longer works: the key must
	b := open(t, f.base)
	b.login("alice", "alice-password")
	w, _ := b.dial(f.shared.ID, id, b.csrf(), "")
	w.until("ready", false)
	if strings.Contains(w.out.String(), "PRIVATE") {
		t.Fatal("key material in the output")
	}
}
