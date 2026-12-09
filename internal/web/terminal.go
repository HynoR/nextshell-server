package web

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/terminal"
	"nextshell.dev/v2/syncapi"
)

// TerminalConfig governs the web terminal: the panel itself dials the host, with the secrets the
// space holds, and relays the session to the browser.
type TerminalConfig struct {
	Enabled       bool
	Idle          time.Duration // a session with no input for this long is closed
	PerAccount    int           // open sessions one account may have
	DialTimeout   time.Duration
	recheckPeriod time.Duration // how often a running session re-checks the sign-in and the space
}

func defaultTerminal() TerminalConfig {
	return TerminalConfig{Enabled: true, Idle: 30 * time.Minute, PerAccount: 8, DialTimeout: 15 * time.Second, recheckPeriod: 20 * time.Second}
}

type terminals struct {
	mu   sync.Mutex
	open map[string]int // by account
}

func (t *terminals) take(account string, limit int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open[account] >= limit {
		return false
	}
	t.open[account]++
	return true
}

func (t *terminals) give(account string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.open[account]--; t.open[account] <= 0 {
		delete(t.open, account)
	}
}

// terminalAllowed says whether v may open a web terminal to hosts of sp, and if not, why. Hosts in a
// shared space were put there by an admin, so everyone who sees them may connect. A member's private
// space holds whatever the member typed in; letting the panel dial that would let any member use the
// server as a way into its network, so only admins get a terminal from their private space.
func (s *Server) terminalAllowed(v session, sp store.Space) (bool, string) {
	switch {
	case !s.Terminal.Enabled:
		return false, "这个面板关闭了网页终端。"
	case sp.Owner != "" && !v.Admin():
		return false, "私人空间里的主机只能在 NextShell 里连接：网页终端由面板服务器代为连接，只对管理员放进共享空间的主机开放。"
	}
	return true, ""
}

type termPage struct {
	Space       navSpace
	Host        host
	Writable    bool
	Fingerprint string
}

func (s *Server) terminalPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.space(w, r, v)
	if !ok {
		return
	}
	if ok, why := s.terminalAllowed(v, sp); !ok {
		s.render(w, r, http.StatusForbidden, "error", v, page{Title: "不能打开网页终端", Message: why})
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	var h *host
	for i := range c.hosts {
		if c.hosts[i].ID == r.PathValue("id") {
			h = &c.hosts[i]
		}
	}
	if h == nil {
		s.render(w, r, http.StatusNotFound, "error", v, page{Title: "找不到主机", Message: "这台主机不存在，可能刚被删除。"})
		return
	}
	// xterm.js adds <style> elements of its own, so this page allows inline styles; scripts stay 'self'.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	s.render(w, r, http.StatusOK, "terminal", v, page{Title: h.Name + " · 终端", Data: termPage{
		Space: navSpace{ID: sp.ID, Name: spaceName(sp)}, Host: *h, Writable: writable(v, sp)}})
}

var fingerprintRE = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// trustHost pins the fingerprint a person confirmed into the host's record, so the panel and every
// NextShell that syncs the space check it from now on.
func (s *Server) trustHost(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	id, fp := r.PathValue("id"), strings.TrimSpace(r.PostFormValue("fingerprint"))
	back := "/s/" + sp.ID + "/hosts/" + id + "/terminal"
	if !fingerprintRE.MatchString(fp) {
		s.done(w, r, back, "指纹格式不对")
		return
	}
	rec, ok, e := s.Store.Record(sp.ID, "connection", id)
	if e != nil {
		s.internal(w, e)
		return
	}
	var data map[string]json.RawMessage
	if !ok || json.Unmarshal(rec.Data, &data) != nil {
		s.done(w, r, "/s/"+sp.ID, "这台主机已经不在了")
		return
	}
	if str(data, "fingerprint") != "" {
		s.done(w, r, back, "这台主机已经记录了指纹；要换，先在主机设置里清除旧指纹")
		return
	}
	data["fingerprint"], _ = json.Marshal(fp)
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "connection", ID: id, BaseRevision: rec.Revision, Data: raw, Secret: rec.Secret})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg == "" {
		msg = "已记录主机指纹，NextShell 同步后也会按它校验"
	}
	s.done(w, r, back, msg)
}

// target builds what dialing a host needs from the space's records: the connection, and the
// credential, key and proxy it names.
func (c *contents) target(id string) (terminal.Target, *host, error) {
	var h *host
	for i := range c.hosts {
		if c.hosts[i].ID == id {
			h = &c.hosts[i]
		}
	}
	if h == nil {
		return terminal.Target{}, nil, errors.New("这台主机不存在，可能刚被删除")
	}
	raw, rec := c.raw["connection:"+id], c.recs["connection:"+id]
	t := terminal.Target{Host: h.Host, Port: h.Port, User: h.User, Auth: h.Auth, Fingerprint: str(raw, "fingerprint"), Encoding: str(raw, "encoding")}
	if rec.Secret != nil {
		t.Password = *rec.Secret
	}
	json.Unmarshal(raw["keepalive"], &t.Keepalive)
	keyID := h.KeyID
	if h.CredentialID != "" {
		cr, ok := c.raw["credential:"+h.CredentialID]
		if !ok {
			return t, h, errors.New("这台主机用的凭据不在空间里")
		}
		t.User, t.Auth, keyID, t.Password = str(cr, "user"), str(cr, "auth"), str(cr, "keyId"), ""
		if s := c.recs["credential:"+h.CredentialID].Secret; s != nil {
			t.Password = *s
		}
	}
	if t.Auth == "key" {
		if _, ok := c.raw["key:"+keyID]; !ok {
			return t, h, errors.New("这台主机用的密钥不在空间里")
		}
		if s := c.recs["key:"+keyID].Secret; s != nil {
			var k struct{ Private, Passphrase string }
			if json.Unmarshal([]byte(*s), &k) != nil {
				return t, h, errors.New("密钥数据无法读取")
			}
			t.Key, t.KeyPass = k.Private, k.Passphrase
		}
	}
	if pid := str(raw, "proxyId"); pid != "" {
		pr, ok := c.raw["proxy:"+pid]
		if !ok {
			return t, h, errors.New("这台主机用的代理不在空间里")
		}
		var port int
		json.Unmarshal(pr["port"], &port)
		t.Proxy = &terminal.Proxy{Kind: str(pr, "kind"), Host: str(pr, "host"), Port: port, User: str(pr, "user")}
		if s := c.recs["proxy:"+pid].Secret; s != nil {
			t.Proxy.Password = *s
		}
	}
	return t, h, nil
}

type hello struct {
	CSRF       string `json:"csrf"`
	Cols, Rows int
}

type control struct {
	Type       string `json:"type"`
	Cols, Rows int    `json:",omitempty"`
}

type notice struct {
	Type        string `json:"type"` // ready, error, hostkey, closed
	Message     string `json:"message,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	Changed     bool   `json:"changed,omitempty"`
	CanTrust    bool   `json:"canTrust,omitempty"`
}

func clientIP(r *http.Request) string {
	h, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) terminalSocket(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok, e := s.Store.Space(r.PathValue("space"))
	if e == nil && ok {
		ok, e = s.visible(v, sp)
	}
	if e != nil || !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	// The server's page timeouts do not cut terminals short: net/http clears a connection's deadlines
	// when it is hijacked (TestTerminalTrustThenConnect runs past them). Idle sessions end on their own.
	// Accept refuses a handshake whose Origin is another site: a page elsewhere cannot ride the cookie.
	conn, e := websocket.Accept(w, r, nil)
	if e != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(256 << 10)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	send := func(n notice) {
		b, _ := json.Marshal(n)
		wctx, c := context.WithTimeout(ctx, 5*time.Second)
		conn.Write(wctx, websocket.MessageText, b)
		c()
	}
	// settle releases the account's slot and closes the log entry; it runs before the final notice,
	// because closing waits for the browser to answer (up to seconds) and both must not wait on that.
	var settleOnce sync.Once
	var settles []func()
	settle := func() {
		settleOnce.Do(func() {
			for i := len(settles) - 1; i >= 0; i-- {
				settles[i]()
			}
		})
	}
	defer settle()
	finish := func(n notice) {
		settle()
		send(n)
		conn.Close(websocket.StatusNormalClosure, "")
	}

	hctx, hcancel := context.WithTimeout(ctx, 10*time.Second)
	typ, raw, e := conn.Read(hctx)
	hcancel()
	var hi hello
	if e != nil || typ != websocket.MessageText || json.Unmarshal(raw, &hi) != nil || !constantEq(hi.CSRF, v.CSRF) {
		conn.Close(websocket.StatusPolicyViolation, "bad hello")
		return
	}
	if ok, why := s.terminalAllowed(v, sp); !ok {
		finish(notice{Type: "error", Message: why})
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		finish(notice{Type: "error", Message: "读取空间失败"})
		return
	}
	t, h, e := c.target(r.PathValue("id"))
	if e != nil {
		finish(notice{Type: "error", Message: e.Error()})
		return
	}
	if !s.terms.take(v.Account.ID, s.Terminal.PerAccount) {
		finish(notice{Type: "error", Message: "你打开的网页终端太多了，先关掉几个"})
		return
	}
	settles = append(settles, func() { s.terms.give(v.Account.ID) })

	entry, e := s.Store.TerminalStarted(store.TerminalEntry{Account: v.Account.ID, AccountName: v.Account.Name,
		Space: spaceName(sp), Host: h.Name, Address: t.Address(), Client: clientIP(r)})
	if e != nil {
		finish(notice{Type: "error", Message: "写终端记录失败，没有连接"})
		return
	}
	result := "已断开"
	settles = append(settles, func() { s.Store.TerminalEnded(entry, result) })

	sess, e := terminal.Dial(ctx, t, min(max(hi.Cols, 2), 1000), min(max(hi.Rows, 2), 1000), s.Terminal.DialTimeout)
	if e != nil {
		var hk *terminal.HostKeyError
		if errors.As(e, &hk) {
			result = "主机指纹未确认"
			if hk.Changed {
				result = "主机指纹不一致，已拒绝"
			}
			finish(notice{Type: "hostkey", Fingerprint: hk.Fingerprint, Changed: hk.Changed, CanTrust: !hk.Changed && writable(v, sp)})
			return
		}
		result = "连接失败：" + e.Error()
		finish(notice{Type: "error", Message: "连接失败：" + e.Error()})
		return
	}
	settles = append(settles, func() { sess.Close() })
	result = "正常结束"
	send(notice{Type: "ready"})

	var mu sync.Mutex
	last := time.Now()
	ended := make(chan string, 4)
	go func() { // host → browser
		buf := make([]byte, 32<<10)
		for {
			n, e := sess.Read(buf)
			if n > 0 {
				if conn.Write(ctx, websocket.MessageBinary, buf[:n]) != nil {
					ended <- "浏览器断开"
					return
				}
			}
			if e != nil {
				ended <- "正常结束"
				return
			}
		}
	}()
	go func() { // browser → host
		for {
			typ, b, e := conn.Read(ctx)
			if e != nil {
				ended <- "浏览器断开"
				return
			}
			mu.Lock()
			last = time.Now()
			mu.Unlock()
			if typ == websocket.MessageBinary {
				if _, e := sess.Write(b); e != nil {
					ended <- "正常结束"
					return
				}
				continue
			}
			var m control
			if json.Unmarshal(b, &m) == nil && m.Type == "resize" && m.Cols > 1 && m.Rows > 1 && m.Cols <= 1000 && m.Rows <= 1000 {
				sess.Resize(m.Cols, m.Rows)
			}
		}
	}()
	tick := time.NewTicker(s.Terminal.recheckPeriod)
	defer tick.Stop()
	for {
		select {
		case why := <-ended:
			result = why
			finish(notice{Type: "closed", Message: "会话已结束"})
			return
		case <-sess.Done():
			finish(notice{Type: "closed", Message: "会话已结束"})
			return
		case <-tick.C:
			mu.Lock()
			idle := time.Since(last)
			mu.Unlock()
			if idle > s.Terminal.Idle {
				result = "空闲超时"
				finish(notice{Type: "closed", Message: "太久没有输入，会话已关闭"})
				return
			}
			// Signed out, password changed, or taken off the space: the session ends with the access.
			if why := s.stillAllowed(v, sp.ID); why != "" {
				result = why
				finish(notice{Type: "closed", Message: why})
				return
			}
		}
	}
}

// stillAllowed re-checks a running session's access; it returns why it ended, or "".
func (s *Server) stillAllowed(v session, space string) string {
	a, _, ok, e := s.Store.Session(v.token)
	if e != nil {
		return ""
	}
	if !ok {
		return "登录已失效，会话已关闭"
	}
	sp, ok, e := s.Store.Space(space)
	if e == nil && !ok {
		return "空间已被删除，会话已关闭"
	}
	now := session{Account: a, CSRF: v.CSRF, token: v.token}
	if ok, _ := s.visible(now, sp); !ok {
		return "你已经看不到这个空间，会话已关闭"
	}
	if ok, why := s.terminalAllowed(now, sp); !ok {
		return why
	}
	return ""
}

func (s *Server) terminalLogPage(w http.ResponseWriter, r *http.Request, v session) {
	list, e := s.Store.TerminalLog(300)
	if e != nil {
		s.internal(w, e)
		return
	}
	s.render(w, r, http.StatusOK, "terminal_log", v, page{Title: "终端记录", Section: "terminal", Data: list})
}
