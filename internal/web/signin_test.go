package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/totp"
	"nextshell.dev/panel/internal/turnstile"
	"nextshell.dev/v2/syncapi"
)

// signInFixture is fixture with a clock, at http://localhost, where passkeys work.
func signInFixture(t *testing.T) (*Server, string, *atomic.Int64) {
	t.Helper()
	st, e := store.Open(":memory:", make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	clock := &atomic.Int64{}
	clock.Store(1_700_000_000)
	st.Now = func() time.Time { return time.Unix(clock.Load(), 0) }
	for _, a := range [][3]string{{"alice", "alice-password", "admin"}, {"bob", "bob-password", "member"}} {
		if _, e := st.AddAccount(a[0], a[1], a[2]); e != nil {
			t.Fatal(e)
		}
	}
	s := New(st)
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), clock
}

// raw sends a request without following redirects.
func (b *browser) raw(method, path string, form url.Values) *http.Response {
	b.t.Helper()
	req, _ := http.NewRequest(method, b.base+path, strings.NewReader(form.Encode()))
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	c := *b.c
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, e := c.Do(req)
	if e != nil {
		b.t.Fatal(e)
	}
	res.Body.Close()
	return res
}

func (b *browser) cookie(name, path string) string {
	u, _ := url.Parse(b.base + path)
	for _, c := range b.c.Jar.Cookies(u) {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

func connectURL(challenge string) string {
	return "/connect?" + url.Values{"challenge": {syncapi.Challenge(challenge)}, "state": {strings.Repeat("s", 43)}, "port": {"50123"}, "device": {"MacBook 专业版 & <b>"}}.Encode()
}

func TestConnectRefusesBadRequests(t *testing.T) {
	_, base, _ := signInFixture(t)
	good, _ := url.Parse(connectURL("v"))
	for _, c := range [][2]string{
		{"challenge", ""}, {"challenge", "short"}, {"challenge", strings.Repeat("a", 42) + "="}, {"challenge", strings.Repeat("a", 44)},
		{"state", ""}, {"state", strings.Repeat("s", 43) + "&x=1"}, {"state", strings.Repeat("s", 4000)},
		{"port", ""}, {"port", "80"}, {"port", "1023"}, {"port", "65536"}, {"port", "+5000"}, {"port", "050000"}, {"port", "50000@evil.example"},
		{"device", "a\nb"}, {"device", "a\x00"}, {"device", strings.Repeat("长", 70)}, {"device", "‮evil"}, {"device", "\xff"},
	} {
		q := good.Query()
		q.Set(c[0], c[1])
		for _, signedIn := range []bool{false, true} {
			b := open(t, base)
			if signedIn {
				b.login("bob", "bob-password")
				q.Set("csrf", b.csrf())
				q.Set("allow", "1")
				if res := b.raw("POST", "/connect", q); res.StatusCode != 400 || res.Header.Get("Location") != "" {
					t.Errorf("POST %s=%.20q: %d", c[0], c[1], res.StatusCode)
				}
			}
			if res := b.raw("GET", "/connect?"+q.Encode(), nil); res.StatusCode != 400 || res.Header.Get("Location") != "" || res.Header.Get("Refresh") != "" {
				t.Errorf("%s=%.20q: %d → %q", c[0], c[1], res.StatusCode, res.Header.Get("Location"))
			}
		}
	}
}

func TestConnect(t *testing.T) {
	s, base, _ := signInFixture(t)
	b := open(t, base)
	path := connectURL("verifier")
	// Through the sign-in and back, with the link as it was.
	res := b.raw("GET", path, nil)
	to, _ := url.Parse(res.Header.Get("Location"))
	if to.Path != "/login" || to.Query().Get("next") != path {
		t.Fatal(res.Header.Get("Location"))
	}
	_, page := b.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}, "next": {path}})
	if !strings.Contains(page, "允许 NextShell 登录？") || !strings.Contains(page, "以 bob 的身份") || !strings.Contains(page, "MacBook 专业版 & <b>") {
		t.Fatal(page)
	}
	q, _ := url.Parse(path)
	form := q.Query()
	form.Set("allow", "1")
	if res := b.raw("POST", "/connect", form); res.StatusCode != http.StatusForbidden {
		t.Fatal("allowed without the form's token", res.StatusCode)
	}
	form.Set("csrf", between(page, `name="csrf" value="`, `"`))
	res = b.raw("POST", "/connect", form)
	done := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(done, "/connect/done?id=") {
		t.Fatal(res.StatusCode, done)
	}
	if again := b.raw("POST", "/connect", form); again.Header.Get("Location") != done || s.handoffs.Len() != 1 {
		t.Fatal("a second click made a second sign-in")
	}
	// Someone else's browser does not see it, nor use up its one redirect.
	other := open(t, base)
	other.login("bob", "bob-password")
	if _, page := other.get(done); !strings.Contains(page, "登录码已过期") {
		t.Fatal("another session sees the ticket")
	}
	res = b.raw("GET", done, nil)
	callback, _ := url.Parse(strings.TrimPrefix(res.Header.Get("Refresh"), "0; url="))
	ticket := callback.Query().Get("ticket")
	if callback.Scheme+"://"+callback.Host+callback.Path != "http://127.0.0.1:50123/callback" || callback.Query().Get("state") != form.Get("state") || len(ticket) != 43 || len(callback.Query()) != 2 {
		t.Fatal("sent to", res.Header.Get("Refresh"))
	}
	if strings.Contains(done, ticket) || res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("the ticket can leak:", done, res.Header)
	}
	// Reloaded, or come back to: still there for pasting, but sends nobody on.
	if res = b.raw("GET", done, nil); res.Header.Get("Refresh") != "" {
		t.Fatal("going back loops")
	}
	for _, at := range []string{done, path} { // the question, answered, leads to the answer
		if _, page = b.get(at); !strings.Contains(page, ticket) || !strings.Contains(page, `class="button primary" href="`+callback.String()+`"`) {
			t.Fatal(at, page)
		}
	}
	if g, ok := s.Tickets.Redeem(ticket, "verifier"); !ok || g.AccountName != "bob" || g.Device != "MacBook 专业版 & <b>" {
		t.Fatal(g, ok)
	}
	if _, page = b.get(done); strings.Contains(page, ticket) || !strings.Contains(page, "已登录 NextShell") {
		t.Fatal("the used ticket is still shown")
	}

	// Each sign-in is asked for, also by a browser that just allowed one.
	if _, page = b.get(connectURL("another")); !strings.Contains(page, "允许 NextShell 登录？") {
		t.Fatal("allowed by itself")
	}
	q, _ = url.Parse(connectURL("another"))
	form = q.Query()
	form.Set("csrf", b.csrf())
	form.Set("allow", "0")
	done = b.raw("POST", "/connect", form).Header.Get("Location")
	callback, _ = url.Parse(strings.TrimPrefix(b.raw("GET", done, nil).Header.Get("Refresh"), "0; url="))
	if v := callback.Query(); v.Get("error") != "access_denied" || v.Get("state") != form.Get("state") || v.Has("ticket") {
		t.Fatal("refusal sent to", callback)
	}
	if b.raw("GET", done, nil).Header.Get("Refresh") != "" {
		t.Fatal("going back loops")
	}
}

func (b *browser) allow(path string, more url.Values) (int, string) {
	b.t.Helper()
	q, _ := url.Parse(path)
	form := q.Query()
	form.Set("csrf", b.csrf())
	form.Set("allow", "1")
	for k, v := range more {
		form[k] = v
	}
	return b.post("/connect", form)
}

// A browser left open cannot let a NextShell in: its token reads every stored password.
func TestAnOldSessionProvesItselfToConnect(t *testing.T) {
	s, base, clock := signInFixture(t)
	b := open(t, base)
	b.login("bob", "bob-password")
	const asks = "先确认是你"
	clock.Add(599)
	if _, page := b.get(connectURL("a")); strings.Contains(page, asks) {
		t.Fatal("asked within ten minutes")
	}
	clock.Add(1) // while the page is open
	if code, page := b.allow(connectURL("a"), nil); code != http.StatusForbidden || !strings.Contains(page, asks) || s.handoffs.Len() != 0 {
		t.Fatal("allowed ten minutes after signing in", code)
	}
	if _, page := b.get(connectURL("a")); !strings.Contains(page, asks) || strings.Contains(page, `name="code"`) {
		t.Fatal(page)
	}
	code, page := b.allow(connectURL("a"), url.Values{"current": {"wrong"}})
	if code != http.StatusForbidden || !strings.Contains(page, "没有允许：当前密码不对") || s.handoffs.Len() != 0 || s.Tickets.Live("") {
		t.Fatal("wrong password", code)
	}
	q, _ := url.Parse(connectURL("a"))
	if !strings.Contains(page, `name="challenge" value="`+q.Query().Get("challenge")+`"`) || !strings.Contains(page, `name="port" value="50123"`) {
		t.Fatal("the sign-in was lost on the way")
	}
	if _, page = b.allow(connectURL("a"), url.Values{"current": {"bob-password"}}); !strings.Contains(page, "已允许 NextShell 登录") {
		t.Fatal(page)
	}
	// One proof is for one sign-in, and refusing needs none.
	if code, _ = b.allow(connectURL("b"), nil); code != http.StatusForbidden {
		t.Fatal("the next one went by itself", code)
	}
	if _, page = b.allow(connectURL("b"), url.Values{"allow": {"0"}}); !strings.Contains(page, "已拒绝") {
		t.Fatal(page)
	}

	// With a second step the password is not enough either.
	secret, _ := enableTOTP(t, s, b, "bob-password")
	clock.Add(60)
	if _, page = b.get(connectURL("c")); !strings.Contains(page, `name="code"`) {
		t.Fatal(page)
	}
	if code, _ = b.allow(connectURL("c"), url.Values{"current": {"bob-password"}, "code": {"zzzz"}}); code != http.StatusForbidden {
		t.Fatal("wrong code", code)
	}
	if _, page = b.allow(connectURL("c"), url.Values{"current": {"bob-password"}, "code": {totp.Code(secret, totp.Step(s.Store.Now()))}}); !strings.Contains(page, "已允许 NextShell 登录") {
		t.Fatal(page)
	}
}

func TestPasskeyProvesForOneThing(t *testing.T) {
	s, base, clock := signInFixture(t)
	bob, alice := open(t, base), open(t, base)
	bob.login("bob", "bob-password")
	enableTOTP(t, s, bob, "bob-password")
	alice.login("alice", "alice-password")
	key := addPasskey(t, alice, "alice-password", "key")
	tok := alice.csrf()
	answer := func(path string) url.Values {
		code, options := alice.post(path, url.Values{"csrf": {tok}})
		if code != 200 {
			t.Fatal(path, options)
		}
		key.count++
		return url.Values{"csrf": {tok}, "credential": {key.get(t, options)}}
	}
	clock.Add(3600)
	if _, page := alice.get(connectURL("a")); !strings.Contains(page, "用 passkey 确认并允许") {
		t.Fatal(page)
	}
	const reset = "/admin/accounts/bob/reset-2fa"
	for _, from := range []string{"/me/security/passkey/options", "/connect/passkey/options", "/admin/accounts/alice/reset-2fa/passkey/options"} {
		if code, _ := alice.post(reset, answer(from)); code != http.StatusForbidden {
			t.Error("reset with an answer to", from, code)
		}
	}
	if code, _ := alice.allow(connectURL("a"), answer("/me/security/passkey/options")); code != http.StatusForbidden {
		t.Error("allowed with an answer for /me", code)
	}
	if _, page := alice.allow(connectURL("a"), answer("/connect/passkey/options")); !strings.Contains(page, "已允许 NextShell 登录") {
		t.Fatal(page)
	}
	if _, page := alice.get("/admin/accounts?open=bob"); !strings.Contains(page, `data-passkey="/admin/accounts/bob/reset-2fa/passkey/options"`) {
		t.Fatal(page)
	}
	if _, page := alice.post(reset, answer(reset+"/passkey/options")); !strings.Contains(page, "已清除 bob 的两步验证") {
		t.Fatal(page)
	}
}

// Anyone can ask for challenges to sign in with: that must not push out those of people under way.
func TestStrangersDoNotPushOutChallenges(t *testing.T) {
	s, base, _ := signInFixture(t)
	b := open(t, base)
	b.login("bob", "bob-password")
	key := addPasskey(t, b, "bob-password", "key")
	tok := b.csrf()
	_, options := b.post("/me/security/passkey/options", url.Values{"csrf": {tok}})
	for range 10001 {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", base+"/login/passkey/options", nil)
		if s.ServeHTTP(w, r); w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	if s.strangers.Len() != 10000 || s.challenges.Len() != 1 {
		t.Fatal(s.strangers.Len(), s.challenges.Len())
	}
	key.count++
	if _, page := b.post("/me/security", url.Values{"csrf": {tok}, "do": {"require-on"}, "credential": {key.get(t, options)}}); !strings.Contains(page, "用密码登录现在需要两步验证") {
		t.Fatal(page)
	}
}

func TestChangingAccountsKeepsTheLink(t *testing.T) {
	_, base, _ := signInFixture(t)
	b := open(t, base)
	b.login("bob", "bob-password")
	path := connectURL("v")
	res := b.raw("POST", "/logout", url.Values{"csrf": {b.csrf()}, "next": {path}})
	if to, _ := url.Parse(res.Header.Get("Location")); to.Path != "/login" || to.Query().Get("next") != path {
		t.Fatal(res.Header.Get("Location"))
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/connect?a=1&b=%2F": "/connect?a=1&b=%2F", "": "/", "x": "/", "//evil.example": "/", "/\\evil.example": "/", "https://evil.example": "/",
		"/\t/evil.example": "/", "/\n/evil.example": "/", "/a\\b": "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

// Two-step verification.

var boxRE = regexp.MustCompile(`<li>([a-z0-9]{4}-[a-z0-9]{4})</li>`)

// enableTOTP turns it on through the pages and returns the secret and the recovery codes.
func enableTOTP(t *testing.T, s *Server, b *browser, pw string) (secret []byte, codes []string) {
	t.Helper()
	tok := b.csrf()
	_, page := b.post("/me/security", url.Values{"csrf": {tok}, "do": {"totp-on"}, "current": {pw}})
	if !strings.Contains(page, `src="data:image/png;base64,`) {
		t.Fatal(page)
	}
	for _, m := range boxRE.FindAllStringSubmatch(page, -1) {
		codes = append(codes, m[1])
	}
	x, ok := s.setups.Get(b.cookie(cookieName, "/"))
	if !ok || len(codes) != store.RecoveryCodes {
		t.Fatal(codes)
	}
	if code, page := b.post("/me/totp", url.Values{"csrf": {tok}, "code": {"12345"}}); code != 400 || !strings.Contains(page, "还没有开启") {
		t.Fatal("wrong code:", code)
	}
	if sec, _ := s.Store.Security(account(s.Store, "bob").ID); sec.TOTP {
		t.Fatal("on before a right code was entered")
	}
	c := totp.Code(x.Secret, totp.Step(s.Store.Now()))
	if _, page := b.post("/me/totp", url.Values{"csrf": {tok}, "code": {c[:3] + " " + c[3:]}}); !strings.Contains(page, "已开启两步验证") {
		t.Fatal(page)
	}
	return x.Secret, codes
}

func TestTOTPOnTheWeb(t *testing.T) {
	s, base, clock := signInFixture(t)
	b, elsewhere := open(t, base), open(t, base)
	b.login("bob", "bob-password")
	elsewhere.login("bob", "bob-password")
	bob := account(s.Store, "bob")
	_, device, _ := s.Store.CreateDevice(bob.ID, "laptop")
	tok := b.csrf()
	if code, page := b.post("/me/security", url.Values{"csrf": {tok}, "do": {"totp-on"}, "current": {"wrong"}}); code != http.StatusForbidden || !strings.Contains(page, "当前密码不对") {
		t.Fatal("began without proof", code)
	}
	// A setup left half done is forgotten.
	b.post("/me/security", url.Values{"csrf": {tok}, "do": {"totp-on"}, "current": {"bob-password"}})
	clock.Add(601)
	if _, page := b.get("/me/totp"); !strings.Contains(page, "等太久了") {
		t.Fatal("setup did not expire")
	}
	secret, codes := enableTOTP(t, s, b, "bob-password")
	code := func() string { return totp.Code(secret, totp.Step(s.Store.Now())) }
	if res := b.raw("GET", "/me", nil); res.StatusCode != 200 {
		t.Fatal("signed out the browser that did it")
	}
	if res := elsewhere.raw("GET", "/me", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatal("another browser is still signed in")
	}
	if d, _, _ := s.Store.Device(device.ID); d.Revoked {
		t.Fatal("a NextShell device was signed out")
	}

	// The password leads to the code page, and to nothing else.
	path := connectURL("v")
	c := open(t, base)
	res := c.raw("POST", "/login", url.Values{"user": {"bob"}, "password": {"bob-password"}, "next": {path}})
	to, _ := url.Parse(res.Header.Get("Location"))
	if to.Path != "/login/code" || to.Query().Get("next") != path || c.cookie(cookieName, "/") != "" {
		t.Fatal(res.Header.Get("Location"))
	}
	pending := c.cookie(pendingCookie, "/login")
	if pending == "" || c.cookie(pendingCookie, "/me") != "" {
		t.Fatal("pending cookie")
	}
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(base)
	jar.SetCookies(u, []*http.Cookie{{Name: cookieName, Value: pending, Path: "/"}, {Name: pendingCookie, Value: pending, Path: "/"}})
	forged := &browser{t: t, base: base, c: &http.Client{Jar: jar}}
	for _, p := range []string{"/", "/me", path, "/admin/log"} {
		if res := forged.raw("GET", p, nil); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(res.Header.Get("Location"), "/login") {
			t.Fatal("a pending sign-in opened", p)
		}
	}
	if status, _ := c.post("/login/code", url.Values{"code": {"12345"}, "next": {path}}); status != http.StatusUnauthorized {
		t.Fatal(status)
	}
	if status, _ := c.post("/login/code", url.Values{"code": {code()}}); status != http.StatusUnauthorized {
		t.Fatal("the code that turned it on was accepted again")
	}
	clock.Add(30)
	if _, page := c.post("/login/code", url.Values{"code": {code()}, "next": {path}}); !strings.Contains(page, "允许 NextShell 登录？") {
		t.Fatal("lost the way back", page)
	}
	if _, ok := s.pending.Get(pending); ok {
		t.Fatal("the pending sign-in is still good")
	}

	// A recovery code, once.
	for i, want := range []int{200, http.StatusUnauthorized} {
		d := open(t, base)
		d.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}})
		if status, _ := d.post("/login/code", url.Values{"code": {codes[0]}, "recovery": {"1"}}); status != want {
			t.Fatal("recovery code, use", i+1, status)
		}
	}

	// The password signs in anew each time, and wrong codes still add up.
	clock.Add(3600)
	last := 0
	for range 6 {
		d := open(t, base)
		d.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}})
		last, _ = d.post("/login/code", url.Values{"code": {"12345"}})
	}
	if last != http.StatusTooManyRequests {
		t.Fatal("sixth wrong code in a minute:", last)
	}

	// It expires, and a change of password or factors ends it.
	clock.Add(3600)
	for name, f := range map[string]func(){
		"time":     func() { clock.Add(301) },
		"password": func() { s.Store.SetPassword("bob", "bob-password") },
		"codes":    func() { s.Store.ReplaceRecoveryCodes(bob.ID, codes) },
	} {
		d := open(t, base)
		d.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}})
		f()
		clock.Add(30)
		d.post("/login/code", url.Values{"code": {code()}})
		if d.cookie(cookieName, "/") != "" {
			t.Errorf("signed in after: %s", name)
		}
	}

	// Turning it off takes the password and a code.
	b.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}})
	clock.Add(30)
	b.post("/login/code", url.Values{"code": {code()}})
	tok = b.csrf()
	off := url.Values{"csrf": {tok}, "do": {"totp-off"}, "current": {"bob-password"}}
	if status, _ := b.post("/me/security", off); status != http.StatusForbidden {
		t.Fatal("off with the password alone", status)
	}
	clock.Add(30)
	off.Set("code", code())
	if _, page := b.post("/me/security", off); !strings.Contains(page, "已关闭验证器 App") {
		t.Fatal(page)
	}
	open(t, base).login("bob", "bob-password")
}

func TestAdminResetsSecondFactors(t *testing.T) {
	s, base, clock := signInFixture(t)
	b, a := open(t, base), open(t, base)
	b.login("bob", "bob-password")
	enableTOTP(t, s, b, "bob-password")
	a.login("alice", "alice-password")
	tok := a.csrf()
	if code, _ := b.post("/admin/accounts/alice/reset-2fa", url.Values{"csrf": {b.csrf()}}); code != http.StatusForbidden {
		t.Fatal("by a member", code)
	}
	// A new password does not take it off.
	a.post("/admin/accounts/bob/password", url.Values{"csrf": {tok}, "password": {"new-bob-password"}})
	if sec, _ := s.Store.Security(account(s.Store, "bob").ID); !sec.TOTP {
		t.Fatal("a password reset turned it off")
	}
	if _, page := a.get("/admin/accounts?open=bob"); !strings.Contains(page, "清除两步验证…") || !strings.Contains(page, "已开启，用密码登录还要第二步") {
		t.Fatal(page)
	}
	// The admin says who they are each time, however fresh the session.
	for _, pw := range []string{"", "wrong", "new-bob-password"} {
		if code, page := a.post("/admin/accounts/bob/reset-2fa", url.Values{"csrf": {tok}, "current": {pw}}); code != http.StatusForbidden || !strings.Contains(page, "没有清除：当前密码不对") {
			t.Fatalf("with %q: %d", pw, code)
		}
	}
	if sec, _ := s.Store.Security(account(s.Store, "bob").ID); !sec.TOTP {
		t.Fatal("cleared without proof")
	}
	clock.Add(60)
	if _, page := a.post("/admin/accounts/bob/reset-2fa", url.Values{"csrf": {tok}, "current": {"alice-password"}}); !strings.Contains(page, "已清除 bob 的两步验证") {
		t.Fatal(page)
	}
	clock.Add(1)
	open(t, base).login("bob", "new-bob-password")
	if code, page := a.post("/admin/accounts/alice/reset-2fa", url.Values{"csrf": {tok}}); code != 400 || !strings.Contains(page, "不能在这里清除自己的") {
		t.Fatal("on oneself", code)
	}
	log, _ := s.Store.AuditLog(10, "alice")
	if log[0].Action != "account.reset-2fa" || log[0].Target != "bob" {
		t.Fatalf("%+v", log)
	}
}

// Passkeys, with an authenticator in software.

type authenticator struct {
	id     []byte
	key    *ecdsa.PrivateKey
	handle string
	count  uint32
	origin string
	rpid   string
	flags  byte // user present and verified
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (a *authenticator) data(extra byte) []byte {
	h := sha256.Sum256([]byte(a.rpid))
	return binary.BigEndian.AppendUint32(append(h[:], a.flags|extra), a.count)
}

func (a *authenticator) client(kind, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": kind, "challenge": challenge, "origin": a.origin, "crossOrigin": false})
	return b
}

func (a *authenticator) create(t *testing.T, options string) string {
	var o struct {
		PublicKey struct {
			Challenge string
			RP        struct{ ID string }
			User      struct{ ID string }
			Selection struct{ ResidentKey, UserVerification string } `json:"authenticatorSelection"`
		}
	}
	if e := json.Unmarshal([]byte(options), &o); e != nil {
		t.Fatal(options)
	}
	if o.PublicKey.Selection.ResidentKey != "required" || o.PublicKey.Selection.UserVerification != "required" {
		t.Fatal(options)
	}
	a.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a.id = make([]byte, 16)
	rand.Read(a.id)
	a.handle, a.rpid = o.PublicKey.User.ID, o.PublicKey.RP.ID
	pub, _ := a.key.PublicKey.Bytes() // 4, X, Y
	cose, _ := webauthncbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: pub[1:33], -3: pub[33:]})
	d := append(a.data(0x40), make([]byte, 16)...)
	d = append(append(binary.BigEndian.AppendUint16(d, uint16(len(a.id))), a.id...), cose...)
	att, _ := webauthncbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": d})
	return a.answer(map[string]any{"clientDataJSON": b64(a.client("webauthn.create", o.PublicKey.Challenge)), "attestationObject": b64(att)})
}

func (a *authenticator) answer(response map[string]any) string {
	b, _ := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key", "clientExtensionResults": map[string]any{}, "response": response})
	return string(b)
}

func (a *authenticator) get(t *testing.T, options string) string {
	var o struct {
		PublicKey struct{ Challenge, UserVerification string }
	}
	if e := json.Unmarshal([]byte(options), &o); e != nil || o.PublicKey.UserVerification != "required" {
		t.Fatal(options)
	}
	d, c := a.data(0), a.client("webauthn.get", o.PublicKey.Challenge)
	h := sha256.Sum256(c)
	sum := sha256.Sum256(append(d[:len(d):len(d)], h[:]...))
	sig, _ := ecdsa.SignASN1(rand.Reader, a.key, sum[:])
	return a.answer(map[string]any{"clientDataJSON": b64(c), "authenticatorData": b64(d), "signature": b64(sig), "userHandle": a.handle})
}

func addPasskey(t *testing.T, b *browser, pw, name string) *authenticator {
	t.Helper()
	tok := b.csrf()
	if _, page := b.post("/me/security", url.Values{"csrf": {tok}, "do": {"passkey-add"}, "current": {pw}}); !strings.Contains(page, "data-passkey-new") {
		t.Fatal(page)
	}
	a := &authenticator{origin: b.base, flags: 5, count: 1}
	code, options := b.post("/me/passkey/options", url.Values{"csrf": {tok}})
	if code != 200 {
		t.Fatal(options)
	}
	if _, page := b.post("/me/passkey", url.Values{"csrf": {tok}, "name": {name}, "credential": {a.create(t, options)}}); !strings.Contains(page, "已添加 passkey「"+name+"」") {
		t.Fatal(page)
	}
	return a
}

func TestPasskeys(t *testing.T) {
	s, base, clock := signInFixture(t)
	b := open(t, base)
	if _, page := b.get("/login"); strings.Contains(page, "用 passkey 登录") {
		t.Fatal("offered before anyone has one")
	}
	b.login("bob", "bob-password")
	if code, _ := b.post("/me/passkey/options", url.Values{"csrf": {b.csrf()}}); code != http.StatusForbidden {
		t.Fatal("adding without proof", code)
	}
	key := addPasskey(t, b, "bob-password", "MacBook 指纹")
	b.raw("POST", "/logout", url.Values{"csrf": {b.csrf()}})

	res, e := http.Get(base + "/login")
	if e != nil {
		t.Fatal(e)
	}
	if p := res.Header.Get("Content-Security-Policy"); !strings.Contains(p, "connect-src 'self'") || strings.Contains(p, "unsafe") || strings.Contains(p, "cloudflare") {
		t.Fatal(p)
	}
	try := func(change func(a *authenticator), next string) (*browser, int, string) {
		a, c := *key, open(t, base)
		if change != nil {
			change(&a)
		}
		_, options := c.post("/login/passkey/options", url.Values{})
		code, page := c.post("/login/passkey", url.Values{"credential": {a.get(t, options)}, "next": {next}})
		return c, code, page
	}
	key.count++
	if _, _, page := try(nil, connectURL("v")); !strings.Contains(page, "以 bob 的身份") {
		t.Fatal(page)
	}
	other := &authenticator{}
	other.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, change := range map[string]func(a *authenticator){
		"counter not up":    func(a *authenticator) { a.count-- },
		"counter the same":  func(a *authenticator) {},
		"not verified":      func(a *authenticator) { a.count++; a.flags = 1 },
		"another origin":    func(a *authenticator) { a.count++; a.origin = "https://evil.example" },
		"another domain":    func(a *authenticator) { a.count++; a.rpid = "evil.example" },
		"another key":       func(a *authenticator) { a.count++; a.key = other.key },
		"another's account": func(a *authenticator) { a.count++; a.handle = b64([]byte(account(s.Store, "alice").ID)) },
	} {
		if c, code, _ := try(change, "/"); code != http.StatusUnauthorized || c.cookie(cookieName, "/") != "" {
			t.Errorf("%s: %d", name, code)
		}
	}
	// One answer counts once, and only for what was asked.
	key.count++
	c := open(t, base)
	_, options := c.post("/login/passkey/options", url.Values{})
	answer := url.Values{"credential": {key.get(t, options)}}
	if c.post("/login/passkey", answer); c.cookie(cookieName, "/") == "" {
		t.Fatal("refused")
	}
	if code, _ := open(t, base).post("/login/passkey", answer); code != http.StatusUnauthorized {
		t.Fatal("replayed", code)
	}
	key.count++
	_, options = open(t, base).post("/login/passkey/options", url.Values{})
	if code, _ := c.post("/me/security", url.Values{"csrf": {c.csrf()}, "do": {"require-on"}, "credential": {key.get(t, options)}}); code != http.StatusForbidden {
		t.Fatal("an answer to a sign-in changed the account", code)
	}
	key.count++
	_, options = open(t, base).post("/login/passkey/options", url.Values{})
	clock.Add(301)
	if code, _ := open(t, base).post("/login/passkey", url.Values{"credential": {key.get(t, options)}}); code != http.StatusUnauthorized {
		t.Fatal("an old challenge", code)
	}

	// A passkey alone changes nothing about the password, until the switch; which a passkey can turn.
	open(t, base).login("bob", "bob-password")
	prove := func(form url.Values) string {
		tok := c.csrf()
		_, options := c.post("/me/security/passkey/options", url.Values{"csrf": {tok}})
		key.count++
		form.Set("csrf", tok)
		form.Set("credential", key.get(t, options))
		_, page := c.post("/me/security", form)
		return page
	}
	page := prove(url.Values{"do": {"require-on"}})
	if !strings.Contains(page, "用密码登录现在需要两步验证") || len(boxRE.FindAllString(page, -1)) != store.RecoveryCodes {
		t.Fatal(page)
	}
	code := boxRE.FindStringSubmatch(page)[1]
	d := open(t, base)
	if _, page = d.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}}); !strings.Contains(page, "用 passkey 确认是你") || strings.Contains(page, "6 位验证码") {
		t.Fatal(page)
	}
	_, options = d.post("/login/code/passkey/options", url.Values{})
	if !strings.Contains(options, b64(key.id)) {
		t.Fatal(options)
	}
	key.count++
	if d.post("/login/code/passkey", url.Values{"credential": {key.get(t, options)}}); d.cookie(cookieName, "/") == "" {
		t.Fatal("second step refused")
	}
	d = open(t, base)
	d.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}})
	if d.post("/login/code", url.Values{"code": {code}}); d.cookie(cookieName, "/") == "" {
		t.Fatal("recovery code refused")
	}
	keys, _ := s.Store.Passkeys(account(s.Store, "bob").ID)
	if page = prove(url.Values{"do": {"passkey-del"}, "id": {keys[0].ID}}); !strings.Contains(page, "最后一个 passkey") {
		t.Fatal(page)
	}
	if page = prove(url.Values{"do": {"require-off"}}); !strings.Contains(page, "现在只用密码就能登录") {
		t.Fatal(page)
	}
	if page = prove(url.Values{"do": {"passkey-del"}, "id": {keys[0].ID}}); !strings.Contains(page, "已移除 passkey") {
		t.Fatal(page)
	}

	s.Log.Flush()
	list, _ := s.Store.LoginPage(store.LogFilter{}, 0, 100)
	ways := map[string]bool{}
	for _, e := range list {
		if e.OK {
			ways[e.Method] = true
		}
	}
	for _, w := range []string{"密码", "passkey", "密码+passkey", "密码+恢复码"} {
		if !ways[w] {
			t.Errorf("%s is not in the log: %v", w, ways)
		}
	}
}

func TestWherePasskeysWork(t *testing.T) {
	s, _, _ := signInFixture(t)
	public := func(u string) *url.URL { x, _ := url.Parse(u); return x }
	for _, c := range []struct {
		public, host, proto string
		id, origin          string
	}{
		{"", "panel.example.com", "https", "panel.example.com", "https://panel.example.com"},
		{"", "Panel.Example.com:8443", "https", "panel.example.com", "https://panel.example.com:8443"},
		{"", "panel.example.com", "", "", ""},
		{"", "localhost:8443", "", "localhost", "http://localhost:8443"},
		{"", "127.0.0.1:8443", "https", "", ""},
		{"", "[::1]:8443", "https", "", ""},
		{"", "", "https", "", ""},
		{"", "a/b", "https", "", ""},
		{"", "evil.example@panel.example.com", "https", "panel.example.com", "https://panel.example.com"},
		// With --public-url the request's own address does not matter.
		{"https://panel.example.com", "evil.example", "", "panel.example.com", "https://panel.example.com"},
		{"https://10.0.0.1:8443", "panel.example.com", "https", "", ""},
	} {
		s.PublicURL = nil
		if c.public != "" {
			s.PublicURL = public(c.public)
		}
		r := &http.Request{Host: c.host, Header: http.Header{"X-Forwarded-Proto": {c.proto}}}
		rp, why := s.relyingParty(r)
		if rp.ID != c.id || rp.Origin != c.origin || (why == "") != (c.id != "") {
			t.Errorf("%q %q: %+v %s", c.public, c.host, rp, why)
		}
	}
}

// The human check.

func TestTurnstile(t *testing.T) {
	s, base, _ := signInFixture(t)
	var reply atomic.Pointer[string]
	var calls atomic.Int32
	set := func(x string) { reply.Store(&x) }
	cf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if *reply.Load() == "down" {
			w.WriteHeader(502)
			return
		}
		fmt.Fprintf(w, `{"success":%v,"error-codes":["x"]}`, *reply.Load() == r.PostFormValue("secret")+"/"+r.PostFormValue("response"))
	}))
	defer cf.Close()
	s.Human.URL = cf.URL
	policy := func(b *browser, path string) string {
		return b.raw("GET", path, nil).Header.Get("Content-Security-Policy")
	}

	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	// Trying the keys out changes nothing for anyone; only a pass does.
	_, page := a.post("/admin/security/turnstile", url.Values{"csrf": {tok}, "site": {"0xSITE"}, "secret": {"sec"}})
	if !strings.Contains(page, `data-sitekey="0xSITE"`) || strings.Contains(page, `"sec"`) {
		t.Fatal(page)
	}
	if !strings.Contains(policy(a, "/admin/security?try=1"), "script-src 'self' "+turnstile.Origin+";") || !strings.Contains(policy(a, "/admin/security?try=1"), "frame-src "+turnstile.Origin) {
		t.Fatal(policy(a, "/admin/security?try=1"))
	}
	for _, r := range []string{"no", "down"} {
		set(r)
		a.post("/admin/security/turnstile/on", url.Values{"csrf": {tok}, turnstile.Field: {"tok"}})
		if x, _ := s.Store.Turnstile(); x.On {
			t.Fatal("on without a pass:", r)
		}
	}
	if strings.Contains(policy(open(t, base), "/login"), "cloudflare") {
		t.Fatal("the sign-in page loads from Cloudflare with the check off")
	}
	set("sec/tok")
	if _, page = a.post("/admin/security/turnstile/on", url.Values{"csrf": {tok}, turnstile.Field: {"tok"}}); !strings.Contains(page, "已开启") || strings.Contains(page, `"sec"`) {
		t.Fatal(page)
	}
	if !strings.Contains(policy(open(t, base), "/login"), turnstile.Origin) {
		t.Fatal("no widget allowed on the sign-in page")
	}
	for _, p := range []string{"/me", "/admin/security", "/admin/accounts", "/login/code"} {
		if strings.Contains(policy(a, p), "cloudflare") {
			t.Error(p, "allows Cloudflare")
		}
	}

	b := open(t, base)
	in := url.Values{"user": {"bob"}, "password": {"bob-password"}}
	n := calls.Load()
	if code, page := b.post("/login", in); code != http.StatusForbidden || calls.Load() != n || !strings.Contains(page, "cf-turnstile") {
		t.Fatal("without a token:", code)
	}
	// Refused before the password is looked at: these do not count against the account.
	in.Set(turnstile.Field, "bad")
	in.Set("password", "wrong")
	for range 10 {
		if code, _ := b.post("/login", in); code != http.StatusForbidden {
			t.Fatal(code)
		}
	}
	in.Set(turnstile.Field, "tok")
	in.Set("password", "bob-password")
	if b.post("/login", in); b.cookie(cookieName, "/") == "" {
		t.Fatal("refused with a good token")
	}
	// Cloudflare does not answer: on with it, but the password still counts.
	set("down")
	c := open(t, base)
	in.Set("password", "wrong")
	if code, _ := c.post("/login", in); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
	in.Set("password", "bob-password")
	if c.post("/login", in); c.cookie(cookieName, "/") == "" {
		t.Fatal("locked out with Cloudflare down")
	}
	list, _ := s.Store.LoginPage(store.LogFilter{Account: "bob"}, 0, 1)
	if !strings.Contains(list[0].Detail, "跳过了人机验证") {
		t.Fatalf("%+v", list)
	}
	a.post("/admin/security/turnstile/off", url.Values{"csrf": {tok}})
	if x, _ := s.Store.Turnstile(); x.On || x.Secret != "sec" {
		t.Fatal("off:", x.On)
	}
}

// The log page: what is in it, its filters, and what it must not show.
func TestLoginLogPage(t *testing.T) {
	_, base, _ := signInFixture(t)
	b := open(t, base)
	b.post("/login", url.Values{"user": {"my-secret-password"}, "password": {"x"}})
	b.post("/login", url.Values{"user": {"bob"}, "password": {"wrong"}})
	b.post("/login", url.Values{"user": {"bob"}, "password": {"wrong"}})
	b.login("alice", "alice-password")
	_, page := b.get("/admin/logins")
	for _, want := range []string{"不存在的账号", "密码不对 × 2", "登录网页 · 密码", "127.0.0.1", `aria-current="page">登录</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("no %q on the page", want)
		}
	}
	if strings.Contains(page, "my-secret") {
		t.Error("a typed name that does not exist is shown")
	}
	if _, page = b.get("/admin/logins?fail=1&who=bob"); strings.Contains(page, "<td>登录网页 · 密码</td>") || !strings.Contains(page, "共 1 条") || !strings.Contains(page, `value="1" data-auto checked`) {
		t.Error(between(page, "<table", "</footer>"))
	}
	m := open(t, base)
	m.login("bob", "bob-password")
	for _, p := range []string{"/admin/logins", "/admin/security"} {
		if code, _ := m.get(p); code != http.StatusForbidden {
			t.Error(p, "open to members")
		}
	}
}

// Many wrong codes at once get no further than one after another.
func TestParallelCodesAreLimited(t *testing.T) {
	s, base, clock := signInFixture(t)
	b := open(t, base)
	b.login("bob", "bob-password")
	enableTOTP(t, s, b, "bob-password")
	clock.Add(60)
	d := open(t, base)
	d.post("/login", url.Values{"user": {"bob"}, "password": {"bob-password"}})
	var tried atomic.Int32
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Go(func() {
			if code, _ := d.post("/login/code", url.Values{"code": {fmt.Sprintf("x%d", i)}}); code == http.StatusUnauthorized {
				tried.Add(1)
			}
		})
	}
	wg.Wait()
	if tried.Load() > 5 {
		t.Fatal(tried.Load(), "codes checked in a minute")
	}
}

func TestBrowserName(t *testing.T) {
	for ua, want := range map[string]string{
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36":            "Chrome · macOS",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0":        "Edge · Windows",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/19.0 Mobile Safari/604.1": "Safari · iPhone",
		"<script>hunter2": "其他程序", "": "其他程序",
	} {
		if got := browserName(ua); got != want {
			t.Errorf("%s: %s", ua, got)
		}
	}
}
