package web

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/turnstile"
)

// Signing in: password, then a second step for accounts that have one; or a passkey alone.

// pendingCookie holds a sign-in between the password and the second step. It is not a session: the
// pages below are the only ones that look at it.
const (
	pendingCookie = "nsp_second"
	pendingLife   = 5 * time.Minute
)

type pendingLogin struct {
	Account store.Account
	State   string // Store.State at the password; a change since ends the sign-in
	Note    string // for the log
}

const byWebPassword = "密码"

// failed is a log entry for a web sign-in that did not work.
func (s *Server) failed(r *http.Request, a store.Account, reason string) {
	s.Log.Fail(store.LoginEntry{Kind: store.LoginWeb, Account: a.ID, AccountName: a.Name, Reason: reason, Device: browserName(r.UserAgent()), IP: s.ClientIP(r)})
}

// failedName is failed for a name that was typed: only names that exist are kept, since people type
// passwords into the wrong field.
func (s *Server) failedName(r *http.Request, name, reason string) {
	a, ok, e := s.Store.AccountByName(name)
	if e != nil {
		log.Printf("web: %v", e)
	}
	if ok {
		s.failed(r, a, reason)
		return
	}
	s.Log.Fail(store.LoginEntry{Kind: store.LoginWeb, Unknown: true, Reason: reason, Device: browserName(r.UserAgent()), IP: s.ClientIP(r)})
}

type loginData struct{ User string }

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.showLogin(w, r, http.StatusOK, "", "", r.URL.Query().Get("next"))
}

func (s *Server) showLogin(w http.ResponseWriter, r *http.Request, status int, msg, name, next string) {
	t, e := s.Store.Turnstile()
	if e != nil {
		s.internal(w, e)
		return
	}
	p := page{Title: "登录", Error: msg, Next: safeNext(next), Data: loginData{name}}
	if t.On {
		p.Turnstile = t.Site
	}
	// The button is there once someone has a passkey for this address.
	if rp, _ := s.relyingParty(r); rp.ID != "" {
		if p.Passkey, e = s.Store.HasPasskeys(rp.ID); e != nil {
			s.internal(w, e)
			return
		}
	}
	s.render(w, r, status, "login", session{}, p)
}

// safeNext keeps a redirect after login on this site. Browsers drop tabs and newlines from addresses
// and read "\" as "/", so "/<tab>/evil.example" would leave it.
func safeNext(n string) string {
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.ContainsFunc(n, func(c rune) bool { return c < ' ' || c == 0x7f || c == '\\' }) {
		return "/"
	}
	return n
}

// throttle lets one through a minute, so that what strangers can cause does not fill the service log.
type throttle struct {
	mu   sync.Mutex
	last time.Time
}

func (t *throttle) ok(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.last.IsZero() && now.Sub(t.last) < time.Minute {
		return false
	}
	t.last = now
	return true
}

// human checks the widget's token when the check is on. note is for the log when the sign-in goes on
// without a verdict; why, when it does not, is what to tell the person.
func (s *Server) human(r *http.Request) (note, why string, status int, err error) {
	t, e := s.Store.Turnstile()
	if e != nil || !t.On {
		return "", "", 0, e
	}
	switch s.Human.Verify(r.Context(), t.Secret, r.PostFormValue(turnstile.Field)) {
	case turnstile.Passed:
		return "", "", 0, nil
	case turnstile.Unreachable:
		// Decided: an outage there must not lock everyone out here. Limits and second steps still apply.
		if s.skipped.ok(s.Store.Now()) {
			log.Print("web: Cloudflare 没有回应，登录跳过了人机验证")
		}
		return "Cloudflare 没有回应，跳过了人机验证", "", 0, nil
	case turnstile.Busy:
		return "", "服务器正忙，请稍后再试", http.StatusTooManyRequests, nil
	case turnstile.BadSecret:
		if s.skipped.ok(s.Store.Now()) {
			log.Print("web: Cloudflare 不认识 Turnstile 私钥，没有人能用密码登录；先运行 nextshell-panel turnstile off")
		}
		return "", "人机验证的私钥无效，请联系管理员", http.StatusForbidden, nil
	}
	return "", "人机验证没通过，请再试一次", http.StatusForbidden, nil
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	name, next := strings.TrimSpace(r.PostFormValue("user")), safeNext(r.PostFormValue("next"))
	fail := func(status int, msg string) { s.showLogin(w, r, status, msg, name, next) }
	note, why, status, e := s.human(r)
	if e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		if status == http.StatusForbidden {
			s.failedName(r, name, "人机验证没通过")
		}
		fail(status, why)
		return
	}
	at, _, busy := s.Logins.Begin(r.Context(), name)
	if at == nil {
		if busy {
			fail(http.StatusTooManyRequests, "服务器正忙，请稍后再试")
		} else {
			s.failedName(r, name, "尝试太多")
			fail(http.StatusTooManyRequests, "尝试次数太多，请一分钟后再试")
		}
		return
	}
	a, state, ok, e := s.Store.Authenticate(name, r.PostFormValue("password"))
	at.Done(e == nil && ok)
	if e != nil {
		s.internal(w, e)
		return
	}
	if !ok {
		s.failedName(r, name, "密码不对")
		fail(http.StatusUnauthorized, "账号或密码不对")
		return
	}
	sec, e := s.Store.Security(a.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	p := pendingLogin{Account: a, State: state, Note: note}
	if !sec.TwoStep() {
		s.signIn(w, r, p, next, byWebPassword)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: pendingCookie, Value: s.pending.Put(a.ID, p), Path: "/login", HttpOnly: true, Secure: secure(r),
		SameSite: http.SameSiteStrictMode, MaxAge: int(pendingLife.Seconds())})
	http.Redirect(w, r, "/login/code?next="+url.QueryEscape(next), http.StatusSeeOther)
}

// signIn makes the session and goes on to next.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request, p pendingLogin, next, method string) {
	tok, e := s.Store.CreateSessionIn(p.State, p.Account.ID)
	if errors.Is(e, store.ErrStale) {
		s.showLogin(w, r, http.StatusUnauthorized, e.Error(), p.Account.Name, next)
		return
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	s.Log.OK(store.LoginEntry{Kind: store.LoginWeb, Method: method, Detail: p.Note, Account: p.Account.ID, AccountName: p.Account.Name, Device: browserName(r.UserAgent()), IP: s.ClientIP(r)})
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: secure(r),
		SameSite: http.SameSiteStrictMode, MaxAge: int(store.SessionLife.Seconds())})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// The second step.

type codeData struct {
	Account          string
	App, Recovery    bool // asks for a code of the app, or for a recovery code
	ByPasskey        bool
	NoPasskeyBecause string
}

// waiting finds the sign-in the browser is in the middle of, or sends it back to the start.
func (s *Server) waiting(w http.ResponseWriter, r *http.Request, next string) (id string, p pendingLogin, ok bool) {
	if c, e := r.Cookie(pendingCookie); e == nil {
		id = c.Value
		p, ok = s.pending.Get(id)
	}
	if ok {
		if now, e := s.Store.State(p.Account.ID); e != nil {
			s.internal(w, e)
			return id, p, false
		} else if now != p.State {
			s.pending.Take(id)
			ok = false
		}
	}
	if !ok {
		s.refuse(w, r, "/login?next="+url.QueryEscape(next), "登录等太久了，或账号刚改过，请重新登录")
	}
	return id, p, ok
}

func (s *Server) codePage(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if _, p, ok := s.waiting(w, r, next); ok {
		s.showCode(w, r, http.StatusOK, "", p, next, r.URL.Query().Get("recovery") != "")
	}
}

func (s *Server) showCode(w http.ResponseWriter, r *http.Request, status int, msg string, p pendingLogin, next string, recovery bool) {
	sec, e := s.Store.Security(p.Account.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := codeData{Account: p.Account.Name, App: sec.TOTP && !recovery, Recovery: recovery || !sec.TOTP && sec.Passkeys == 0}
	if sec.Passkeys > 0 {
		u, why, e := s.passkeyUser(r, p.Account)
		if e != nil {
			s.internal(w, e)
			return
		}
		d.ByPasskey, d.NoPasskeyBecause = len(u.creds) > 0, why
		if why == "" && !d.ByPasskey {
			d.NoPasskeyBecause = "这个账号的 passkey 是在别的地址添加的"
		}
		if !d.ByPasskey && !d.App {
			d.Recovery = true
		}
	}
	s.render(w, r, status, "code", session{}, page{Title: "两步验证", Error: msg, Next: next, Passkey: d.ByPasskey, Data: d})
}

func (s *Server) loginCode(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	id, p, ok := s.waiting(w, r, next)
	if !ok {
		return
	}
	recovery := r.PostFormValue("recovery") != ""
	by, retry, e := s.CheckCode(p.Account.ID, r.PostFormValue("code"))
	switch {
	case e != nil:
		s.internal(w, e)
		return
	case retry > 0:
		s.failed(r, p.Account, "尝试太多")
		s.showCode(w, r, http.StatusTooManyRequests, "错了太多次，请 "+waitText(retry)+"后再试", p, next, recovery)
		return
	case by == "":
		s.failed(r, p.Account, "验证码不对")
		msg := "验证码不对，或已经用过，请等下一个"
		if recovery {
			msg = "恢复码不对，或已经用过"
		}
		s.showCode(w, r, http.StatusUnauthorized, msg, p, next, recovery)
		return
	}
	s.finishPending(w, r, id, next, byWebPassword+"+"+by)
}

func waitText(seconds int) string {
	if seconds < 60 {
		return strconv.Itoa(seconds) + " 秒"
	}
	return strconv.Itoa((seconds+59)/60) + " 分钟"
}

func (s *Server) finishPending(w http.ResponseWriter, r *http.Request, id, next, method string) {
	p, ok := s.pending.Take(id)
	if !ok {
		s.refuse(w, r, "/login?next="+url.QueryEscape(next), "登录等太久了，请重新登录")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: pendingCookie, Value: "", Path: "/login", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	s.signIn(w, r, p, next, method)
}

func (s *Server) codePasskeyOptions(w http.ResponseWriter, r *http.Request) {
	c, e := r.Cookie(pendingCookie)
	if e != nil {
		http.Error(w, "请重新登录", http.StatusUnauthorized)
		return
	}
	p, ok := s.pending.Get(c.Value)
	if !ok {
		http.Error(w, "登录等太久了，请刷新页面重新登录", http.StatusUnauthorized)
		return
	}
	s.assertionOptions(w, r, "second:"+c.Value, p.Account)
}

func (s *Server) codePasskey(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	id, p, ok := s.waiting(w, r, next)
	if !ok {
		return
	}
	// Not counted as a guess: a signature cannot be guessed.
	if _, why, e := s.checkAssertion(r, "second:"+id, p.Account); e != nil || why != "" {
		if e != nil {
			s.internal(w, e)
			return
		}
		s.failed(r, p.Account, "passkey 没通过")
		s.showCode(w, r, http.StatusUnauthorized, why, p, next, false)
		return
	}
	s.finishPending(w, r, id, next, byWebPassword+"+passkey")
}

func (s *Server) loginPasskeyOptions(w http.ResponseWriter, r *http.Request) {
	s.assertionOptions(w, r, "login", store.Account{})
}

// loginPasskey signs in with a passkey alone: it is something the person has, opened by something they
// are or know, so it needs neither password nor code nor human check.
func (s *Server) loginPasskey(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	a, why, e := s.checkAssertion(r, "login", store.Account{})
	if e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		s.failed(r, a, "passkey 没通过")
		s.showLogin(w, r, http.StatusUnauthorized, why, "", next)
		return
	}
	state, e := s.Store.State(a.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	s.signIn(w, r, pendingLogin{Account: a, State: state}, next, "passkey")
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, v session) {
	s.Store.DeleteSession(v.token)
	s.Log.OK(store.LoginEntry{Kind: store.LoginOut, Account: v.Account.ID, AccountName: v.Account.Name, Device: browserName(r.UserAgent()), IP: s.ClientIP(r)})
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.SetCookie(w, &http.Cookie{Name: placeCookie, Value: "", Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	to := "/login"
	if next := safeNext(r.PostFormValue("next")); next != "/" {
		to += "?next=" + url.QueryEscape(next)
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// browserName is a User-Agent in a few words. Anyone can send any, so only names known here come out.
func browserName(ua string) string {
	pick := func(list [][2]string) string {
		for _, x := range list {
			if strings.Contains(ua, x[0]) {
				return x[1]
			}
		}
		return ""
	}
	b := pick([][2]string{{"Edg", "Edge"}, {"OPR/", "Opera"}, {"Firefox/", "Firefox"}, {"FxiOS/", "Firefox"}, {"CriOS/", "Chrome"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}})
	os := pick([][2]string{{"iPhone", "iPhone"}, {"iPad", "iPad"}, {"Android", "Android"}, {"Windows", "Windows"}, {"Macintosh", "macOS"}, {"CrOS", "ChromeOS"}, {"Linux", "Linux"}})
	switch {
	case b == "":
		return "其他程序"
	case os == "":
		return b
	}
	return b + " · " + os
}
