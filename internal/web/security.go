package web

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/turnstile"
)

// 登录安全: what admins set for everyone's sign-in, and the sign-in log.

type securityData struct {
	On, HasSecret bool
	Site          string
	Trying        bool // the keys below are being tried out
	BrowserOnly   bool
	RPID          string
	NoPasskey     string
}

const securityPath = "/admin/security"

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request, v session) {
	t, e := s.Store.Turnstile()
	var d securityData
	if e == nil {
		d.BrowserOnly, e = s.Store.BrowserOnly()
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	d.On, d.HasSecret, d.Site = t.On, t.Secret != "", t.Site
	rp, why := s.relyingParty(r)
	d.RPID, d.NoPasskey = rp.ID, why
	p := page{Title: "登录安全", Section: "security"}
	if r.URL.Query().Get("try") != "" {
		if c, ok := s.candidates.Get(v.token); ok {
			d.Trying, d.Site, p.Turnstile = true, c.Site, c.Site
		}
	}
	p.Data = d
	s.render(w, r, http.StatusOK, "security", v, p)
}

var keyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,200}$`)

// tryTurnstile shows the widget with the keys given, for the admin to pass once. Until then nothing
// changes: wrong keys would lock everyone out.
func (s *Server) tryTurnstile(w http.ResponseWriter, r *http.Request, v session) {
	t, e := s.Store.Turnstile()
	if e != nil {
		s.internal(w, e)
		return
	}
	c := store.Turnstile{On: true, Site: strings.TrimSpace(r.PostFormValue("site")), Secret: strings.TrimSpace(r.PostFormValue("secret"))}
	if c.Secret == "" {
		c.Secret = t.Secret
	}
	if !keyRE.MatchString(c.Site) || !keyRE.MatchString(c.Secret) {
		s.refuse(w, r, securityPath, "请填写站点密钥和私钥，在 Cloudflare 控制台的 Turnstile 页面里复制")
		return
	}
	s.candidates.Set(v.Account.ID, v.token, c)
	http.Redirect(w, r, securityPath+"?try=1", http.StatusSeeOther)
}

func (s *Server) turnstileOn(w http.ResponseWriter, r *http.Request, v session) {
	c, ok := s.candidates.Get(v.token)
	if !ok {
		s.refuse(w, r, securityPath, "等太久了，请重新填写")
		return
	}
	again := func(why string) { s.refuse(w, r, securityPath+"?try=1", "没有开启："+why) }
	switch s.Human.Verify(r.Context(), c.Secret, r.PostFormValue(turnstile.Field)) {
	case turnstile.Passed:
	case turnstile.BadSecret:
		s.candidates.Take(v.token)
		s.refuse(w, r, securityPath, "没有开启：Cloudflare 不认识这个私钥")
		return
	case turnstile.Unreachable:
		again("服务器连不上 Cloudflare（" + turnstile.Origin + "）")
		return
	case turnstile.Busy:
		again("服务器正忙，请稍后再试")
		return
	default:
		again("验证没有通过。两个密钥要属于同一个站点，站点的域名要包含这个面板")
		return
	}
	s.candidates.Take(v.token)
	if e := s.Store.SetTurnstile(c); e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "turnstile.on", "", "", "")
	s.done(w, r, securityPath, "已开启，网页登录要先通过人机验证")
}

func (s *Server) turnstileOff(w http.ResponseWriter, r *http.Request, v session) {
	t, e := s.Store.Turnstile()
	if e == nil {
		t.On = false
		e = s.Store.SetTurnstile(t)
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "turnstile.off", "", "", "")
	s.done(w, r, securityPath, "已关闭人机验证")
}

func (s *Server) setBrowserOnly(w http.ResponseWriter, r *http.Request, v session) {
	only, detail := r.PostFormValue("login") == "browser", "浏览器登录，也接受账号密码"
	if only {
		detail = "只允许浏览器登录"
	}
	if e := s.Store.SetBrowserOnly(only); e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "nextshell.login", "", "", detail)
	s.done(w, r, securityPath, "已保存："+detail)
}

func (s *Server) resetPasskeyOptions(w http.ResponseWriter, r *http.Request, v session) {
	s.assertionOptions(w, r, proveReset+v.token+":"+r.PathValue("name"), v.Account)
}

// resetSecurity is for someone who lost phone and passkeys. The admin proves who they are each time. On
// oneself it would be a way around what the account page refuses.
func (s *Server) resetSecurity(w http.ResponseWriter, r *http.Request, v session) {
	name := r.PathValue("name")
	if name == v.Account.Name {
		s.showAccounts(w, r, v, http.StatusBadRequest, "不能在这里清除自己的两步验证，请到「我的账号」里关闭", &accountForm{Open: name})
		return
	}
	why, e := s.proven(r, v, proveReset+v.token+":"+name)
	if e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		s.showAccounts(w, r, v, http.StatusForbidden, "没有清除："+why, &accountForm{Open: name, Which: "reset"})
		return
	}
	if e := s.Store.ResetSecurity(name); e != nil {
		s.showAccounts(w, r, v, http.StatusBadRequest, "没有清除："+e.Error(), &accountForm{Open: name})
		return
	}
	s.audit(v, "account.reset-2fa", "", name, "")
	s.done(w, r, back(r, accountsPath, param{"open", name}), "已清除 "+name+" 的两步验证和 passkey，现在只用密码就能登录")
}

// The sign-in log.

func (s *Server) loginLogPage(w http.ResponseWriter, r *http.Request, v session) {
	s.Log.Flush() // what is still being added up
	d, f, from, e := s.logPage(r, "/admin/logins", "条", s.Store.LoginNames, s.Store.LoginCount)
	if e == nil {
		d.Logins, e = s.Store.LoginPage(f, from, d.List.Size)
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	s.render(w, r, http.StatusOK, "logins", v, page{Title: "登录记录", Section: "log", Data: d})
}

func loginWho(e store.LoginEntry) string {
	switch {
	case e.Unknown:
		return "不存在的账号"
	case e.AccountName == "":
		return "—"
	}
	return e.AccountName
}

func loginText(e store.LoginEntry) string {
	t := map[string]string{store.LoginWeb: "登录网页", store.LoginDevice: "登录 NextShell", store.LoginOut: "退出网页", store.LoginSync: "同步"}[e.Kind]
	if e.Method != "" {
		t += " · " + e.Method
	}
	return t
}

func loginResult(e store.LoginEntry) string {
	t := "成功"
	switch {
	case e.OK && e.Kind == store.LoginSync:
		t = num(e.Count) + " 次"
		if e.Changes > 0 {
			t += "，推送 " + num(e.Changes) + " 处改动"
		}
		return t
	case !e.OK:
		t = e.Reason
	}
	if e.Detail != "" {
		t += "：" + e.Detail
	}
	if e.Count > 1 {
		t += " × " + strconv.Itoa(e.Count)
	}
	return t
}
