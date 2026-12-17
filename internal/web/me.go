package web

import (
	"encoding/base64"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/totp"
	"rsc.io/qr"
)

// My account: the password, the second factors, and the devices signed in to NextShell.

type meData struct {
	Devices   []store.Device
	Sec       store.Security
	Passkeys  []store.Passkey
	RPID      string // the domain passkeys made here are for
	NoPasskey string // why there can be none here
	Drawer    string // which one is open: password, prove, totp, codes, passkey
	Prove     proof
	Setup     setupView
	Codes     codesView
	Name      string // of the passkey being added
}

// setup is an authenticator app being set up. Nothing of it counts until a code of it was entered.
type setup struct {
	Secret []byte
	Codes  []string
}

type setupView struct {
	QR     template.URL
	Secret string
	codesView
}

type codesView struct {
	Codes    []string
	Text     string
	Download template.URL
}

func viewCodes(codes []string) codesView {
	text := strings.Join(codes, "\n") + "\n"
	return codesView{codes, text, template.URL("data:text/plain;charset=utf-8," + url.PathEscape("NextShell Panel 恢复码，每个只能用一次\n\n"+text))}
}

// proof is a change that first asks who is there: the password, with a code for those who have a second
// step, or a passkey. A session left open, or stolen, is not enough to change how to sign in.
type proof struct {
	Do, ID              string
	Title, Text, Button string
	Danger              bool
	NeedCode, ByPasskey bool
}

func (s *Server) mePage(w http.ResponseWriter, r *http.Request, v session) {
	s.showMe(w, r, v, http.StatusOK, "", strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/me"), "/"), nil)
}

// showMe renders the page with drawer open; with change it is that change's.
func (s *Server) showMe(w http.ResponseWriter, r *http.Request, v session, status int, msg, drawer string, change *proof) {
	d := meData{Drawer: drawer}
	var e error
	if d.Devices, e = s.Store.Devices(v.Account.ID); e == nil {
		d.Sec, e = s.Store.Security(v.Account.ID)
	}
	if e == nil {
		d.Passkeys, e = s.Store.Passkeys(v.Account.ID)
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	var rp relyingParty
	rp, d.NoPasskey = s.relyingParty(r)
	d.RPID = rp.ID
	here := false // a passkey that works here
	for _, k := range d.Passkeys {
		here = here || k.RPID == rp.ID
	}
	usePasskeys := false
	expired := func() { s.refuse(w, r, "/me", "等太久了，请重新开始") }
	switch drawer {
	case "prove":
		d.Prove = *change
		d.Prove.NeedCode, d.Prove.ByPasskey = d.Sec.TwoStep(), here
		usePasskeys = here
	case "totp":
		x, ok := s.setups.Get(v.token)
		if !ok {
			expired()
			return
		}
		code, e := qr.Encode(totp.URL(x.Secret, "NextShell Panel", v.Account.Name), qr.M)
		if e != nil {
			s.internal(w, e)
			return
		}
		secret := totp.Text(x.Secret)
		var groups []string
		for i := 0; i < len(secret); i += 4 {
			groups = append(groups, secret[i:min(i+4, len(secret))])
		}
		d.Setup = setupView{template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())), strings.Join(groups, " "), viewCodes(x.Codes)}
	case "codes":
		x, ok := s.codes.Get(v.token)
		if !ok {
			expired()
			return
		}
		d.Codes = viewCodes(x)
	case "passkey":
		if _, ok := s.adding.Get(v.token); !ok || rp.ID == "" {
			expired()
			return
		}
		usePasskeys, d.Name = true, r.PostFormValue("name")
		if d.Name == "" {
			d.Name = browserName(r.UserAgent())
		}
	}
	s.render(w, r, status, "me", v, page{Title: "我的账号", Section: "me", Error: msg, Passkey: usePasskeys, Data: d})
}

// What can be changed. The order of a change is: its drawer asks for proof (GET /me/security?do=…), the
// form brings both (POST /me/security).

// change describes what do is for an account as it is now; why when it cannot be done.
func (s *Server) change(r *http.Request, v session, do, id string) (p proof, why string, err error) {
	sec, e := s.Store.Security(v.Account.ID)
	if e != nil {
		return p, "", e
	}
	p = proof{Do: do, ID: id}
	const others = "其他浏览器会退出登录，已登录的 NextShell 设备不受影响。"
	switch do {
	case "totp-on":
		p.Title, p.Button = "开启两步验证", "继续"
		if p.Text = "下一步用验证器 App 扫码。"; sec.Codes > 0 {
			p.Text += "开启后会换一组新的恢复码。"
		}
		if sec.TOTP {
			why = "两步验证已经开启了"
		}
	case "totp-off":
		p.Title, p.Button, p.Danger = "关闭两步验证", "关闭", true
		switch {
		case sec.Switch && sec.Passkeys > 0:
			p.Text = "验证器 App 不再使用。「密码登录必须两步验证」仍然打开：用密码登录时，还要用 passkey 或恢复码。"
		case sec.Passkeys > 0:
			p.Text = "关闭后，只用密码就能登录，恢复码一并作废。passkey 仍然可以用。"
		default:
			p.Text = "关闭后，只用密码就能登录，恢复码一并作废。"
		}
		if !sec.TOTP {
			why = "两步验证没有开启"
		}
	case "codes":
		p.Title, p.Button, p.Text = "换恢复码", "换新的", "旧的恢复码立即作废。"
		if !sec.TwoStep() {
			why = "没有开启两步验证，不需要恢复码"
		}
	case "passkey-add":
		p.Title, p.Button = "添加 passkey", "继续"
		_, why = s.relyingParty(r)
	case "passkey-del":
		p.Title, p.Button, p.Danger = "移除 passkey", "移除", true
		all, e := s.Store.Passkeys(v.Account.ID)
		if e != nil {
			return p, "", e
		}
		why = "这个 passkey 已经不在了"
		for _, k := range all {
			if k.ID == id {
				p.Text, why = "移除后，不能再用「"+k.Name+"」登录。", ""
			}
		}
		if why == "" && sec.Passkeys == 1 && sec.Switch && !sec.TOTP {
			why = store.ErrLastFactor.Error()
		}
	case "require-on":
		p.Title, p.Button, p.Text = "密码登录必须两步验证", "打开", "打开后，用密码登录还要用 passkey 或恢复码。"+others
		if sec.Passkeys == 0 {
			why = store.ErrNeedsPasskey.Error()
		}
	case "require-off":
		p.Title, p.Button, p.Danger, p.Text = "密码登录必须两步验证", "关掉", true, "关掉后，只用密码就能登录，恢复码一并作废。passkey 仍然可以用。"
		if sec.TOTP {
			why = "开启验证器 App 时，密码登录总要两步验证"
		}
	default:
		why = "没有这个操作"
	}
	return p, why, nil
}

func (s *Server) provePage(w http.ResponseWriter, r *http.Request, v session) {
	p, why, e := s.change(r, v, r.URL.Query().Get("do"), r.URL.Query().Get("id"))
	if e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		s.refuse(w, r, "/me", why)
		return
	}
	s.showMe(w, r, v, http.StatusOK, "", "prove", &p)
}

func (s *Server) provePasskeyOptions(w http.ResponseWriter, r *http.Request, v session) {
	s.assertionOptions(w, r, proveChange+v.token, v.Account)
}

// What a passkey's answer proves who is there for; the session's token follows.
const (
	proveChange  = "prove:"
	proveConnect = "connect:"
	proveReset   = "reset:" // and then whose
)

// proofWays is what v's account can prove itself with besides the password: whether a code has to come
// with that, and whether it has a passkey that works here.
func (s *Server) proofWays(r *http.Request, v session) (code, passkey bool, err error) {
	sec, e := s.Store.Security(v.Account.ID)
	if e != nil {
		return false, false, e
	}
	u, _, e := s.passkeyUser(r, v.Account)
	if e != nil {
		return false, false, e
	}
	return sec.TwoStep(), len(u.creds) > 0, nil
}

// password checks the account's own password, within the limit its sign-ins have.
func (s *Server) password(r *http.Request, v session, pw string) (why string, err error) {
	at, _, busy := s.Logins.Begin(r.Context(), v.Account.Name)
	if at == nil {
		if busy {
			return "服务器正忙，请稍后再试", nil
		}
		return "尝试次数太多，请一分钟后再试", nil
	}
	_, ok, e := s.Store.CheckPassword(v.Account.Name, pw)
	at.Done(e == nil && ok)
	if e == nil && !ok {
		why = "当前密码不对"
	}
	return why, e
}

// proven checks the proof in the form; a passkey's has to be for purpose.
func (s *Server) proven(r *http.Request, v session, purpose string) (why string, err error) {
	if r.PostFormValue("credential") != "" {
		_, why, e := s.checkAssertion(r, purpose, v.Account)
		return why, e
	}
	if why, e := s.password(r, v, r.PostFormValue("current")); e != nil || why != "" {
		return why, e
	}
	sec, e := s.Store.Security(v.Account.ID)
	if e != nil || !sec.TwoStep() {
		return "", e
	}
	by, retry, e := s.CheckCode(v.Account.ID, r.PostFormValue("code"))
	switch {
	case e != nil:
		return "", e
	case retry > 0:
		return "错了太多次，请 " + waitText(retry) + "后再试", nil
	case by == "":
		return "验证码不对，或已经用过", nil
	}
	return "", nil
}

func (s *Server) changeSecurity(w http.ResponseWriter, r *http.Request, v session) {
	p, why, e := s.change(r, v, r.PostFormValue("do"), r.PostFormValue("id"))
	if e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		s.refuse(w, r, "/me", why)
		return
	}
	if why, e = s.proven(r, v, proveChange+v.token); e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		s.showMe(w, r, v, http.StatusForbidden, "没有修改："+why, "prove", &p)
		return
	}
	id, to, notice := v.Account.ID, "/me", ""
	action, target := "", ""
	switch p.Do {
	case "totp-on":
		s.setups.Set(id, v.token, setup{totp.NewSecret(), store.NewRecoveryCodes()})
		http.Redirect(w, r, "/me/totp", http.StatusSeeOther)
		return
	case "passkey-add":
		s.adding.Set(id, v.token, true)
		http.Redirect(w, r, "/me/passkey", http.StatusSeeOther)
		return
	case "totp-off":
		action, notice = "2fa.off", "已关闭验证器 App"
		e = s.Store.DisableTOTP(id)
	case "codes":
		codes := store.NewRecoveryCodes()
		action, notice, to = "2fa.codes", "已换成新的恢复码，旧的作废了", "/me/codes"
		if e = s.Store.ReplaceRecoveryCodes(id, codes); e == nil {
			s.codes.Set(id, v.token, codes)
		}
	case "passkey-del":
		action, notice = "passkey.delete", "已移除 passkey"
		target, e = s.Store.RemovePasskey(id, p.ID)
	case "require-on":
		action, notice = "2fa.require", "用密码登录现在需要两步验证"
		codes := store.NewRecoveryCodes()
		var issued bool
		if issued, e = s.Store.RequireSecond(id, codes, v.token); e == nil && issued {
			s.codes.Set(id, v.token, codes)
			to = "/me/codes"
		}
	case "require-off":
		action, notice = "2fa.unrequire", "现在只用密码就能登录"
		e = s.Store.UnrequireSecond(id)
	}
	if e != nil {
		s.refuse(w, r, "/me", "没有修改："+e.Error())
		return
	}
	s.audit(v, action, "", target, "")
	s.done(w, r, to, notice)
}

func (s *Server) confirmTOTP(w http.ResponseWriter, r *http.Request, v session) {
	x, ok := s.setups.Get(v.token)
	if !ok {
		s.refuse(w, r, "/me", "等太久了，请重新开始")
		return
	}
	step, ok := totp.Check(x.Secret, strings.ReplaceAll(r.PostFormValue("code"), " ", ""), s.Store.Now())
	if !ok {
		s.showMe(w, r, v, http.StatusBadRequest, "还没有开启：验证码不对。手机的时间要准，扫的要是这一页的二维码。", "totp", nil)
		return
	}
	if _, ok = s.setups.Take(v.token); !ok { // pressed twice
		s.refuse(w, r, "/me", "等太久了，请重新开始")
		return
	}
	if e := s.Store.EnableTOTP(v.Account.ID, x.Secret, step, x.Codes, v.token); e != nil {
		s.refuse(w, r, "/me", "没有开启："+e.Error())
		return
	}
	s.audit(v, "2fa.on", "", "", "")
	s.done(w, r, "/me", "已开启两步验证，其他浏览器已退出登录")
}

func (s *Server) addPasskeyOptions(w http.ResponseWriter, r *http.Request, v session) {
	if _, ok := s.adding.Get(v.token); !ok {
		http.Error(w, "等太久了，请重新开始", http.StatusForbidden)
		return
	}
	s.registrationOptions(w, r, "add:"+v.token, v.Account)
}

func (s *Server) addPasskey(w http.ResponseWriter, r *http.Request, v session) {
	if _, ok := s.adding.Get(v.token); !ok {
		s.refuse(w, r, "/me", "等太久了，请重新开始")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	why, e := s.register(r, "add:"+v.token, v.Account, name)
	if e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		s.showMe(w, r, v, http.StatusBadRequest, why, "passkey", nil)
		return
	}
	s.adding.Take(v.token)
	s.audit(v, "passkey.add", "", name, "")
	s.done(w, r, "/me", "已添加 passkey「"+name+"」")
}

func (s *Server) myPassword(w http.ResponseWriter, r *http.Request, v session) {
	bad := func(msg string) { s.showMe(w, r, v, http.StatusBadRequest, msg, "password", nil) }
	why, e := s.password(r, v, r.PostFormValue("current"))
	if e != nil {
		s.internal(w, e)
		return
	}
	if why != "" {
		bad(why + "，密码没有修改")
		return
	}
	pw := r.PostFormValue("password")
	if pw != r.PostFormValue("confirm") {
		bad("两次输入的新密码不一致")
		return
	}
	if e := s.Store.SetPassword(v.Account.Name, pw); e != nil {
		bad(e.Error())
		return
	}
	s.audit(v, "account.password", "", v.Account.Name, "")
	// Changing a password signs everything out, this browser included.
	s.done(w, r, "/login", "密码已修改，请重新登录；NextShell 里也需要重新登录")
}

func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request, v session) {
	d, ok, e := s.Store.Device(r.PathValue("id"))
	if e != nil {
		s.internal(w, e)
		return
	}
	if !ok || d.Account != v.Account.ID {
		s.refuse(w, r, "/me", "找不到这台设备")
		return
	}
	if e = s.Store.RevokeDevice(d.ID); e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "device.revoke", "", d.Name, "")
	s.done(w, r, "/me", "已让「"+d.Name+"」退出登录")
}
