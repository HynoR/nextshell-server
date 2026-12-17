// Package web is the panel's browser interface: sign in, see the spaces and hosts an account may see,
// and, for admins, edit hosts and manage accounts and spaces. Writes go through the same store calls
// as Sync API pushes, so NextShell clients pick them up on their next pull.
package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/gate"
	"nextshell.dev/panel/internal/shelf"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/turnstile"
	"nextshell.dev/v2/syncapi"
)

//go:embed templates/*.html static/*
var files embed.FS

const cookieName = "nsp_session"

// Server serves the web panel.
type Server struct {
	*gate.Gate // the command shares one with the Sync API
	tpl        *template.Template
	mux        *http.ServeMux

	flashKey []byte // signs the notice a redirect carries, so a link cannot put words on a page

	// PublicURL is where browsers open the panel (--public-url), for passkeys; nil goes by the request.
	PublicURL *url.URL
	Human     *turnstile.Verifier

	// Steps begun and not finished, in memory.
	pending    *shelf.Shelf[pendingLogin]    // right password, second step to come
	challenges *shelf.Shelf[challenge]       // passkey ceremonies
	strangers  *shelf.Shelf[challenge]       // those of sign-ins with a passkey alone, which anyone can begin
	handoffs   *shelf.Shelf[handoff]         // sign-ins allowed for a NextShell, by handoffID
	setups     *shelf.Shelf[setup]           // authenticator apps not confirmed yet, by session
	codes      *shelf.Shelf[[]string]        // recovery codes just issued, to be shown, by session
	adding     *shelf.Shelf[bool]            // sessions that proved who they are in order to add a passkey
	candidates *shelf.Shelf[store.Turnstile] // Turnstile keys an admin is trying out, by session
	skipped    throttle                      // for the service log: Cloudflare did not answer

	Terminal TerminalConfig
	terms    terminals
	imports  imports
}

func New(st *store.Store) *Server {
	now := func() time.Time { return st.Now() }
	s := &Server{Gate: gate.New(st), flashKey: make([]byte, 32), Human: turnstile.New(), Terminal: defaultTerminal(), terms: terminals{open: map[string]int{}},
		pending:    shelf.New[pendingLogin](now, pendingLife, 10000, 5),
		challenges: shelf.New[challenge](now, 5*time.Minute, 10000, 5),
		strangers:  shelf.New[challenge](now, 5*time.Minute, 10000, 5),
		handoffs:   shelf.New[handoff](now, gate.TicketLife, 10000, 10),
		setups:     shelf.New[setup](now, 10*time.Minute, 10000, 5),
		codes:      shelf.New[[]string](now, 10*time.Minute, 10000, 5),
		adding:     shelf.New[bool](now, 5*time.Minute, 10000, 5),
		candidates: shelf.New[store.Turnstile](now, 10*time.Minute, 1000, 5),
	}
	rand.Read(s.flashKey)
	s.tpl = template.Must(template.New("").Funcs(funcs).ParseFS(files, "templates/*.html"))
	m := http.NewServeMux()
	m.Handle("GET /static/", serveStatic())
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("GET /login/code", s.codePage)
	m.HandleFunc("POST /login/code", s.loginCode)
	m.HandleFunc("POST /login/passkey", s.loginPasskey)
	m.HandleFunc("POST /login/passkey/options", s.loginPasskeyOptions)
	m.HandleFunc("POST /login/code/passkey", s.codePasskey)
	m.HandleFunc("POST /login/code/passkey/options", s.codePasskeyOptions)
	m.HandleFunc("POST /logout", s.auth(s.logout))
	m.HandleFunc("GET /connect", s.connectPage)
	m.HandleFunc("POST /connect", s.auth(s.connect))
	m.HandleFunc("POST /connect/passkey/options", s.auth(s.connectPasskeyOptions))
	m.HandleFunc("GET /connect/done", s.auth(s.connectDone))
	m.HandleFunc("GET /{$}", s.auth(s.home))
	m.HandleFunc("GET /s/{space}", s.auth(s.spacePage))
	m.HandleFunc("GET /s/{space}/hosts/new", s.auth(s.hostPage))
	m.HandleFunc("GET /s/{space}/hosts/{id}", s.auth(s.hostPage))
	m.HandleFunc("POST /s/{space}/hosts", s.auth(s.saveHost))
	m.HandleFunc("GET /s/{space}/hosts", s.auth(s.toHosts))
	m.HandleFunc("POST /s/{space}/hosts/{id}/delete", s.auth(s.deleteHost))
	m.HandleFunc("POST /s/{space}/pick", s.auth(s.pick))
	m.HandleFunc("GET /s/{space}/pick", s.auth(s.toHosts))
	m.HandleFunc("POST /s/{space}/hosts/move", s.auth(s.moveHosts))
	m.HandleFunc("POST /s/{space}/hosts/delete", s.auth(s.deleteHosts))
	m.HandleFunc("GET /s/{space}/folders", s.auth(s.toHosts))
	m.HandleFunc("POST /s/{space}/folders", s.auth(s.saveFolder))
	m.HandleFunc("POST /s/{space}/folders/{id}/delete", s.auth(s.deleteFolder))
	m.HandleFunc("GET /s/{space}/commands", s.auth(s.commandsPage))
	m.HandleFunc("POST /s/{space}/commands", s.auth(s.saveCommand))
	m.HandleFunc("POST /s/{space}/commands/{id}/delete", s.auth(s.deleteCommand))
	m.HandleFunc("GET /s/{space}/import", s.auth(s.importPage))
	m.HandleFunc("POST /s/{space}/import", s.auth(s.previewImport))
	m.HandleFunc("GET /s/{space}/import/{token}", s.auth(s.importPreviewPage))
	m.HandleFunc("POST /s/{space}/import/{token}", s.auth(s.commitImport))
	m.HandleFunc("GET /s/{space}/batch", s.auth(s.batchPage))
	m.HandleFunc("POST /s/{space}/batch", s.auth(s.applyBatch))
	m.HandleFunc("GET /s/{space}/keys", s.auth(s.keysPage))
	m.HandleFunc("POST /s/{space}/keys", s.auth(s.addKey))
	m.HandleFunc("POST /s/{space}/keys/{id}", s.auth(s.renameKey))
	m.HandleFunc("POST /s/{space}/keys/{id}/delete", s.auth(s.deleteKeyOrCredential("key")))
	m.HandleFunc("GET /s/{space}/credentials", s.auth(s.credentialsPage))
	m.HandleFunc("POST /s/{space}/credentials", s.auth(s.saveCredential))
	m.HandleFunc("GET /s/{space}/proxies", s.auth(s.proxiesPage))
	m.HandleFunc("POST /s/{space}/proxies", s.auth(s.saveProxy))
	m.HandleFunc("POST /s/{space}/proxies/{id}/delete", s.auth(s.deleteKeyOrCredential("proxy")))
	m.HandleFunc("POST /s/{space}/credentials/{id}/delete", s.auth(s.deleteKeyOrCredential("credential")))
	m.HandleFunc("GET /s/{space}/hosts/{id}/terminal", s.auth(s.terminalPage))
	m.HandleFunc("GET /s/{space}/hosts/{id}/terminal/ws", s.auth(s.terminalSocket))
	m.HandleFunc("POST /s/{space}/hosts/{id}/trust", s.auth(s.trustHost))
	m.HandleFunc("GET /admin/terminal", s.admin(s.terminalLogPage))
	m.HandleFunc("GET /me", s.auth(s.mePage))
	m.HandleFunc("GET /me/password", s.auth(s.mePage))
	m.HandleFunc("POST /me/password", s.auth(s.myPassword))
	m.HandleFunc("GET /me/security", s.auth(s.provePage))
	m.HandleFunc("POST /me/security", s.auth(s.changeSecurity))
	m.HandleFunc("POST /me/security/passkey/options", s.auth(s.provePasskeyOptions))
	m.HandleFunc("GET /me/totp", s.auth(s.mePage))
	m.HandleFunc("POST /me/totp", s.auth(s.confirmTOTP))
	m.HandleFunc("GET /me/codes", s.auth(s.mePage))
	m.HandleFunc("GET /me/passkey", s.auth(s.mePage))
	m.HandleFunc("POST /me/passkey", s.auth(s.addPasskey))
	m.HandleFunc("POST /me/passkey/options", s.auth(s.addPasskeyOptions))
	m.HandleFunc("POST /me/devices/{id}/revoke", s.auth(s.revokeDevice))
	m.HandleFunc("GET /admin/accounts", s.admin(s.accountsPage))
	m.HandleFunc("POST /admin/accounts", s.admin(s.addAccount))
	m.HandleFunc("POST /admin/accounts/{name}/role", s.admin(s.setRole))
	m.HandleFunc("POST /admin/accounts/{name}/password", s.admin(s.resetPassword))
	m.HandleFunc("POST /admin/accounts/{name}/delete", s.admin(s.deleteAccount))
	m.HandleFunc("POST /admin/accounts/{name}/reset-2fa", s.admin(s.resetSecurity))
	m.HandleFunc("POST /admin/accounts/{name}/reset-2fa/passkey/options", s.admin(s.resetPasskeyOptions))
	m.HandleFunc("GET /admin/log", s.admin(s.auditPage))
	m.HandleFunc("GET /admin/logins", s.admin(s.loginLogPage))
	m.HandleFunc("GET /admin/security", s.admin(s.securityPage))
	m.HandleFunc("POST /admin/security/turnstile", s.admin(s.tryTurnstile))
	m.HandleFunc("POST /admin/security/turnstile/on", s.admin(s.turnstileOn))
	m.HandleFunc("POST /admin/security/turnstile/off", s.admin(s.turnstileOff))
	m.HandleFunc("POST /admin/security/nextshell", s.admin(s.setBrowserOnly))
	m.HandleFunc("GET /admin/spaces", s.admin(s.spacesPage))
	m.HandleFunc("POST /admin/spaces", s.admin(s.createSpace))
	m.HandleFunc("GET /admin/spaces/{space}", s.admin(s.spaceAdminPage))
	m.HandleFunc("POST /admin/spaces/{space}/rename", s.admin(s.renameSpace))
	m.HandleFunc("POST /admin/spaces/{space}/viewers", s.admin(s.setViewers))
	m.HandleFunc("POST /admin/spaces/{space}/delete", s.admin(s.deleteSpace))
	s.mux = m
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp("", ""))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	if !strings.HasPrefix(r.URL.Path, "/static/") {
		h.Set("Cache-Control", "no-store")
	}
	if r.Method == http.MethodPost && !sameOrigin(r) {
		// Logged with what the browser said, so a refusal of a real user's own form can be told apart
		// from a forged one: Sec-Fetch-Site and the Origin's host, nothing the user typed. The path is
		// quoted: it is decoded and anyone can send one, so it could otherwise start a log line of its own.
		log.Printf("web: refused POST %q from another origin (Sec-Fetch-Site %q, Origin %q, Host %q)", r.URL.Path, r.Header.Get("Sec-Fetch-Site"), originHost(r), r.Host)
		http.Error(w, "cross-origin request refused", http.StatusForbidden)
		return
	}
	if isImportUpload(r) {
		// Held in memory whole (maxMemory above the body limit), so no upload part lands in a temp file.
		// A folder comes as one part per file: the command raises Go's 1000-part limit (multipartmaxparts).
		r.Body = http.MaxBytesReader(w, r.Body, importBodyLimit)
		if e := r.ParseMultipartForm(2 * importBodyLimit); e != nil {
			http.Error(w, fmt.Sprintf("上传失败（超过 %d MB？）：只选 FinalShell 的 conn 文件夹，或把它压缩成 zip", importBodyLimit>>20), http.StatusRequestEntityTooLarge)
			return
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	}
	if r.Method != http.MethodPost {
		s.mux.ServeHTTP(w, r)
		return
	}
	// A form someone submitted and the panel refused leaves a line in the service log: the route and
	// the status, never the account name or what was typed. Without it a save that "did nothing" in a
	// browser cannot be traced afterwards.
	rec := &statusWriter{ResponseWriter: w}
	s.mux.ServeHTTP(rec, r)
	// Only routes the panel has: a POST to a path it does not know is a scanner, not a refused form,
	// and logging it would flood the log with whatever paths they send.
	if rec.status >= 400 && r.Pattern != "" {
		log.Printf("web: %s → %d", r.Pattern, rec.status)
	}
}

// csp is the policy of the panel's pages: its own files and nothing else. more is added to script-src,
// rest at the end.
func csp(more, rest string) string {
	return "default-src 'none'; style-src 'self'; script-src 'self'" + more + "; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" + rest
}

// statusWriter remembers the status a handler answered with.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection (the terminal's WebSocket hijacks it).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// originHost is the host the request's Origin (or Referer) names, without path or query.
func originHost(r *http.Request) string {
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		o = r.Header.Get("Referer")
	}
	if u, e := url.Parse(o); e == nil {
		return u.Host
	}
	return ""
}

// sameOrigin refuses a POST another site made a browser send. Browsers say where a request came from
// in Sec-Fetch-Site, older ones in Origin or Referer; a client that sends none of them is not a
// browser acting for a signed-in user (forms still need the session's token).
func sameOrigin(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "same-origin":
		return true
	case "":
	default:
		return false
	}
	o := r.Header.Get("Origin")
	if o == "" || o == "null" {
		o = r.Header.Get("Referer")
	}
	if o == "" {
		return true
	}
	u, e := url.Parse(o)
	return e == nil && strings.EqualFold(u.Host, r.Host)
}

// Session.

type session struct {
	Account store.Account
	CSRF    string
	token   string
}

func (v session) Admin() bool { return v.Account.Role == syncapi.RoleAdmin }

type handler func(http.ResponseWriter, *http.Request, session)

func (s *Server) auth(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, e := r.Cookie(cookieName)
		var v session
		ok := false
		if e == nil {
			v.token = c.Value
			v.Account, v.CSRF, ok, e = s.Store.Session(c.Value)
			if e != nil {
				s.internal(w, e)
				return
			}
		}
		if !ok {
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
			} else {
				http.Error(w, "请重新登录", http.StatusUnauthorized)
			}
			return
		}
		if r.Method == http.MethodPost && !constantEq(r.PostFormValue("csrf"), v.CSRF) {
			log.Printf("web: POST %q: the form's token is not this session's (a page from before a sign-in?)", r.URL.Path)
			http.Error(w, "表单已过期，请刷新页面后重试", http.StatusForbidden)
			return
		}
		h(w, r, v)
	}
}

func constantEq(a, b string) bool {
	return b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (s *Server) admin(h handler) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request, v session) {
		if !v.Admin() {
			s.render(w, r, http.StatusForbidden, "error", v, page{Title: "没有权限", Message: "只有管理员能打开这个页面。"})
			return
		}
		h(w, r, v)
	})
}

func secure(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// Rendering.

type page struct {
	Title, Error, Notice, Message, Next string
	Section                             string // highlights the sidebar link
	Nav                                 nav
	Form                                map[string]string
	Data                                any
	Bare                                bool   // no sidebar, although someone is signed in
	Passkey                             bool   // the page has passkey buttons
	Turnstile                           string // the site key of the widget on the page
}

type view struct {
	page
	session
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, v session, p page) {
	q := r.URL.Query()
	if p.Notice == "" && s.signed(q, "ok") {
		p.Notice = q.Get("ok")
	}
	if p.Error == "" && s.signed(q, "err") {
		p.Error = q.Get("err")
	}
	p.Bare = p.Bare || v.Account.ID == ""
	// What these two need beyond the panel's own files is allowed on the pages that have them only.
	more, rest := "", ""
	if p.Passkey {
		rest = "; connect-src 'self'" // the script fetches the challenge
	}
	if p.Turnstile != "" {
		more, rest = " "+turnstile.Origin, rest+"; frame-src "+turnstile.Origin
	}
	if more+rest != "" {
		w.Header().Set("Content-Security-Policy", csp(more, rest))
	}
	if !p.Bare {
		var e error
		if p.Nav, e = s.nav(r, v); e != nil {
			s.internal(w, e)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if e := s.tpl.ExecuteTemplate(w, name, view{p, v}); e != nil {
		log.Printf("web: render %s: %v", name, e)
	}
}

func (s *Server) internal(w http.ResponseWriter, e error) {
	log.Printf("web: %v", e)
	http.Error(w, "服务器出错了，详情见服务日志", http.StatusInternalServerError)
}

// sign covers the kind of notice too, so that one cannot be shown as the other.
func (s *Server) sign(kind, notice string) string {
	m := hmac.New(sha256.New, s.flashKey)
	m.Write([]byte(kind + ":" + notice))
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Server) signed(q url.Values, kind string) bool {
	return q.Get(kind) != "" && hmac.Equal([]byte(q.Get("sig")), []byte(s.sign(kind, q.Get(kind))))
}

// done redirects to to, showing notice there.
func (s *Server) done(w http.ResponseWriter, r *http.Request, to, notice string) {
	s.redirect(w, r, to, "ok", notice)
}

// refuse is done for something that did not happen: the notice is shown as an error.
func (s *Server) refuse(w http.ResponseWriter, r *http.Request, to, why string) {
	s.redirect(w, r, to, "err", why)
}

func (s *Server) redirect(w http.ResponseWriter, r *http.Request, to, kind, notice string) {
	sep := "?"
	if strings.Contains(to, "?") {
		sep = "&"
	}
	http.Redirect(w, r, to+sep+kind+"="+url.QueryEscape(notice)+"&sig="+s.sign(kind, notice), http.StatusSeeOther)
}

var funcs = template.FuncMap{
	"icon":       icon,
	"static":     static,
	"num":        num,
	"when":       when,
	"day":        day,
	"add":        func(a, b int) int { return a + b },
	"pathescape": url.PathEscape,
	"dict": func(kv ...any) map[string]any { // several values for one template
		m := map[string]any{}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	},
	"short": func(s string) string {
		if r := []rune(s); len(r) > 23 {
			return string(r[:22]) + "…"
		}
		return s
	},
	"firstLine": func(s string) string {
		line, more, cut := strings.Cut(strings.TrimSpace(s), "\n")
		if cut && more != "" {
			return line + " …"
		}
		return line
	},
	"since": func(ts string) string {
		t, e := time.Parse("2006-01-02T15:04:05.000Z", ts)
		if e != nil {
			return ts
		}
		d := time.Since(t)
		switch {
		case d < time.Minute:
			return "刚刚"
		case d < time.Hour:
			return strconv.Itoa(int(d.Minutes())) + " 分钟前"
		case d < 24*time.Hour:
			return strconv.Itoa(int(d.Hours())) + " 小时前"
		case d < 30*24*time.Hour:
			return strconv.Itoa(int(d.Hours()/24)) + " 天前"
		}
		return t.Local().Format("2006-01-02")
	},
	"keyType": func(t string) string {
		switch {
		case t == "ssh-ed25519":
			return "Ed25519"
		case t == "ssh-rsa":
			return "RSA"
		case strings.HasPrefix(t, "ecdsa-"):
			return "ECDSA"
		}
		return t
	},
	"roleName": func(r string) string {
		if r == syncapi.RoleAdmin {
			return "管理员"
		}
		return "员工"
	},
	"auditText":   auditText,
	"loginWho":    loginWho,
	"loginText":   loginText,
	"loginResult": loginResult,
	"viaName": func(v string) string {
		return map[string]string{store.ViaSync: "NextShell", store.ViaWeb: "网页", store.ViaCLI: "服务器命令行"}[v]
	},
	"authName": func(a string) string {
		switch a {
		case "password":
			return "密码"
		case "key":
			return "密钥"
		case "agent":
			return "SSH Agent"
		case "keyboard":
			return "键盘交互"
		}
		return a
	},
}

// Spaces.

func (s *Server) visible(v session, sp store.Space) (bool, error) {
	if sp.Owner != "" {
		return sp.Owner == v.Account.ID, nil
	}
	if v.Admin() {
		return true, nil
	}
	return s.Store.IsViewer(sp.ID, v.Account.ID)
}

func writable(v session, sp store.Space) bool {
	if sp.Owner != "" {
		return sp.Owner == v.Account.ID
	}
	return v.Admin()
}

func spaceName(sp store.Space) string {
	if sp.Owner != "" {
		return "我的私人空间"
	}
	return sp.Name
}

// space loads the space in the path, answering 404 itself when the account may not see it.
func (s *Server) space(w http.ResponseWriter, r *http.Request, v session) (store.Space, bool) {
	sp, ok, e := s.Store.Space(r.PathValue("space"))
	if e == nil && ok {
		ok, e = s.visible(v, sp)
	}
	if e != nil {
		s.internal(w, e)
		return sp, false
	}
	if !ok {
		s.render(w, r, http.StatusNotFound, "error", v, page{Title: "找不到空间", Message: "这个空间不存在，或你看不到它。"})
		return sp, false
	}
	if at, _ := place(r); at != sp.ID && r.Method == http.MethodGet {
		setPlace(w, r, sp.ID, "")
	}
	return sp, true
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, v session) {
	n, e := s.nav(r, v)
	if e != nil {
		s.internal(w, e)
		return
	}
	if n.Space.ID != "" {
		http.Redirect(w, r, "/s/"+n.Space.ID, http.StatusSeeOther)
		return
	}
	s.render(w, r, http.StatusOK, "error", v, page{Title: "没有空间", Message: "你还看不到任何空间。"})
}

// Records as the pages show them.

type host struct {
	ID, Name, Host, User, Auth, FolderID, KeyID, CredentialID, Notes string
	Port                                                             int
	Revision                                                         int64
	UpdatedAt, UpdatedBy                                             string
	HasSecret                                                        bool
	KeyName, CredentialName                                          string
	SSH, Fingerprint                                                 string
	Terminal                                                         bool // the viewer may open a web terminal to it
	ProxyID, ProxyName                                               string
	Lacks                                                            string // what it needs to log in: "key", "password", or ""
}

type folder struct {
	ID, Name, ParentID string
	Revision           int64
	Path               string
	Used               bool
}

type option struct{ ID, Name string }

type contents struct {
	hosts       []host
	folders     map[string]*folder
	keys, creds []option
	proxies     []option
	raw         map[string]map[string]json.RawMessage // kind:id → data
	recs        map[string]syncapi.Record
}

func str(m map[string]json.RawMessage, k string) string {
	var v string
	json.Unmarshal(m[k], &v)
	return v
}

func (s *Server) contents(space string) (*contents, error) {
	recs, e := s.Store.Records(space)
	if e != nil {
		return nil, e
	}
	c := &contents{folders: map[string]*folder{}, raw: map[string]map[string]json.RawMessage{}, recs: map[string]syncapi.Record{}}
	names := map[string]string{}
	for _, r := range recs {
		var m map[string]json.RawMessage
		if json.Unmarshal(r.Data, &m) != nil {
			continue
		}
		c.raw[r.Kind+":"+r.ID], c.recs[r.Kind+":"+r.ID] = m, r
		name := str(m, "name")
		names[r.Kind+":"+r.ID] = name
		switch r.Kind {
		case "folder":
			c.folders[r.ID] = &folder{ID: r.ID, Name: name, ParentID: str(m, "parentId"), Revision: r.Revision}
		case "key":
			c.keys = append(c.keys, option{r.ID, name})
		case "credential":
			c.creds = append(c.creds, option{r.ID, name})
		case "proxy":
			c.proxies = append(c.proxies, option{r.ID, name})
		case "connection":
			var port int
			json.Unmarshal(m["port"], &port)
			c.hosts = append(c.hosts, host{ID: r.ID, Name: name, Host: str(m, "host"), User: str(m, "user"), Auth: str(m, "auth"),
				FolderID: str(m, "folderId"), KeyID: str(m, "keyId"), CredentialID: str(m, "credentialId"), Notes: str(m, "notes"),
				Port: port, Revision: r.Revision, UpdatedAt: r.UpdatedAt, UpdatedBy: r.UpdatedBy.Name, HasSecret: r.Secret != nil && *r.Secret != "",
				Fingerprint: str(m, "fingerprint"), ProxyID: str(m, "proxyId")})
		}
	}
	for i := range c.hosts {
		h := &c.hosts[i]
		h.SSH = sshCommand(*h)
		h.KeyName, h.CredentialName, h.ProxyName = names["key:"+h.KeyID], names["credential:"+h.CredentialID], names["proxy:"+h.ProxyID]
		h.Lacks = c.lacks(*h)
		if f := c.folders[h.FolderID]; f != nil {
			f.Used = true
		}
	}
	for _, f := range c.folders {
		if p := c.folders[f.ParentID]; p != nil {
			p.Used = true
		}
		f.Path = folderPath(c.folders, f)
	}
	sort.Slice(c.hosts, func(i, j int) bool {
		return byName(c.hosts[i].Name, c.hosts[i].ID, c.hosts[j].Name, c.hosts[j].ID)
	})
	sort.Slice(c.keys, func(i, j int) bool { return c.keys[i].Name < c.keys[j].Name })
	sort.Slice(c.creds, func(i, j int) bool { return c.creds[i].Name < c.creds[j].Name })
	sort.Slice(c.proxies, func(i, j int) bool { return c.proxies[i].Name < c.proxies[j].Name })
	return c, nil
}

// byName orders things by name whatever the case; equal names by ID, so that pages of a list never
// repeat or skip one.
func byName(a, aID, b, bID string) bool {
	if x, y := strings.ToLower(a), strings.ToLower(b); x != y {
		return x < y
	}
	return aID < bID
}

func folderPath(all map[string]*folder, f *folder) string {
	parts := []string{f.Name}
	seen := map[string]bool{f.ID: true}
	for p := all[f.ParentID]; p != nil && !seen[p.ID]; p = all[p.ParentID] {
		seen[p.ID] = true
		parts = append([]string{p.Name}, parts...)
	}
	return strings.Join(parts, " / ")
}

func (c *contents) sortedFolders() []*folder {
	out := make([]*folder, 0, len(c.folders))
	for _, f := range c.folders {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return byName(out[i].Path, out[i].ID, out[j].Path, out[j].ID) })
	return out
}

// Hosts.

type hostData struct {
	Space    navSpace
	Writable bool
	New      bool
	Host     host
	Folders  []*folder
	Keys     []option
	Creds    []option
	Proxies  []option
	SSH      string
	Terminal bool
	Why      string // why there is no web terminal, when there is none
	Back     string // the host list this page was opened from
	State    string // its state, for the form
}

func sshCommand(h host) string {
	target := h.Host
	if strings.Contains(target, ":") {
		target = "[" + target + "]"
	}
	if h.User != "" {
		target = h.User + "@" + target
	}
	if h.Port != 0 && h.Port != 22 {
		return "ssh -p " + strconv.Itoa(h.Port) + " " + target
	}
	return "ssh " + target
}

// Address is user@host:port as the lists show it, without the usual port.
func (h host) Address() string {
	a := h.Host
	if strings.Contains(a, ":") {
		a = "[" + a + "]"
	}
	if h.User != "" {
		a = h.User + "@" + a
	}
	if h.Port != 0 && h.Port != 22 {
		a += ":" + strconv.Itoa(h.Port)
	}
	return a
}

func (s *Server) hostPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.space(w, r, v)
	if !ok {
		return
	}
	s.showHost(w, r, v, sp, r.PathValue("id"), http.StatusOK, "", nil)
}

// showHost renders the host form; form, when given, is what the user typed and failed with.
func (s *Server) showHost(w http.ResponseWriter, r *http.Request, v session, sp store.Space, id string, status int, msg string, form *host) {
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := hostData{Space: navOf(v, sp), Writable: writable(v, sp), Folders: c.sortedFolders(), Keys: c.keys, Creds: c.creds, Proxies: c.proxies,
		State: listBack(r, sp.ID)}
	if r.Method == http.MethodPost {
		d.State = r.PostFormValue("back")
	}
	d.Back = backTo("/s/"+sp.ID, d.State)
	if id == "" {
		if !d.Writable {
			s.render(w, r, http.StatusForbidden, "error", v, page{Title: "只读空间", Message: "你在这个空间里只能查看和连接主机。"})
			return
		}
		d.New, d.Host = true, host{Port: 22, Auth: "password", FolderID: r.URL.Query().Get("folder")}
	} else {
		found := false
		for _, h := range c.hosts {
			if h.ID == id {
				d.Host, found = h, true
			}
		}
		if !found {
			s.render(w, r, http.StatusNotFound, "error", v, page{Title: "找不到主机", Message: "这台主机不存在，可能刚被删除。"})
			return
		}
	}
	if form != nil {
		form.HasSecret, form.UpdatedAt, form.UpdatedBy, form.Fingerprint = d.Host.HasSecret, d.Host.UpdatedAt, d.Host.UpdatedBy, d.Host.Fingerprint
		d.Host = *form
	}
	d.SSH = sshCommand(d.Host)
	d.Terminal, d.Why = s.terminalAllowed(v, sp)
	title := d.Host.Name
	if d.New {
		title = "新建主机"
	}
	s.render(w, r, status, "host", v, page{Title: title, Section: "hosts", Error: msg, Data: d})
}

var auths = map[string]bool{"password": true, "key": true, "agent": true, "keyboard": true}

func (s *Server) writableSpace(w http.ResponseWriter, r *http.Request, v session) (store.Space, bool) {
	sp, ok := s.space(w, r, v)
	if ok && !writable(v, sp) {
		s.render(w, r, http.StatusForbidden, "error", v, page{Title: "只读空间", Message: "你在这个空间里只能查看和连接主机。"})
		return sp, false
	}
	return sp, ok
}

func (s *Server) push(sp store.Space, v session, c syncapi.Change) (string, error) {
	res, _, e := s.Store.PushVia(sp.ID, v.Account, store.ViaWeb, []syncapi.Change{c})
	if e != nil {
		return "", e
	}
	switch res[0].Status {
	case syncapi.StatusOK:
		return "", nil
	case syncapi.StatusConflict:
		return "保存前有人改过它（可能是在 NextShell 里），请重新打开再改。", nil
	}
	if res[0].Error == syncapi.ErrBadReference && c.Deleted {
		return "它还在被使用（可能是刚在 NextShell 里用上的），先让用它的主机或凭据改用别的。", nil
	}
	if res[0].Error == syncapi.ErrBadReference {
		return "引用的目录、密钥或凭据已经不在了，请重新选择。", nil
	}
	switch res[0].Error {
	case syncapi.ErrFolderCycle:
		return "不能把目录移到它自己的子目录里（可能是刚在 NextShell 里移动过）。", nil
	case syncapi.ErrDuplicateName:
		return "同一个上级目录里已经有同名的目录了，请换个名字。", nil
	case syncapi.ErrTooLarge:
		return "内容太大了（备注等字段合计不能超过 1 MiB），请精简后再保存。", nil
	}
	return "数据不合法（" + res[0].Field + "）。", nil
}

func (s *Server) saveHost(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	h := host{ID: f.Get("id"), Name: strings.TrimSpace(f.Get("name")), Host: strings.TrimSpace(f.Get("host")), User: strings.TrimSpace(f.Get("user")),
		Auth: f.Get("auth"), FolderID: f.Get("folder"), KeyID: f.Get("key"), CredentialID: f.Get("credential"), Notes: strings.ReplaceAll(f.Get("notes"), "\r\n", "\n"),
		ProxyID: f.Get("proxy")}
	h.Revision, _ = strconv.ParseInt(f.Get("revision"), 10, 64)
	port, perr := strconv.Atoi(strings.TrimSpace(f.Get("port")))
	h.Port = port
	bad := func(msg string) { s.showHost(w, r, v, sp, h.ID, http.StatusBadRequest, msg, &h) }
	switch {
	case h.Name == "" || len(h.Name) > 200:
		bad("请填写名称（200 字以内）")
		return
	case h.Host == "" || len(h.Host) > 253 || strings.ContainsAny(h.Host, " /\\@"):
		bad("主机地址无效")
		return
	case h.User == "" && h.CredentialID == "":
		// NextShell will not save a host with neither (model.Connection.Validate).
		bad("请填写用户名")
		return
	case perr != nil || port < 1 || port > 65535:
		bad("端口要在 1–65535 之间")
		return
	case !auths[h.Auth]:
		bad("请选择认证方式")
		return
	case h.Auth == "key" && h.KeyID == "" && h.CredentialID == "":
		bad("密钥认证需要选择一把密钥（或一个凭据）")
		return
	}
	if h.Auth != "key" || h.CredentialID != "" {
		// A credential brings its own login; a key left behind would keep that key from being deleted.
		h.KeyID = ""
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	data := map[string]json.RawMessage{}
	var secret *string
	isNew := h.ID == ""
	if isNew {
		h.ID = uuid.NewString()
		now, _ := json.Marshal(time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
		data["createdAt"] = now
		for k, val := range map[string]any{"encoding": "utf-8", "keepalive": 30, "monitorSession": true, "strictHostKeyChecking": false} {
			data[k], _ = json.Marshal(val)
		}
	} else {
		old, ok := c.raw["connection:"+h.ID]
		if !ok {
			bad("这台主机刚被删除了")
			return
		}
		for k, val := range old {
			data[k] = val
		}
		secret = c.recs["connection:"+h.ID].Secret
	}
	set := func(k string, val any) { data[k], _ = json.Marshal(val) }
	opt := func(k, val string) {
		if val == "" {
			delete(data, k)
		} else {
			set(k, val)
		}
	}
	set("id", h.ID)
	set("name", h.Name)
	set("host", h.Host)
	set("port", h.Port)
	set("user", h.User)
	set("auth", h.Auth)
	opt("folderId", h.FolderID)
	opt("keyId", h.KeyID)
	opt("credentialId", h.CredentialID)
	// Browsers send CRLF; notes that only differ by that are left as NextShell saved them.
	if strings.ReplaceAll(str(data, "notes"), "\r\n", "\n") != h.Notes {
		opt("notes", h.Notes)
	}
	opt("proxyId", h.ProxyID)
	if h.KeyID != "" || h.CredentialID != "" || h.Auth != "key" {
		bound(data)
	}
	if f.Get("clear_fingerprint") == "1" {
		delete(data, "fingerprint")
	}
	if pw := f.Get("password"); pw != "" {
		secret = &pw
	} else if f.Get("clear_password") == "1" {
		secret = nil
	}
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "connection", ID: h.ID, BaseRevision: h.Revision, Data: raw, Secret: secret})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		if isNew {
			h.ID = ""
		}
		bad(msg)
		return
	}
	s.done(w, r, back(r, "/s/"+sp.ID), "已保存 "+h.Name)
}

func (s *Server) deleteHost(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	rev, _ := strconv.ParseInt(r.PostFormValue("revision"), 10, 64)
	id := r.PathValue("id")
	msg, e := s.push(sp, v, syncapi.Change{Kind: "connection", ID: id, BaseRevision: rev, Deleted: true})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		s.showHost(w, r, v, sp, id, http.StatusConflict, msg, nil)
		return
	}
	s.done(w, r, back(r, "/s/"+sp.ID), "已删除")
}

// Folders.

func (s *Server) saveFolder(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	form := folderForm{ID: r.PostFormValue("id"), Name: strings.TrimSpace(r.PostFormValue("name")), Parent: r.PostFormValue("parent")}
	bad := func(msg string) { s.showSpace(w, r, v, sp, http.StatusBadRequest, msg, &form) }
	if form.Name == "" || len(form.Name) > 200 {
		bad("目录名不能为空（200 字以内）")
		return
	}
	if strings.ContainsAny(form.Name, "/\\\x00") { // NextShell refuses them (model.NormalizeFolderName)
		bad("目录名不能含 / 或 \\")
		return
	}
	data := map[string]json.RawMessage{}
	var rev int64
	id := form.ID
	if id == "" {
		id = uuid.NewString()
		data["sortIndex"], _ = json.Marshal(0)
		data["createdAt"], _ = json.Marshal(now())
		if form.Parent != "" {
			data["parentId"], _ = json.Marshal(form.Parent)
		}
	} else {
		rec, ok, e := s.Store.Record(sp.ID, "folder", id)
		if e != nil {
			s.internal(w, e)
			return
		}
		if !ok || json.Unmarshal(rec.Data, &data) != nil {
			s.refuse(w, r, back(r, "/s/"+sp.ID), "这个目录已经不在了")
			return
		}
		rev = rec.Revision
	}
	data["id"], _ = json.Marshal(id)
	data["name"], _ = json.Marshal(form.Name)
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "folder", ID: id, BaseRevision: rev, Data: raw})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		bad(msg)
		return
	}
	s.done(w, r, back(r, "/s/"+sp.ID), "已保存目录 "+form.Name)
}

func (s *Server) deleteFolder(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	to := back(r, "/s/"+sp.ID)
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	f := c.folders[r.PathValue("id")]
	if f == nil {
		s.refuse(w, r, to, "这个目录已经不在了")
		return
	}
	if f.Used {
		s.refuse(w, r, to, "目录「"+f.Name+"」里还有主机或子目录，先把它们移走")
		return
	}
	msg, e := s.push(sp, v, syncapi.Change{Kind: "folder", ID: f.ID, BaseRevision: f.Revision, Deleted: true})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		s.refuse(w, r, to, msg)
		return
	}
	// On to the folder it was in.
	to = "/s/" + sp.ID
	if c.folders[f.ParentID] != nil {
		to = backTo(to, "", param{"folder", f.ParentID})
	}
	s.done(w, r, to, "已删除目录 "+f.Name)
}

var placeholderRE = regexp.MustCompile(`\[#[A-Za-z0-9_]+\]`)

var kindNames = map[string]string{"connection": "主机", "folder": "目录", "key": "密钥", "credential": "凭据", "proxy": "代理", "command": "命令"}

// auditText says what an entry did, without the space (a column of its own).
func auditText(e store.AuditEntry) string {
	t := "「" + e.Target + "」"
	k := kindNames[e.Kind]
	if k == "" {
		k = e.Kind
	}
	switch e.Action {
	case store.ActionCreate:
		return "新建" + k + t
	case store.ActionUpdate:
		return "修改" + k + t
	case store.ActionDelete:
		return "删除" + k + t
	case "account.add":
		return "新建账号" + t
	case "account.role":
		return "修改" + t + "的角色"
	case "account.password":
		return "修改" + t + "的密码"
	case "account.delete":
		return "删除账号" + t
	case "account.reset-2fa":
		return "清除" + t + "的两步验证"
	case "2fa.on":
		return "开启验证器 App"
	case "2fa.off":
		return "关闭验证器 App"
	case "2fa.codes":
		return "换恢复码"
	case "2fa.require":
		return "打开「密码登录必须两步验证」"
	case "2fa.unrequire":
		return "关掉「密码登录必须两步验证」"
	case "passkey.add":
		return "添加 passkey" + t
	case "passkey.delete":
		return "移除 passkey" + t
	case "turnstile.on":
		return "开启人机验证"
	case "turnstile.off":
		return "关闭人机验证"
	case "nextshell.login":
		return "修改 NextShell 的登录方式"
	case "space.create":
		return "新建共享空间"
	case "space.rename":
		return "改名共享空间"
	case "space.viewers":
		return "修改可见范围"
	case "space.delete":
		return "删除共享空间"
	case "import.finalshell":
		return "从 FinalShell 导入"
	case "device.login":
		return "设备" + t + "登录同步"
	case "device.revoke":
		return "让设备" + t + "退出登录"
	}
	return e.Action + t
}
