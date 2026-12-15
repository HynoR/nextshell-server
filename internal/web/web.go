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
	"nextshell.dev/panel/internal/authlimit"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

//go:embed templates/*.html static/*
var files embed.FS

const cookieName = "nsp_session"

// Server serves the web panel.
type Server struct {
	Store *store.Store
	tpl   *template.Template
	mux   *http.ServeMux

	// Logins throttles password checks; the command shares one with the Sync API.
	Logins   *authlimit.Limiter
	flashKey []byte // signs the notice a redirect carries, so a link cannot put words on a page

	Terminal TerminalConfig
	terms    terminals
	imports  imports
}

func New(st *store.Store) *Server {
	s := &Server{Store: st, Logins: authlimit.New(func() time.Time { return st.Now() }), flashKey: make([]byte, 32), Terminal: defaultTerminal(), terms: terminals{open: map[string]int{}}}
	rand.Read(s.flashKey)
	s.tpl = template.Must(template.New("").Funcs(funcs).ParseFS(files, "templates/*.html"))
	m := http.NewServeMux()
	m.Handle("GET /static/", http.FileServerFS(files))
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /logout", s.auth(s.logout))
	m.HandleFunc("GET /{$}", s.auth(s.home))
	m.HandleFunc("GET /s/{space}", s.auth(s.spacePage))
	m.HandleFunc("GET /s/{space}/hosts/new", s.auth(s.hostPage))
	m.HandleFunc("GET /s/{space}/hosts/{id}", s.auth(s.hostPage))
	m.HandleFunc("POST /s/{space}/hosts", s.auth(s.saveHost))
	m.HandleFunc("POST /s/{space}/hosts/{id}/delete", s.auth(s.deleteHost))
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
	m.HandleFunc("POST /s/{space}/credentials", s.auth(s.saveCredential))
	m.HandleFunc("POST /s/{space}/proxies", s.auth(s.saveProxy))
	m.HandleFunc("POST /s/{space}/proxies/{id}/delete", s.auth(s.deleteKeyOrCredential("proxy")))
	m.HandleFunc("POST /s/{space}/credentials/{id}/delete", s.auth(s.deleteKeyOrCredential("credential")))
	m.HandleFunc("GET /s/{space}/hosts/{id}/terminal", s.auth(s.terminalPage))
	m.HandleFunc("GET /s/{space}/hosts/{id}/terminal/ws", s.auth(s.terminalSocket))
	m.HandleFunc("POST /s/{space}/hosts/{id}/trust", s.auth(s.trustHost))
	m.HandleFunc("GET /admin/terminal", s.admin(s.terminalLogPage))
	m.HandleFunc("GET /me", s.auth(s.mePage))
	m.HandleFunc("POST /me/password", s.auth(s.myPassword))
	m.HandleFunc("POST /me/devices/{id}/revoke", s.auth(s.revokeDevice))
	m.HandleFunc("GET /admin/accounts", s.admin(s.accountsPage))
	m.HandleFunc("POST /admin/accounts", s.admin(s.addAccount))
	m.HandleFunc("POST /admin/accounts/{name}/role", s.admin(s.setRole))
	m.HandleFunc("POST /admin/accounts/{name}/password", s.admin(s.resetPassword))
	m.HandleFunc("POST /admin/accounts/{name}/delete", s.admin(s.deleteAccount))
	m.HandleFunc("GET /admin/log", s.admin(s.auditPage))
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
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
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

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "login", session{}, page{Title: "登录", Next: safeNext(r.URL.Query().Get("next"))})
}

// safeNext keeps a redirect after login on this site.
func safeNext(n string) string {
	if !strings.HasPrefix(n, "/") || strings.HasPrefix(n, "//") || strings.HasPrefix(n, "/\\") {
		return "/"
	}
	return n
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	name, pw, next := strings.TrimSpace(r.PostFormValue("user")), r.PostFormValue("password"), safeNext(r.PostFormValue("next"))
	fail := func(status int, msg string) {
		s.render(w, r, status, "login", session{}, page{Title: "登录", Error: msg, Next: next, Form: map[string]string{"user": name}})
	}
	at, _, busy := s.Logins.Begin(r.Context(), name)
	if at == nil {
		if busy {
			fail(http.StatusTooManyRequests, "服务器正忙，请稍后再试")
		} else {
			fail(http.StatusTooManyRequests, "尝试次数太多，请一分钟后再试")
		}
		return
	}
	a, ok, e := s.Store.CheckPassword(name, pw)
	at.Done(e == nil && ok)
	if e != nil {
		s.internal(w, e)
		return
	}
	if !ok {
		fail(http.StatusUnauthorized, "账号或密码不对")
		return
	}
	tok, _, e := s.Store.CreateSession(a.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: secure(r),
		SameSite: http.SameSiteStrictMode, MaxAge: int(store.SessionLife.Seconds())})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, v session) {
	s.Store.DeleteSession(v.token)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteStrictMode, MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// Rendering.

type navSpace struct {
	ID, Name         string
	Personal, Locked bool
	Current          bool
}

type page struct {
	Title, Error, Notice, Message, Next string
	Section                             string // highlights the header link
	Spaces                              []navSpace
	Form                                map[string]string
	Data                                any
}

type view struct {
	page
	session
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, v session, p page) {
	if q := r.URL.Query(); p.Notice == "" && hmac.Equal([]byte(q.Get("sig")), []byte(s.sign(q.Get("ok")))) {
		p.Notice = q.Get("ok")
	}
	if v.Account.ID != "" && p.Spaces == nil {
		p.Spaces, _ = s.navSpaces(v, r.PathValue("space"))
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

func (s *Server) sign(notice string) string {
	m := hmac.New(sha256.New, s.flashKey)
	m.Write([]byte(notice))
	return hex.EncodeToString(m.Sum(nil))
}

// done redirects to to, showing notice there.
func (s *Server) done(w http.ResponseWriter, r *http.Request, to, notice string) {
	if notice != "" {
		to, frag, _ := strings.Cut(to, "#")
		sep := "?"
		if strings.Contains(to, "?") {
			sep = "&"
		}
		to += sep + "ok=" + url.QueryEscape(notice) + "&sig=" + s.sign(notice)
		if frag != "" {
			to += "#" + frag
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

var funcs = template.FuncMap{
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
	"roleName": func(r string) string {
		if r == syncapi.RoleAdmin {
			return "管理员"
		}
		return "员工"
	},
	"auditText": auditText,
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

func (s *Server) navSpaces(v session, current string) ([]navSpace, error) {
	all, e := s.Store.Spaces()
	if e != nil {
		return nil, e
	}
	var out []navSpace
	for _, sp := range all {
		ok, e := s.visible(v, sp)
		if e != nil {
			return nil, e
		}
		if ok {
			out = append(out, navSpace{ID: sp.ID, Name: spaceName(sp), Personal: sp.Owner != "", Locked: !writable(v, sp), Current: sp.ID == current})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Personal != out[j].Personal {
			return out[i].Personal
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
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
	return sp, true
}

func (s *Server) home(w http.ResponseWriter, r *http.Request, v session) {
	nav, e := s.navSpaces(v, "")
	if e != nil {
		s.internal(w, e)
		return
	}
	// Open the first space that has hosts; an empty private space is a poor first screen.
	for _, n := range nav {
		rs, e := s.Store.Records(n.ID)
		if e != nil {
			s.internal(w, e)
			return
		}
		for _, rec := range rs {
			if rec.Kind == "connection" {
				http.Redirect(w, r, "/s/"+n.ID, http.StatusSeeOther)
				return
			}
		}
	}
	if len(nav) > 0 {
		http.Redirect(w, r, "/s/"+nav[0].ID, http.StatusSeeOther)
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
	Hosts              []host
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
	sort.Slice(c.hosts, func(i, j int) bool { return strings.ToLower(c.hosts[i].Name) < strings.ToLower(c.hosts[j].Name) })
	sort.Slice(c.keys, func(i, j int) bool { return c.keys[i].Name < c.keys[j].Name })
	sort.Slice(c.creds, func(i, j int) bool { return c.creds[i].Name < c.creds[j].Name })
	sort.Slice(c.proxies, func(i, j int) bool { return c.proxies[i].Name < c.proxies[j].Name })
	return c, nil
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
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

type spaceData struct {
	Space         navSpace
	Writable      bool
	Query         string
	Groups        []*folder // hosts by folder; the first, with no ID, holds hosts outside any folder
	Folders       []*folder
	Total, Shown  int
	IsSharedSpace bool
	Terminal      bool
	Lacking       int // hosts that cannot log in without someone typing a password, or with no key
	LackingKeys   int
}

func match(h host, q string) bool {
	if q == "" {
		return true
	}
	q = strings.ToLower(q)
	for _, f := range []string{h.Name, h.Host, h.User, h.Notes} {
		if strings.Contains(strings.ToLower(f), q) {
			return true
		}
	}
	return false
}

func (s *Server) spacePage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.space(w, r, v)
	if !ok {
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	d := spaceData{Space: navSpace{ID: sp.ID, Name: spaceName(sp), Personal: sp.Owner != "", Locked: !writable(v, sp)},
		Writable: writable(v, sp), Query: q, Total: len(c.hosts), IsSharedSpace: sp.Owner == ""}
	d.Terminal, _ = s.terminalAllowed(v, sp)
	d.Folders = c.sortedFolders()
	loose := &folder{}
	groups := map[string]*folder{}
	for _, f := range d.Folders {
		g := *f
		g.Hosts = nil
		groups[f.ID] = &g
	}
	for _, h := range c.hosts {
		if h.Lacks != "" {
			d.Lacking++
		}
		if h.Lacks == "key" {
			d.LackingKeys++
		}
		if !match(h, q) {
			continue
		}
		d.Shown++
		if g := groups[h.FolderID]; g != nil {
			g.Hosts = append(g.Hosts, h)
		} else {
			loose.Hosts = append(loose.Hosts, h)
		}
	}
	if len(loose.Hosts) > 0 {
		d.Groups = append(d.Groups, loose)
	}
	for _, f := range d.Folders {
		if g := groups[f.ID]; len(g.Hosts) > 0 {
			d.Groups = append(d.Groups, g)
		}
	}
	s.render(w, r, http.StatusOK, "space", v, page{Title: d.Space.Name, Data: d})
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
	d := hostData{Space: navSpace{ID: sp.ID, Name: spaceName(sp), Locked: !writable(v, sp)}, Writable: writable(v, sp),
		Folders: c.sortedFolders(), Keys: c.keys, Creds: c.creds, Proxies: c.proxies}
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
		form.HasSecret, form.UpdatedAt, form.UpdatedBy = d.Host.HasSecret, d.Host.UpdatedAt, d.Host.UpdatedBy
		d.Host = *form
	}
	d.SSH = sshCommand(d.Host)
	d.Terminal, d.Why = s.terminalAllowed(v, sp)
	title := d.Host.Name
	if d.New {
		title = "新建主机"
	}
	s.render(w, r, status, "host", v, page{Title: title, Error: msg, Data: d})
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
	s.done(w, r, "/s/"+sp.ID, "已保存 "+h.Name)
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
	s.done(w, r, "/s/"+sp.ID, "已删除")
}

// Folders.

func (s *Server) saveFolder(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	name, id := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("id")
	back := "/s/" + sp.ID
	if name == "" || len(name) > 200 {
		s.done(w, r, back, "目录名不能为空")
		return
	}
	if strings.ContainsAny(name, "/\\\x00") { // NextShell refuses them (model.NormalizeFolderName)
		s.done(w, r, back, "目录名不能含 / 或 \\")
		return
	}
	data := map[string]json.RawMessage{}
	var rev int64
	if id == "" {
		id = uuid.NewString()
		data["sortIndex"], _ = json.Marshal(0)
		data["createdAt"], _ = json.Marshal(time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
		if p := r.PostFormValue("parent"); p != "" {
			data["parentId"], _ = json.Marshal(p)
		}
	} else {
		rec, ok, e := s.Store.Record(sp.ID, "folder", id)
		if e != nil {
			s.internal(w, e)
			return
		}
		if !ok || json.Unmarshal(rec.Data, &data) != nil {
			s.done(w, r, back, "这个目录已经不在了")
			return
		}
		rev = rec.Revision
	}
	data["id"], _ = json.Marshal(id)
	data["name"], _ = json.Marshal(name)
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "folder", ID: id, BaseRevision: rev, Data: raw})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg == "" {
		msg = "已保存目录 " + name
	}
	s.done(w, r, back, msg)
}

func (s *Server) deleteFolder(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	back := "/s/" + sp.ID
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	f := c.folders[r.PathValue("id")]
	if f == nil {
		s.done(w, r, back, "这个目录已经不在了")
		return
	}
	if f.Used {
		s.done(w, r, back, "目录「"+f.Name+"」里还有主机或子目录，先把它们移走")
		return
	}
	msg, e := s.push(sp, v, syncapi.Change{Kind: "folder", ID: f.ID, BaseRevision: f.Revision, Deleted: true})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg == "" {
		msg = "已删除目录 " + f.Name
	}
	s.done(w, r, back, msg)
}

// My account.

type meData struct {
	Devices []store.Device
}

func (s *Server) mePage(w http.ResponseWriter, r *http.Request, v session) {
	ds, e := s.Store.Devices(v.Account.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	s.render(w, r, http.StatusOK, "me", v, page{Title: "我的账号", Section: "me", Data: meData{ds}})
}

func (s *Server) myPassword(w http.ResponseWriter, r *http.Request, v session) {
	if _, ok, e := s.Store.CheckPassword(v.Account.Name, r.PostFormValue("current")); e != nil || !ok {
		if e != nil {
			s.internal(w, e)
			return
		}
		s.done(w, r, "/me", "当前密码不对，密码没有修改")
		return
	}
	pw := r.PostFormValue("password")
	if pw != r.PostFormValue("confirm") {
		s.done(w, r, "/me", "两次输入的新密码不一致")
		return
	}
	if e := s.Store.SetPassword(v.Account.Name, pw); e != nil {
		s.done(w, r, "/me", e.Error())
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
		s.done(w, r, "/me", "找不到这台设备")
		return
	}
	if e = s.Store.RevokeDevice(d.ID); e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "device.revoke", "", d.Name, "")
	s.done(w, r, "/me", "已让「"+d.Name+"」退出登录")
}

// Admin: accounts.

func (s *Server) accountsPage(w http.ResponseWriter, r *http.Request, v session) {
	list, e := s.Store.Accounts()
	if e != nil {
		s.internal(w, e)
		return
	}
	s.render(w, r, http.StatusOK, "accounts", v, page{Title: "账号", Section: "accounts", Data: list})
}

func (s *Server) addAccount(w http.ResponseWriter, r *http.Request, v session) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if _, e := s.Store.AddAccount(name, r.PostFormValue("password"), r.PostFormValue("role")); e != nil {
		s.done(w, r, "/admin/accounts", "没有新建："+e.Error())
		return
	}
	s.audit(v, "account.add", "", name, roleNames[r.PostFormValue("role")])
	s.done(w, r, "/admin/accounts", "已新建账号 "+name)
}

func (s *Server) setRole(w http.ResponseWriter, r *http.Request, v session) {
	name, role := r.PathValue("name"), r.PostFormValue("role")
	if name == v.Account.Name {
		s.done(w, r, "/admin/accounts", "不能改自己的角色，请让另一位管理员来改")
		return
	}
	if e := s.Store.SetRole(name, role); e != nil {
		s.done(w, r, "/admin/accounts", e.Error())
		return
	}
	s.audit(v, "account.role", "", name, roleNames[role])
	s.done(w, r, "/admin/accounts", name+" 的角色已改")
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request, v session) {
	name := r.PathValue("name")
	if e := s.Store.SetPassword(name, r.PostFormValue("password")); e != nil {
		s.done(w, r, "/admin/accounts", "没有修改："+e.Error())
		return
	}
	s.audit(v, "account.password", "", name, "")
	if name == v.Account.Name {
		s.done(w, r, "/login", "密码已修改，请重新登录")
		return
	}
	s.done(w, r, "/admin/accounts", "已重设 "+name+" 的密码，它的设备都已退出登录")
}

// Admin: spaces.

type sharedSpace struct {
	store.Space
	Viewers, Hosts int
}

func (s *Server) spacesPage(w http.ResponseWriter, r *http.Request, v session) {
	all, e := s.Store.Spaces()
	if e != nil {
		s.internal(w, e)
		return
	}
	var out []sharedSpace
	for _, sp := range all {
		if sp.Owner != "" {
			continue
		}
		vs, e := s.Store.Viewers(sp.ID)
		if e != nil {
			s.internal(w, e)
			return
		}
		c, e := s.contents(sp.ID)
		if e != nil {
			s.internal(w, e)
			return
		}
		out = append(out, sharedSpace{sp, len(vs), len(c.hosts)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	s.render(w, r, http.StatusOK, "spaces", v, page{Title: "共享空间", Section: "spaces", Data: out})
}

func (s *Server) createSpace(w http.ResponseWriter, r *http.Request, v session) {
	sp, e := s.Store.CreateSpace(r.PostFormValue("name"))
	if store.IsBadName(e) {
		s.done(w, r, "/admin/spaces", "空间名不能为空")
		return
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "space.create", sp.Name, "", "")
	s.done(w, r, "/admin/spaces/"+sp.ID, "已新建空间。勾选能看见它的员工；管理员都能看见。")
}

type spaceAdminData struct {
	Space   store.Space
	Members []memberChoice
	Admins  []store.Account
	Hosts   int
}

type memberChoice struct {
	store.Account
	Checked bool
}

func (s *Server) sharedSpace(w http.ResponseWriter, r *http.Request, v session) (store.Space, bool) {
	sp, ok, e := s.Store.Space(r.PathValue("space"))
	if e != nil {
		s.internal(w, e)
		return sp, false
	}
	if !ok || sp.Owner != "" {
		s.render(w, r, http.StatusNotFound, "error", v, page{Title: "找不到空间", Message: "没有这个共享空间。"})
		return sp, false
	}
	return sp, true
}

func (s *Server) spaceAdminPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.sharedSpace(w, r, v)
	if !ok {
		return
	}
	all, e := s.Store.Accounts()
	if e != nil {
		s.internal(w, e)
		return
	}
	vs, e := s.Store.Viewers(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	in := map[string]bool{}
	for _, a := range vs {
		in[a.ID] = true
	}
	d := spaceAdminData{Space: sp, Hosts: len(c.hosts)}
	for _, a := range all {
		if a.Role == syncapi.RoleAdmin {
			d.Admins = append(d.Admins, a)
		} else {
			d.Members = append(d.Members, memberChoice{a, in[a.ID]})
		}
	}
	s.render(w, r, http.StatusOK, "space_admin", v, page{Title: sp.Name, Section: "spaces", Data: d})
}

func (s *Server) renameSpace(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.sharedSpace(w, r, v)
	if !ok {
		return
	}
	back := "/admin/spaces/" + sp.ID
	if e := s.Store.RenameSpace(sp.ID, r.PostFormValue("name")); e != nil {
		if store.IsBadName(e) {
			s.done(w, r, back, "空间名不能为空")
			return
		}
		s.internal(w, e)
		return
	}
	s.audit(v, "space.rename", strings.TrimSpace(r.PostFormValue("name")), "", "原名 "+sp.Name)
	s.done(w, r, back, "已改名")
}

func (s *Server) setViewers(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.sharedSpace(w, r, v)
	if !ok {
		return
	}
	ok, e := s.Store.SetViewers(sp.ID, r.PostForm["viewer"])
	if e != nil {
		s.internal(w, e)
		return
	}
	if !ok {
		s.done(w, r, "/admin/spaces/"+sp.ID, "有账号刚被删除，请刷新后再选")
		return
	}
	var names []string
	if vs, e := s.Store.Viewers(sp.ID); e == nil {
		for _, a := range vs {
			names = append(names, a.Name)
		}
	}
	detail := "只有管理员"
	if len(names) > 0 {
		detail = "员工：" + strings.Join(names, "、")
	}
	s.audit(v, "space.viewers", sp.Name, "", detail)
	s.done(w, r, "/admin/spaces/"+sp.ID, "已保存可见范围")
}

func (s *Server) deleteSpace(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.sharedSpace(w, r, v)
	if !ok {
		return
	}
	if strings.TrimSpace(r.PostFormValue("confirm")) != sp.Name {
		s.done(w, r, "/admin/spaces/"+sp.ID, "没有删除：请输入空间名确认")
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	if e := s.Store.DeleteSpace(sp.ID); e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "space.delete", sp.Name, "", strconv.Itoa(len(c.hosts))+" 台主机")
	s.done(w, r, "/admin/spaces", "已删除空间 "+sp.Name)
}

var roleNames = map[string]string{syncapi.RoleAdmin: "管理员", syncapi.RoleMember: "员工"}

// audit logs an admin operation; a failure to log is reported but does not undo it.
func (s *Server) audit(v session, action, space, target, detail string) {
	if e := s.Store.Audit(v.Account, store.AuditEntry{Via: store.ViaWeb, Action: action, Space: space, Target: target, Detail: detail}); e != nil {
		log.Printf("web: audit %s: %v", action, e)
	}
}

func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request, v session) {
	name := r.PathValue("name")
	switch {
	case name == v.Account.Name:
		s.done(w, r, "/admin/accounts", "不能删除自己，请让另一位管理员来删")
		return
	case strings.TrimSpace(r.PostFormValue("confirm")) != name:
		s.done(w, r, "/admin/accounts", "没有删除：请输入账号名确认")
		return
	}
	a, e := s.Store.DeleteAccount(name)
	if e != nil {
		s.done(w, r, "/admin/accounts", "没有删除："+e.Error())
		return
	}
	s.audit(v, "account.delete", "", name, roleNames[a.Role])
	s.done(w, r, "/admin/accounts", "已删除账号 "+name+"：它的私人空间、设备和登录都已清除")
}

type auditData struct {
	Entries  []store.AuditEntry
	Who      string
	Accounts []store.Account
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, v session) {
	who := r.URL.Query().Get("who")
	list, e := s.Store.AuditLog(500, who)
	if e != nil {
		s.internal(w, e)
		return
	}
	all, e := s.Store.Accounts()
	if e != nil {
		s.internal(w, e)
		return
	}
	s.render(w, r, http.StatusOK, "audit", v, page{Title: "操作记录", Section: "log", Data: auditData{list, who, all}})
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
