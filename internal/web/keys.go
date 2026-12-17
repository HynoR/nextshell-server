package web

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/terminal"
	"nextshell.dev/v2/syncapi"
)

// Keys, credentials and proxies of a space, a page each. A private key goes in once, is checked, and is
// never shown again: the page shows its public half and fingerprint, NextShell gets it by syncing, and
// the web terminal uses it on the server. Anything in use cannot be deleted here, so no host is left
// pointing at nothing.

type keyView struct {
	ID, Name, Type, Fingerprint, Public string
	Bits                                int
	Revision                            int64
	UpdatedAt, UpdatedBy                string
	uses
}

type credView struct {
	ID, Name, User, Auth, KeyID, KeyName string
	HasSecret                            bool
	Revision                             int64
	UpdatedAt, UpdatedBy                 string
	uses
}

// uses is what a key, credential or proxy is used by.
type uses struct{ Hosts, Creds []string } // names

func (u uses) Used() bool { return len(u.Hosts)+len(u.Creds) > 0 }

// Text counts them; there can be hundreds, so names are not listed.
func (u uses) Text(sep string) string {
	var out []string
	if n := len(u.Hosts); n > 0 {
		out = append(out, num(n)+" 台主机")
	}
	if n := len(u.Creds); n > 0 {
		out = append(out, num(n)+" 个凭据")
	}
	return strings.Join(out, sep)
}

func (u uses) sort() { sort.Strings(u.Hosts); sort.Strings(u.Creds) }

// names is a few of them, for the message that refuses a deletion.
func (u uses) names() string {
	out := append([]string{}, u.Hosts...)
	for _, n := range u.Creds {
		out = append(out, "凭据 "+n)
	}
	return few(out)
}

func (c *contents) keyViews() ([]keyView, []credView) {
	var keys []keyView
	var creds []credView
	ofCred, ofKey := map[string]uses{}, map[string]uses{}
	for _, h := range c.hosts {
		if h.CredentialID != "" {
			ofCred[h.CredentialID] = uses{Hosts: append(ofCred[h.CredentialID].Hosts, h.Name)}
		}
		// Any keyId counts, whatever the auth: NextShell keeps a host's reference to a deleted key and
		// then cannot save that host (storage refuses a key that is gone).
		if h.KeyID != "" {
			ofKey[h.KeyID] = uses{Hosts: append(ofKey[h.KeyID].Hosts, h.Name)}
		}
	}
	names := map[string]string{}
	for id, m := range c.raw {
		if strings.HasPrefix(id, "key:") {
			names[id[4:]] = str(m, "name")
		}
	}
	for id, m := range c.raw {
		kind, rid, _ := strings.Cut(id, ":")
		r := c.recs[id]
		switch kind {
		case "key":
			var bits int
			json.Unmarshal(m["keyBits"], &bits)
			k := keyView{ID: rid, Name: str(m, "name"), Type: str(m, "keyType"), Fingerprint: str(m, "fingerprint"), Public: str(m, "public"),
				Bits: bits, Revision: r.Revision, UpdatedAt: r.UpdatedAt, UpdatedBy: r.UpdatedBy.Name}
			// Keys stored by older clients carry no public half; work it out here, on the server.
			var sec struct{ Private, Passphrase string }
			if k.Fingerprint == "" && r.Secret != nil && json.Unmarshal([]byte(*r.Secret), &sec) == nil {
				if i, e := terminal.ParseKey(sec.Private, sec.Passphrase, ""); e == nil {
					k.Type, k.Bits, k.Fingerprint, k.Public = i.Type, i.Bits, i.Fingerprint, i.Public
				}
			}
			keys = append(keys, k)
		case "credential":
			cv := credView{ID: rid, Name: str(m, "name"), User: str(m, "user"), Auth: str(m, "auth"), KeyID: str(m, "keyId"),
				HasSecret: r.Secret != nil && *r.Secret != "", Revision: r.Revision, UpdatedAt: r.UpdatedAt, UpdatedBy: r.UpdatedBy.Name}
			cv.KeyName = names[cv.KeyID]
			if cv.KeyID != "" {
				u := ofKey[cv.KeyID]
				u.Creds = append(u.Creds, cv.Name)
				ofKey[cv.KeyID] = u
			}
			creds = append(creds, cv)
		}
	}
	for i := range keys {
		keys[i].uses = ofKey[keys[i].ID]
		keys[i].sort()
	}
	for i := range creds {
		creds[i].uses = ofCred[creds[i].ID]
		creds[i].sort()
	}
	sort.Slice(keys, func(i, j int) bool { return byName(keys[i].Name, keys[i].ID, keys[j].Name, keys[j].ID) })
	sort.Slice(creds, func(i, j int) bool { return byName(creds[i].Name, creds[i].ID, creds[j].Name, creds[j].ID) })
	return keys, creds
}

// What the three pages share: a table, and a drawer that shows one record, edits it, or makes a new one.
type materialData struct {
	Space    navSpace
	Writable bool
	List     list
	Open     bool   // an existing record's drawer
	New      string // the drawer of a new one; for keys "add" or "generate"
	Form     url.Values
}

// material starts a page's data: contents, list state, and which drawer is asked for (its record's ID).
// form, when given, is what was typed into a form that failed; secrets in it are never shown again.
func (s *Server) material(r *http.Request, v session, sp store.Space, page, unit, what string, form url.Values) (d materialData, c *contents, open string, err error) {
	c, err = s.contents(sp.ID)
	d = materialData{Space: navOf(v, sp), Writable: writable(v, sp), List: newList(r, "/s/"+sp.ID+"/"+page, unit, "q"), Form: form}
	d.List.What = what
	open = r.URL.Query().Get("open")
	if d.Writable {
		d.New = r.URL.Query().Get("new")
	}
	if form != nil {
		if open = form.Get("id"); open == "" {
			d.New = "1"
		}
	}
	return d, c, open, err
}

type keysData struct {
	materialData
	Keys []keyView
	Key  keyView
}

func (s *Server) keysPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.space(w, r, v)
	if !ok {
		return
	}
	// Keys, credentials and proxies were one page once: its links go on working.
	for old, page := range map[string]string{"cred": "/credentials", "proxy": "/proxies"} {
		if r.URL.Query().Has(old) {
			http.Redirect(w, r, backTo("/s/"+sp.ID+page, "", param{"open", r.URL.Query().Get(old)}), http.StatusSeeOther)
			return
		}
	}
	s.showKeys(w, r, v, sp, http.StatusOK, "", nil)
}

func (s *Server) showKeys(w http.ResponseWriter, r *http.Request, v session, sp store.Space, status int, msg string, form url.Values) {
	m, c, open, e := s.material(r, v, sp, "keys", "把", "密钥。私钥存入后不再显示", form)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := keysData{materialData: m}
	if d.New != "" && form.Get("generate") != "" {
		d.New = "generate"
	}
	keys, _ := c.keyViews()
	for _, k := range keys {
		if k.ID == open {
			d.Key, d.Open = k, true
		}
		if contains(d.List.Keep.Get("q"), k.Name, k.Fingerprint) {
			d.Keys = append(d.Keys, k)
		}
	}
	from, to := d.List.cut(len(d.Keys))
	d.Keys = d.Keys[from:to]
	s.render(w, r, status, "keys", v, page{Title: "密钥 · " + d.Space.Name, Section: "keys", Error: msg, Data: d})
}

type credsData struct {
	materialData
	Creds []credView
	Cred  credView
	Keys  []option
}

func (s *Server) credentialsPage(w http.ResponseWriter, r *http.Request, v session) {
	if sp, ok := s.space(w, r, v); ok {
		s.showCreds(w, r, v, sp, http.StatusOK, "", nil)
	}
}

func (s *Server) showCreds(w http.ResponseWriter, r *http.Request, v session, sp store.Space, status int, msg string, form url.Values) {
	m, c, open, e := s.material(r, v, sp, "credentials", "个", "凭据。改一次，用它的主机都跟着变", form)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := credsData{materialData: m, Keys: c.keys}
	d.Cred.Auth = "password"
	_, creds := c.keyViews()
	for _, cr := range creds {
		if cr.ID == open {
			d.Cred, d.Open = cr, true
		}
		if contains(d.List.Keep.Get("q"), cr.Name, cr.User, cr.KeyName) {
			d.Creds = append(d.Creds, cr)
		}
	}
	if form != nil {
		d.Cred.Name, d.Cred.User, d.Cred.Auth, d.Cred.KeyID = form.Get("name"), form.Get("user"), form.Get("auth"), form.Get("key")
		if d.Open {
			d.Cred.Revision, _ = strconv.ParseInt(form.Get("revision"), 10, 64) // still the one it was opened on
		} else {
			d.New = "1" // it is gone: what was typed can still be saved as a new one
		}
	}
	from, to := d.List.cut(len(d.Creds))
	d.Creds = d.Creds[from:to]
	s.render(w, r, status, "credentials", v, page{Title: "凭据 · " + d.Space.Name, Section: "creds", Error: msg, Data: d})
}

type proxiesData struct {
	materialData
	Proxies []proxyView
	Proxy   proxyView
	Port    string // as typed, when a form failed
}

func (s *Server) proxiesPage(w http.ResponseWriter, r *http.Request, v session) {
	if sp, ok := s.space(w, r, v); ok {
		s.showProxies(w, r, v, sp, http.StatusOK, "", nil)
	}
}

func (s *Server) showProxies(w http.ResponseWriter, r *http.Request, v session, sp store.Space, status int, msg string, form url.Values) {
	m, c, open, e := s.material(r, v, sp, "proxies", "个", "代理。网页终端和 NextShell 都会走它", form)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := proxiesData{materialData: m}
	d.Proxy.Kind, d.Proxy.Port = "socks5", 1080
	for _, p := range c.proxyViews() {
		if p.ID == open {
			d.Proxy, d.Open = p, true
		}
		if contains(d.List.Keep.Get("q"), p.Name, p.Host, p.User) {
			d.Proxies = append(d.Proxies, p)
		}
	}
	d.Port = strconv.Itoa(d.Proxy.Port)
	if form != nil {
		d.Proxy.Name, d.Proxy.Kind, d.Proxy.Host, d.Proxy.User, d.Port = form.Get("name"), form.Get("kind"), form.Get("host"), form.Get("user"), form.Get("port")
		if d.Open {
			d.Proxy.Revision, _ = strconv.ParseInt(form.Get("revision"), 10, 64)
		} else {
			d.New = "1"
		}
	}
	from, to := d.List.cut(len(d.Proxies))
	d.Proxies = d.Proxies[from:to]
	s.render(w, r, status, "proxies", v, page{Title: "代理 · " + d.Space.Name, Section: "proxies", Error: msg, Data: d})
}

func now() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

func (s *Server) addKey(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	name, gen := strings.TrimSpace(f.Get("name")), f.Get("generate")
	form := url.Values{"name": {name}, "generate": {gen}}
	bad := func(msg string) { s.showKeys(w, r, v, sp, http.StatusBadRequest, msg, form) }
	if name == "" || len(name) > 200 {
		bad("请给密钥起个名字（200 字以内）")
		return
	}
	var private, pass string
	var info terminal.KeyInfo
	var e error
	if gen != "" {
		private, info, e = terminal.GenerateKey(gen, name)
	} else {
		private, pass = strings.TrimSpace(f.Get("private"))+"\n", f.Get("passphrase")
		if len(private) > 16<<10 {
			bad("私钥太长了")
			return
		}
		info, e = terminal.ParseKey(private, pass, "")
	}
	if e != nil {
		bad(e.Error())
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	keys, _ := c.keyViews()
	for _, k := range keys {
		if k.Fingerprint == info.Fingerprint {
			bad("这把密钥已经在这个空间里了，名叫「" + k.Name + "」")
			return
		}
	}
	id := uuid.NewString()
	data, _ := json.Marshal(map[string]any{"id": id, "name": name, "public": info.Public, "keyType": info.Type, "keyBits": info.Bits,
		"fingerprint": info.Fingerprint, "createdAt": now()})
	sec, _ := json.Marshal(struct{ Private, Passphrase string }{private, pass})
	secret := string(sec)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "key", ID: id, Data: data, Secret: &secret})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		bad(msg)
		return
	}
	done := "已添加密钥 " + name
	if gen != "" {
		done = "已生成密钥 " + name
	}
	// Its drawer shows the public half, which now has to get onto the hosts.
	s.done(w, r, back(r, "/s/"+sp.ID+"/keys", param{"open", id}), done)
}

// renameKey changes a key's name, keeping everything else, its secret included.
func (s *Server) renameKey(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	id, name := r.PathValue("id"), strings.TrimSpace(r.PostFormValue("name"))
	bad := func(msg string) {
		s.showKeys(w, r, v, sp, http.StatusBadRequest, msg, url.Values{"id": {id}, "name": {name}})
	}
	if name == "" || len(name) > 200 {
		bad("密钥名不能为空（200 字以内）")
		return
	}
	rec, ok, e := s.Store.Record(sp.ID, "key", id)
	if e != nil {
		s.internal(w, e)
		return
	}
	list := "/s/" + sp.ID + "/keys"
	var data map[string]json.RawMessage
	if !ok || json.Unmarshal(rec.Data, &data) != nil {
		s.refuse(w, r, back(r, list), "它已经不在了")
		return
	}
	data["name"], _ = json.Marshal(name)
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "key", ID: id, BaseRevision: rec.Revision, Data: raw, Secret: rec.Secret})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		bad(msg)
		return
	}
	s.done(w, r, back(r, list, param{"open", id}), "已改名为 "+name)
}

var materialPages = map[string]string{"key": "/keys", "credential": "/credentials", "proxy": "/proxies"}

func (s *Server) deleteKeyOrCredential(kind string) handler {
	return func(w http.ResponseWriter, r *http.Request, v session) {
		sp, ok := s.writableSpace(w, r, v)
		if !ok {
			return
		}
		list, id := "/s/"+sp.ID+materialPages[kind], r.PathValue("id")
		c, e := s.contents(sp.ID)
		if e != nil {
			s.internal(w, e)
			return
		}
		keys, creds := c.keyViews()
		var name string
		var used uses
		found := false
		for _, k := range keys {
			if kind == "key" && k.ID == id {
				name, used, found = k.Name, k.uses, true
			}
		}
		for _, cr := range creds {
			if kind == "credential" && cr.ID == id {
				name, used, found = cr.Name, cr.uses, true
			}
		}
		for _, p := range c.proxyViews() {
			if kind == "proxy" && p.ID == id {
				name, used, found = p.Name, p.uses, true
			}
		}
		if !found {
			s.refuse(w, r, back(r, list), "它已经不在了")
			return
		}
		if used.Used() {
			s.refuse(w, r, back(r, list, param{"open", id}), "「"+name+"」还在被使用（"+used.names()+"），先让它们改用别的")
			return
		}
		msg, e := s.push(sp, v, syncapi.Change{Kind: kind, ID: id, BaseRevision: c.recs[kind+":"+id].Revision, Deleted: true})
		if e != nil {
			s.internal(w, e)
			return
		}
		if msg != "" {
			s.refuse(w, r, back(r, list, param{"open", id}), msg)
			return
		}
		s.done(w, r, back(r, list), "已删除 "+name)
	}
}

func (s *Server) saveCredential(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	id, name, user, auth, key := f.Get("id"), strings.TrimSpace(f.Get("name")), strings.TrimSpace(f.Get("user")), f.Get("auth"), f.Get("key")
	rev, _ := strconv.ParseInt(f.Get("revision"), 10, 64)
	bad := func(msg string) { s.showCreds(w, r, v, sp, http.StatusBadRequest, msg, f) }
	switch {
	case name == "" || len(name) > 200:
		bad("请填写凭据名称（200 字以内）")
		return
	case user == "" || len(user) > 200 || strings.ContainsAny(user, " \t@"):
		bad("用户名无效")
		return
	case !auths[auth]:
		bad("请选择认证方式")
		return
	case auth == "key" && key == "":
		bad("密钥认证要选一把密钥")
		return
	}
	if auth != "key" {
		key = ""
	}
	data := map[string]json.RawMessage{}
	var secret *string
	if id == "" {
		id = uuid.NewString()
		data["createdAt"], _ = json.Marshal(now())
	} else {
		rec, ok, e := s.Store.Record(sp.ID, "credential", id)
		if e != nil {
			s.internal(w, e)
			return
		}
		if !ok || json.Unmarshal(rec.Data, &data) != nil {
			bad("这个凭据刚被删除了")
			return
		}
		secret = rec.Secret
	}
	set := func(k string, val any) { data[k], _ = json.Marshal(val) }
	set("id", id)
	set("name", name)
	set("user", user)
	set("auth", auth)
	if key == "" {
		delete(data, "keyId")
	} else {
		set("keyId", key)
	}
	switch {
	case auth != "password" && auth != "keyboard":
		secret = nil // only a password is kept; a key's secret lives in the key
	case f.Get("password") != "":
		pw := f.Get("password")
		secret = &pw
	case f.Get("clear_password") == "1":
		secret = nil
	}
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "credential", ID: id, BaseRevision: rev, Data: raw, Secret: secret})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		bad(msg)
		return
	}
	s.done(w, r, back(r, "/s/"+sp.ID+"/credentials"), "已保存凭据 "+name+"，用它的主机都会按新设置连接")
}

// Proxies: SOCKS proxies hosts connect through. The password is kept like any other.

type proxyView struct {
	ID, Name, Kind, Host, User string
	Port                       int
	HasSecret                  bool
	Revision                   int64
	uses
}

func (p proxyView) Address() string {
	kind := "socks5"
	if p.Kind == "socks4" {
		kind = p.Kind
	}
	return kind + "://" + net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

func (c *contents) proxyViews() []proxyView {
	used := map[string]uses{}
	for _, h := range c.hosts {
		if h.ProxyID != "" {
			used[h.ProxyID] = uses{Hosts: append(used[h.ProxyID].Hosts, h.Name)}
		}
	}
	var out []proxyView
	for id, m := range c.raw {
		kind, rid, _ := strings.Cut(id, ":")
		if kind != "proxy" {
			continue
		}
		r := c.recs[id]
		var port int
		json.Unmarshal(m["port"], &port)
		p := proxyView{ID: rid, Name: str(m, "name"), Kind: str(m, "kind"), Host: str(m, "host"), User: str(m, "user"), Port: port,
			HasSecret: r.Secret != nil && *r.Secret != "", Revision: r.Revision, uses: used[rid]}
		p.sort()
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return byName(out[i].Name, out[i].ID, out[j].Name, out[j].ID) })
	return out
}

func (s *Server) saveProxy(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	id, name, kind, host, user := f.Get("id"), strings.TrimSpace(f.Get("name")), f.Get("kind"), strings.TrimSpace(f.Get("host")), strings.TrimSpace(f.Get("user"))
	port, perr := strconv.Atoi(strings.TrimSpace(f.Get("port")))
	rev, _ := strconv.ParseInt(f.Get("revision"), 10, 64)
	bad := func(msg string) { s.showProxies(w, r, v, sp, http.StatusBadRequest, msg, f) }
	switch {
	case name == "" || len(name) > 200:
		bad("请填写代理名称")
		return
	case kind != "socks5" && kind != "socks4":
		bad("代理类型只能是 SOCKS5 或 SOCKS4")
		return
	case host == "" || len(host) > 253 || strings.ContainsAny(host, " /\\@"):
		bad("代理地址无效")
		return
	case perr != nil || port < 1 || port > 65535:
		bad("代理端口要在 1–65535 之间")
		return
	}
	data := map[string]json.RawMessage{}
	var secret *string
	if id == "" {
		id = uuid.NewString()
		data["createdAt"], _ = json.Marshal(now())
	} else {
		rec, ok, e := s.Store.Record(sp.ID, "proxy", id)
		if e != nil {
			s.internal(w, e)
			return
		}
		if !ok || json.Unmarshal(rec.Data, &data) != nil {
			bad("这个代理刚被删除了")
			return
		}
		secret = rec.Secret
	}
	set := func(k string, val any) { data[k], _ = json.Marshal(val) }
	set("id", id)
	set("name", name)
	set("kind", kind)
	set("host", host)
	set("port", port)
	if user == "" {
		delete(data, "user")
	} else {
		set("user", user)
	}
	if pw := f.Get("password"); pw != "" {
		secret = &pw
	} else if f.Get("clear_password") == "1" || user == "" {
		secret = nil
	}
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "proxy", ID: id, BaseRevision: rev, Data: raw, Secret: secret})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		bad(msg)
		return
	}
	s.done(w, r, back(r, "/s/"+sp.ID+"/proxies"), "已保存代理 "+name)
}
