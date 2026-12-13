package web

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/terminal"
	"nextshell.dev/v2/syncapi"
)

// Keys and credentials of a space. A private key goes in once, is checked, and is never shown again:
// the page shows its public half and fingerprint, NextShell gets it by syncing, and the web terminal
// uses it on the server. Anything in use cannot be deleted here, so no host is left pointing at
// nothing.

type keyView struct {
	ID, Name, Type, Fingerprint, Public string
	Bits                                int
	Revision                            int64
	UpdatedAt, UpdatedBy                string
	UsedBy                              []string
}

type credView struct {
	ID, Name, User, Auth, KeyID, KeyName string
	HasSecret                            bool
	Revision                             int64
	UpdatedAt, UpdatedBy                 string
	UsedBy                               []string
}

type keysData struct {
	Space    navSpace
	Writable bool
	Keys     []keyView
	Creds    []credView
	Cred     credView // the credential form: empty for a new one
	Proxies  []proxyView
	Proxy    proxyView // the proxy form
	Form     map[string]string
}

func (c *contents) keyViews() ([]keyView, []credView) {
	var keys []keyView
	var creds []credView
	used := map[string][]string{}
	for _, h := range c.hosts {
		if h.CredentialID != "" {
			used["credential:"+h.CredentialID] = append(used["credential:"+h.CredentialID], h.Name)
		}
		// Any keyId counts, whatever the auth: NextShell keeps a host's reference to a deleted key and
		// then cannot save that host (storage refuses a key that is gone).
		if h.KeyID != "" {
			used["key:"+h.KeyID] = append(used["key:"+h.KeyID], h.Name)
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
				used["key:"+cv.KeyID] = append(used["key:"+cv.KeyID], "凭据 "+cv.Name)
			}
			creds = append(creds, cv)
		}
	}
	for i := range keys {
		keys[i].UsedBy = used["key:"+keys[i].ID]
		sort.Strings(keys[i].UsedBy)
	}
	for i := range creds {
		creds[i].UsedBy = used["credential:"+creds[i].ID]
		sort.Strings(creds[i].UsedBy)
	}
	sort.Slice(keys, func(i, j int) bool { return strings.ToLower(keys[i].Name) < strings.ToLower(keys[j].Name) })
	sort.Slice(creds, func(i, j int) bool { return strings.ToLower(creds[i].Name) < strings.ToLower(creds[j].Name) })
	return keys, creds
}

func (s *Server) keysPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.space(w, r, v)
	if !ok {
		return
	}
	s.showKeys(w, r, v, sp.ID, http.StatusOK, "", nil)
}

// showKeys renders the page; form, when given, is what was typed into a form that failed.
func (s *Server) showKeys(w http.ResponseWriter, r *http.Request, v session, space string, status int, msg string, form map[string]string) {
	sp, _, e := s.Store.Space(space)
	if e != nil {
		s.internal(w, e)
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := keysData{Space: navSpace{ID: sp.ID, Name: spaceName(sp), Personal: sp.Owner != "", Locked: !writable(v, sp)}, Writable: writable(v, sp), Form: form}
	d.Keys, d.Creds = c.keyViews()
	d.Proxies = c.proxyViews()
	d.Cred.Auth, d.Proxy.Kind, d.Proxy.Port = "password", "socks5", 1080
	wantProxy := r.URL.Query().Get("proxy")
	if form != nil {
		wantProxy = form["proxy_id"]
	}
	for _, p := range d.Proxies {
		if p.ID == wantProxy {
			d.Proxy = p
		}
	}
	if form != nil && form["form"] == "proxy" {
		d.Proxy.Name, d.Proxy.Kind, d.Proxy.Host, d.Proxy.User = form["name"], form["kind"], form["host"], form["user"]
		d.Proxy.Port, _ = strconv.Atoi(form["port"])
	}
	want := r.URL.Query().Get("cred")
	if form != nil {
		want = form["cred_id"]
	}
	for _, cr := range d.Creds {
		if cr.ID == want {
			d.Cred = cr
		}
	}
	if form != nil && form["form"] == "cred" {
		d.Cred.Name, d.Cred.User, d.Cred.Auth, d.Cred.KeyID = form["name"], form["user"], form["auth"], form["key"]
	}
	s.render(w, r, status, "keys", v, page{Title: "密钥和凭据 · " + d.Space.Name, Error: msg, Data: d})
}

func (s *Server) keysBack(sp string) string { return "/s/" + sp + "/keys" }

func now() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

func (s *Server) addKey(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	name, gen := strings.TrimSpace(f.Get("name")), f.Get("generate")
	form := map[string]string{"form": "key", "name": name, "generate": gen}
	bad := func(msg string) { s.showKeys(w, r, v, sp.ID, http.StatusBadRequest, msg, form) }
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
	s.done(w, r, s.keysBack(sp.ID)+"#key-"+id, done)
}

func (s *Server) renameKey(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || len(name) > 200 {
		s.done(w, r, s.keysBack(sp.ID), "密钥名不能为空")
		return
	}
	s.rename(w, r, v, sp.ID, "key", r.PathValue("id"), name)
}

// rename changes the name of a record, keeping everything else, its secret included.
func (s *Server) rename(w http.ResponseWriter, r *http.Request, v session, space, kind, id, name string) {
	sp, _, e := s.Store.Space(space)
	if e != nil {
		s.internal(w, e)
		return
	}
	rec, ok, e := s.Store.Record(space, kind, id)
	if e != nil {
		s.internal(w, e)
		return
	}
	var data map[string]json.RawMessage
	if !ok || json.Unmarshal(rec.Data, &data) != nil {
		s.done(w, r, s.keysBack(space), "它已经不在了")
		return
	}
	data["name"], _ = json.Marshal(name)
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: kind, ID: id, BaseRevision: rec.Revision, Data: raw, Secret: rec.Secret})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg == "" {
		msg = "已改名为 " + name
	}
	s.done(w, r, s.keysBack(space), msg)
}

func (s *Server) deleteKeyOrCredential(kind string) handler {
	return func(w http.ResponseWriter, r *http.Request, v session) {
		sp, ok := s.writableSpace(w, r, v)
		if !ok {
			return
		}
		back, id := s.keysBack(sp.ID), r.PathValue("id")
		c, e := s.contents(sp.ID)
		if e != nil {
			s.internal(w, e)
			return
		}
		keys, creds := c.keyViews()
		var name string
		var used []string
		found := false
		for _, k := range keys {
			if kind == "key" && k.ID == id {
				name, used, found = k.Name, k.UsedBy, true
			}
		}
		for _, cr := range creds {
			if kind == "credential" && cr.ID == id {
				name, used, found = cr.Name, cr.UsedBy, true
			}
		}
		for _, p := range c.proxyViews() {
			if kind == "proxy" && p.ID == id {
				name, used, found = p.Name, p.UsedBy, true
			}
		}
		if !found {
			s.done(w, r, back, "它已经不在了")
			return
		}
		if len(used) > 0 {
			s.done(w, r, back, "「"+name+"」还在被使用（"+strings.Join(used, "、")+"），先让它们改用别的")
			return
		}
		msg, e := s.push(sp, v, syncapi.Change{Kind: kind, ID: id, BaseRevision: c.recs[kind+":"+id].Revision, Deleted: true})
		if e != nil {
			s.internal(w, e)
			return
		}
		if msg == "" {
			msg = "已删除 " + name
		}
		s.done(w, r, back, msg)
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
	form := map[string]string{"form": "cred", "cred_id": id, "name": name, "user": user, "auth": auth, "key": key}
	bad := func(msg string) { s.showKeys(w, r, v, sp.ID, http.StatusBadRequest, msg, form) }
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
	s.done(w, r, s.keysBack(sp.ID), "已保存凭据 "+name+"，用它的主机都会按新设置连接")
}

// Proxies: SOCKS proxies hosts connect through. The password is kept like any other.

type proxyView struct {
	ID, Name, Kind, Host, User string
	Port                       int
	HasSecret                  bool
	Revision                   int64
	UsedBy                     []string
}

func (c *contents) proxyViews() []proxyView {
	used := map[string][]string{}
	for _, h := range c.hosts {
		if h.ProxyID != "" {
			used[h.ProxyID] = append(used[h.ProxyID], h.Name)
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
			HasSecret: r.Secret != nil && *r.Secret != "", Revision: r.Revision, UsedBy: used[rid]}
		sort.Strings(p.UsedBy)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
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
	form := map[string]string{"form": "proxy", "proxy_id": id, "name": name, "kind": kind, "host": host, "port": f.Get("port"), "user": user}
	bad := func(msg string) { s.showKeys(w, r, v, sp.ID, http.StatusBadRequest, msg, form) }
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
	s.done(w, r, s.keysBack(sp.ID)+"#proxies", "已保存代理 "+name)
}
