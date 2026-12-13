package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

// Setting the login of many hosts at once, as NextShell's batch dialog does (v1's 批量绑定认证): after a
// FinalShell import most hosts want the same credential or key. The page lists hosts by folder or by
// what they lack, all ticked; what is applied goes in one push, each host on its own revision, so one
// changed meanwhile is reported, not overwritten.

type batchHost struct {
	host
	Folder  string
	Login   string
	Checked bool
}

type batchData struct {
	Space       navSpace
	Folder      string
	Need, Query string
	Folders     []*folder
	Hosts       []batchHost
	Keys, Creds []option
	Proxies     []option
	Form        url.Values
}

func (c *contents) login(h host) string {
	if h.CredentialName != "" {
		return "凭据 " + h.CredentialName
	}
	switch h.Auth {
	case "key":
		if h.KeyName != "" {
			return "密钥 " + h.KeyName
		}
		return "密钥（未选）"
	case "password":
		return "密码"
	case "keyboard":
		return "键盘交互"
	case "agent":
		return "SSH Agent"
	}
	return h.Auth
}

// inFolder is the set of folder f and those below it.
func (c *contents) inFolder(f string) map[string]bool {
	out := map[string]bool{f: true}
	for changed := true; changed; {
		changed = false
		for _, x := range c.folders {
			if out[x.ParentID] && !out[x.ID] {
				out[x.ID], changed = true, true
			}
		}
	}
	return out
}

func (s *Server) batchPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	s.showBatch(w, r, v, sp.ID, http.StatusOK, "", nil)
}

func (s *Server) showBatch(w http.ResponseWriter, r *http.Request, v session, space string, status int, msg string, form url.Values) {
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
	q := r.URL.Query()
	if form != nil {
		q = form
	}
	d := batchData{Space: navSpace{ID: sp.ID, Name: spaceName(sp)}, Folder: q.Get("folder"), Need: q.Get("need"), Query: strings.TrimSpace(q.Get("q")),
		Folders: c.sortedFolders(), Keys: c.keys, Creds: c.creds, Proxies: c.proxies, Form: form}
	var in map[string]bool
	if d.Folder != "" {
		in = c.inFolder(d.Folder)
	}
	picked := map[string]bool{}
	for _, id := range q["host"] {
		picked[id] = true
	}
	for _, h := range c.hosts {
		if in != nil && !in[h.FolderID] || d.Need != "" && h.Lacks == "" || !match(h, d.Query) {
			continue
		}
		b := batchHost{host: h, Login: c.login(h), Checked: form == nil || picked[h.ID]}
		if f := c.folders[h.FolderID]; f != nil {
			b.Folder = f.Path
		}
		d.Hosts = append(d.Hosts, b)
	}
	s.render(w, r, status, "batch", v, page{Title: "批量设置登录 · " + d.Space.Name, Error: msg, Data: d})
}

func (s *Server) applyBatch(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	bad := func(msg string) { s.showBatch(w, r, v, sp.ID, http.StatusBadRequest, msg, f) }
	mode, proxy := f.Get("mode"), f.Get("proxy")
	user := strings.TrimSpace(f.Get("user"))
	if strings.ContainsAny(user, " \t@") || len(user) > 200 {
		bad("用户名无效")
		return
	}
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	var changes []syncapi.Change
	credID := f.Get("credential")
	switch mode {
	case "keep":
		if proxy == "keep" {
			bad("没有要改的：选一种登录方式，或改代理")
			return
		}
	case "credential":
		if _, ok := c.raw["credential:"+credID]; !ok {
			bad("请选择凭据")
			return
		}
	case "newcred":
		name, cuser, auth := strings.TrimSpace(f.Get("cred_name")), strings.TrimSpace(f.Get("cred_user")), f.Get("cred_auth")
		switch {
		case name == "" || len(name) > 200:
			bad("请给新凭据起个名字")
			return
		case cuser == "" || strings.ContainsAny(cuser, " \t@") || len(cuser) > 200:
			bad("请填写新凭据的用户名")
			return
		case auth == "password" && f.Get("cred_password") == "":
			bad("请填写新凭据的密码")
			return
		case auth == "key" && c.raw["key:"+f.Get("cred_key")] == nil:
			bad("请为新凭据选择密钥")
			return
		case auth != "password" && auth != "key":
			bad("请选择新凭据的登录方式")
			return
		}
		for _, o := range c.creds {
			if o.Name == name {
				bad("已有叫「" + name + "」的凭据：直接选用它，或换个名字")
				return
			}
		}
		credID = uuid.NewString()
		data := map[string]any{"id": credID, "name": name, "user": cuser, "auth": auth, "createdAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")}
		var secret *string
		if auth == "key" {
			data["keyId"] = f.Get("cred_key")
		} else {
			pw := f.Get("cred_password")
			secret = &pw
		}
		raw, _ := json.Marshal(data)
		changes = append(changes, syncapi.Change{Kind: "credential", ID: credID, Data: raw, Secret: secret})
	case "key":
		if c.raw["key:"+f.Get("key")] == nil {
			bad("请选择密钥")
			return
		}
	case "password":
		if f.Get("password") == "" {
			bad("请填写密码")
			return
		}
	default:
		bad("请选择登录方式")
		return
	}
	if proxy != "keep" && proxy != "" && c.raw["proxy:"+proxy] == nil {
		bad("这个代理已经不在了")
		return
	}
	var names []string
	for _, id := range f["host"] {
		data, ok := c.raw["connection:"+id]
		if !ok {
			continue
		}
		rec := c.recs["connection:"+id]
		next := map[string]json.RawMessage{}
		for k, val := range data {
			next[k] = val
		}
		secret := rec.Secret
		set := func(k string, val any) { next[k], _ = json.Marshal(val) }
		switch mode {
		case "credential", "newcred":
			set("credentialId", credID)
			delete(next, "keyId") // the credential's login replaces it; left behind it would pin the key
			bound(next)
		case "key":
			delete(next, "credentialId")
			set("auth", "key")
			set("keyId", f.Get("key"))
			bound(next)
		case "password":
			delete(next, "credentialId")
			delete(next, "keyId")
			set("auth", "password")
			pw := f.Get("password")
			secret = &pw
			bound(next)
		}
		if user != "" && (mode == "key" || mode == "password") {
			set("user", user)
		}
		if (mode == "key" || mode == "password") && strings.TrimSpace(str(next, "user")) == "" {
			// It logged in as its credential's user: keep that user, as NextShell does when a credential goes.
			if cu := strings.TrimSpace(str(c.raw["credential:"+str(data, "credentialId")], "user")); cu != "" {
				set("user", cu)
			} else {
				bad("「" + str(data, "name") + "」没有用户名：请在“用户”里填写")
				return
			}
		}
		switch proxy {
		case "keep":
		case "":
			delete(next, "proxyId")
		default:
			set("proxyId", proxy)
		}
		raw, _ := json.Marshal(next)
		changes = append(changes, syncapi.Change{Kind: "connection", ID: id, BaseRevision: rec.Revision, Data: raw, Secret: secret})
		names = append(names, str(data, "name"))
	}
	if len(names) == 0 {
		bad("请至少勾选一台主机")
		return
	}
	res, _, e := s.Store.PushVia(sp.ID, v.Account, store.ViaWeb, changes)
	if e != nil {
		s.internal(w, e)
		return
	}
	done, conflicts, failed := 0, 0, 0
	for _, x := range res {
		if x.Kind != "connection" {
			if x.Status != syncapi.StatusOK {
				bad("新凭据没有建成，什么都没改：请重试")
				return
			}
			continue
		}
		switch x.Status {
		case syncapi.StatusOK:
			done++
		case syncapi.StatusConflict:
			conflicts++
		default:
			failed++
		}
	}
	msg := fmt.Sprintf("已为 %d 台主机设置登录方式", done)
	if conflicts > 0 {
		msg += fmt.Sprintf("；%d 台在这期间被别人改过，没有动它们，请再设置一次", conflicts)
	}
	if failed > 0 {
		msg += fmt.Sprintf("；%d 台被拒绝", failed)
	}
	s.done(w, r, "/s/"+sp.ID, msg)
}
