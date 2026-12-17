package web

import (
	"log"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

// What admins manage: accounts, shared spaces, and the logs.

// Accounts.

type accountRow struct {
	store.Account
	store.AccountUse
	Self bool
}

// Sees is what shared spaces the account can see.
func (a accountRow) Sees() string {
	switch {
	case a.Role == syncapi.RoleAdmin:
		return "全部共享空间"
	case len(a.Spaces) == 0:
		return "还没有"
	}
	return strings.Join(a.Spaces, "、")
}

// accountForm is a form of the accounts page that failed: whose drawer (none: a new account), which of
// its forms, and what was typed, passwords aside.
type accountForm struct{ Open, Which, Name, Role, Confirm string }

type accountsData struct {
	List list
	Rows []accountRow
	Open *accountRow
	New  bool
	Form accountForm
	// What the admin can prove themselves with, for taking off someone's second factors.
	NeedCode, ByPasskey bool
}

const accountsPath = "/admin/accounts"

func (s *Server) accountsPage(w http.ResponseWriter, r *http.Request, v session) {
	s.showAccounts(w, r, v, http.StatusOK, "", nil)
}

func (s *Server) showAccounts(w http.ResponseWriter, r *http.Request, v session, status int, msg string, form *accountForm) {
	all, e := s.Store.Accounts()
	if e != nil {
		s.internal(w, e)
		return
	}
	uses, e := s.Store.AccountUses()
	if e != nil {
		s.internal(w, e)
		return
	}
	d := accountsData{List: newList(r, accountsPath, "个", "q")}
	d.List.What = "账号"
	open := r.URL.Query().Get("open")
	d.New = r.URL.Query().Get("new") != ""
	if form != nil {
		d.Form, open, d.New = *form, form.Open, form.Open == ""
	}
	for _, a := range all {
		row := accountRow{Account: a, Self: a.ID == v.Account.ID}
		if u := uses[a.ID]; u != nil {
			row.AccountUse = *u
		}
		if a.Name == open {
			d.Open = &row
		}
		if contains(d.List.Keep.Get("q"), a.Name) {
			d.Rows = append(d.Rows, row)
		}
	}
	from, to := d.List.cut(len(d.Rows))
	d.Rows = d.Rows[from:to]
	if o := d.Open; o != nil && !o.Self && (o.TwoStep || o.Passkeys > 0) {
		if d.NeedCode, d.ByPasskey, e = s.proofWays(r, v); e != nil {
			s.internal(w, e)
			return
		}
	}
	s.render(w, r, status, "accounts", v, page{Title: "账号", Section: "accounts", Error: msg, Passkey: d.ByPasskey, Data: d})
}

func (s *Server) addAccount(w http.ResponseWriter, r *http.Request, v session) {
	name, role := strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("role")
	if _, e := s.Store.AddAccount(name, r.PostFormValue("password"), role); e != nil {
		s.showAccounts(w, r, v, http.StatusBadRequest, "没有新建："+e.Error(), &accountForm{Name: name, Role: role})
		return
	}
	s.audit(v, "account.add", "", name, roleNames[role])
	s.done(w, r, back(r, accountsPath, param{"open", name}), "已新建账号 "+name)
}

func (s *Server) setRole(w http.ResponseWriter, r *http.Request, v session) {
	name, role := r.PathValue("name"), r.PostFormValue("role")
	bad := func(msg string) {
		s.showAccounts(w, r, v, http.StatusBadRequest, msg, &accountForm{Open: name, Which: "role", Role: role})
	}
	if name == v.Account.Name {
		bad("不能改自己的角色，请让另一位管理员来改")
		return
	}
	if e := s.Store.SetRole(name, role); e != nil {
		bad(e.Error())
		return
	}
	s.audit(v, "account.role", "", name, roleNames[role])
	s.done(w, r, back(r, accountsPath, param{"open", name}), name+" 的角色已改")
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request, v session) {
	name := r.PathValue("name")
	if e := s.Store.SetPassword(name, r.PostFormValue("password")); e != nil {
		s.showAccounts(w, r, v, http.StatusBadRequest, "没有修改："+e.Error(), &accountForm{Open: name, Which: "password"})
		return
	}
	s.audit(v, "account.password", "", name, "")
	if name == v.Account.Name {
		s.done(w, r, "/login", "密码已修改，请重新登录")
		return
	}
	s.done(w, r, back(r, accountsPath, param{"open", name}), "已重设 "+name+" 的密码，它的设备都已退出登录")
}

func (s *Server) deleteAccount(w http.ResponseWriter, r *http.Request, v session) {
	name, typed := r.PathValue("name"), strings.TrimSpace(r.PostFormValue("confirm"))
	bad := func(msg string) {
		s.showAccounts(w, r, v, http.StatusBadRequest, msg, &accountForm{Open: name, Which: "delete", Confirm: typed})
	}
	switch {
	case name == v.Account.Name:
		bad("不能删除自己，请让另一位管理员来删")
		return
	case typed != name:
		bad("没有删除：请输入账号名确认")
		return
	}
	a, e := s.Store.DeleteAccount(name)
	if e != nil {
		bad("没有删除：" + e.Error())
		return
	}
	s.audit(v, "account.delete", "", name, roleNames[a.Role])
	s.done(w, r, back(r, accountsPath), "已删除账号 "+name+"：它的私人空间、设备和登录都已清除")
}

// Shared spaces. A space's drawer has an address of its own, /admin/spaces/<id>.

type sharedSpace struct {
	store.Space
	Hosts   int
	Viewers []string
}

type memberChoice struct {
	store.Account
	Checked bool
}

type spaceForm struct {
	Open, Which, Name, Confirm string
	Viewers                    []string
}

type spacesData struct {
	List    list
	Rows    []sharedSpace
	Open    *sharedSpace
	Members []memberChoice
	Admins  []string
	New     bool
	Form    spaceForm
}

const spacesPath = "/admin/spaces"

func (s *Server) spacesPage(w http.ResponseWriter, r *http.Request, v session) {
	s.showSpaces(w, r, v, http.StatusOK, "", nil)
}

// showSpaces renders the list with the drawer of the space in the path, or of form, open.
func (s *Server) showSpaces(w http.ResponseWriter, r *http.Request, v session, status int, msg string, form *spaceForm) {
	all, e := s.Store.Spaces()
	if e != nil {
		s.internal(w, e)
		return
	}
	d := spacesData{List: newList(r, spacesPath, "个", "q"), New: r.URL.Query().Get("new") != ""}
	d.List.What = "共享空间"
	open := r.PathValue("space")
	if form != nil {
		d.Form, open, d.New = *form, form.Open, form.Open == ""
	}
	sort.Slice(all, func(i, j int) bool { return byName(all[i].Name, all[i].ID, all[j].Name, all[j].ID) })
	for _, sp := range all {
		if sp.Owner != "" {
			continue
		}
		if contains(d.List.Keep.Get("q"), sp.Name) {
			d.Rows = append(d.Rows, sharedSpace{Space: sp})
		}
		if sp.ID == open {
			row := sharedSpace{Space: sp}
			if e = s.fillSpace(&row); e == nil {
				d.Open = &row
				e = s.fillChoices(&d)
			}
		}
		if e != nil {
			s.internal(w, e)
			return
		}
	}
	from, to := d.List.cut(len(d.Rows))
	d.Rows = d.Rows[from:to]
	for i := range d.Rows {
		if e = s.fillSpace(&d.Rows[i]); e != nil {
			s.internal(w, e)
			return
		}
	}
	title := "共享空间"
	if d.Open != nil {
		title = d.Open.Name + " · " + title
	}
	s.render(w, r, status, "spaces", v, page{Title: title, Section: "spaces", Error: msg, Data: d})
}

// fillSpace reads what the list shows beside a space's name.
func (s *Server) fillSpace(sp *sharedSpace) error {
	vs, e := s.Store.Viewers(sp.ID)
	if e != nil {
		return e
	}
	for _, a := range vs {
		// One made an admin since sees every space, not just the ones ticked.
		if a.Role != syncapi.RoleAdmin {
			sp.Viewers = append(sp.Viewers, a.Name)
		}
	}
	c, e := s.Store.Counts(sp.ID)
	sp.Hosts = c["connection"]
	return e
}

// fillChoices lists who the open space can be shown to.
func (s *Server) fillChoices(d *spacesData) error {
	all, e := s.Store.Accounts()
	if e != nil {
		return e
	}
	for _, a := range all {
		if a.Role == syncapi.RoleAdmin {
			d.Admins = append(d.Admins, a.Name)
		} else {
			d.Members = append(d.Members, memberChoice{a, slices.Contains(d.Open.Viewers, a.Name)})
		}
	}
	return nil
}

func (s *Server) createSpace(w http.ResponseWriter, r *http.Request, v session) {
	sp, e := s.Store.CreateSpace(r.PostFormValue("name"))
	if store.IsBadName(e) {
		s.showSpaces(w, r, v, http.StatusBadRequest, "空间名不能为空（200 字以内）", &spaceForm{Name: r.PostFormValue("name")})
		return
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "space.create", sp.Name, "", "")
	s.done(w, r, spacesPath+"/"+sp.ID, "已新建空间。勾选能看见它的员工；管理员都能看见。")
}

func (s *Server) sharedSpace(w http.ResponseWriter, r *http.Request, v session) (store.Space, bool) {
	sp, ok, e := s.Store.Space(r.PathValue("space"))
	if e != nil {
		s.internal(w, e)
		return sp, false
	}
	if !ok || sp.Owner != "" {
		s.render(w, r, http.StatusNotFound, "error", v, page{Title: "找不到空间", Section: "spaces", Message: "没有这个共享空间。"})
		return sp, false
	}
	return sp, true
}

func (s *Server) spaceAdminPage(w http.ResponseWriter, r *http.Request, v session) {
	if _, ok := s.sharedSpace(w, r, v); ok {
		s.showSpaces(w, r, v, http.StatusOK, "", nil)
	}
}

func (s *Server) renameSpace(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.sharedSpace(w, r, v)
	if !ok {
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if e := s.Store.RenameSpace(sp.ID, name); e != nil {
		if store.IsBadName(e) {
			s.showSpaces(w, r, v, http.StatusBadRequest, "空间名不能为空（200 字以内）", &spaceForm{Open: sp.ID, Which: "name", Name: name})
			return
		}
		s.internal(w, e)
		return
	}
	s.audit(v, "space.rename", name, "", "原名 "+sp.Name)
	s.done(w, r, back(r, spacesPath+"/"+sp.ID), "已改名")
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
		s.refuse(w, r, back(r, spacesPath+"/"+sp.ID), "有账号刚被删除，请重新勾选")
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
	s.done(w, r, back(r, spacesPath+"/"+sp.ID), "已保存可见范围")
}

func (s *Server) deleteSpace(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.sharedSpace(w, r, v)
	if !ok {
		return
	}
	if typed := strings.TrimSpace(r.PostFormValue("confirm")); typed != sp.Name {
		s.showSpaces(w, r, v, http.StatusBadRequest, "没有删除：请输入空间名确认", &spaceForm{Open: sp.ID, Which: "delete", Name: sp.Name, Confirm: typed})
		return
	}
	c, e := s.Store.Counts(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	if e := s.Store.DeleteSpace(sp.ID); e != nil {
		s.internal(w, e)
		return
	}
	s.audit(v, "space.delete", sp.Name, "", strconv.Itoa(c["connection"])+" 台主机")
	s.done(w, r, back(r, spacesPath), "已删除空间 "+sp.Name)
}

var roleNames = map[string]string{syncapi.RoleAdmin: "管理员", syncapi.RoleMember: "员工"}

// audit logs an admin operation; a failure to log is reported but does not undo it.
func (s *Server) audit(v session, action, space, target, detail string) {
	if e := s.Store.Audit(v.Account, store.AuditEntry{Via: store.ViaWeb, Action: action, Space: space, Target: target, Detail: detail}); e != nil {
		log.Printf("web: audit %s: %v", action, e)
	}
}

// The logs: who changed what, who signed in (security.go), and who opened web terminals. All are paged in the database, so only the
// entries shown are unsealed.

type span struct {
	Days string
	Name string
}

var spans = []span{{"", "全部时间"}, {"1", "最近 24 小时"}, {"7", "最近 7 天"}, {"30", "最近 30 天"}, {"90", "最近 90 天"}}

type logData struct {
	List     list
	Entries  []store.AuditEntry
	Sessions []store.TerminalEntry
	Logins   []store.LoginEntry
	Who      string
	Days     string
	Failed   bool
	Names    []string // accounts to choose from
}

func (d logData) Spans() []span { return spans }

// Filters is what the tabs carry over to the other log.
func (d logData) Filters() string {
	q := url.Values{}
	for _, k := range []string{"who", "days"} {
		if v := d.List.Keep.Get(k); v != "" {
			q.Set(k, v)
		}
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// logPage reads the filters and settles the page; names and count come from the log being shown.
func (s *Server) logPage(r *http.Request, path, unit string, names func() ([]string, error), count func(store.LogFilter) (int, error)) (d logData, f store.LogFilter, from int, err error) {
	d.List = newList(r, path, unit, "who", "days", "fail")
	keep := d.List.Keep
	if path != "/admin/logins" || keep.Get("fail") != "1" {
		keep.Del("fail")
	}
	d.Failed = keep.Get("fail") != ""
	f.Failed = d.Failed
	if !slices.ContainsFunc(spans, func(x span) bool { return x.Days == keep.Get("days") }) {
		keep.Del("days")
	}
	d.Who, d.Days = keep.Get("who"), keep.Get("days")
	f.Account = d.Who
	if n, _ := strconv.Atoi(d.Days); n > 0 {
		f.Since = s.Store.Now().Add(-time.Duration(n) * 24 * time.Hour)
	}
	if d.Names, err = names(); err != nil {
		return d, f, 0, err
	}
	if d.Who != "" && !slices.Contains(d.Names, d.Who) {
		d.Names = append(d.Names, d.Who)
	}
	n, err := count(f)
	from, _ = d.List.cut(n)
	return d, f, from, err
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request, v session) {
	d, f, from, e := s.logPage(r, "/admin/log", "条", s.Store.AuditNames, s.Store.AuditCount)
	if e == nil {
		d.Entries, e = s.Store.AuditPage(f, from, d.List.Size)
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	s.render(w, r, http.StatusOK, "audit", v, page{Title: "操作记录", Section: "log", Data: d})
}

func (s *Server) terminalLogPage(w http.ResponseWriter, r *http.Request, v session) {
	d, f, from, e := s.logPage(r, "/admin/terminal", "条", s.Store.TerminalNames, s.Store.TerminalCount)
	if e == nil {
		d.Sessions, e = s.Store.TerminalPage(f, from, d.List.Size)
	}
	if e != nil {
		s.internal(w, e)
		return
	}
	s.render(w, r, http.StatusOK, "terminal_log", v, page{Title: "终端记录", Section: "log", Data: d})
}
