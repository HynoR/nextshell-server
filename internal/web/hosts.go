package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

// The host page of a space: folders on the left, one table, and what can be done to the ticked hosts.

type chip struct{ Text, Clear string } // a filter in force and the link that lifts it

type folderForm struct {
	ID, Name, Parent string // no ID: a new folder below Parent
	Used             bool
}

type spaceData struct {
	Space       navSpace
	Writable    bool
	List        list
	Hosts       []host
	Tree        []*treeNode
	Loose       int // hosts outside any folder
	Total       int // hosts in the space
	Folder      *folder
	Folders     []*folder
	Form        folderForm
	Open        string // the open drawer: "new", "edit" or ""
	Chips       []chip
	Terminal    bool
	Lacking     int // hosts that cannot log in without someone typing a password, or with no key
	LackingKeys int
}

func (d spaceData) In() string { return d.List.Keep.Get("folder") }

func match(h host, q string) bool {
	return contains(q, h.Name, h.Host, h.User, h.Notes)
}

// contains reports whether one of the fields has q in it, whatever the case.
func contains(q string, fields ...string) bool {
	q = strings.ToLower(strings.TrimSpace(q))
	return q == "" || slices.ContainsFunc(fields, func(f string) bool { return strings.Contains(strings.ToLower(f), q) })
}

func (s *Server) spacePage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.space(w, r, v)
	if !ok {
		return
	}
	s.showSpace(w, r, v, sp, http.StatusOK, "", nil)
}

// usedBy are the filters that keep the hosts using one key, credential or proxy.
var usedBy = []struct {
	param, kind string
	of          func(host) string
}{
	{"key", "key", func(h host) string { return h.KeyID }},
	{"cred", "credential", func(h host) string { return h.CredentialID }},
	{"proxy", "proxy", func(h host) string { return h.ProxyID }},
}

// showSpace renders the host page; form, when given, is a folder form that failed.
func (s *Server) showSpace(w http.ResponseWriter, r *http.Request, v session, sp store.Space, status int, msg string, form *folderForm) {
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := spaceData{Space: navOf(v, sp), Writable: writable(v, sp), Total: len(c.hosts), Folders: c.sortedFolders(),
		List: newList(r, "/s/"+sp.ID, "台", "q", "folder", "need", "key", "cred", "proxy")}
	d.Terminal, _ = s.terminalAllowed(v, sp)
	keep := d.List.Keep
	at, in := c.folderFilter(keep.Get("folder"))
	if at == "" {
		keep.Del("folder")
	}
	tests := []func(host) bool{in, func(h host) bool { return match(h, keep.Get("q")) }}
	if keep.Get("need") != "" {
		keep.Set("need", "1")
		tests = append(tests, func(h host) bool { return h.Lacks != "" })
		d.Chips = append(d.Chips, chip{"缺密钥或密码", d.List.Filter("need", "")})
	}
	for _, u := range usedBy {
		id := keep.Get(u.param)
		if id == "" {
			continue
		}
		rec := c.raw[u.kind+":"+id]
		if rec == nil { // deleted since the link was made: showing nothing would be wrong, so show all
			keep.Del(u.param)
			continue
		}
		tests = append(tests, func(h host) bool { return u.of(h) == id })
		d.Chips = append(d.Chips, chip{"使用" + kindNames[u.kind] + "「" + str(rec, "name") + "」", d.List.Filter(u.param, "")})
	}
	var found []host
	for _, h := range c.hosts {
		if h.Lacks != "" {
			d.Lacking++
		}
		if h.Lacks == "key" {
			d.LackingKeys++
		}
		if !slices.ContainsFunc(tests, func(t func(host) bool) bool { return !t(h) }) {
			found = append(found, h)
		}
	}
	from, to := d.List.cut(len(found))
	d.Hosts = found[from:to]
	d.Tree, d.Loose = c.tree(at, func(id string) string { return d.List.Filter("folder", id) })
	d.Folder = c.folders[at]
	d.Form.Parent = strings.TrimPrefix(at, noFolder)
	if d.Writable {
		q := r.URL.Query()
		if form == nil && q.Get("edit") != "" && d.Folder != nil {
			form = &folderForm{ID: d.Folder.ID, Name: d.Folder.Name}
		}
		switch {
		case form != nil && form.ID != "":
			d.Open = "edit"
		case form != nil || q.Get("new") != "":
			d.Open = "new"
		}
		if form != nil {
			d.Form = *form
			if f := c.folders[form.ID]; f != nil {
				d.Form.Used = f.Used
			}
		}
	}
	if r.Method == http.MethodGet {
		setPlace(w, r, sp.ID, d.List.Back())
	}
	s.render(w, r, status, "space", v, page{Title: "主机 · " + d.Space.Name, Section: "hosts", Error: msg, Data: d})
}

// pick takes the hosts ticked on the host page to the page for what is to be done with them. Nothing is
// changed here: each of those pages shows the hosts and has a button of its own.
func (s *Server) pick(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	ids := r.PostForm["host"]
	if len(ids) == 0 {
		s.refuse(w, r, back(r, "/s/"+sp.ID), "请先勾选主机")
		return
	}
	switch do := r.PostFormValue("do"); do {
	case "login", "proxy":
		form := url.Values{"pick": ids, "host": ids, "back": {r.PostFormValue("back")}}
		if do == "proxy" {
			form.Set("mode", "keep")
		}
		s.showBatch(w, r, v, sp, http.StatusOK, "", form)
	case "move", "delete":
		s.showPicked(w, r, v, sp, do, ids, http.StatusOK, "")
	default:
		s.refuse(w, r, back(r, "/s/"+sp.ID), "没有这个操作")
	}
}

// toHosts answers a GET of an address that only takes forms (someone pressed Enter in the address bar
// after a form was refused).
func (s *Server) toHosts(w http.ResponseWriter, r *http.Request, v session) {
	http.Redirect(w, r, "/s/"+url.PathEscape(r.PathValue("space")), http.StatusSeeOther)
}

type pickedData struct {
	Space   navSpace
	Do      string // move or delete
	Hosts   []pickedHost
	Gone    int // ticked, but deleted since
	Folders []*folder
	Folder  string
	Back    string // the host list, with its state
	State   string // that state, for the form
}

type pickedHost struct {
	host
	Folder string
}

func (c *contents) folderLabel(h host) string {
	if f := c.folders[h.FolderID]; f != nil {
		return f.Path
	}
	return "未归类"
}

// picked are the hosts with the given IDs, in the order of the host list, and how many are gone.
func (c *contents) picked(ids []string) (out []pickedHost, gone int) {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	for _, h := range c.hosts {
		if want[h.ID] {
			out = append(out, pickedHost{h, c.folderLabel(h)})
		}
	}
	return out, len(want) - len(out)
}

// showPicked is the page for moving or deleting hosts: which ones, and the button that does it.
func (s *Server) showPicked(w http.ResponseWriter, r *http.Request, v session, sp store.Space, do string, ids []string, status int, msg string) {
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := pickedData{Space: navOf(v, sp), Do: do, Folders: c.sortedFolders(), Folder: r.PostFormValue("folder"), Back: back(r, "/s/"+sp.ID), State: r.PostFormValue("back")}
	d.Hosts, d.Gone = c.picked(ids)
	if len(d.Hosts) == 0 {
		if msg == "" {
			msg = "这些主机都已经不在了"
		}
		s.refuse(w, r, d.Back, msg)
		return
	}
	title := "移动到目录"
	if do == "delete" {
		title = "删除主机"
	}
	s.render(w, r, status, "picked", v, page{Title: title + " · " + d.Space.Name, Section: "hosts", Error: msg, Data: d})
}

// revisions are the host revisions a form was made from ("<id>:<revision>" each): a host on another
// revision by now was changed by someone else, and the store refuses to touch it.
func revisions(f url.Values) map[string]int64 {
	out := map[string]int64{}
	for _, field := range []string{"rev", "rest"} {
		for _, v := range f[field] {
			id, rev, _ := strings.Cut(v, ":")
			out[id], _ = strconv.ParseInt(rev, 10, 64)
		}
	}
	return out
}

func (s *Server) moveHosts(w http.ResponseWriter, r *http.Request, v session) {
	s.changePicked(w, r, v, "move")
}

func (s *Server) deleteHosts(w http.ResponseWriter, r *http.Request, v session) {
	s.changePicked(w, r, v, "delete")
}

// changePicked moves or deletes the hosts of a showPicked form in one push, each on the revision the
// page showed. Those that did not go through are shown again, by name, with the reason.
func (s *Server) changePicked(w http.ResponseWriter, r *http.Request, v session, do string) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	hosts, gone := c.picked(f["host"])
	if len(hosts) == 0 {
		msg := "请先勾选主机"
		if gone > 0 {
			msg = "这些主机都已经不在了"
		}
		s.refuse(w, r, back(r, "/s/"+sp.ID), msg)
		return
	}
	bad := func(msg string) { s.showPicked(w, r, v, sp, do, f["host"], http.StatusBadRequest, msg) }
	to, where := f.Get("folder"), "未归类"
	if do == "delete" {
		// The number the person agreed to: a form that did not come from the confirmation has none.
		if f.Get("confirm") != strconv.Itoa(len(f["host"])) {
			bad("还没有删除：请核对下面的主机再确认")
			return
		}
	} else if to == "" {
		bad("请选择要移到的目录")
		return
	} else if to != noFolder {
		if c.folders[to] == nil {
			bad("这个目录不在这个空间里，请重新选择")
			return
		}
		where = c.folders[to].Path
	}
	revs := revisions(f)
	var changes []syncapi.Change
	same := 0
	for _, h := range hosts {
		ch := syncapi.Change{Kind: "connection", ID: h.ID, BaseRevision: revs[h.ID], Deleted: do == "delete"}
		if do == "move" {
			if h.FolderID == to || to == noFolder && h.FolderID == "" {
				same++
				continue
			}
			ch.Data, ch.Secret = c.inOther(h.ID, strings.TrimPrefix(to, noFolder)), c.recs["connection:"+h.ID].Secret
		}
		changes = append(changes, ch)
	}
	if len(changes) == 0 {
		s.done(w, r, back(r, "/s/"+sp.ID), "这些主机本来就在「"+where+"」，没有要改的")
		return
	}
	res, _, e := s.Store.PushVia(sp.ID, v.Account, store.ViaWeb, changes)
	if e != nil {
		s.internal(w, e)
		return
	}
	t := tallyOf(res)
	msg := fmt.Sprintf("已把 %d 台主机移到「%s」", len(t.done), where)
	if do == "delete" {
		msg = fmt.Sprintf("已删除 %d 台主机", len(t.done))
	}
	if same > 0 {
		msg += fmt.Sprintf("；%d 台本来就在那里", same)
	}
	if gone > 0 {
		msg += fmt.Sprintf("；%d 台已经被别人删除", gone)
	}
	if left := append(t.conflicts, t.failed...); len(left) > 0 {
		s.showPicked(w, r, v, sp, do, left, http.StatusConflict, msg+t.trouble(c)+"。下面是没有动的主机")
		return
	}
	s.done(w, r, back(r, "/s/"+sp.ID), msg)
}

// inOther is host id's data with its folder changed and everything else, known or not, as it was.
func (c *contents) inOther(id, folder string) json.RawMessage {
	next := map[string]json.RawMessage{}
	for k, v := range c.raw["connection:"+id] {
		next[k] = v
	}
	delete(next, "folderId")
	if folder != "" {
		next["folderId"], _ = json.Marshal(folder)
	}
	raw, _ := json.Marshal(next)
	return raw
}

// tally sorts a push's host results.
type tally struct{ done, conflicts, failed []string } // host IDs

func tallyOf(res []syncapi.Result) (t tally) {
	for _, x := range res {
		switch {
		case x.Kind != "connection":
		case x.Status == syncapi.StatusOK:
			t.done = append(t.done, x.ID)
		case x.Status == syncapi.StatusConflict:
			t.conflicts = append(t.conflicts, x.ID)
		default:
			t.failed = append(t.failed, x.ID)
		}
	}
	return t
}

// trouble says which hosts did not go through, for the end of a notice; "" when all did.
func (t tally) trouble(c *contents) string {
	names := func(ids []string) string {
		var out []string
		for _, id := range ids {
			out = append(out, str(c.raw["connection:"+id], "name"))
		}
		return few(out)
	}
	msg := ""
	if len(t.conflicts) > 0 {
		msg += fmt.Sprintf("；%d 台在这期间被别人改过，没有动它们：%s", len(t.conflicts), names(t.conflicts))
	}
	if len(t.failed) > 0 {
		msg += fmt.Sprintf("；%d 台没能保存：%s", len(t.failed), names(t.failed))
	}
	return msg
}

// few names at most five things.
func few(names []string) string {
	if len(names) > 5 {
		return strings.Join(names[:5], "、") + fmt.Sprintf(" 等 %d 个", len(names))
	}
	return strings.Join(names, "、")
}
