package web

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"nextshell.dev/v2/syncapi"
)

// Saved commands of a space: the runbook a team shares. NextShell sends them to a terminal; [#name]
// placeholders are its templates, filled in when sent. Members read and copy them.

type commandView struct {
	ID, Name, Group, Text, Description string
	Template, NoEnter                  bool
	Revision                           int64
	UpdatedAt, UpdatedBy               string
}

type commandGroup struct {
	Name     string
	Commands []commandView
}

type commandsData struct {
	Space    navSpace
	Writable bool
	Groups   []commandGroup
	Total    int
	Edit     commandView
	Query    string
}

func (c *contents) commands() []commandView {
	var out []commandView
	for id, m := range c.raw {
		kind, rid, _ := strings.Cut(id, ":")
		if kind != "command" {
			continue
		}
		r := c.recs[id]
		var tpl bool
		var enter *bool
		json.Unmarshal(m["isTemplate"], &tpl)
		json.Unmarshal(m["appendCr"], &enter)
		out = append(out, commandView{ID: rid, Name: str(m, "name"), Group: str(m, "group"), Text: str(m, "command"), Description: str(m, "description"),
			Template: tpl, NoEnter: enter != nil && !*enter, Revision: r.Revision, UpdatedAt: r.UpdatedAt, UpdatedBy: r.UpdatedBy.Name})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group < out[j].Group
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func (s *Server) commandsPage(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.space(w, r, v)
	if !ok {
		return
	}
	s.showCommands(w, r, v, sp.ID, http.StatusOK, "", nil)
}

func (s *Server) showCommands(w http.ResponseWriter, r *http.Request, v session, space string, status int, msg string, form *commandView) {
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
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	d := commandsData{Space: navSpace{ID: sp.ID, Name: spaceName(sp), Locked: !writable(v, sp)}, Writable: writable(v, sp), Query: q}
	want := r.URL.Query().Get("edit")
	for _, cm := range c.commands() {
		if cm.ID == want {
			d.Edit = cm
		}
		if q != "" && !strings.Contains(strings.ToLower(cm.Name+"\n"+cm.Text+"\n"+cm.Description+"\n"+cm.Group), q) {
			continue
		}
		d.Total++
		if n := len(d.Groups); n == 0 || d.Groups[n-1].Name != cm.Group {
			d.Groups = append(d.Groups, commandGroup{Name: cm.Group})
		}
		g := &d.Groups[len(d.Groups)-1]
		g.Commands = append(g.Commands, cm)
	}
	if form != nil {
		d.Edit = *form
	}
	s.render(w, r, status, "commands", v, page{Title: "命令 · " + d.Space.Name, Error: msg, Data: d})
}

func (s *Server) saveCommand(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	f := r.PostForm
	cm := commandView{ID: f.Get("id"), Name: strings.TrimSpace(f.Get("name")), Group: strings.TrimSpace(f.Get("group")), Text: strings.TrimRight(f.Get("command"), " \r\n\t"),
		Description: strings.TrimSpace(f.Get("description")), NoEnter: f.Get("enter") != "1"}
	cm.Text = strings.ReplaceAll(cm.Text, "\r\n", "\n")
	cm.Revision, _ = strconv.ParseInt(f.Get("revision"), 10, 64)
	bad := func(msg string) { s.showCommands(w, r, v, sp.ID, http.StatusBadRequest, msg, &cm) }
	switch {
	case cm.Name == "" || len(cm.Name) > 200:
		bad("请填写命令名称（200 字以内）")
		return
	case strings.TrimSpace(cm.Text) == "" || len(cm.Text) > 64<<10:
		bad("请填写命令内容")
		return
	case len(cm.Group) > 200 || len(cm.Description) > 2000:
		bad("分组或说明太长了")
		return
	}
	data := map[string]json.RawMessage{}
	if cm.ID == "" {
		cm.ID = uuid.NewString()
		data["createdAt"], _ = json.Marshal(now())
	} else {
		rec, ok, e := s.Store.Record(sp.ID, "command", cm.ID)
		if e != nil {
			s.internal(w, e)
			return
		}
		if !ok || json.Unmarshal(rec.Data, &data) != nil {
			bad("这条命令刚被删除了")
			return
		}
	}
	set := func(k string, val any) { data[k], _ = json.Marshal(val) }
	set("id", cm.ID)
	set("name", cm.Name)
	set("group", cm.Group)
	set("command", cm.Text)
	if cm.Description == "" {
		delete(data, "description")
	} else {
		set("description", cm.Description)
	}
	// [#word] makes a template, as NextShell reads it.
	if cm.Template = strings.Contains(cm.Text, "[#") && placeholderRE.MatchString(cm.Text); cm.Template {
		set("isTemplate", true)
	} else {
		delete(data, "isTemplate")
	}
	if cm.NoEnter {
		set("appendCr", false)
	} else {
		delete(data, "appendCr")
	}
	raw, _ := json.Marshal(data)
	msg, e := s.push(sp, v, syncapi.Change{Kind: "command", ID: cm.ID, BaseRevision: cm.Revision, Data: raw})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		bad(msg)
		return
	}
	s.done(w, r, "/s/"+sp.ID+"/commands#cmd-"+cm.ID, "已保存命令 "+cm.Name)
}

func (s *Server) deleteCommand(w http.ResponseWriter, r *http.Request, v session) {
	sp, ok := s.writableSpace(w, r, v)
	if !ok {
		return
	}
	rec, ok, e := s.Store.Record(sp.ID, "command", r.PathValue("id"))
	if e != nil {
		s.internal(w, e)
		return
	}
	back := "/s/" + sp.ID + "/commands"
	if !ok {
		s.done(w, r, back, "这条命令已经不在了")
		return
	}
	msg, e := s.push(sp, v, syncapi.Change{Kind: "command", ID: rec.ID, BaseRevision: rec.Revision, Deleted: true})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg == "" {
		msg = "已删除命令 " + recordName(rec.Data)
	}
	s.done(w, r, back, msg)
}

func recordName(data json.RawMessage) string {
	var m struct{ Name string }
	json.Unmarshal(data, &m)
	return m.Name
}
