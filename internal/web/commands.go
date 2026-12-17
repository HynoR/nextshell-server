package web

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/store"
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

type commandsData struct {
	Space    navSpace
	Writable bool
	List     list
	Commands []commandView
	Groups   []string // to filter by
	Total    int      // in the space
	Edit     commandView
	Open     bool // Edit is an existing command
	New      bool
}

// noGroup is the group filter's value for commands outside any: no group can have it, names are trimmed.
const noGroup = " "

func (d commandsData) Group() string   { return d.List.Keep.Get("group") }
func (d commandsData) NoGroup() string { return noGroup }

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
		return byName(out[i].Name, out[i].ID, out[j].Name, out[j].ID)
	})
	return out
}

func (s *Server) commandsPage(w http.ResponseWriter, r *http.Request, v session) {
	if sp, ok := s.space(w, r, v); ok {
		s.showCommands(w, r, v, sp, http.StatusOK, "", nil)
	}
}

// showCommands renders the page; form, when given, is what was typed into a form that failed.
func (s *Server) showCommands(w http.ResponseWriter, r *http.Request, v session, sp store.Space, status int, msg string, form *commandView) {
	c, e := s.contents(sp.ID)
	if e != nil {
		s.internal(w, e)
		return
	}
	d := commandsData{Space: navOf(v, sp), Writable: writable(v, sp), List: newList(r, "/s/"+sp.ID+"/commands", "条", "q")}
	d.List.What = "命令"
	group := state(r).Get("group")
	if group != "" {
		d.List.Keep.Set("group", group) // as it is: noGroup must not be trimmed away
	}
	open := r.URL.Query().Get("open")
	if open == "" {
		open = r.URL.Query().Get("edit") // how links named it before
	}
	if form != nil {
		open = form.ID
	}
	for _, cm := range c.commands() {
		d.Total++
		if n := len(d.Groups); n == 0 || d.Groups[n-1] != cm.Group {
			d.Groups = append(d.Groups, cm.Group)
		}
		if cm.ID == open {
			d.Edit, d.Open = cm, true
		}
		if group != "" && cm.Group != strings.TrimSpace(group) || !contains(d.List.Keep.Get("q"), cm.Name, cm.Text, cm.Description, cm.Group) {
			continue
		}
		d.Commands = append(d.Commands, cm)
	}
	if form != nil {
		if d.Edit = *form; !d.Open { // it is gone: what was typed can still be saved as a new one
			d.Edit.ID, d.Edit.Revision, d.New = "", 0, true
		}
	} else {
		d.New = d.Writable && r.URL.Query().Get("new") != ""
	}
	from, to := d.List.cut(len(d.Commands))
	d.Commands = d.Commands[from:to]
	s.render(w, r, status, "commands", v, page{Title: "命令 · " + d.Space.Name, Section: "commands", Error: msg, Data: d})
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
	bad := func(msg string) { s.showCommands(w, r, v, sp, http.StatusBadRequest, msg, &cm) }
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
	id := cm.ID
	if id == "" {
		id = uuid.NewString()
		data["createdAt"], _ = json.Marshal(now())
	} else {
		rec, ok, e := s.Store.Record(sp.ID, "command", id)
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
	set("id", id)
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
	msg, e := s.push(sp, v, syncapi.Change{Kind: "command", ID: id, BaseRevision: cm.Revision, Data: raw})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		bad(msg)
		return
	}
	s.done(w, r, back(r, "/s/"+sp.ID+"/commands"), "已保存命令 "+cm.Name)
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
	list := back(r, "/s/"+sp.ID+"/commands")
	if !ok {
		s.refuse(w, r, list, "这条命令已经不在了")
		return
	}
	msg, e := s.push(sp, v, syncapi.Change{Kind: "command", ID: rec.ID, BaseRevision: rec.Revision, Deleted: true})
	if e != nil {
		s.internal(w, e)
		return
	}
	if msg != "" {
		s.refuse(w, r, list, msg)
		return
	}
	s.done(w, r, list, "已删除命令 "+recordName(rec.Data))
}

func recordName(data json.RawMessage) string {
	var m struct{ Name string }
	json.Unmarshal(data, &m)
	return m.Name
}
