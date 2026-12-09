package web

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"nextshell.dev/v2/syncapi"
)

func TestSharedCommands(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	st.SetViewers(ops.ID, []string{account(st, "bob").ID})
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	cmds := "/s/" + ops.ID + "/commands"
	if _, page := a.post(cmds, url.Values{"csrf": {tok}, "name": {"重启服务"}, "group": {"排障"}, "command": {"systemctl restart [#svc]\r\n"}}); !strings.Contains(page, "已保存命令 重启服务") || !strings.Contains(page, "模板") {
		t.Fatal("save")
	}
	if code, page := a.post(cmds, url.Values{"csrf": {tok}, "name": {"x"}, "command": {"  "}}); code != 400 || !strings.Contains(page, "请填写命令内容") {
		t.Fatal(code)
	}
	recs, _ := st.Records(ops.ID)
	var m map[string]any
	json.Unmarshal(recs[0].Data, &m)
	if m["command"] != "systemctl restart [#svc]" || m["isTemplate"] != true || m["appendCr"] != false || m["group"] != "排障" {
		t.Fatal(m) // no enter: the checkbox was not sent
	}
	// Edit keeps fields NextShell set that the form does not show.
	m["color"] = "x"
	raw, _ := json.Marshal(m)
	st.Push(ops.ID, account(st, "alice"), syncapiChange(recs[0].ID, recs[0].Revision, raw))
	r, _, _ := st.Record(ops.ID, "command", recs[0].ID)
	a.post(cmds, url.Values{"csrf": {tok}, "id": {r.ID}, "revision": {itoa(r.Revision)}, "name": {"重启服务"}, "command": {"uptime"}, "enter": {"1"}})
	r, _, _ = st.Record(ops.ID, "command", r.ID)
	if !strings.Contains(string(r.Data), `"color":"x"`) || strings.Contains(string(r.Data), "isTemplate") || strings.Contains(string(r.Data), "appendCr") {
		t.Fatalf("%s", r.Data)
	}
	// Bob reads and copies, nothing more.
	b := open(t, base)
	b.login("bob", "bob-password")
	if _, page := b.get(cmds); !strings.Contains(page, "uptime") || strings.Contains(page, "新建命令") {
		t.Fatal("member view")
	}
	if code, _ := b.post(cmds+"/"+r.ID+"/delete", url.Values{"csrf": {b.csrf()}}); code != 403 {
		t.Fatal("member deleted", code)
	}
	if _, page := a.get(cmds + "?q=nothing"); !strings.Contains(page, "没有匹配「nothing」的命令") {
		t.Fatal("search")
	}
	if _, page := a.post(cmds+"/"+r.ID+"/delete", url.Values{"csrf": {tok}}); !strings.Contains(page, "已删除命令 重启服务") {
		t.Fatal("delete")
	}
}

func syncapiChange(id string, rev int64, data []byte) []syncapi.Change {
	return []syncapi.Change{{Kind: "command", ID: id, BaseRevision: rev, Data: data}}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
