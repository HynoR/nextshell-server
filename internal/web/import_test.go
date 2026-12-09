package web

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"testing"

	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

// upload posts files as a browser posts a form with file inputs: each file under its field, with the
// filename the browser would send.
func (b *browser) upload(path string, fields url.Values, files map[string][][2]string) (int, string) {
	b.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, vs := range fields {
		for _, v := range vs {
			mw.WriteField(k, v)
		}
	}
	for field, fs := range files {
		for _, f := range fs {
			h := textproto.MIMEHeader{}
			h.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, field, f[0]))
			h.Set("Content-Type", "application/octet-stream")
			w, _ := mw.CreatePart(h)
			io.WriteString(w, f[1])
		}
	}
	mw.Close()
	req, _ := http.NewRequest("POST", b.base+path, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, e := b.c.Do(req)
	if e != nil {
		b.t.Fatal(e)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, html.UnescapeString(string(raw))
}

func finalShellPassword(t *testing.T) (encoded, plain string) {
	b, e := os.ReadFile("../../../NextShell/v2/internal/exchange/testdata/v1-vectors.json")
	if e != nil {
		t.Skip("NextShell's test vectors are not beside this repository")
	}
	var v struct {
		Finals []struct{ Encoded, Plaintext string }
	}
	json.Unmarshal(b, &v)
	return v.Finals[0].Encoded, v.Finals[0].Plaintext
}

func fsConn(name, host, extra string) string {
	return `{"name":"` + name + `","host":"` + host + `","port":22,"user_name":"root","authentication_type":1` + extra + `}`
}

func TestFinalShellImportThenOneStepLogin(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	enc, plain := finalShellPassword(t)
	alice := account(st, "alice")
	// One host is already in the space: it is not imported twice.
	have, _ := json.Marshal(map[string]any{"id": "", "name": "old-web", "host": "10.0.0.1", "port": 22, "user": "root", "auth": "password"})
	st.Push(ops.ID, alice, []syncapi.Change{{Kind: "connection", ID: "4f1c1c66-1111-4a4a-9b9b-000000000001", Data: have}})

	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	imp := "/s/" + ops.ID + "/import"

	// The whole FinalShell folder, as a browser that keeps paths sends it.
	code, page := a.upload(imp, url.Values{"csrf": {tok}}, map[string][][2]string{"folder": {
		{"finalshell/config.json", `{"theme":"dark"}`},
		{"finalshell/logs/app.log", "noise"},
		{"finalshell/conn/a_connect_config.json", fsConn("web1", "10.0.0.1", "")},
		{"finalshell/conn/a2_connect_config.json", fsConn("web2", "10.0.0.2", `,"password":"`+enc+`"`)},
		{"finalshell/conn/生产/db/b_connect_config.json", fsConn("db1", "10.0.1.1", `,"secret_key_id":"k9"`)},
		{"finalshell/conn/生产/c_connect_config.json", fsConn("cache", "10.0.1.2", "")},
	}})
	if code != 200 || !strings.Contains(page, "确认导入 4 台主机") || !strings.Contains(page, "1 台缺密钥") || !strings.Contains(page, "1 台空间里已有") {
		t.Fatal(code, between(page, "<main", "</form>"))
	}
	// Another account cannot use alice's preview.
	b := open(t, base)
	b.login("bob", "bob-password")
	token := strings.TrimPrefix(between(page, `action="`+imp+`/`, `"`), "")
	if token == "" {
		t.Fatal("no token")
	}
	if code, _ := b.get(imp + "/" + token); code != 404 {
		t.Fatal("bob reached alice's preview", code) // bob cannot see ops at all
	}

	code, page = a.post(imp+"/"+token, url.Values{"csrf": {tok}, "new_folder": {"FinalShell 导入"}, "dupes": {"skip"}})
	if code != 200 || !strings.Contains(page, "已从 FinalShell 导入 3 台主机，跳过 1 台已有的") || !strings.Contains(page, "批量设置登录") {
		t.Fatal(code, between(page, "<main", "</table>"))
	}
	recs, _ := st.Records(ops.ID)
	folders, hosts := map[string]string{}, map[string]syncapi.Record{}
	for _, r := range recs {
		var m map[string]any
		json.Unmarshal(r.Data, &m)
		switch r.Kind {
		case "folder":
			folders[r.ID] = m["name"].(string)
		case "connection":
			hosts[m["name"].(string)] = r
		}
	}
	if len(folders) != 3 { // FinalShell 导入 / 生产 / db
		t.Fatal(folders)
	}
	if r := hosts["web2"]; r.Secret == nil || *r.Secret != plain {
		t.Fatal("FinalShell password not carried over")
	}
	var db1 map[string]any
	json.Unmarshal(hosts["db1"].Data, &db1)
	if db1["auth"] != "key" || db1["needsKeyRebind"] != true || folders[db1["folderId"].(string)] != "db" {
		t.Fatal(db1)
	}
	// The preview is used up.
	if _, page = a.get(imp + "/" + token); !strings.Contains(page, "已过期") {
		t.Fatal("preview reusable")
	}

	// The batch page lists those that lack something: db1 (key), cache (no password); web2 is fine.
	_, page = a.get("/s/" + ops.ID + "/batch?need=1")
	if !strings.Contains(page, "db1") || !strings.Contains(page, "cache") || strings.Contains(page, ">web2<") {
		t.Fatal(between(page, "<main", "</table>"))
	}
	// One step: a new credential for both.
	code, page = a.post("/s/"+ops.ID+"/batch", url.Values{"csrf": {tok}, "host": {hosts["db1"].ID, hosts["cache"].ID}, "mode": {"newcred"},
		"cred_name": {"prod-root"}, "cred_user": {"root"}, "cred_auth": {"password"}, "cred_password": {"Pr0d-secret"}, "proxy": {"keep"}})
	if code != 200 || !strings.Contains(page, "已为 2 台主机设置登录方式") {
		t.Fatal(code, between(page, "<main", "</div>"))
	}
	if !strings.Contains(page, "<b>1</b> 台主机还缺密钥或密码") { // old-web, which had no password before
		t.Fatal("hosts still flagged after the batch:", between(page, `class="banner"`, "</div>"))
	}
	db, _, _ := st.Record(ops.ID, "connection", hosts["db1"].ID)
	if strings.Contains(string(db.Data), "needsKeyRebind") || !strings.Contains(string(db.Data), "credentialId") {
		t.Fatalf("%s", db.Data)
	}
	// The log has the import and the batch.
	_, page = a.get("/admin/log")
	if !strings.Contains(page, "从 FinalShell 导入") || !strings.Contains(page, "新建凭据「prod-root」") {
		t.Fatal("log")
	}

	// A zip of the conn folder, imported again with nothing new: all skipped.
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, _ := zw.Create("conn/a2_connect_config.json")
	io.WriteString(w, fsConn("web2", "10.0.0.2", ""))
	zw.Close()
	_, page = a.upload(imp, url.Values{"csrf": {tok}}, map[string][][2]string{"files": {{"conn.zip", z.String()}}})
	token = between(page, `action="`+imp+`/`, `"`)
	if _, page = a.post(imp+"/"+token, url.Values{"csrf": {tok}, "new_folder": {"FinalShell 导入"}}); !strings.Contains(page, "没有导入：1 台主机这个空间里都已经有了") {
		t.Fatal(between(page, "<main", "</div>"))
	}

	// Files only by name, with panel.js's paths beside them, one a line, as a browser submits them (CRLF).
	_, page = a.upload(imp, url.Values{"csrf": {tok}, "paths": {"conn/x/n_connect_config.json\r\nconn/y/m_connect_config.json"}}, map[string][][2]string{"folder": {
		{"n_connect_config.json", fsConn("n1", "10.9.9.9", "")}, {"m_connect_config.json", fsConn("m1", "10.9.9.8", "")}}})
	if !strings.Contains(page, "确认导入 2 台主机") {
		t.Fatal("paths with CRLF:", between(page, "<h1>", "</h1>"))
	}
	token = between(page, `action="`+imp+`/`, `"`)
	a.post(imp+"/"+token, url.Values{"csrf": {tok}, "new_folder": {""}})
	c, _ := (&Server{Store: st}).contents(ops.ID)
	for _, h := range c.hosts {
		if h.Name == "n1" && (c.folders[h.FolderID] == nil || c.folders[h.FolderID].Name != "x") {
			t.Fatal("paths ignored")
		}
	}

	// Nothing FinalShell in it.
	if code, page = a.upload(imp, url.Values{"csrf": {tok}}, map[string][][2]string{"files": {{"x.json", `{"a":1}`}}}); code != 400 || !strings.Contains(page, "没有找到 FinalShell 的连接") {
		t.Fatal(code)
	}
	// Bob may not import into ops (he cannot see it) nor into... his own space, yes he may.
	bs := spaceOf(t, st, account(st, "bob").ID)
	if code, _ := b.upload("/s/"+ops.ID+"/import", url.Values{"csrf": {b.csrf()}}, nil); code != 404 {
		t.Fatal(code)
	}
	if code, page = b.upload("/s/"+bs.ID+"/import", url.Values{"csrf": {b.csrf()}}, map[string][][2]string{"files": {{"a.json", fsConn("mine", "10.1.1.1", "")}}}); code != 200 || !strings.Contains(page, "确认导入 1 台主机") {
		t.Fatal("own space", code)
	}
	_ = store.ViaWeb
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	if j := strings.Index(s, b); j >= 0 {
		return s[:j]
	}
	return s
}
