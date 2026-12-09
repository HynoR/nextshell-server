package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"nextshell.dev/panel/internal/terminal"
	"nextshell.dev/v2/syncapi"
)

func TestBatchKeyPasswordAndProxy(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	alice := account(st, "alice")
	ids := []string{"4f1c1c66-1111-4a4a-9b9b-00000000000a", "4f1c1c66-1111-4a4a-9b9b-00000000000b"}
	for i, id := range ids {
		d, _ := json.Marshal(map[string]any{"id": id, "name": []string{"a", "b"}[i], "host": "10.0.0." + string(rune('1'+i)), "port": 22, "user": "admin",
			"auth": "key", "needsKeyRebind": true, "originalAuth": "key", "sourceKeyRef": map[string]string{"name": "fs"}, "tags": []string{"keep-me"}})
		st.Push(ops.ID, alice, []syncapi.Change{{Kind: "connection", ID: id, Data: d}})
	}
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	batch := "/s/" + ops.ID + "/batch"
	if _, page := a.get("/s/" + ops.ID); !strings.Contains(page, "<b>2</b> 台主机还缺密钥或密码，不能直接登录（其中 2 台缺密钥）") {
		t.Fatal("banner", between(page, "<main", "<table"))
	}

	// A proxy, then a key for both hosts, through the proxy, as user deploy.
	if _, page := a.post("/s/"+ops.ID+"/proxies", url.Values{"csrf": {tok}, "name": {"jump"}, "kind": {"socks5"}, "host": {"10.9.0.1"}, "port": {"1080"}, "user": {"p"}, "password": {"pp"}}); !strings.Contains(page, "已保存代理 jump") {
		t.Fatal("proxy")
	}
	private, _, _ := terminal.GenerateKey("ed25519", "")
	a.post("/s/"+ops.ID+"/keys", url.Values{"csrf": {tok}, "name": {"deploy"}, "private": {private}})
	c, _ := (&Server{Store: st}).contents(ops.ID)
	keyID, proxyID := c.keys[0].ID, c.proxies[0].ID
	if _, page := a.post(batch, url.Values{"csrf": {tok}, "host": ids, "mode": {"key"}, "key": {keyID}, "user": {"deploy"}, "proxy": {proxyID}}); !strings.Contains(page, "已为 2 台主机设置登录方式") {
		t.Fatal(between(page, "<main", "</form>"))
	}
	for _, id := range ids {
		r, _, _ := st.Record(ops.ID, "connection", id)
		var m map[string]any
		json.Unmarshal(r.Data, &m)
		if m["keyId"] != keyID || m["user"] != "deploy" || m["proxyId"] != proxyID || m["needsKeyRebind"] != nil || m["sourceKeyRef"] != nil || m["tags"] == nil {
			t.Fatal(m)
		}
	}
	// The proxy is in use now.
	if _, page := a.post("/s/"+ops.ID+"/proxies/"+proxyID+"/delete", url.Values{"csrf": {tok}}); !strings.Contains(page, "还在被使用") {
		t.Fatal("deleted a proxy in use")
	}

	// A password for one, connecting directly again.
	if _, page := a.post(batch, url.Values{"csrf": {tok}, "host": {ids[0]}, "mode": {"password"}, "password": {"s3cret"}, "proxy": {""}}); !strings.Contains(page, "已为 1 台主机设置登录方式") {
		t.Fatal("password")
	}
	r, _, _ := st.Record(ops.ID, "connection", ids[0])
	if r.Secret == nil || *r.Secret != "s3cret" || strings.Contains(string(r.Data), "keyId") || strings.Contains(string(r.Data), "proxyId") {
		t.Fatalf("%s", r.Data)
	}

	// Nothing chosen, or nothing to do.
	if code, page := a.post(batch, url.Values{"csrf": {tok}, "mode": {"key"}, "key": {keyID}, "proxy": {"keep"}}); code != 400 || !strings.Contains(page, "请至少勾选一台主机") {
		t.Fatal(code)
	}
	if code, page := a.post(batch, url.Values{"csrf": {tok}, "host": ids, "mode": {"keep"}, "proxy": {"keep"}}); code != 400 || !strings.Contains(page, "没有要改的") {
		t.Fatal(code)
	}
	// An existing credential name is not made twice.
	a.post(batch, url.Values{"csrf": {tok}, "host": {ids[0]}, "mode": {"newcred"}, "cred_name": {"c1"}, "cred_user": {"u"}, "cred_auth": {"key"}, "cred_key": {keyID}, "proxy": {"keep"}})
	if code, page := a.post(batch, url.Values{"csrf": {tok}, "host": {ids[1]}, "mode": {"newcred"}, "cred_name": {"c1"}, "cred_user": {"u"}, "cred_auth": {"key"}, "cred_key": {keyID}, "proxy": {"keep"}}); code != 400 || !strings.Contains(page, "已有叫「c1」的凭据") {
		t.Fatal(code)
	}

	// Members cannot batch.
	b := open(t, base)
	b.login("bob", "bob-password")
	st.SetViewers(ops.ID, []string{account(st, "bob").ID})
	if code, _ := b.post(batch, url.Values{"csrf": {b.csrf()}, "host": ids, "mode": {"password"}, "password": {"x"}, "proxy": {"keep"}}); code != 403 {
		t.Fatal("member batched", code)
	}
	if code, _ := b.get(batch); code != 403 {
		t.Fatal("member saw batch page", code)
	}
}

func TestImportPreviewBelongsToItsUploader(t *testing.T) {
	st, base := fixture(t)
	st.AddAccount("dave", "dave-password", "admin")
	ops, _ := st.CreateSpace("ops")
	a := open(t, base)
	a.login("alice", "alice-password")
	_, page := a.upload("/s/"+ops.ID+"/import", url.Values{"csrf": {a.csrf()}}, map[string][][2]string{"files": {{"a.json", fsConn("x", "10.0.0.1", "")}}})
	token := between(page, `action="/s/`+ops.ID+`/import/`, `"`)
	d := open(t, base)
	d.login("dave", "dave-password")
	if _, page = d.get("/s/" + ops.ID + "/import/" + token); !strings.Contains(page, "已过期") {
		t.Fatal("another admin used alice's upload")
	}
	if _, page = d.post("/s/"+ops.ID+"/import/"+token, url.Values{"csrf": {d.csrf()}}); !strings.Contains(page, "已过期") {
		t.Fatal("another admin committed alice's upload")
	}
	if recs, _ := st.Records(ops.ID); len(recs) != 0 {
		t.Fatal(len(recs))
	}
}
