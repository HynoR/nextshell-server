package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"nextshell.dev/panel/internal/terminal"
	"nextshell.dev/v2/syncapi"
)

func TestKeysAndCredentialsOnTheWeb(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	st.SetViewers(ops.ID, []string{account(st, "bob").ID})
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	keys := "/s/" + ops.ID + "/keys"

	// Bad material is refused before anything is stored.
	private, info, _ := terminal.GenerateKey("ed25519", "")
	for _, c := range []struct{ key, want string }{{info.Public, "这是公钥"}, {private[:100], "无法解析"}} {
		if code, html := a.post(keys, url.Values{"csrf": {tok}, "name": {"bad"}, "private": {c.key}}); code != 400 || !strings.Contains(html, c.want) {
			t.Fatalf("%d %s", code, c.want)
		}
	}
	if code, html := a.post(keys, url.Values{"csrf": {tok}, "name": {"deploy"}, "private": {private}}); code != 200 || !strings.Contains(html, "已添加密钥 deploy") || !strings.Contains(html, info.Fingerprint) {
		t.Fatal(code)
	}
	if code, html := a.post(keys, url.Values{"csrf": {tok}, "name": {"again"}, "private": {private}}); code != 400 || !strings.Contains(html, "已经在这个空间里了") {
		t.Fatal("duplicate key accepted", code)
	}
	if code, html := a.post(keys, url.Values{"csrf": {tok}, "name": {"fresh"}, "generate": {"ed25519"}}); code != 200 || !strings.Contains(html, "已生成密钥 fresh") {
		t.Fatal(code)
	}
	recs, _ := st.Records(ops.ID)
	var keyID string
	for _, r := range recs {
		var d map[string]any
		json.Unmarshal(r.Data, &d)
		if r.Kind != "key" {
			continue
		}
		var sec struct{ Private, Passphrase string }
		if r.Secret == nil || json.Unmarshal([]byte(*r.Secret), &sec) != nil || !strings.Contains(sec.Private, "PRIVATE KEY") {
			t.Fatal("key secret not in NextShell's shape")
		}
		if strings.Contains(string(r.Data), "PRIVATE") {
			t.Fatal("private key in the record's data")
		}
		if d["name"] == "deploy" {
			keyID = r.ID
		}
	}
	// The private key never comes back to a browser.
	if _, html := a.get(keys); strings.Contains(html, "PRIVATE KEY-----\n") || strings.Contains(html, private[40:80]) {
		t.Fatal("private key on the page")
	}

	// A credential using the key, and a host using the credential.
	if code, html := a.post("/s/"+ops.ID+"/credentials", url.Values{"csrf": {tok}, "name": {"ops-root"}, "user": {"root"}, "auth": {"key"}, "key": {keyID}, "password": {"ignored"}}); code != 200 || !strings.Contains(html, "已保存凭据 ops-root") {
		t.Fatal(code)
	}
	recs, _ = st.Records(ops.ID)
	var cred syncapi.Record
	for _, r := range recs {
		if r.Kind == "credential" {
			cred = r
		}
	}
	if cred.Secret != nil {
		t.Fatal("key credential kept a password")
	}
	if code, _ := a.post("/s/"+ops.ID+"/hosts", url.Values{"csrf": {tok}, "name": {"web1"}, "host": {"10.0.0.9"}, "port": {"22"}, "auth": {"password"}, "credential": {cred.ID}}); code != 200 {
		t.Fatal(code)
	}
	// In use: neither can go.
	if _, html := a.post(keys+"/"+keyID+"/delete", url.Values{"csrf": {tok}}); !strings.Contains(html, "还在被使用（凭据 ops-root）") {
		t.Fatal("deleted a key in use")
	}
	if _, html := a.post("/s/"+ops.ID+"/credentials/"+cred.ID+"/delete", url.Values{"csrf": {tok}}); !strings.Contains(html, "还在被使用（web1）") {
		t.Fatal("deleted a credential in use")
	}
	// Switching the credential to a password keeps the user and drops the key.
	if _, html := a.post("/s/"+ops.ID+"/credentials", url.Values{"csrf": {tok}, "id": {cred.ID}, "revision": {"1"}, "name": {"ops-root"}, "user": {"root"}, "auth": {"password"}, "key": {keyID}, "password": {"s3cret-pass"}}); !strings.Contains(html, "已保存凭据") {
		t.Fatal("credential edit")
	}
	cred, _, _ = st.Record(ops.ID, "credential", cred.ID)
	if cred.Secret == nil || *cred.Secret != "s3cret-pass" || strings.Contains(string(cred.Data), keyID) {
		t.Fatalf("%s", cred.Data)
	}
	// And back to the key: the stored password goes, it is not left behind unseen.
	a.post("/s/"+ops.ID+"/credentials", url.Values{"csrf": {tok}, "id": {cred.ID}, "revision": {"2"}, "name": {"ops-root"}, "user": {"root"}, "auth": {"key"}, "key": {keyID}})
	if cred, _, _ = st.Record(ops.ID, "credential", cred.ID); cred.Revision != 3 || cred.Secret != nil {
		t.Fatal("password kept after switching to a key", cred.Revision)
	}
	a.post("/s/"+ops.ID+"/credentials", url.Values{"csrf": {tok}, "id": {cred.ID}, "revision": {"3"}, "name": {"ops-root"}, "user": {"root"}, "auth": {"password"}})
	if _, html := a.post(keys+"/"+keyID, url.Values{"csrf": {tok}, "name": {"deploy-2026"}}); !strings.Contains(html, "已改名为 deploy-2026") {
		t.Fatal("rename")
	}
	if k, _, _ := st.Record(ops.ID, "key", keyID); k.Secret == nil || !strings.Contains(*k.Secret, "PRIVATE KEY") {
		t.Fatal("rename lost the private key")
	}
	if _, html := a.post(keys+"/"+keyID+"/delete", url.Values{"csrf": {tok}}); !strings.Contains(html, "已删除 deploy-2026") {
		t.Fatal("unused key not deleted")
	}

	// Bob sees the page and the public halves, and can change nothing.
	b := open(t, base)
	b.login("bob", "bob-password")
	if code, html := b.get(keys); code != 200 || !strings.Contains(html, "fresh") || strings.Contains(html, "生成新密钥") {
		t.Fatal("member view", code)
	}
	if code, _ := b.post(keys, url.Values{"csrf": {b.csrf()}, "name": {"x"}, "generate": {"ed25519"}}); code != 403 {
		t.Fatal("member added a key", code)
	}
	// Carol cannot see ops at all.
	c := open(t, base)
	c.login("carol", "carol-password")
	if code, _ := c.get(keys); code != 404 {
		t.Fatal(code)
	}
}

func TestDeleteAccountAndTheLog(t *testing.T) {
	st, base := fixture(t)
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	b := open(t, base)
	b.login("bob", "bob-password")
	if _, html := a.post("/admin/accounts/alice/delete", url.Values{"csrf": {tok}, "confirm": {"alice"}}); !strings.Contains(html, "不能删除自己") {
		t.Fatal("deleted self")
	}
	if _, html := a.post("/admin/accounts/bob/delete", url.Values{"csrf": {tok}, "confirm": {"bo"}}); !strings.Contains(html, "请输入账号名确认") {
		t.Fatal("deleted without the name")
	}
	if _, html := a.post("/admin/accounts/bob/delete", url.Values{"csrf": {tok}, "confirm": {"bob"}}); !strings.Contains(html, "已删除账号 bob") {
		t.Fatal("not deleted")
	}
	if code, html := b.get("/me"); code != 200 || !strings.Contains(html, `name="password"`) || strings.Contains(html, "bob <span") {
		t.Fatal("bob still signed in", code)
	}
	a.post("/admin/accounts", url.Values{"csrf": {tok}, "name": {"dave"}, "password": {"dave-password"}, "role": {"member"}})
	_, html := a.get("/admin/log")
	for _, want := range []string{"删除账号「bob」", "新建账号「dave」", "员工", "网页"} {
		if !strings.Contains(html, want) {
			t.Errorf("log lacks %q", want)
		}
	}
	if _, html = a.get("/admin/log?who=nobody"); !strings.Contains(html, "nobody 还没有操作记录") {
		t.Error("filter")
	}
	c := open(t, base)
	c.login("carol", "carol-password")
	if code, _ := c.get("/admin/log"); code != 403 {
		t.Fatal("member read the log", code)
	}
	_ = st
}
