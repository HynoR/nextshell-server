package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

// What the web writes syncs to NextShell, which refuses to save some records: a host naming a deleted
// key, a folder name with a path separator, a host with no user. The web and the server refuse them
// first, and a web save leaves fields it only shows (notes) as they were.

func pushOne(t *testing.T, st *store.Store, space string, c syncapi.Change) syncapi.Result {
	t.Helper()
	res, _, e := st.Push(space, account(st, "alice"), []syncapi.Change{c})
	if e != nil {
		t.Fatal(e)
	}
	return res[0]
}

func record(t *testing.T, st *store.Store, space, kind, id string) map[string]any {
	t.Helper()
	r, ok, _ := st.Record(space, kind, id)
	if !ok {
		t.Fatalf("%s %s is gone", kind, id)
	}
	var m map[string]any
	json.Unmarshal(r.Data, &m)
	return m
}

func jsonOf(v any) []byte { b, _ := json.Marshal(v); return b }

func TestKeyStaysWhileACredentialHostNamesIt(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	keys := "/s/" + ops.ID + "/keys"
	a.post(keys, url.Values{"csrf": {tok}, "name": {"old"}, "generate": {"ed25519"}})
	a.post("/s/"+ops.ID+"/credentials", url.Values{"csrf": {tok}, "name": {"ops"}, "user": {"ops"}, "auth": {"password"}, "password": {"pw"}})
	c, _ := (&Server{Store: st}).contents(ops.ID)
	keyID, credID := c.keys[0].ID, c.creds[0].ID

	// A host that picked up a credential elsewhere still names its old key: the key is in use.
	h := uuid.NewString()
	if r := pushOne(t, st, ops.ID, syncapi.Change{Kind: "connection", ID: h, Data: jsonOf(map[string]any{"id": h, "name": "kh", "host": "10.9.0.1",
		"port": 22, "user": "root", "auth": "key", "keyId": keyID, "credentialId": credID})}); r.Status != syncapi.StatusOK {
		t.Fatal(r)
	}
	if _, html := a.post(keys+"/"+keyID+"/delete", url.Values{"csrf": {tok}}); !strings.Contains(html, "还在被使用（kh）") {
		t.Fatal("the web deleted a key a credential host still names")
	}
	// The server refuses too, whoever asks.
	if r := pushOne(t, st, ops.ID, syncapi.Change{Kind: "key", ID: keyID, BaseRevision: 1, Deleted: true}); r.Status != syncapi.StatusRejected || r.Error != syncapi.ErrBadReference {
		t.Fatalf("server deleted a key in use: %+v", r)
	}
	if r := pushOne(t, st, ops.ID, syncapi.Change{Kind: "credential", ID: credID, BaseRevision: 1, Deleted: true}); r.Status != syncapi.StatusRejected {
		t.Fatalf("server deleted a credential in use: %+v", r)
	}

	// Giving the host a credential (batch or the host form) drops the key it no longer logs in with.
	a.post("/s/"+ops.ID+"/batch", url.Values{"csrf": {tok}, "host": {h}, "mode": {"credential"}, "credential": {credID}, "proxy": {"keep"}})
	if m := record(t, st, ops.ID, "connection", h); m["keyId"] != nil || m["credentialId"] != credID {
		t.Fatalf("batch kept the key: %v", m)
	}
	h2 := uuid.NewString()
	pushOne(t, st, ops.ID, syncapi.Change{Kind: "connection", ID: h2, Data: jsonOf(map[string]any{"id": h2, "name": "kh2", "host": "10.9.0.2",
		"port": 22, "user": "root", "auth": "key", "keyId": keyID})})
	a.post("/s/"+ops.ID+"/hosts", url.Values{"csrf": {tok}, "id": {h2}, "revision": {"1"}, "name": {"kh2"}, "host": {"10.9.0.2"}, "port": {"22"},
		"user": {"root"}, "auth": {"key"}, "key": {keyID}, "credential": {credID}})
	if m := record(t, st, ops.ID, "connection", h2); m["keyId"] != nil || m["credentialId"] != credID {
		t.Fatalf("host form kept the key: %v", m)
	}
	if _, html := a.post(keys+"/"+keyID+"/delete", url.Values{"csrf": {tok}}); !strings.Contains(html, "已删除 old") {
		t.Fatal("an unused key was not deleted")
	}
}

func TestFolderNamesAreOnePathElement(t *testing.T) {
	st, base := fixture(t)
	a := open(t, base)
	a.login("alice", "alice-password")
	mine := spaceOf(t, st, account(st, "alice").ID)
	for _, name := range []string{"prod/eu", `prod\eu`, "a\x00b"} {
		if _, html := a.post("/s/"+mine.ID+"/folders", url.Values{"csrf": {a.csrf()}, "name": {name}}); !strings.Contains(html, "目录名不能含") {
			t.Errorf("web took folder %q", name)
		}
		id := uuid.NewString()
		if r := pushOne(t, st, mine.ID, syncapi.Change{Kind: "folder", ID: id, Data: jsonOf(map[string]any{"id": id, "name": name})}); r.Status != syncapi.StatusRejected || r.Field != "name" {
			t.Errorf("server took folder %q: %+v", name, r)
		}
	}
	if rs, _ := st.Records(mine.ID); len(rs) != 0 {
		t.Fatal(rs)
	}
}

func TestHostNeedsAUserUnlessACredential(t *testing.T) {
	st, base := fixture(t)
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	mine := spaceOf(t, st, account(st, "alice").ID)
	code, html := a.post("/s/"+mine.ID+"/hosts", url.Values{"csrf": {tok}, "name": {"nouser"}, "host": {"10.9.0.5"}, "port": {"22"}, "user": {" "}, "auth": {"password"}, "password": {"x"}})
	if code != http.StatusBadRequest || !strings.Contains(html, "请填写用户名") {
		t.Fatal("web made a host with no user", code)
	}
	id := uuid.NewString()
	if r := pushOne(t, st, mine.ID, syncapi.Change{Kind: "connection", ID: id, Data: jsonOf(map[string]any{"id": id, "name": "h", "host": "h", "port": 22, "user": "", "auth": "agent"})}); r.Status != syncapi.StatusRejected || r.Field != "user" {
		t.Fatalf("server took a host with no user: %+v", r)
	}
	// A credential supplies the user.
	a.post("/s/"+mine.ID+"/credentials", url.Values{"csrf": {tok}, "name": {"c"}, "user": {"ops"}, "auth": {"password"}, "password": {"pw"}})
	c, _ := (&Server{Store: st}).contents(mine.ID)
	if code, _ := a.post("/s/"+mine.ID+"/hosts", url.Values{"csrf": {tok}, "name": {"bycred"}, "host": {"10.9.0.6"}, "port": {"22"}, "auth": {"password"}, "credential": {c.creds[0].ID}}); code != 200 {
		t.Fatal("a credential host without its own user was refused", code)
	}
}

func TestWebSaveKeepsNotesAsTheyWere(t *testing.T) {
	st, base := fixture(t)
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	mine := spaceOf(t, st, account(st, "alice").ID)
	for i, notes := range []string{"\n  indented\n", "line one\r\nline two"} {
		id := uuid.NewString()
		pushOne(t, st, mine.ID, syncapi.Change{Kind: "connection", ID: id, Data: jsonOf(map[string]any{"id": id, "name": "n", "host": "h", "port": 22, "user": "root", "auth": "agent", "notes": notes})})
		_, page := a.get("/s/" + mine.ID + "/hosts/" + id)
		// The browser drops one newline right after <textarea>: the page must put one there for it to drop.
		start := strings.Index(page, `name="notes"`)
		shown := page[start:]
		shown = shown[strings.Index(shown, ">")+1 : strings.Index(shown, "</textarea>")]
		shown = strings.TrimPrefix(shown, "\n")
		if shown != notes {
			t.Fatalf("%d: the form shows %q, stored %q", i, shown, notes)
		}
		sent := strings.ReplaceAll(strings.ReplaceAll(shown, "\r\n", "\n"), "\n", "\r\n") // what a browser submits
		a.post("/s/"+mine.ID+"/hosts", url.Values{"csrf": {tok}, "id": {id}, "revision": {"1"}, "name": {"renamed"}, "host": {"h"}, "port": {"22"}, "user": {"root"}, "auth": {"agent"}, "notes": {sent}})
		if m := record(t, st, mine.ID, "connection", id); m["name"] != "renamed" || m["notes"] != notes {
			t.Fatalf("%d: a rename changed notes %q → %q", i, notes, m["notes"])
		}
	}
}

func TestWebLoginThrottle(t *testing.T) {
	_, base := fixture(t)
	b := open(t, base)
	for i := 0; i < 5; i++ {
		if code, _ := b.post("/login", url.Values{"user": {"alice"}, "password": {"wrong"}}); code != http.StatusUnauthorized {
			t.Fatal(i, code)
		}
	}
	if code, html := b.post("/login", url.Values{"user": {"alice"}, "password": {"alice-password"}}); code != http.StatusTooManyRequests || !strings.Contains(html, "尝试次数太多") {
		t.Fatal("sixth try in a minute not refused", code)
	}
}

// Batch moving a credential host with no user of its own to a password keeps the credential's user,
// and a host with no user anywhere is refused with a reason instead of "rejected".
func TestBatchOffACredentialKeepsAUser(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	a := open(t, base)
	a.login("alice", "alice-password")
	tok := a.csrf()
	a.post("/s/"+ops.ID+"/credentials", url.Values{"csrf": {tok}, "name": {"ops"}, "user": {"opsuser"}, "auth": {"password"}, "password": {"pw"}})
	c, _ := (&Server{Store: st}).contents(ops.ID)
	credID := c.creds[0].ID
	h := uuid.NewString()
	if r := pushOne(t, st, ops.ID, syncapi.Change{Kind: "connection", ID: h, Data: jsonOf(map[string]any{"id": h, "name": "ch", "host": "10.9.0.3",
		"port": 22, "user": "", "auth": "password", "credentialId": credID})}); r.Status != syncapi.StatusOK {
		t.Fatal(r)
	}
	_, page := a.post("/s/"+ops.ID+"/batch", url.Values{"csrf": {tok}, "host": {h}, "mode": {"password"}, "password": {"x"}, "proxy": {"keep"}})
	if !strings.Contains(page, "已为 1 台主机设置登录方式") {
		t.Fatal(between(page, `class="banner"`, "</div>"))
	}
	if m := record(t, st, ops.ID, "connection", h); m["user"] != "opsuser" || m["credentialId"] != nil {
		t.Fatalf("host lost its login user: %v", m)
	}
	h2 := uuid.NewString()
	pushOne(t, st, ops.ID, syncapi.Change{Kind: "connection", ID: h2, Data: jsonOf(map[string]any{"id": h2, "name": "nouser", "host": "10.9.0.4",
		"port": 22, "auth": "password"})})
	if _, page := a.post("/s/"+ops.ID+"/batch", url.Values{"csrf": {tok}, "host": {h2}, "mode": {"password"}, "password": {"x"}, "proxy": {"keep"}}); !strings.Contains(page, "「nouser」没有用户名") {
		t.Fatal("a host left without a user was not explained")
	}
}
