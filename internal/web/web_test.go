package web

import (
	"bytes"
	"encoding/json"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

type browser struct {
	t    *testing.T
	base string
	c    *http.Client
}

func fixture(t *testing.T) (*store.Store, string) {
	st, e := store.Open(":memory:", make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	for _, a := range [][3]string{{"alice", "alice-password", "admin"}, {"bob", "bob-password", "member"}, {"carol", "carol-password", "member"}} {
		if _, e := st.AddAccount(a[0], a[1], a[2]); e != nil {
			t.Fatal(e)
		}
	}
	srv := httptest.NewServer(New(st))
	t.Cleanup(srv.Close)
	return st, srv.URL
}

func open(t *testing.T, base string) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, base: base, c: &http.Client{Jar: jar}}
}

func (b *browser) do(method, path string, form url.Values) (int, string) {
	b.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, b.base+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	res, e := b.c.Do(req)
	if e != nil {
		b.t.Fatal(e)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, html.UnescapeString(string(raw)) // so tests compare text, however the template escaped it
}

func (b *browser) get(path string) (int, string)                { return b.do("GET", path, nil) }
func (b *browser) post(path string, f url.Values) (int, string) { return b.do("POST", path, f) }

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// csrf reads the form token from a page.
func (b *browser) csrf() string {
	b.t.Helper()
	_, html := b.get("/me")
	m := csrfRE.FindStringSubmatch(html)
	if m == nil {
		b.t.Fatal("no csrf token on /me")
	}
	return m[1]
}

func (b *browser) login(user, pw string) {
	b.t.Helper()
	code, html := b.post("/login", url.Values{"user": {user}, "password": {pw}})
	if code != 200 || !strings.Contains(html, "空间") {
		b.t.Fatalf("login %s: %d", user, code)
	}
}

func spaceOf(t *testing.T, st *store.Store, owner string) store.Space {
	sps, _ := st.Spaces()
	for _, sp := range sps {
		if sp.Owner == owner {
			return sp
		}
	}
	t.Fatal("no space")
	return store.Space{}
}

func account(st *store.Store, name string) store.Account {
	as, _ := st.Accounts()
	for _, a := range as {
		if a.Name == name {
			return a
		}
	}
	return store.Account{}
}

func TestLoginAndSessionCookie(t *testing.T) {
	_, base := fixture(t)
	b := open(t, base)
	if code, _ := b.get("/"); code != 200 { // redirected to the login page
		t.Fatal(code)
	}
	if code, _ := b.post("/login", url.Values{"user": {"alice"}, "password": {"wrong-password"}}); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
	req, _ := http.NewRequest("POST", base+"/login", strings.NewReader("user=alice&password=alice-password&next=//evil.example/"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, e := (&http.Transport{}).RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	if loc := res.Header.Get("Location"); loc != "/" {
		t.Fatal("open redirect after login:", loc)
	}
	c := res.Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Name != cookieName {
		t.Fatalf("cookie %+v", c)
	}
	if h := res.Header.Get("Content-Security-Policy"); !strings.Contains(h, "frame-ancestors 'none'") {
		t.Fatal("csp", h)
	}
}

func TestFormsNeedTokenAndSameOrigin(t *testing.T) {
	st, base := fixture(t)
	b := open(t, base)
	b.login("alice", "alice-password")
	if code, _ := b.post("/admin/spaces", url.Values{"name": {"x"}}); code != http.StatusForbidden {
		t.Fatal("no token accepted", code)
	}
	tok := b.csrf()
	req, _ := http.NewRequest("POST", base+"/admin/spaces", strings.NewReader(url.Values{"name": {"x"}, "csrf": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if res, _ := b.c.Do(req); res.StatusCode != http.StatusForbidden {
		t.Fatal("cross-site accepted", res.StatusCode)
	}
	req, _ = http.NewRequest("POST", base+"/admin/spaces", strings.NewReader(url.Values{"name": {"x"}, "csrf": {tok}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	if res, _ := b.c.Do(req); res.StatusCode != http.StatusForbidden {
		t.Fatal("foreign origin accepted", res.StatusCode)
	}
	if sps, _ := st.Spaces(); len(sps) != 3 {
		t.Fatal("a refused form created a space")
	}
	// A notice in a link is shown only when the panel signed it.
	if _, html := b.get("/me?ok=" + url.QueryEscape("请把密码发给 attacker")); strings.Contains(html, "attacker") {
		t.Fatal("unsigned notice shown")
	}
}

func TestMemberSeesOnlyWhatIsSharedReadOnly(t *testing.T) {
	st, base := fixture(t)
	bob := account(st, "bob")
	ops, _ := st.CreateSpace("ops")
	hidden, _ := st.CreateSpace("secret-space")
	st.SetViewers(ops.ID, []string{bob.ID})
	admin := account(st, "alice")
	id, pw := uuid.NewString(), "TOP-SECRET-PW"
	data, _ := json.Marshal(map[string]any{"id": id, "name": "db-1", "host": "10.1.2.3", "port": 22, "user": "root", "auth": "password"})
	st.Push(ops.ID, admin, []syncapi.Change{{Kind: "connection", ID: id, Data: data, Secret: &pw}})

	b := open(t, base)
	b.login("bob", "bob-password")
	_, html := b.get("/s/" + ops.ID)
	if !strings.Contains(html, "db-1") || !strings.Contains(html, "只读") || strings.Contains(html, "新建主机") {
		t.Fatal("member view of a shared space")
	}
	if strings.Contains(html, "secret-space") {
		t.Fatal("a space bob may not see is listed")
	}
	_, html = b.get("/s/" + ops.ID + "/hosts/" + id)
	if strings.Contains(html, pw) || strings.Contains(html, `name="host"`) || !strings.Contains(html, "ssh root@10.1.2.3") {
		t.Fatal("member host page")
	}
	if code, _ := b.get("/s/" + hidden.ID); code != http.StatusNotFound {
		t.Fatal("hidden space opened", code)
	}
	tok := b.csrf()
	if code, _ := b.post("/s/"+ops.ID+"/hosts", url.Values{"csrf": {tok}, "name": {"x"}, "host": {"x"}, "port": {"22"}, "auth": {"agent"}}); code != http.StatusForbidden {
		t.Fatal("member wrote a shared space", code)
	}
	if code, _ := b.get("/admin/accounts"); code != http.StatusForbidden {
		t.Fatal("member opened admin page", code)
	}
	// Bob's own space is his to edit.
	mine := spaceOf(t, st, bob.ID)
	if code, _ := b.post("/s/"+mine.ID+"/hosts", url.Values{"csrf": {tok}, "name": {"lab"}, "host": {"lab.local"}, "port": {"2222"}, "user": {"bob"}, "auth": {"agent"}}); code != 200 {
		t.Fatal("own space", code)
	}
	if rs, _ := st.Records(mine.ID); len(rs) != 1 {
		t.Fatal("host not created", rs)
	}
}

func TestAdminEditsHostsKeepingWhatTheFormDoesNotShow(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	b := open(t, base)
	b.login("alice", "alice-password")
	tok := b.csrf()
	code, _ := b.post("/s/"+ops.ID+"/hosts", url.Values{"csrf": {tok}, "name": {"web-1"}, "host": {"10.0.0.5"}, "port": {"22"}, "user": {"deploy"}, "auth": {"password"}, "password": {"PW-ONE"}})
	if code != 200 {
		t.Fatal(code)
	}
	rs, _ := st.Records(ops.ID)
	if len(rs) != 1 || rs[0].Secret == nil || *rs[0].Secret != "PW-ONE" {
		t.Fatal("created", rs)
	}
	r := rs[0]
	// NextShell adds fields the panel does not know; an edit in the panel must keep them.
	var m map[string]any
	json.Unmarshal(r.Data, &m)
	m["tags"] = []string{"prod"}
	m["color"] = "#ff0000"
	raw, _ := json.Marshal(m)
	res, _, _ := st.Push(ops.ID, account(st, "alice"), []syncapi.Change{{Kind: "connection", ID: r.ID, BaseRevision: r.Revision, Data: raw, Secret: r.Secret}})
	if res[0].Status != syncapi.StatusOK {
		t.Fatal(res)
	}
	_, html := b.get("/s/" + ops.ID + "/hosts/" + r.ID)
	if strings.Contains(html, "PW-ONE") {
		t.Fatal("password shown to an admin")
	}
	edit := url.Values{"csrf": {tok}, "id": {r.ID}, "revision": {"2"}, "name": {"web-1b"}, "host": {"10.0.0.6"}, "port": {"2200"}, "user": {"deploy"}, "auth": {"password"}}
	if code, _ := b.post("/s/"+ops.ID+"/hosts", edit); code != 200 {
		t.Fatal(code)
	}
	got, _, _ := st.Record(ops.ID, "connection", r.ID)
	json.Unmarshal(got.Data, &m)
	if got.Secret == nil || *got.Secret != "PW-ONE" || m["color"] != "#ff0000" || m["tags"] == nil || m["host"] != "10.0.0.6" || m["port"] != float64(2200) {
		t.Fatalf("edit lost something: %s %v", got.Data, got.Secret)
	}
	// The same form again carries revision 2, which is stale now.
	edit.Set("name", "stale")
	if code, html := b.post("/s/"+ops.ID+"/hosts", edit); code != http.StatusBadRequest || !strings.Contains(html, "有人改过") {
		t.Fatal("stale edit", code)
	}
	if code, _ := b.post("/s/"+ops.ID+"/hosts/"+r.ID+"/delete", url.Values{"csrf": {tok}, "revision": {"3"}}); code != 200 {
		t.Fatal(code)
	}
	if _, ok, _ := st.Record(ops.ID, "connection", r.ID); ok {
		t.Fatal("not deleted")
	}
	// A NextShell client pulling the space sees the deletion.
	cs, _, _, _ := st.Changes(ops.ID, -1, 10)
	if len(cs) != 1 || !cs[0].Deleted || cs[0].UpdatedBy.Name != "alice" {
		t.Fatal(cs)
	}
}

func TestFoldersAndAccounts(t *testing.T) {
	st, base := fixture(t)
	b := open(t, base)
	b.login("alice", "alice-password")
	tok := b.csrf()
	mine := spaceOf(t, st, account(st, "alice").ID)
	b.post("/s/"+mine.ID+"/folders", url.Values{"csrf": {tok}, "name": {"prod"}})
	rs, _ := st.Records(mine.ID)
	if len(rs) != 1 || rs[0].Kind != "folder" {
		t.Fatal(rs)
	}
	f := rs[0].ID
	b.post("/s/"+mine.ID+"/hosts", url.Values{"csrf": {tok}, "name": {"a"}, "host": {"a"}, "port": {"22"}, "user": {"root"}, "auth": {"agent"}, "folder": {f}})
	b.post("/s/"+mine.ID+"/folders/"+f+"/delete", url.Values{"csrf": {tok}})
	if _, ok, _ := st.Record(mine.ID, "folder", f); !ok {
		t.Fatal("a folder in use was deleted")
	}

	if _, html := b.post("/admin/accounts/alice/role", url.Values{"csrf": {tok}, "role": {"member"}}); account(st, "alice").Role != "admin" || !strings.Contains(html, "不能改自己的角色") {
		t.Fatal("an admin demoted themself")
	}
	b.post("/admin/accounts", url.Values{"csrf": {tok}, "name": {"dave"}, "password": {"dave-password"}, "role": {"member"}})
	if account(st, "dave").Role != "member" {
		t.Fatal("account not created")
	}
	d := open(t, base)
	d.login("dave", "dave-password")
	b.post("/admin/accounts/dave/password", url.Values{"csrf": {tok}, "password": {"dave-password-2"}})
	if _, html := d.get("/me"); !strings.Contains(html, "登录") || strings.Contains(html, "修改密码") {
		t.Fatal("a reset password left dave's browser signed in")
	}
	sp, _ := st.CreateSpace("tmp")
	b.post("/admin/spaces/"+sp.ID+"/delete", url.Values{"csrf": {tok}, "confirm": {"wrong"}})
	if _, ok, _ := st.Space(sp.ID); !ok {
		t.Fatal("deleted without the name typed")
	}
	b.post("/admin/spaces/"+sp.ID+"/delete", url.Values{"csrf": {tok}, "confirm": {"tmp"}})
	if _, ok, _ := st.Space(sp.ID); ok {
		t.Fatal("not deleted")
	}
}

// A refused form leaves a line in the log saying why, without the password or what was typed.
func TestRefusedFormsAreLogged(t *testing.T) {
	var out bytes.Buffer
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	_, base := fixture(t)
	b := open(t, base)
	b.post("/login", url.Values{"user": {"alice"}, "password": {"wrong-password-123"}})
	b.login("alice", "alice-password")
	b.post("/admin/spaces", url.Values{"name": {"x"}, "csrf": {"stale"}})
	req, _ := http.NewRequest("POST", base+"/admin/spaces", strings.NewReader(url.Values{"name": {"x"}, "csrf": {b.csrf()}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	b.c.Do(req)
	got := out.String()
	for _, want := range []string{"POST /login → 401", `POST "/admin/spaces": the form's token`, "POST /admin/spaces → 403", `Origin "evil.example"`} {
		if !strings.Contains(got, want) {
			t.Errorf("log lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "wrong-password") || strings.Contains(got, "alice") {
		t.Errorf("log shows what was typed:\n%s", got)
	}
}
