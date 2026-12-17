package web

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

// put stores one record as alice and returns its ID.
func put(t *testing.T, st *store.Store, space, kind string, data map[string]any) string {
	t.Helper()
	id := uuid.NewString()
	data["id"] = id
	if r := pushOne(t, st, space, syncapi.Change{Kind: kind, ID: id, Data: jsonOf(data)}); r.Status != syncapi.StatusOK {
		t.Fatalf("%s %v: %+v", kind, data["name"], r)
	}
	return id
}

func putHost(t *testing.T, st *store.Store, space, name string, extra map[string]any) string {
	t.Helper()
	d := map[string]any{"name": name, "host": "10.0.0.1", "port": 22, "user": "root", "auth": "agent"}
	for k, v := range extra {
		d[k] = v
	}
	return put(t, st, space, "connection", d)
}

var hostLink = regexp.MustCompile(`class="name cut" title="([^"]+)"`)

// rows are the host names a host page lists, in order.
func rows(page string) []string {
	var out []string
	for _, m := range hostLink.FindAllStringSubmatch(page, -1) {
		out = append(out, m[1])
	}
	return out
}

func wantRows(t *testing.T, b *browser, path string, want ...string) string {
	t.Helper()
	code, page := b.get(path)
	if got := rows(page); code != 200 || !slices.Equal(got, want) {
		t.Fatalf("%s: %d %v, want %v", path, code, got, want)
	}
	return page
}

func TestHostPagesAndClamping(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	var names []string
	for i := range 120 {
		names = append(names, fmt.Sprintf("h-%03d", i))
		putHost(t, st, ops.ID, names[i], nil)
	}
	b := open(t, base)
	b.login("alice", "alice-password")
	at := "/s/" + ops.ID
	page := wantRows(t, b, at, names[:50]...)
	if !strings.Contains(page, "第 1–50 台，共 120 台") {
		t.Error("footer", between(page, `class="pager"`, "</footer>"))
	}
	wantRows(t, b, at+"?page=2", names[50:100]...)
	wantRows(t, b, at+"?page=3", names[100:]...)
	wantRows(t, b, at+"?page=99", names[100:]...) // past the end: the last page
	for _, bad := range []string{"0", "-3", "x", "99999999999999999999"} {
		wantRows(t, b, at+"?page="+bad, names[:50]...)
	}
	wantRows(t, b, at+"?size=100", names[:100]...)
	wantRows(t, b, at+"?size=200", names...)
	for _, bad := range []string{"7", "0", "-1", "1000000"} {
		wantRows(t, b, at+"?size="+bad, names[:50]...)
	}
	// The page links keep the search and the size; a search starts from the first page.
	page = wantRows(t, b, at+"?q=h-&size=100&page=2", names[100:]...)
	if !strings.Contains(page, `href="`+at+`?q=h-&size=100"`) {
		t.Error("the link to page 1 lost the search")
	}
	// After a save the list is where it was left.
	tok := b.csrf()
	_, page = b.post(at+"/folders", url.Values{"csrf": {tok}, "name": {"web"}, "back": {"page=2&size=100"}})
	if got := rows(page); !strings.Contains(page, "已保存目录 web") || len(got) != 20 {
		t.Error("list state lost after a save", len(got))
	}
}

func TestFolderSearchAndUseFilters(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	east := put(t, st, ops.ID, "folder", map[string]any{"name": "east"})
	db := put(t, st, ops.ID, "folder", map[string]any{"name": "db", "parentId": east})
	west := put(t, st, ops.ID, "folder", map[string]any{"name": "west"})
	proxy := put(t, st, ops.ID, "proxy", map[string]any{"name": "jump", "type": "socks5", "host": "10.9.0.1", "port": 1080})
	cred := put(t, st, ops.ID, "credential", map[string]any{"name": "ops-root", "user": "root", "auth": "agent"})
	putHost(t, st, ops.ID, "app-1", map[string]any{"folderId": east})
	putHost(t, st, ops.ID, "app-2", map[string]any{"folderId": db, "proxyId": proxy})
	putHost(t, st, ops.ID, "app-3", map[string]any{"folderId": west, "credentialId": cred})
	putHost(t, st, ops.ID, "log-1", map[string]any{"folderId": db})
	putHost(t, st, ops.ID, "log-2", map[string]any{"auth": "password"}) // no password saved

	b := open(t, base)
	b.login("alice", "alice-password")
	at := "/s/" + ops.ID
	page := wantRows(t, b, at+"?folder="+east, "app-1", "app-2", "log-1") // subfolders included
	if !strings.Contains(page, `<span class="grow">east</span><em>3</em>`) || !strings.Contains(page, `<span class="grow">未归类</span><em>1</em>`) {
		t.Error("folder counts")
	}
	wantRows(t, b, at+"?folder="+east+"&q=APP", "app-1", "app-2")
	wantRows(t, b, at+"?folder=none", "log-2")
	wantRows(t, b, at+"?folder="+uuid.NewString(), "app-1", "app-2", "app-3", "log-1", "log-2") // deleted folder
	page = wantRows(t, b, at+"?need=1", "log-2")
	if !strings.Contains(page, `class="chip" href="`+at+`"`) {
		t.Error("no way to lift the filter")
	}
	page = wantRows(t, b, at+"?proxy="+proxy, "app-2")
	if !strings.Contains(page, "使用代理「jump」") {
		t.Error("chip")
	}
	wantRows(t, b, at+"?cred="+cred, "app-3")
	wantRows(t, b, at+"?proxy="+proxy+"&folder="+west)
	// The details of a proxy say how many use it, not which.
	_, page = b.get(at + "/proxies?open=" + proxy)
	if !strings.Contains(page, `href="`+at+`?proxy=`+proxy+`"`) || !strings.Contains(page, "1 台主机") || strings.Contains(page, "app-2") {
		t.Error("proxy drawer")
	}
}

func revOf(t *testing.T, st *store.Store, space, id string) int64 {
	r, ok, e := st.Record(space, "connection", id)
	if e != nil || !ok {
		t.Fatal("no host", id, e)
	}
	return r.Revision
}

func gone(st *store.Store, space, id string) bool {
	recs, _ := st.Records(space)
	return !slices.ContainsFunc(recs, func(r syncapi.Record) bool { return r.ID == id })
}

func TestMoveTickedHosts(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	other, _ := st.CreateSpace("other")
	web := put(t, st, ops.ID, "folder", map[string]any{"name": "web"})
	foreign := put(t, st, other.ID, "folder", map[string]any{"name": "foreign"})
	pw := "MOVE-SECRET"
	a := uuid.NewString()
	pushOne(t, st, ops.ID, syncapi.Change{Kind: "connection", ID: a, Secret: &pw,
		Data: jsonOf(map[string]any{"id": a, "name": "a", "host": "h", "port": 22, "user": "u", "auth": "password", "futureField": map[string]any{"x": 1}})})
	c := putHost(t, st, ops.ID, "c", nil)
	br := open(t, base)
	br.login("alice", "alice-password")
	tok, at := br.csrf(), "/s/"+ops.ID

	code, page := br.post(at+"/pick", url.Values{"csrf": {tok}, "do": {"move"}, "host": {a, c}})
	if code != 200 || !strings.Contains(page, "移动 2 台主机") || !strings.Contains(page, `name="rev" value="`+a+":") || strings.Contains(page, pw) {
		t.Fatal("move page", code)
	}
	form := func(folder string) url.Values {
		return url.Values{"csrf": {tok}, "host": {a, c}, "folder": {folder}, "back": {"q=x"},
			"rev": {fmt.Sprintf("%s:%d", a, revOf(t, st, ops.ID, a)), fmt.Sprintf("%s:%d", c, revOf(t, st, ops.ID, c))}}
	}
	for _, f := range []string{foreign, "", uuid.NewString()} {
		if code, _ = br.post(at+"/hosts/move", form(f)); code != http.StatusBadRequest {
			t.Fatalf("folder %q accepted: %d", f, code)
		}
	}
	if record(t, st, ops.ID, "connection", a)["folderId"] != nil {
		t.Fatal("moved by a refused form")
	}

	// Someone changes c after the page was made: a moves, c stays as they left it and is named.
	stale := form(web)
	d := record(t, st, ops.ID, "connection", c)
	d["notes"] = "changed meanwhile"
	pushOne(t, st, ops.ID, syncapi.Change{Kind: "connection", ID: c, BaseRevision: revOf(t, st, ops.ID, c), Data: jsonOf(d)})
	code, page = br.post(at+"/hosts/move", stale)
	if code != http.StatusConflict || !strings.Contains(page, "已把 1 台主机移到「web」") || !strings.Contains(page, "1 台在这期间被别人改过，没有动它们：c") {
		t.Fatal("conflict", code, between(page, `class="error"`, "</p>"))
	}
	got := record(t, st, ops.ID, "connection", a)
	r, _, _ := st.Record(ops.ID, "connection", a)
	if got["folderId"] != web || got["futureField"] == nil || r.Secret == nil || *r.Secret != pw {
		t.Fatal("moving lost something", got)
	}
	if got = record(t, st, ops.ID, "connection", c); got["folderId"] != nil || got["notes"] != "changed meanwhile" {
		t.Fatal("overwrote a changed host", got)
	}
	// A form without revisions is no way around the check.
	noRev := form(web)
	noRev.Del("rev")
	if code, _ = br.post(at+"/hosts/move", noRev); code != http.StatusConflict {
		t.Fatal("moved without a revision", code)
	}
	if code, page = br.post(at+"/hosts/move", form(web)); code != 200 || !strings.Contains(page, "已把 1 台主机移到「web」；1 台本来就在那里") {
		t.Fatal("second try", code)
	}
	if _, page = br.post(at+"/hosts/move", form(noFolder)); !strings.Contains(page, "已把 2 台主机移到「未归类」") {
		t.Fatal("out of every folder")
	}
	if _, page = br.get("/admin/log"); !strings.Contains(page, "「a」") || !strings.Contains(page, "网页") {
		t.Error("the move was not logged")
	}
}

func TestDeleteTickedHosts(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	st.SetViewers(ops.ID, []string{account(st, "bob").ID})
	a, c, kept := putHost(t, st, ops.ID, "a", nil), putHost(t, st, ops.ID, "c", nil), putHost(t, st, ops.ID, "kept", nil)
	rev := func(ids ...string) (out []string) {
		for _, id := range ids {
			out = append(out, fmt.Sprintf("%s:%d", id, revOf(t, st, ops.ID, id)))
		}
		return out
	}
	at := "/s/" + ops.ID

	// A member gets no controls, and no effect without them.
	bob := open(t, base)
	bob.login("bob", "bob-password")
	_, page := bob.get(at)
	if strings.Contains(page, `type="checkbox" name="host"`) || strings.Contains(page, "/pick") {
		t.Fatal("a member may tick hosts")
	}
	btok := bob.csrf()
	for _, p := range []string{"/pick", "/hosts/move", "/hosts/delete"} {
		f := url.Values{"csrf": {btok}, "do": {"delete"}, "host": {a}, "rev": rev(a), "confirm": {"1"}, "folder": {noFolder}}
		if code, _ := bob.post(at+p, f); code != http.StatusForbidden {
			t.Fatal("member:", p, code)
		}
	}
	carol := open(t, base) // does not see the space at all
	carol.login("carol", "carol-password")
	if code, _ := carol.post(at+"/hosts/delete", url.Values{"csrf": {carol.csrf()}, "host": {a}, "rev": rev(a), "confirm": {"1"}}); code != http.StatusNotFound {
		t.Fatal("stranger:", code)
	}

	al := open(t, base)
	al.login("alice", "alice-password")
	tok := al.csrf()
	if code, _ := al.post(at+"/hosts/delete", url.Values{"host": {a}, "rev": rev(a), "confirm": {"1"}}); code != http.StatusForbidden {
		t.Fatal("deleted without a form token", code)
	}
	// The button on the list only asks; the answer must state the number.
	code, page := al.post(at+"/pick", url.Values{"csrf": {tok}, "do": {"delete"}, "host": {a, c}})
	if code != 200 || !strings.Contains(page, "删除这 2 台主机") || !strings.Contains(page, "不能撤销") {
		t.Fatal("confirmation", code)
	}
	for _, confirm := range [][]string{nil, {"1"}, {"yes"}} {
		if code, _ = al.post(at+"/hosts/delete", url.Values{"csrf": {tok}, "host": {a, c}, "rev": rev(a, c), "confirm": confirm}); code != http.StatusBadRequest {
			t.Fatal("deleted unconfirmed", confirm, code)
		}
	}
	if gone(st, ops.ID, a) || gone(st, ops.ID, c) {
		t.Fatal("a host is gone before anyone confirmed")
	}
	f := url.Values{"csrf": {tok}, "host": {a, c}, "rev": rev(a, c), "confirm": {"2"}, "back": {"q=zz"}}
	d := record(t, st, ops.ID, "connection", c)
	d["notes"] = "still needed"
	pushOne(t, st, ops.ID, syncapi.Change{Kind: "connection", ID: c, BaseRevision: revOf(t, st, ops.ID, c), Data: jsonOf(d)})
	code, page = al.post(at+"/hosts/delete", f)
	if code != http.StatusConflict || !strings.Contains(page, "已删除 1 台主机") || !strings.Contains(page, "没有动它们：c") {
		t.Fatal("conflict", code)
	}
	if !gone(st, ops.ID, a) || gone(st, ops.ID, c) || gone(st, ops.ID, kept) {
		t.Fatal("wrong hosts deleted")
	}
	if code, page = al.post(at+"/hosts/delete", url.Values{"csrf": {tok}, "host": {c}, "rev": rev(c), "confirm": {"1"}, "back": {"folder=none"}}); code != 200 || !slices.Equal(rows(page), []string{"kept"}) {
		t.Fatal("after the delete", code, rows(page))
	}
	if _, page = al.get("/admin/log"); !strings.Contains(page, "删除主机「a」") {
		t.Error("the delete was not logged")
	}
}

func TestTickedHostsReachTheBatchPage(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	var ids []string
	for i := range batchRows + 5 {
		ids = append(ids, putHost(t, st, ops.ID, fmt.Sprintf("h-%03d", i), nil))
	}
	b := open(t, base)
	b.login("alice", "alice-password")
	tok, at := b.csrf(), "/s/"+ops.ID
	_, page := b.post(at+"/pick", url.Values{"csrf": {tok}, "do": {"login"}, "host": {ids[0], ids[2]}})
	if !strings.Contains(page, "h-000") || strings.Contains(page, "h-001") || !strings.Contains(page, "h-002") {
		t.Fatal("not just the ticked hosts")
	}
	// More than the page lists: the others are counted, and changed too.
	_, page = b.post(at+"/pick", url.Values{"csrf": {tok}, "do": {"proxy"}, "host": ids})
	if strings.Count(page, `name="rest"`) != 5 || !strings.Contains(page, "另外 5 台") {
		t.Fatal("hosts dropped from a long selection")
	}
	proxy := put(t, st, ops.ID, "proxy", map[string]any{"name": "jump", "type": "socks5", "host": "10.9.0.1", "port": 1080})
	f := url.Values{"csrf": {tok}, "mode": {"keep"}, "proxy": {proxy}, "with_rest": {"1"}, "host": ids[:batchRows]}
	for _, id := range ids[batchRows:] {
		f.Add("rest", id+":1")
	}
	if _, page = b.post(at+"/batch", f); !strings.Contains(page, "已为 205 台主机设置") {
		t.Fatal(between(page, `class="notice"`, "</p>"))
	}
	if record(t, st, ops.ID, "connection", ids[batchRows+4])["proxyId"] != proxy {
		t.Fatal("an unlisted host was left out")
	}
}

func TestLogPagesAndFilters(t *testing.T) {
	st, base := fixture(t)
	clock := time.Now()
	st.Now = func() time.Time { return clock }
	alice, bob := account(st, "alice"), account(st, "bob")
	add := func(by store.Account, n int, prefix string) {
		for i := range n {
			if e := st.Audit(by, store.AuditEntry{Via: store.ViaWeb, Action: "account.add", Target: fmt.Sprintf("%s-%03d", prefix, i)}); e != nil {
				t.Fatal(e)
			}
		}
	}
	clock = clock.AddDate(0, 0, -10)
	add(bob, 3, "old")
	clock = clock.AddDate(0, 0, 10)
	add(alice, 600, "new") // all in the same moment: pages must still neither repeat nor skip
	b := open(t, base)
	b.login("alice", "alice-password")

	total := regexp.MustCompile(`共 ([\d,]+) 条`)
	name := regexp.MustCompile(`「((?:old|new)-\d+)」`)
	seen := map[string]int{}
	for p := 1; p <= 4; p++ {
		_, page := b.get(fmt.Sprintf("/admin/log?size=200&page=%d", p))
		onPage := map[string]bool{}
		for _, m := range name.FindAllStringSubmatch(page, -1) {
			onPage[m[1]] = true // also in the row's title
		}
		for n := range onPage {
			seen[n]++
		}
	}
	if len(seen) != 603 {
		t.Fatalf("paged through %d entries, want 603", len(seen))
	}
	for n, times := range seen {
		if times != 1 {
			t.Fatal(n, "on", times, "pages")
		}
	}
	for path, want := range map[string]string{"?who=bob": "3", "?who=bob&days=7": "", "?who=bob&days=30": "3", "?who=bob&days=12345": "3"} {
		_, page := b.get("/admin/log" + path)
		got := ""
		if m := total.FindStringSubmatch(page); m != nil && m[1] != "0" {
			got = m[1]
		}
		if got != want || strings.Contains(between(page, "<tbody>", "</tbody>"), "new-") {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	// The terminal log works the same way, and the tabs carry the filters over.
	for i := range 60 {
		if _, e := st.TerminalStarted(store.TerminalEntry{Account: bob.ID, AccountName: "bob", Host: fmt.Sprintf("t-%02d", i)}); e != nil {
			t.Fatal(e)
		}
	}
	_, page := b.get("/admin/terminal?who=bob&days=7&page=2")
	if strings.Count(page, "t-0") != 10 || !strings.Contains(page, "第 51–60 条，共 60 条") || !strings.Contains(page, `href="/admin/log?days=7&who=bob"`) {
		t.Error("terminal log page 2")
	}
	if _, page = b.get("/admin/terminal?who=alice"); !strings.Contains(page, "alice 还没有用过网页终端") {
		t.Error("terminal log filter")
	}
}

func TestOldKeyAddressesAndReadOnlyDrawers(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	st.SetViewers(ops.ID, []string{account(st, "bob").ID})
	proxy := put(t, st, ops.ID, "proxy", map[string]any{"name": "jump", "type": "socks5", "host": "10.9.0.1", "port": 1080, "user": "p"})
	cred := put(t, st, ops.ID, "credential", map[string]any{"name": "ops-root", "user": "root", "auth": "password"})
	cmd := put(t, st, ops.ID, "command", map[string]any{"name": "pull", "command": "cd /srv\ndocker compose pull"})
	host := putHost(t, st, ops.ID, "a", nil)
	al := open(t, base)
	al.login("alice", "alice-password")
	at := "/s/" + ops.ID
	al.post(at+"/keys", url.Values{"csrf": {al.csrf()}, "name": {"deploy"}, "generate": {"ed25519"}})
	c, _ := (&Server{Store: st}).contents(ops.ID)
	key := c.keys[0].ID

	al.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for old, now := range map[string]string{"?cred=" + cred: "/credentials?open=" + cred, "?proxy=" + proxy: "/proxies?open=" + proxy} {
		req, _ := http.NewRequest("GET", base+at+"/keys"+old, nil)
		res, e := al.c.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		res.Body.Close()
		if got := res.Header.Get("Location"); res.StatusCode/100 != 3 || got != at+now {
			t.Errorf("%s: %d %s", old, res.StatusCode, got)
		}
	}

	bob := open(t, base)
	bob.login("bob", "bob-password")
	forms := regexp.MustCompile(`<form method="post" action="([^"]+)"`)
	for path, want := range map[string]string{
		"": "a", "/hosts/" + host: "ssh root@10.0.0.1", "/keys?open=" + key: "authorized_keys", "/credentials?open=" + cred: "ops-root",
		"/proxies?open=" + proxy: "socks5://10.9.0.1:1080", "/commands?open=" + cmd: "cd /srv\ndocker compose pull",
		"/keys?new=add": "deploy", "/credentials?new=1": "ops-root", "/proxies?new=1": "jump", "/commands?new=1": "pull", "?new=folder": "a",
	} {
		code, page := bob.get(at + path)
		if code != 200 || !strings.Contains(page, want) || !strings.Contains(page, "只读") {
			t.Errorf("%s: %d, %q missing", path, code, want)
		}
		for _, m := range forms.FindAllStringSubmatch(page, -1) {
			if m[1] != "/logout" {
				t.Errorf("%s: a member is shown the form %s", path, m[1])
			}
		}
	}
}

func TestRefusedFormsKeepWhatWasTyped(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	b := open(t, base)
	b.login("alice", "alice-password")
	tok, at := b.csrf(), "/s/"+ops.ID
	for _, c := range []struct {
		path string
		f    url.Values
		want []string
	}{
		{at + "/keys", url.Values{"name": {"typed-name"}, "private": {"TYPED-SECRET"}}, []string{"typed-name"}},
		{at + "/credentials", url.Values{"revision": {"0"}, "name": {"typed-name"}, "user": {"two words"}, "auth": {"password"}, "password": {"TYPED-SECRET"}}, []string{"typed-name", "two words"}},
		{at + "/proxies", url.Values{"revision": {"0"}, "name": {"typed-name"}, "kind": {"socks4"}, "host": {"10.1.1.1"}, "port": {"99999"}, "password": {"TYPED-SECRET"}}, []string{"typed-name", "99999", `value="socks4" selected`}},
		{at + "/commands", url.Values{"name": {"typed-name"}, "command": {" "}, "group": {"typed-group"}}, []string{"typed-name", "typed-group"}},
		{at + "/folders", url.Values{"name": {"a/typed-name"}}, []string{"a/typed-name"}},
		{"/admin/accounts", url.Values{"name": {"typed-name"}, "role": {"admin"}, "password": {"short"}}, []string{"typed-name", `value="admin" selected`}},
		{"/admin/spaces/" + ops.ID + "/delete", url.Values{"confirm": {"typed-name"}}, []string{"typed-name"}},
	} {
		c.f.Set("csrf", tok)
		code, page := b.post(c.path, c.f)
		if code != http.StatusBadRequest || !strings.Contains(page, `class="error"`) {
			t.Errorf("%s: %d", c.path, code)
		}
		open := regexp.MustCompile(`<section class="drawer"( id="[^"]+")? aria-label="[^"]*">`).FindStringIndex(page) // none of them hidden
		if open == nil {
			t.Errorf("%s: no open drawer", c.path)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(page[open[0]:], w) {
				t.Errorf("%s: %q was lost", c.path, w)
			}
		}
		if strings.Contains(page, "TYPED-SECRET") || strings.Contains(page, `value="short"`) {
			t.Errorf("%s: a secret came back", c.path)
		}
	}
}

func TestSidebarShowsOnlyVisibleSpaces(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	st.SetViewers(ops.ID, []string{account(st, "bob").ID})
	putHost(t, st, ops.ID, "a", nil)
	b := open(t, base)
	b.login("bob", "bob-password")
	b.get("/s/" + ops.ID)
	if _, page := b.get("/me"); !strings.Contains(page, `href="/s/`+ops.ID+`/keys"`) {
		t.Fatal("/me forgot the space")
	}
	st.SetViewers(ops.ID, nil) // the browser still remembers it
	if _, page := b.get("/me"); strings.Contains(page, ops.ID) {
		t.Fatal("a space no longer visible is linked")
	}
	if code, _ := b.get("/s/" + ops.ID); code != http.StatusNotFound {
		t.Fatal(code)
	}
}

// The content security policy forbids inline styles and scripts, so a page that has any is broken.
func TestPagesObeyTheirPolicy(t *testing.T) {
	st, base := fixture(t)
	ops, _ := st.CreateSpace("ops")
	id := putHost(t, st, ops.ID, "a", nil)
	b := open(t, base)
	b.login("alice", "alice-password")
	at := "/s/" + ops.ID
	inline := regexp.MustCompile(`(?i)<style|\sstyle=|\son[a-z]+=|<script(?:[^>]*)>[^<\s]`)
	for _, p := range []string{at, at + "?new=folder", at + "/hosts/new", at + "/hosts/" + id, at + "/batch", at + "/keys?new=add", at + "/credentials?new=1",
		at + "/proxies?new=1", at + "/commands?new=1", at + "/import", "/admin/accounts?open=bob", "/admin/spaces/" + ops.ID, "/admin/log", "/admin/terminal", "/me", "/s/nope"} {
		if _, page := b.get(p); inline.MatchString(page) {
			t.Errorf("%s: %q", p, inline.FindString(page))
		}
	}
	res, e := b.c.Get(base + at)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if h := res.Header.Get("Content-Security-Policy"); !strings.Contains(h, "default-src 'none'") || strings.Contains(h, "unsafe") {
		t.Fatal(h)
	}
}
