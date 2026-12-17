package api

import (
	"context"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/web"
	"nextshell.dev/v2/syncapi"
	"nextshell.dev/v2/synctest"
)

func TestConformance(t *testing.T) {
	key := make([]byte, 32)
	st, e := store.Open(filepath.Join(t.TempDir(), "panel.db"), key)
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	for _, a := range [][3]string{{"admin", "admin-password", "admin"}, {"admin2", "admin2-password", "admin"}, {"member", "member-password", "member"}} {
		if _, e := st.AddAccount(a[0], a[1], a[2]); e != nil {
			t.Fatal(e)
		}
	}
	api, ui := New(st, "nextshell-panel test"), web.New(st)
	ui.Gate = api.Gate
	mux := http.NewServeMux()
	mux.Handle(syncapi.Prefix+"/", api)
	mux.Handle("/", ui)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	synctest.Run(t, synctest.Env{
		BaseURL: srv.URL,
		Admin:   synctest.Login{User: "admin", Password: "admin-password"},
		Admin2:  synctest.Login{User: "admin2", Password: "admin2-password"},
		Member:  synctest.Login{User: "member", Password: "member-password"},
		Approve: approve,
		Collect: func(before time.Time) {
			if e := st.Collect(before); e != nil {
				t.Fatal(e)
			}
		},
	})
}

var (
	inputRE  = regexp.MustCompile(`<input type="hidden" name="([a-z]+)" value="([^"]*)">`)
	ticketRE = regexp.MustCompile(`<code class="box grow">([A-Za-z0-9_-]{43})</code>`)
)

// approve does in a browser of its own what a person does: open the link, sign in, allow.
func approve(t *testing.T, l synctest.Login, b syncapi.BrowserLogin) string {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar}
	// form submits the page's form for action, with what it holds.
	form := func(res *http.Response, e error, action string, set url.Values) (*http.Response, error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		_, rest, ok := strings.Cut(string(raw), `action="`+action+`"`)
		if !ok {
			t.Fatalf("no form for %s at %s:\n%s", action, res.Request.URL, raw)
		}
		rest, _, _ = strings.Cut(rest, "</form>")
		for _, m := range inputRE.FindAllStringSubmatch(rest, -1) {
			set.Set(m[1], html.UnescapeString(m[2]))
		}
		return c.PostForm(res.Request.URL.Scheme+"://"+res.Request.URL.Host+action, set)
	}
	res, e := c.Get(b.URL)
	res, e = form(res, e, "/login", url.Values{"user": {l.User}, "password": {l.Password}})
	res, e = form(res, e, "/connect", url.Values{"allow": {"1"}})
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	m := ticketRE.FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatalf("no ticket on the page:\n%s", raw)
	}
	to, e := url.Parse(strings.TrimPrefix(res.Header.Get("Refresh"), "0; url="))
	if e != nil || to.Hostname() != "127.0.0.1" || to.Path != "/callback" || to.Query().Get("state") != b.State || to.Query().Get("ticket") != m[1] {
		t.Fatalf("sends the browser to %v: %v", to, e)
	}
	return m[1]
}

// A device's token reads every space its account sees, so letting one in, and out, is logged.
func TestDeviceSignInAndOutAreLogged(t *testing.T) {
	st, e := store.Open(filepath.Join(t.TempDir(), "panel.db"), make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	if _, e := st.AddAccount("admin", "admin-password", "admin"); e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(New(st, "test"))
	defer srv.Close()
	ctx := context.Background()
	c, e := syncapi.New(srv.URL, "", syncapi.Options{})
	if e != nil {
		t.Fatal(e)
	}
	tok, e := c.Login(ctx, syncapi.DeviceLogin{User: "admin", Password: "admin-password", DeviceName: "NextShell · laptop"})
	if e != nil {
		t.Fatal(e)
	}
	if c, e = syncapi.New(srv.URL, tok.Token, syncapi.Options{}); e != nil {
		t.Fatal(e)
	}
	if e := c.RevokeDevice(ctx, tok.DeviceID); e != nil {
		t.Fatal(e)
	}
	log, e := st.AuditLog(10, "")
	if e != nil {
		t.Fatal(e)
	}
	var got []string
	for _, a := range log {
		got = append(got, a.AccountName+" "+a.Via+" "+a.Action+" "+a.Target)
	}
	slices.Sort(got)
	want := []string{"admin nextshell device.revoke NextShell · laptop"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
	in, e := st.LoginPage(store.LogFilter{}, 0, 10)
	if e != nil || len(in) != 1 || !in[0].OK || in[0].Kind != store.LoginDevice || in[0].Device != "NextShell · laptop" || in[0].AccountName != "admin" {
		t.Fatalf("%+v %v", in, e)
	}
}
