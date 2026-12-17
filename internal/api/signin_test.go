package api

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"nextshell.dev/panel/internal/gate"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/totp"
	"nextshell.dev/v2/syncapi"
)

func TestPasswordWithSecondStep(t *testing.T) {
	st, s, base := loginFixture(t)
	now := time.Unix(1_700_000_000, 0)
	st.Now = func() time.Time { return now }
	a, _, _ := st.AccountByName("bob")
	secret, codes := totp.NewSecret(), store.NewRecoveryCodes()
	if e := st.EnableTOTP(a.ID, secret, 0, codes, ""); e != nil {
		t.Fatal(e)
	}
	login := func(pw, otp string) error {
		c, _ := syncapi.New(base, "", syncapi.Options{})
		_, e := c.Login(context.Background(), syncapi.DeviceLogin{User: "bob", Password: pw, DeviceName: "x", OTP: otp})
		return e
	}
	code := func() string { return totp.Code(secret, totp.Step(now)) }
	want := func(what string, e error, code string) {
		t.Helper()
		if errCode(e) != code {
			t.Fatalf("%s: %v, want %q", what, e, code)
		}
	}
	want("wrong password, right code", login("wrong-password", code()), syncapi.ErrBadCredentials)
	want("no code", login("bob-password", ""), syncapi.ErrOTPRequired)
	if e := login("bob-password", code()); e != nil {
		t.Fatal(e)
	}
	want("the same code again", login("bob-password", code()), syncapi.ErrOTPRequired)
	if e := login("bob-password", codes[0]); e != nil {
		t.Fatal("recovery code:", e)
	}
	want("the same recovery code", login("bob-password", codes[0]), syncapi.ErrOTPRequired)
	// The right password each time does not clear the count of wrong codes (two above).
	for range 3 {
		want("wrong code", login("bob-password", "zzzz-zzzz"), syncapi.ErrOTPRequired)
	}
	now = now.Add(30 * time.Second)
	want("right code over the limit", login("bob-password", code()), syncapi.ErrRateLimited)
	// Without the password the account's codes cannot be used up.
	now = now.Add(time.Hour)
	for range 4 {
		login("wrong-password", "000000")
	}
	if e := login("bob-password", code()); e != nil {
		t.Fatal("locked by someone without the password:", e)
	}

	s.Log.Flush()
	got, _ := st.LoginPage(store.LogFilter{Failed: true}, 0, 50)
	seen := map[string]int{}
	for _, e := range got {
		seen[e.Reason] += e.Count
	}
	if seen["验证码不对"] != 5 || seen["密码不对"] != 5 || seen["尝试太多"] != 1 {
		t.Fatalf("%v", seen)
	}
}

func TestBrowserOnly(t *testing.T) {
	st, s, base := loginFixture(t)
	c, _ := syncapi.New(base, "", syncapi.Options{})
	ctx := context.Background()
	if i, _ := c.Info(ctx); strings.Join(i.Login, " ") != "password browser" {
		t.Fatal(i.Login)
	}
	st.SetBrowserOnly(true)
	if i, _ := c.Info(ctx); strings.Join(i.Login, " ") != "browser" {
		t.Fatal(i.Login)
	}
	for _, pw := range []string{"bob-password", "wrong"} {
		for range 10 { // and no password is checked: none of these is limited
			if _, e := c.Login(ctx, syncapi.DeviceLogin{User: "bob", Password: pw, DeviceName: "x"}); errCode(e) != syncapi.ErrBrowserOnly {
				t.Fatal(pw, e)
			}
		}
	}
	a, _, _ := st.AccountByName("bob")
	state, _ := st.State(a.ID)
	tk := s.Tickets.Issue(gate.Grant{Account: a.ID, AccountName: "bob", State: state, Challenge: syncapi.Challenge("v"), Device: "mac"})
	if tok, e := c.LoginTicket(ctx, syncapi.TicketLogin{Ticket: tk, Verifier: "v"}); e != nil || tok.Account.Name != "bob" {
		t.Fatal(tok, e)
	}
}

func TestTicketOnceAndWhileTheAccountStays(t *testing.T) {
	st, s, base := loginFixture(t)
	ctx := context.Background()
	a, _, _ := st.AccountByName("bob")
	issue := func() string {
		state, _ := st.State(a.ID)
		return s.Tickets.Issue(gate.Grant{Account: a.ID, AccountName: "bob", State: state, Challenge: syncapi.Challenge("v"), Device: "mac"})
	}
	use := func(tk, v string) string {
		c, _ := syncapi.New(base, "", syncapi.Options{})
		_, e := c.LoginTicket(ctx, syncapi.TicketLogin{Ticket: tk, Verifier: v})
		return errCode(e)
	}
	tk := issue()
	var mu sync.Mutex
	var wg sync.WaitGroup
	got := map[string]int{}
	for range 20 {
		wg.Go(func() {
			c := use(tk, "v")
			mu.Lock()
			got[c]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if got[syncapi.ErrBadTicket] != 19 {
		t.Fatalf("20 at once: %v", got)
	}
	if ds, _ := st.Devices(a.ID); len(ds) != 1 {
		t.Fatal(len(ds), "devices")
	}
	for name, change := range map[string]func(){
		"password":  func() { st.SetPassword("bob", "another-password") },
		"2fa":       func() { st.EnableTOTP(a.ID, totp.NewSecret(), 0, nil, "") },
		"2fa reset": func() { st.ResetSecurity("bob") },
	} {
		tk = issue()
		change()
		if c := use(tk, "v"); c != syncapi.ErrBadTicket {
			t.Errorf("after a %s change: %q", name, c)
		}
	}
	tk = issue()
	st.DeleteAccount("bob")
	if c := use(tk, "v"); c != syncapi.ErrBadTicket {
		t.Errorf("after deleting the account: %q", c)
	}
}

func TestSyncIsLoggedByDay(t *testing.T) {
	st, s, base := loginFixture(t)
	ctx := context.Background()
	c, _ := syncapi.New(base, "", syncapi.Options{})
	tok, e := c.Login(ctx, syncapi.DeviceLogin{User: "bob", Password: "bob-password", DeviceName: "laptop"})
	if e != nil {
		t.Fatal(e)
	}
	before, _ := st.LoginCount(store.LogFilter{})
	for range 50 {
		sp, e := c.Spaces(ctx)
		if e != nil {
			t.Fatal(e)
		}
		c.Changes(ctx, sp[0].ID, "", 0)
	}
	if n, _ := st.LoginCount(store.LogFilter{}); n != before {
		t.Fatal("polls write to the log")
	}
	sp, _ := c.Spaces(ctx)
	id := "0b8f0a52-31d5-4a44-9be7-1c9fca8f7f11"
	r, e := c.Push(ctx, sp[0].ID, []syncapi.Change{
		{Kind: "folder", ID: id, Data: []byte(`{"id":"` + id + `","name":"f"}`)},
		{Kind: "nonsense", ID: id, Data: []byte(`{}`)},
	})
	if e != nil || r.Results[0].Status != syncapi.StatusOK || r.Results[1].Status != syncapi.StatusRejected {
		t.Fatal(r, e)
	}
	// Tokens that do not work, and no token at all.
	st.RevokeDevice(tok.DeviceID)
	c.Spaces(ctx)
	c.Spaces(ctx)
	stranger, _ := syncapi.New(base, strings.Repeat("A", 43), syncapi.Options{})
	stranger.Spaces(ctx)
	none, _ := syncapi.New(base, "", syncapi.Options{})
	none.Spaces(ctx)
	s.Log.Flush()
	got := map[string]store.LoginEntry{}
	list, _ := st.LoginPage(store.LogFilter{}, 0, 50)
	for _, e := range list {
		if e.Kind == store.LoginSync {
			got[e.Reason] = e
		}
	}
	if x := got[""]; !x.OK || x.Count != 51 || x.Changes != 1 || x.Device != "laptop" || x.AccountName != "bob" {
		t.Errorf("syncs: %+v", x)
	}
	if x := got["修改被拒绝"]; x.Count != 1 || x.Detail != "数据不合法" {
		t.Errorf("rejected: %+v", x)
	}
	if x := got["设备已退出登录"]; x.Count != 2 || x.AccountName != "bob" || x.Device != "laptop" {
		t.Errorf("revoked: %+v", x)
	}
	if x := got["令牌不认识"]; x.Count != 1 || x.Account != "" {
		t.Errorf("unknown: %+v", x)
	}
	if len(got) != 4 {
		t.Errorf("%+v", got)
	}
}

// Before the password is right, what a device calls itself is whatever a stranger typed.
func TestTypedDeviceNamesDoNotFloodTheLog(t *testing.T) {
	st, s, base := loginFixture(t)
	st.SetBrowserOnly(true) // refused without a limit
	c, _ := syncapi.New(base, "", syncapi.Options{})
	try := func(pw, device string) {
		c.Login(context.Background(), syncapi.DeviceLogin{User: "bob", Password: pw, DeviceName: device})
	}
	for i := range 100 {
		try("wrong", strings.Repeat("x", i))
	}
	st.SetBrowserOnly(false)
	try("wrong", "typed")
	a, _, _ := st.AccountByName("bob")
	st.EnableTOTP(a.ID, totp.NewSecret(), 0, nil, "")
	c.Login(context.Background(), syncapi.DeviceLogin{User: "bob", Password: "bob-password", DeviceName: "laptop", OTP: "zzzz"})
	s.Log.Flush()
	got, _ := st.LoginPage(store.LogFilter{}, 0, 500)
	seen := map[string]string{}
	for _, e := range got {
		seen[e.Reason] = e.Device
	}
	if len(got) != 3 || seen["只允许浏览器登录"] != "NextShell" || seen["密码不对"] != "NextShell" || seen["验证码不对"] != "laptop" {
		t.Fatalf("%+v", got)
	}
}

// People type passwords where the name goes: what names no account is never kept, nor what else came
// with it.
func TestUnknownNamesAreNotLogged(t *testing.T) {
	st, s, base := loginFixture(t)
	c, _ := syncapi.New(base, "", syncapi.Options{})
	c.Login(context.Background(), syncapi.DeviceLogin{User: "hunter2-my-password", Password: "x", DeviceName: "strange device"})
	s.Log.Flush()
	got, _ := st.LoginPage(store.LogFilter{}, 0, 10)
	if len(got) != 1 || !got[0].Unknown || got[0].Account != "" || got[0].AccountName != "" || got[0].Device != "NextShell" {
		t.Fatalf("%+v", got)
	}
}
