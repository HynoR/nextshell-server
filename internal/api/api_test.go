package api

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"nextshell.dev/panel/internal/store"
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
	srv := httptest.NewServer(New(st, "nextshell-panel test"))
	defer srv.Close()
	synctest.Run(t, synctest.Env{
		BaseURL: srv.URL,
		Admin:   synctest.Login{User: "admin", Password: "admin-password"},
		Admin2:  synctest.Login{User: "admin2", Password: "admin2-password"},
		Member:  synctest.Login{User: "member", Password: "member-password"},
		Collect: func(before time.Time) {
			if e := st.Collect(before); e != nil {
				t.Fatal(e)
			}
		},
	})
}

// A device's token reads every space its account sees, so letting one in, and out, is in the log.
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
	want := []string{"admin nextshell device.login NextShell · laptop", "admin nextshell device.revoke NextShell · laptop"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}
