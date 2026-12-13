package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"nextshell.dev/panel/internal/authlimit"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

func loginFixture(t *testing.T) (*store.Store, *Server, string) {
	st, e := store.Open(filepath.Join(t.TempDir(), "panel.db"), make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	for _, a := range [][3]string{{"admin", "admin-password", "admin"}, {"bob", "bob-password", "member"}} {
		if _, e := st.AddAccount(a[0], a[1], a[2]); e != nil {
			t.Fatal(e)
		}
	}
	s := New(st, "test")
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return st, s, srv.URL
}

func errCode(e error) string {
	var se *syncapi.Error
	if errors.As(e, &se) {
		return se.Code
	}
	if e == nil {
		return "ok"
	}
	return e.Error()
}

// Guesses sent at once all pass a check-then-count limit; each must count before its hash runs.
func TestParallelLoginGuessesAreThrottled(t *testing.T) {
	_, _, base := loginFixture(t)
	var mu sync.Mutex
	counts := map[string]int{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := syncapi.New(base, "", syncapi.Options{}) // a Client keeps the token Login returns: one each
			<-start
			_, e := c.Login(context.Background(), syncapi.DeviceLogin{User: "admin", Password: "wrong", DeviceName: "x"})
			mu.Lock()
			counts[errCode(e)]++
			mu.Unlock()
		}()
	}
	close(start)
	wg.Wait()
	if counts[syncapi.ErrBadCredentials] > authlimit.MaxFailures || counts[syncapi.ErrRateLimited] == 0 {
		t.Fatalf("password checks for admin in one window: %v (limit %d)", counts, authlimit.MaxFailures)
	}
}

// The Sync API and the web sign-in can share a limiter, so a name gets one budget for both.
func TestLoginThrottleIsSharable(t *testing.T) {
	st, s, base := loginFixture(t)
	shared := authlimit.New(st.Now)
	s.Logins = shared
	for i := 0; i < authlimit.MaxFailures; i++ {
		a, _, _ := shared.Begin(context.Background(), "admin")
		a.Done(false)
	}
	c, _ := syncapi.New(base, "", syncapi.Options{})
	_, e := c.Login(context.Background(), syncapi.DeviceLogin{User: "admin", Password: "admin-password", DeviceName: "x"})
	if errCode(e) != syncapi.ErrRateLimited {
		t.Fatalf("failures counted elsewhere were ignored: %v", e)
	}
}

// An admin signing out someone else's device: the entry says whose it was, not just "NextShell".
func TestAdminRevokingAnotherDeviceLogsTheOwner(t *testing.T) {
	st, _, base := loginFixture(t)
	ctx := context.Background()
	anon, _ := syncapi.New(base, "", syncapi.Options{})
	bt, e := anon.Login(ctx, syncapi.DeviceLogin{User: "bob", Password: "bob-password", DeviceName: "NextShell"})
	if e != nil {
		t.Fatal(e)
	}
	at, e := anon.Login(ctx, syncapi.DeviceLogin{User: "admin", Password: "admin-password", DeviceName: "NextShell"})
	if e != nil {
		t.Fatal(e)
	}
	ac, _ := syncapi.New(base, at.Token, syncapi.Options{})
	if e := ac.RevokeDevice(ctx, bt.DeviceID); e != nil {
		t.Fatal(e)
	}
	log, _ := st.AuditLog(10, "")
	for _, a := range log {
		if a.Action == "device.revoke" {
			if a.AccountName != "admin" || a.Target != "NextShell" || !strings.Contains(a.Detail, "bob") {
				t.Fatalf("entry does not name the device's owner: %+v", a)
			}
			return
		}
	}
	t.Fatal("no revoke entry")
}
