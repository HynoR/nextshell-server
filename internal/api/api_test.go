package api

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"nextshell.dev/panel/internal/store"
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
