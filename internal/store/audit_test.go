package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/v2/syncapi"
)

func TestPushIsLoggedWithNamesSealed(t *testing.T) {
	s, e := Open(":memory:", testKey(3))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a, _ := s.AddAccount("alice", "alice-password", "admin")
	sp, _ := s.CreateSpace("ops")
	id := uuid.NewString()
	data, _ := json.Marshal(map[string]any{"id": id, "name": "db-primary", "host": "10.0.0.5"})
	r, _, _ := s.PushVia(sp.ID, a, ViaWeb, []syncapi.Change{{Kind: "connection", ID: id, Data: data}})
	s.Push(sp.ID, a, []syncapi.Change{{Kind: "connection", ID: id, BaseRevision: r[0].Revision, Data: data}})
	s.Push(sp.ID, a, []syncapi.Change{{Kind: "connection", ID: id, BaseRevision: 99, Data: data}}) // conflict: not logged
	s.Push(sp.ID, a, []syncapi.Change{{Kind: "connection", ID: id, BaseRevision: r[0].Revision + 1, Deleted: true}})
	s.Audit(a, AuditEntry{Via: ViaWeb, Action: "account.add", Target: "bob"})
	log, e := s.AuditLog(10, "")
	if e != nil {
		t.Fatal(e)
	}
	var got []string
	for _, l := range log {
		got = append(got, l.Via+" "+l.Action+" "+l.Space+" "+l.Kind+" "+l.Target)
	}
	want := []string{"web account.add   bob", "nextshell delete ops connection db-primary", "nextshell update ops connection db-primary", "web create ops connection db-primary"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", got)
	}
	if only, _ := s.AuditLog(10, "nobody"); len(only) != 0 {
		t.Fatal(only)
	}
	rows, _ := s.db.Query("SELECT body FROM audit_log")
	for rows.Next() {
		var b []byte
		rows.Scan(&b)
		if bytes.Contains(b, []byte("db-primary")) || bytes.Contains(b, []byte("ops")) {
			t.Fatal("log entry not sealed")
		}
	}
	rows.Close()
	// A year on, Collect drops it.
	s.Now = func() time.Time { return time.Now().Add(LogLife + time.Hour) }
	s.Collect(s.Now().AddDate(0, 0, -90))
	if log, _ = s.AuditLog(10, ""); len(log) != 0 {
		t.Fatal(len(log))
	}
}

func TestDeleteAccount(t *testing.T) {
	s, _ := Open(":memory:", testKey(4))
	defer s.Close()
	alice, _ := s.AddAccount("alice", "alice-password", "admin")
	bob, _ := s.AddAccount("bob", "bob-password", "member")
	shared, _ := s.CreateSpace("ops")
	s.SetViewers(shared.ID, []string{bob.ID})
	tok, _, _ := s.CreateDevice(bob.ID, "laptop")
	web, _, _ := s.CreateSession(bob.ID)
	id := uuid.NewString()
	s.Push(shared.ID, bob, []syncapi.Change{{Kind: "folder", ID: id, Data: json.RawMessage(`{"name":"by bob"}`)}})
	if _, e := s.DeleteAccount("alice"); e != ErrLastAdmin {
		t.Fatal("deleted the last admin:", e)
	}
	if _, e := s.DeleteAccount("bob"); e != nil {
		t.Fatal(e)
	}
	// Revoked, not unknown: only then does the device forget the hosts it synced.
	if d, a, ok, e := s.DeviceByToken(tok); !ok || !d.Revoked || a.ID != "" || e != nil {
		t.Errorf("the deleted account's device: %+v %v %v", d, ok, e)
	}
	if _, _, ok, e := s.DeviceByToken(base64.RawURLEncoding.EncodeToString(make([]byte, 32))); ok || e != nil {
		t.Errorf("an unknown token: %v %v", ok, e)
	}
	if _, _, ok, _ := s.Session(web); ok {
		t.Error("web session still valid")
	}
	sps, _ := s.Spaces()
	if len(sps) != 2 { // ops and alice's
		t.Errorf("%d spaces left", len(sps))
	}
	if r, ok, _ := s.Record(shared.ID, "folder", id); !ok || r.UpdatedBy.Name != "bob" {
		t.Error("bob's shared work went with him")
	}
	if _, e := s.DeleteAccount("bob"); e == nil {
		t.Error("deleted twice")
	}
	_ = alice
}
