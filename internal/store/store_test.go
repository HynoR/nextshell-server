package store

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"nextshell.dev/v2/syncapi"
)

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// Neither a record's data nor its secret reaches the disk in the clear, and a sealed record cannot be
// moved to another space or ID and still open.
func TestRecordsAreSealedOnDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.db")
	s, e := Open(path, testKey(1))
	if e != nil {
		t.Fatal(e)
	}
	a, e := s.AddAccount("admin", "admin-password", syncapi.RoleAdmin)
	if e != nil {
		t.Fatal(e)
	}
	sp, _ := s.CreateSpace("ops")
	other, _ := s.CreateSpace("other")
	id, secret := uuid.NewString(), "HUNTER2-SECRET"
	data, _ := json.Marshal(map[string]any{"id": id, "name": "PLAINHOSTNAME", "host": "db.internal.example"})
	r, _, e := s.Push(sp.ID, a, []syncapi.Change{{Kind: "connection", ID: id, Data: data, Secret: &secret}})
	if e != nil || r[0].Status != syncapi.StatusOK {
		t.Fatal(r, e)
	}
	s.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	files, _ := filepath.Glob(path + "*")
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, needle := range []string{secret, "PLAINHOSTNAME", "db.internal.example"} {
			if bytes.Contains(raw, []byte(needle)) {
				t.Fatalf("%s in the clear in %s", needle, f)
			}
		}
		if st, _ := os.Stat(f); st.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s is %v", f, st.Mode().Perm())
		}
	}
	got, _, _, e := s.Changes(sp.ID, -1, 10)
	if e != nil || len(got) != 1 || *got[0].Secret != secret {
		t.Fatal(got, e)
	}
	// A sealed body copied under another space does not open.
	if _, e = s.db.Exec("UPDATE records SET space=? WHERE id=?", other.ID, id); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e = s.Changes(other.ID, -1, 10); e == nil {
		t.Fatal("a record moved to another space opened")
	}
	s.db.Exec("UPDATE records SET space=? WHERE id=?", sp.ID, id)
	s.Close()

	if _, e = Open(path, testKey(2)); e == nil || !strings.Contains(e.Error(), "主密钥") {
		t.Fatal("a wrong master key was accepted:", e)
	}
	s, e = Open(path, testKey(1))
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
}

func TestLoadKeyRefusesUnsafePlaces(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	os.MkdirAll(data, 0o700)
	inside := filepath.Join(data, "master.key")
	outside := filepath.Join(dir, "master.key")
	for _, p := range []string{inside, outside} {
		os.WriteFile(p, []byte(NewKey()+"\n"), 0o600)
	}
	if _, e := LoadKey(inside, data); e == nil {
		t.Fatal("a key inside the data directory was accepted")
	}
	if _, e := LoadKey(outside, data); e != nil {
		t.Fatal(e)
	}
	os.Chmod(outside, 0o644)
	if _, e := LoadKey(outside, data); e == nil {
		t.Fatal("a world-readable key was accepted")
	}
	if _, e := LoadKey("", data); e == nil {
		t.Fatal("no key accepted")
	}
}

func TestPasswordChangeSignsOutDevicesAndRolesHold(t *testing.T) {
	s, _ := Open(":memory:", testKey(1))
	defer s.Close()
	if _, e := s.AddAccount("m", "short", syncapi.RoleMember); e == nil {
		t.Fatal("short password")
	}
	if _, e := s.AddAccount("m", "member-password", "root"); e == nil {
		t.Fatal("unknown role")
	}
	a, e := s.AddAccount("m", "member-password", syncapi.RoleMember)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.AddAccount("m", "member-password", syncapi.RoleMember); e == nil {
		t.Fatal("duplicate")
	}
	tok, _, _ := s.CreateDevice(a.ID, "laptop")
	if e = s.SetPassword("m", "new-member-password"); e != nil {
		t.Fatal(e)
	}
	if d, _, ok, _ := s.DeviceByToken(tok); !ok || !d.Revoked {
		t.Fatal("device survived a password change")
	}
	if _, ok, _ := s.CheckPassword("m", "member-password"); ok {
		t.Fatal("old password")
	}
	if _, ok, _ := s.CheckPassword("m", "new-member-password"); !ok {
		t.Fatal("new password")
	}
	if e = s.SetRole("nobody", syncapi.RoleAdmin); e == nil {
		t.Fatal("role of a missing account")
	}
	// A personal space is not renamed or deleted through the shared-space calls.
	sps, _ := s.Spaces()
	s.RenameSpace(sps[0].ID, "x")
	s.DeleteSpace(sps[0].ID)
	if sp, ok, _ := s.Space(sps[0].ID); !ok || sp.Name != "私人" {
		t.Fatal("personal space changed")
	}
	_ = time.Now
}

// A read from the start spans pages while a tombstone above its first page has been collected: its
// later pages must not expire, while an old plain cursor below the collected tombstone still does.
func TestPagedReadFromTheStartSurvivesCollect(t *testing.T) {
	s, e := Open(filepath.Join(t.TempDir(), "panel.db"), testKey(1))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	a, _ := s.AddAccount("admin", "admin-password", syncapi.RoleAdmin)
	sp, _ := s.CreateSpace("ops")
	var ids []string
	for _, n := range []string{"a", "b", "c"} {
		id := uuid.NewString()
		data, _ := json.Marshal(map[string]any{"id": id, "name": n, "host": "10.0.0.1"})
		if r, _, e := s.Push(sp.ID, a, []syncapi.Change{{Kind: "connection", ID: id, Data: data}}); e != nil || r[0].Status != syncapi.StatusOK {
			t.Fatal(r, e)
		}
		ids = append(ids, id)
	}
	if r, _, e := s.Push(sp.ID, a, []syncapi.Change{{Kind: "connection", ID: ids[2], BaseRevision: 1, Deleted: true}}); e != nil || r[0].Status != syncapi.StatusOK {
		t.Fatal(r, e)
	}
	if e := s.Collect(time.Now().Add(time.Hour)); e != nil {
		t.Fatal(e)
	}
	if _, _, _, e := s.ChangesAt(sp.ID, "1", 1); e != ErrCursorExpired {
		t.Fatalf("an old plain cursor: %v", e)
	}
	var got []string
	cur := ""
	for range 10 {
		recs, next, more, e := s.ChangesAt(sp.ID, cur, 1)
		if e != nil {
			t.Fatalf("page after %q: %v", cur, e)
		}
		for _, r := range recs {
			got = append(got, r.ID)
		}
		cur = next
		if !more {
			break
		}
	}
	if len(got) != 2 || got[0] != ids[0] || got[1] != ids[1] {
		t.Fatalf("read %v", got)
	}
	if _, _, _, e := s.ChangesAt(sp.ID, cur, 1); e != nil {
		t.Fatalf("the final cursor %q: %v", cur, e)
	}
	for _, bad := range []string{"x", "-1", "f-1", "99"} {
		if _, _, _, e := s.ChangesAt(sp.ID, bad, 1); e != ErrBadCursor {
			t.Errorf("cursor %q: %v", bad, e)
		}
	}
}
