package store

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"
	"nextshell.dev/v2/syncapi"
)

func limitsStore(t *testing.T) (*Store, Account, Space) {
	t.Helper()
	s, e := Open(filepath.Join(t.TempDir(), "panel.db"), testKey(3))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	a, e := s.AddAccount("admin", "admin-password", syncapi.RoleAdmin)
	if e != nil {
		t.Fatal(e)
	}
	sp, e := s.CreateSpace("ops")
	if e != nil {
		t.Fatal(e)
	}
	return s, a, sp
}

func host(t *testing.T, notes string) syncapi.Change {
	id := uuid.NewString()
	data, _ := json.Marshal(map[string]any{"id": id, "name": "h", "host": "10.0.0.1", "port": 22, "user": "root", "auth": "password", "notes": notes})
	return syncapi.Change{Kind: "connection", ID: id, Data: data}
}

func folder(id, parent, name string, rev int64) syncapi.Change {
	data, _ := json.Marshal(map[string]any{"id": id, "name": name, "parentId": parent})
	return syncapi.Change{Kind: "folder", ID: id, Data: data, BaseRevision: rev}
}

// A page of changes stops before its data passes PageBytes, so a space of large hosts can be read in
// full by a client that takes at most MaxBody per response; one record over MaxRecord is refused.
func TestPagesStayUnderTheClientLimit(t *testing.T) {
	s, a, sp := limitsStore(t)
	notes := strings.Repeat("n", 600<<10)
	for range 3 {
		var batch []syncapi.Change
		for range 8 {
			batch = append(batch, host(t, notes))
		}
		res, _, e := s.Push(sp.ID, a, batch)
		if e != nil || res[0].Status != syncapi.StatusOK {
			t.Fatal(res, e)
		}
	}
	res, _, e := s.Push(sp.ID, a, []syncapi.Change{host(t, strings.Repeat("x", syncapi.MaxRecord))})
	if e != nil || res[0].Status != syncapi.StatusRejected || res[0].Error != syncapi.ErrTooLarge {
		t.Fatalf("an oversize record: %+v %v", res, e)
	}
	total, pages, cursor := 0, 0, ""
	for {
		recs, cur, more, e := s.ChangesAt(sp.ID, cursor, syncapi.MaxPage)
		if e != nil {
			t.Fatal(e)
		}
		size := 0
		for _, r := range recs {
			size += r.Size()
		}
		raw, _ := json.Marshal(syncapi.Changes{Records: recs, Cursor: cur, More: more})
		if size > syncapi.PageBytes || len(raw) > syncapi.MaxBody {
			t.Fatalf("page of %d records: %d bytes of data, %d on the wire", len(recs), size, len(raw))
		}
		total += len(recs)
		pages++
		cursor = cur
		if !more {
			break
		}
	}
	if total != 24 || pages < 3 {
		t.Fatalf("%d records in %d pages", total, pages)
	}
}

// Folder writes that would put a folder under itself or give two folders of one parent the same name
// are refused; a write that neither moves nor renames a folder is not, whatever the tree already holds.
func TestFolderTreeChecks(t *testing.T) {
	s, a, sp := limitsStore(t)
	f1, f2 := uuid.NewString(), uuid.NewString()
	res, _, e := s.Push(sp.ID, a, []syncapi.Change{folder(f1, "", "F1", 0), folder(f2, "", "F2", 0)})
	if e != nil || res[1].Status != syncapi.StatusOK {
		t.Fatal(res, e)
	}
	// F1 under F2, then F2 under F1 in the same push: the second is a cycle.
	res, _, e = s.Push(sp.ID, a, []syncapi.Change{folder(f1, f2, "F1", 1), folder(f2, f1, "F2", 1)})
	if e != nil || res[0].Status != syncapi.StatusOK || res[1].Error != syncapi.ErrFolderCycle || res[1].Field != "parentId" {
		t.Fatalf("cycle: %+v %v", res, e)
	}
	// A folder under itself.
	res, _, _ = s.Push(sp.ID, a, []syncapi.Change{folder(f2, f2, "F2", 1)})
	if res[0].Error != syncapi.ErrFolderCycle {
		t.Fatalf("self: %+v", res)
	}
	// A new top-level "F2" takes F2's name in the same parent; F1, under F2, may be called "F2".
	res, _, _ = s.Push(sp.ID, a, []syncapi.Change{folder(uuid.NewString(), "", "F2", 0), folder(f1, f2, "F2", 2)})
	if res[0].Error != syncapi.ErrDuplicateName || res[0].Field != "name" || res[1].Status != syncapi.StatusOK {
		t.Fatalf("duplicate: %+v", res)
	}
	// A tree an older server let in: a duplicate pair written straight to the store.
	dup := uuid.NewString()
	plain, _ := json.Marshal(body{Data: folder(dup, "", "F2", 0).Data})
	if _, e = s.db.Exec("INSERT INTO records(space,kind,id,revision,seq,updated_at,updated_by,updated_by_name,deleted,deleted_at,body) VALUES(?,?,?,1,999,'','','',0,'',?)",
		sp.ID, "folder", dup, s.seal.seal(plain, aad(sp.ID, "folder", dup))); e != nil {
		t.Fatal(e)
	}
	// Saving it unchanged (another field, as a client re-saving it would) is not refused.
	data, _ := json.Marshal(map[string]any{"id": dup, "name": "F2", "parentId": "", "color": "#ff0000"})
	res, _, _ = s.Push(sp.ID, a, []syncapi.Change{{Kind: "folder", ID: dup, Data: data, BaseRevision: 1}})
	if res[0].Status != syncapi.StatusOK {
		t.Fatalf("re-save: %+v", res)
	}
}
