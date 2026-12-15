package store

import (
	"database/sql"
	"encoding/json"
	"strings"

	"nextshell.dev/v2/syncapi"
)

// Record contents NextShell itself refuses to save. A record like that syncs to every device and then
// cannot be edited, copied or re-saved there, so the server turns it away whoever writes it.

// invalidField names the field of data that NextShell would refuse, "" if none.
func invalidField(kind string, data map[string]json.RawMessage) string {
	text := func(k string) (string, bool) {
		raw, ok := data[k]
		if !ok {
			return "", false
		}
		var v string
		json.Unmarshal(raw, &v)
		return v, true
	}
	switch kind {
	case "folder":
		// model.NormalizeFolderName: a folder name is one path element.
		if n, _ := text("name"); strings.ContainsAny(n, "/\\\x00") {
			return "name"
		}
	case "connection":
		// model.Connection.Validate needs a user unless a credential supplies it. NextShell always
		// writes the field, so only a record that has it, empty, is one NextShell would refuse.
		user, ok := text("user")
		cred, _ := text("credentialId")
		if ok && strings.TrimSpace(user) == "" && cred == "" {
			return "user"
		}
	}
	return ""
}

// inUse reports whether a live record of space other than kind/id names it (a host's keyId, a
// credential's keyId, a host's credentialId). Only keys and credentials are checked: NextShell keeps
// such a reference after the record is gone and then cannot save the record that holds it.
func (s *Store) inUse(tx *sql.Tx, space, kind, id string) (bool, error) {
	var field string
	switch kind {
	case "key":
		field = "keyId"
	case "credential":
		field = "credentialId"
	default:
		return false, nil
	}
	rows, e := tx.Query("SELECT kind,id,body FROM records WHERE space=? AND deleted=0 AND kind IN ('connection','credential')", space)
	if e != nil {
		return false, e
	}
	defer rows.Close()
	for rows.Next() {
		var k, rid string
		var box []byte
		if e = rows.Scan(&k, &rid, &box); e != nil {
			return false, e
		}
		if k == kind && rid == id {
			continue
		}
		b, e := s.unseal(space, k, rid, box)
		if e != nil {
			return false, e
		}
		var data map[string]json.RawMessage
		json.Unmarshal(b.Data, &data)
		var v string
		if json.Unmarshal(data[field], &v) == nil && v == id {
			return true, nil
		}
	}
	return false, rows.Err()
}

// folderIndex is a space's live folders (parent, name) during one push, read on the first folder
// change and kept up to date with each one applied: folder bodies are sealed, so reading them for
// every change of a large push would open every folder each time.
type folderIndex struct {
	loaded bool
	m      map[string]folderNode
	later  []syncapi.Change // the push's changes after the one being applied
	early  []string         // folders that took a name a later change is to give up
}

// givenUp reports whether a later change of the push deletes, moves or renames folder id away from at.
func (fx *folderIndex) givenUp(id string, at folderNode) bool {
	for _, c := range fx.later {
		if c.Kind == "folder" && c.ID == id {
			return c.Deleted || folderOf(c.Data) != at
		}
	}
	return false
}

// settled reports whether every name taken early was given up by the end of the push.
func (fx *folderIndex) settled() bool {
	for _, id := range fx.early {
		f, ok := fx.m[id]
		for other, o := range fx.m {
			if ok && other != id && o == f {
				return false
			}
		}
	}
	return true
}

type folderNode struct{ parent, name string }

func folderOf(raw json.RawMessage) folderNode {
	var v struct {
		ParentID string `json:"parentId"`
		Name     string `json:"name"`
	}
	json.Unmarshal(raw, &v)
	return folderNode{v.ParentID, v.Name}
}

func (fx *folderIndex) load(s *Store, tx *sql.Tx, space string) error {
	if fx.loaded {
		return nil
	}
	rows, e := tx.Query("SELECT id,body FROM records WHERE space=? AND kind='folder' AND deleted=0", space)
	if e != nil {
		return e
	}
	defer rows.Close()
	fx.m = map[string]folderNode{}
	for rows.Next() {
		var id string
		var box []byte
		if e = rows.Scan(&id, &box); e != nil {
			return e
		}
		b, e := s.unseal(space, "folder", id, box)
		if e != nil {
			return e
		}
		fx.m[id] = folderOf(b.Data)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	fx.loaded = true
	return nil
}

// applied keeps the index in step with a folder change the push has just written.
func (fx *folderIndex) applied(c syncapi.Change) {
	if !fx.loaded {
		return
	}
	if c.Deleted {
		delete(fx.m, c.ID)
	} else {
		fx.m[c.ID] = folderOf(c.Data)
	}
}

// folderFits checks a folder write against the space's tree: it may not move under itself
// (syncapi.ErrFolderCycle, field parentId), and may not take a name another folder of its parent
// has (syncapi.ErrDuplicateName, field name) unless a later change of the push gives it up. Each change passes on its own, but two devices moving
// two folders under each other, or creating one name at once, would build what NextShell itself
// refuses: folders that vanish from the tree, a folder that cannot be saved again. The client mends
// its change and sends it again. A write that neither moves nor renames the folder is not checked,
// so a tree an older server let through can still be edited and mended.
func (s *Store) folderFits(tx *sql.Tx, space string, c syncapi.Change, fx *folderIndex) (code, field string, err error) {
	if err = fx.load(s, tx, space); err != nil {
		return "", "", err
	}
	f := folderOf(c.Data)
	cur, exists := fx.m[c.ID]
	moved := !exists || cur.parent != f.parent
	renamed := !exists || cur.name != f.name
	if moved {
		for p, n := f.parent, 0; p != "" && n < 64; n++ {
			if p == c.ID {
				return syncapi.ErrFolderCycle, "parentId", nil
			}
			next, ok := fx.m[p]
			if !ok {
				break
			}
			p = next.parent
		}
	}
	if moved || renamed {
		for id, o := range fx.m {
			if id == c.ID || o != f {
				continue
			}
			if !fx.givenUp(id, f) {
				return syncapi.ErrDuplicateName, "name", nil
			}
			fx.early = append(fx.early, c.ID)
		}
	}
	return "", "", nil
}
