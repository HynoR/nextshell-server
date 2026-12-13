package store

import (
	"database/sql"
	"encoding/json"
	"strings"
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
