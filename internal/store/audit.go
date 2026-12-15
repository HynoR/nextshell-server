package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// The operation log: who changed what, when, and from where. Every record change is logged, whether a
// NextShell client pushed it or someone saved it on the web, as are the admin's changes to accounts and
// spaces. What changed inside a record is not kept, and secrets never are. Names are record contents,
// so entries are sealed like records.

// LogLife is how long operation and terminal log entries are kept.
const LogLife = 365 * 24 * time.Hour

// Where a change was made.
const (
	ViaSync = "nextshell" // a NextShell client, through the Sync API
	ViaWeb  = "web"
	ViaCLI  = "cli" // the panel's own command line, on the server
)

// Record actions; the others name themselves (account.add, space.viewers, …).
const (
	ActionCreate = "create"
	ActionUpdate = "update"
	ActionDelete = "delete"
)

type AuditEntry struct {
	ID, At, Account, AccountName string
	Via, Action, Space, Kind     string // sealed on disk
	Target, Detail               string
}

type auditBody struct{ Via, Action, Space, Kind, Target, Detail string }

func (s *Store) audit(x interface {
	Exec(string, ...any) (sql.Result, error)
}, by Account, e AuditEntry) error {
	id := newID()
	plain, _ := json.Marshal(auditBody{e.Via, e.Action, e.Space, e.Kind, e.Target, e.Detail})
	_, err := x.Exec("INSERT INTO audit_log(id,at,account,account_name,body) VALUES(?,?,?,?,?)",
		id, stamp(s.Now()), by.ID, by.Name, s.seal.seal(plain, "nextshell-panel:audit:"+id))
	return err
}

// Audit logs an operation that is not a record change (those Push logs itself). by may be empty for
// the server's command line.
func (s *Store) Audit(by Account, e AuditEntry) error { return s.audit(s.db, by, e) }

// AuditLog returns the latest entries, newest first; account, when set, keeps only that account's.
func (s *Store) AuditLog(limit int, account string) ([]AuditEntry, error) {
	q, args := "SELECT id,at,account,account_name,body FROM audit_log", []any{}
	if account != "" {
		q, args = q+" WHERE account_name=?", append(args, account)
	}
	rows, e := s.db.Query(q+" ORDER BY at DESC, rowid DESC LIMIT ?", append(args, limit)...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var a AuditEntry
		var box []byte
		if e = rows.Scan(&a.ID, &a.At, &a.Account, &a.AccountName, &box); e != nil {
			return nil, e
		}
		plain, e := s.seal.open(box, "nextshell-panel:audit:"+a.ID)
		if e != nil {
			return nil, e
		}
		var b auditBody
		json.Unmarshal(plain, &b)
		a.Via, a.Action, a.Space, a.Kind, a.Target, a.Detail = b.Via, b.Action, b.Space, b.Kind, b.Target, b.Detail
		out = append(out, a)
	}
	return out, rows.Err()
}

func recordName(data json.RawMessage) string {
	var m struct {
		Name string `json:"name"`
	}
	json.Unmarshal(data, &m)
	return m.Name
}

// liveName is the name of a live record, read before it is deleted.
func (s *Store) liveName(tx *sql.Tx, space, kind, id string) (string, error) {
	var box []byte
	e := tx.QueryRow("SELECT body FROM records WHERE space=? AND kind=? AND id=? AND deleted=0", space, kind, id).Scan(&box)
	if errors.Is(e, sql.ErrNoRows) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	b, e := s.unseal(space, kind, id, box)
	if e != nil {
		return "", e
	}
	return recordName(b.Data), nil
}

// spaceLabel is how a log entry names a space: a private one by its owner.
func spaceLabel(tx *sql.Tx, space string) (string, error) {
	var name, owner string
	e := tx.QueryRow("SELECT s.name,coalesce(a.name,'') FROM spaces s LEFT JOIN accounts a ON a.id=s.owner WHERE s.id=?", space).Scan(&name, &owner)
	if owner != "" {
		name = owner + " 的私人空间"
	}
	return name, e
}

// ErrLastAdmin refuses to leave the panel without an admin.
var ErrLastAdmin = errors.New("这是最后一位管理员，不能删除")

// DeleteAccount removes an account with its private space, devices and web sessions. Records it
// changed in shared spaces stay, still showing its name.
func (s *Store) DeleteAccount(name string) (Account, error) {
	tx, e := s.db.Begin()
	if e != nil {
		return Account{}, e
	}
	defer tx.Rollback()
	a := Account{Name: name}
	e = tx.QueryRow("SELECT id,role FROM accounts WHERE name=?", name).Scan(&a.ID, &a.Role)
	if errors.Is(e, sql.ErrNoRows) {
		return a, errors.New("没有这个账号")
	}
	if e != nil {
		return a, e
	}
	var admins int
	if e = tx.QueryRow("SELECT count(*) FROM accounts WHERE role='admin' AND id<>?", a.ID).Scan(&admins); e != nil {
		return a, e
	}
	if a.Role == "admin" && admins == 0 {
		return a, ErrLastAdmin
	}
	if _, e = tx.Exec("DELETE FROM spaces WHERE owner=?", a.ID); e != nil {
		return a, e
	}
	// Its devices' tokens are remembered as revoked: a token the server does not know leaves the synced
	// hosts on the device, since that is also what a panel that lost its database says.
	if _, e = tx.Exec("INSERT OR IGNORE INTO revoked_tokens(verifier,at) SELECT verifier,? FROM devices WHERE account=?", stamp(s.Now()), a.ID); e != nil {
		return a, e
	}
	if _, e = tx.Exec("DELETE FROM accounts WHERE id=?", a.ID); e != nil {
		return a, e
	}
	return a, tx.Commit()
}
