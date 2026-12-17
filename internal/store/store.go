// Package store keeps the panel's accounts, devices, spaces and records in one SQLite file. Record
// data and secrets are sealed with the master key; the rest is the metadata the server indexes by.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/scrypt"
	_ "modernc.org/sqlite"
	"nextshell.dev/v2/syncapi"
)

const schema = `
PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS accounts(id TEXT PRIMARY KEY,name TEXT NOT NULL UNIQUE,role TEXT NOT NULL,salt BLOB NOT NULL,hash BLOB NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,name TEXT NOT NULL,verifier BLOB NOT NULL UNIQUE,created_at TEXT NOT NULL,seen_at TEXT NOT NULL DEFAULT '',revoked INTEGER NOT NULL DEFAULT 0);
-- devices of deleted accounts: their tokens must still answer token_revoked, on which a device forgets what it synced
CREATE TABLE IF NOT EXISTS revoked_tokens(verifier BLOB PRIMARY KEY,at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS spaces(id TEXT PRIMARY KEY,name TEXT NOT NULL,owner TEXT NOT NULL DEFAULT '',seq INTEGER NOT NULL DEFAULT 0,min_seq INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS viewers(space TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,PRIMARY KEY(space,account));
CREATE TABLE IF NOT EXISTS records(space TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,kind TEXT NOT NULL,id TEXT NOT NULL,revision INTEGER NOT NULL,seq INTEGER NOT NULL,updated_at TEXT NOT NULL,updated_by TEXT NOT NULL,updated_by_name TEXT NOT NULL,deleted INTEGER NOT NULL DEFAULT 0,deleted_at TEXT NOT NULL DEFAULT '',body BLOB,PRIMARY KEY(space,kind,id));
CREATE INDEX IF NOT EXISTS records_seq ON records(space,seq);
CREATE TABLE IF NOT EXISTS terminal_log(id TEXT PRIMARY KEY,account TEXT NOT NULL,account_name TEXT NOT NULL,started_at TEXT NOT NULL,ended_at TEXT NOT NULL DEFAULT '',body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS terminal_log_started ON terminal_log(started_at);
CREATE TABLE IF NOT EXISTS audit_log(id TEXT PRIMARY KEY,at TEXT NOT NULL,account TEXT NOT NULL,account_name TEXT NOT NULL,body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS audit_log_at ON audit_log(at);
CREATE TABLE IF NOT EXISTS web_sessions(verifier BLOB PRIMARY KEY,account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,csrf TEXT NOT NULL,expires_at TEXT NOT NULL);
-- when each session was signed in; one without a row is from a panel that did not keep it, and counts as old
CREATE TABLE IF NOT EXISTS session_starts(verifier BLOB PRIMARY KEY REFERENCES web_sessions(verifier) ON DELETE CASCADE,at TEXT NOT NULL);
-- Sign-in security. Added beside what an older panel knows, so that one still runs on this database (without it).
-- rev counts changes of the account's second factors; require is "a password needs a second step" without TOTP
CREATE TABLE IF NOT EXISTS account_security(account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,rev INTEGER NOT NULL DEFAULT 0,require INTEGER NOT NULL DEFAULT 0,totp BLOB,totp_step INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS recovery_codes(account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,hash BLOB NOT NULL,PRIMARY KEY(account,hash));
CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY,account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,cred BLOB NOT NULL UNIQUE,rpid TEXT NOT NULL,sign_count INTEGER NOT NULL DEFAULT 0,created_at TEXT NOT NULL,used_at TEXT NOT NULL DEFAULT '',body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS settings(name TEXT PRIMARY KEY,body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS login_log(id TEXT PRIMARY KEY,at TEXT NOT NULL,first_at TEXT NOT NULL,account TEXT NOT NULL,account_name TEXT NOT NULL,ok INTEGER NOT NULL,same BLOB,body BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS login_log_at ON login_log(at);
CREATE INDEX IF NOT EXISTS login_log_same ON login_log(same);
PRAGMA user_version=1;
`

type Store struct {
	db   *sql.DB
	seal *sealer
	mac  []byte // keys the hashes of what is too short to be stored as a plain one
	Now  func() time.Time
}

// Open opens (creating) the database at path; key is the master key (LoadKey).
func Open(path string, key []byte) (*Store, error) {
	if path != ":memory:" {
		if e := os.MkdirAll(filepath.Dir(path), 0o700); e != nil {
			return nil, e
		}
	}
	db, e := sql.Open("sqlite", path)
	if e != nil {
		return nil, e
	}
	db.SetMaxOpenConns(1)
	if _, e = db.Exec("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;" + schema); e != nil {
		db.Close()
		return nil, e
	}
	if path != ":memory:" {
		for _, f := range []string{path, path + "-wal", path + "-shm"} {
			os.Chmod(f, 0o600)
		}
	}
	sl, e := newSealer(key)
	if e != nil {
		db.Close()
		return nil, e
	}
	s := &Store{db: db, seal: sl, mac: macKey(key), Now: time.Now}
	// The master key must open what is there: a wrong key file fails here, not on the first sync.
	if e = s.checkKey(); e != nil {
		db.Close()
		return nil, e
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) checkKey() error {
	var space, kind, id string
	var body []byte
	e := s.db.QueryRow("SELECT space,kind,id,body FROM records WHERE body IS NOT NULL LIMIT 1").Scan(&space, &kind, &id, &body)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	if _, e = s.seal.open(body, aad(space, kind, id)); e != nil {
		return errors.New("主密钥打不开已有数据：是不是换了主密钥文件？")
	}
	return nil
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }
func newID() string            { return uuid.NewString() }

// Accounts.

type Account struct{ ID, Name, Role string }

func validRole(r string) bool { return r == syncapi.RoleAdmin || r == syncapi.RoleMember }

func validName(n string) bool {
	n = strings.TrimSpace(n)
	return n != "" && len(n) <= 200 && !strings.ContainsAny(n, "\x00\r\n")
}

func hashPassword(pw string, salt []byte) ([]byte, error) {
	return scrypt.Key([]byte(pw), salt, 1<<15, 8, 1, 32)
}

func checkPassword(pw string) error {
	if len(pw) < 10 {
		return errors.New("密码至少 10 个字符")
	}
	return nil
}

// AddAccount creates an account and its personal space.
func (s *Store) AddAccount(name, password, role string) (Account, error) {
	if !validName(name) {
		return Account{}, errors.New("账号名无效")
	}
	if !validRole(role) {
		return Account{}, errors.New("角色只能是 admin 或 member")
	}
	if e := checkPassword(password); e != nil {
		return Account{}, e
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	h, e := hashPassword(password, salt)
	if e != nil {
		return Account{}, e
	}
	a := Account{ID: newID(), Name: strings.TrimSpace(name), Role: role}
	tx, e := s.db.Begin()
	if e != nil {
		return a, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("INSERT INTO accounts(id,name,role,salt,hash,created_at) VALUES(?,?,?,?,?,?)", a.ID, a.Name, role, salt, h, stamp(s.Now())); e != nil {
		if strings.Contains(e.Error(), "UNIQUE") {
			return a, errors.New("账号已存在")
		}
		return a, e
	}
	if _, e = tx.Exec("INSERT INTO spaces(id,name,owner) VALUES(?,?,?)", newID(), "私人", a.ID); e != nil {
		return a, e
	}
	return a, tx.Commit()
}

func (s *Store) SetRole(name, role string) error {
	if !validRole(role) {
		return errors.New("角色只能是 admin 或 member")
	}
	return s.exactlyOne(s.db.Exec("UPDATE accounts SET role=? WHERE name=?", role, name))
}

// SetPassword changes a password and signs out every device of the account.
func (s *Store) SetPassword(name, password string) error {
	if e := checkPassword(password); e != nil {
		return e
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	h, e := hashPassword(password, salt)
	if e != nil {
		return e
	}
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = s.exactlyOne(tx.Exec("UPDATE accounts SET salt=?,hash=? WHERE name=?", salt, h, name)); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE devices SET revoked=1 WHERE account=(SELECT id FROM accounts WHERE name=?)", name); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM web_sessions WHERE account=(SELECT id FROM accounts WHERE name=?)", name); e != nil {
		return e
	}
	return tx.Commit()
}

func (s *Store) exactlyOne(r sql.Result, e error) error {
	if e != nil {
		return e
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return errors.New("没有这个账号")
	}
	return nil
}

func (s *Store) Accounts() ([]Account, error) {
	rows, e := s.db.Query("SELECT id,name,role FROM accounts ORDER BY name")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		var a Account
		if e = rows.Scan(&a.ID, &a.Name, &a.Role); e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) AccountCount() (n int, err error) {
	err = s.db.QueryRow("SELECT count(*) FROM accounts").Scan(&n)
	return n, err
}

// AccountUse is what the accounts page shows beside an account.
type AccountUse struct {
	Devices  int      // signed in to NextShell now
	LastSync string   // of those devices; "" when none has synced
	Spaces   []string // shared spaces it was let into, by name
	TwoStep  bool     // its password needs a second step
	Passkeys int
}

// AccountUses returns the use of every account that has any, by account ID.
func (s *Store) AccountUses() (map[string]*AccountUse, error) {
	out := map[string]*AccountUse{}
	of := func(id string) *AccountUse {
		if out[id] == nil {
			out[id] = &AccountUse{}
		}
		return out[id]
	}
	rows, e := s.db.Query("SELECT account,count(*),max(seen_at) FROM devices WHERE revoked=0 GROUP BY account")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var id, seen string
		var n int
		if e = rows.Scan(&id, &n, &seen); e != nil {
			return nil, e
		}
		u := of(id)
		u.Devices, u.LastSync = n, seen
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	rows.Close() // the database has one connection
	vs, e := s.db.Query("SELECT v.account,s.name FROM viewers v JOIN spaces s ON s.id=v.space ORDER BY s.name")
	if e != nil {
		return nil, e
	}
	defer vs.Close()
	for vs.Next() {
		var id, name string
		if e = vs.Scan(&id, &name); e != nil {
			return nil, e
		}
		u := of(id)
		u.Spaces = append(u.Spaces, name)
	}
	if e = vs.Err(); e != nil {
		return nil, e
	}
	vs.Close()
	fs, e := s.db.Query("SELECT account,1,0 FROM account_security WHERE require=1 OR totp IS NOT NULL UNION ALL SELECT account,0,count(*) FROM passkeys GROUP BY account")
	if e != nil {
		return nil, e
	}
	defer fs.Close()
	for fs.Next() {
		var id string
		var two bool
		var n int
		if e = fs.Scan(&id, &two, &n); e != nil {
			return nil, e
		}
		u := of(id)
		u.TwoStep, u.Passkeys = u.TwoStep || two, u.Passkeys+n
	}
	return out, fs.Err()
}

func (s *Store) Account(id string) (Account, bool, error) {
	a := Account{ID: id}
	e := s.db.QueryRow("SELECT name,role FROM accounts WHERE id=?", id).Scan(&a.Name, &a.Role)
	if errors.Is(e, sql.ErrNoRows) {
		return a, false, nil
	}
	return a, e == nil, e
}

// CheckPassword reports whether name's password is pw. An unknown name costs a hash too, so the
// time taken does not tell which names exist.
func (s *Store) CheckPassword(name, pw string) (Account, bool, error) {
	a, _, ok, e := s.Authenticate(name, pw)
	return a, ok, e
}

// Authenticate is CheckPassword that also returns the account's state as it was when the password was
// read, for the steps that follow (see State).
func (s *Store) Authenticate(name, pw string) (a Account, state string, ok bool, err error) {
	a.Name = name
	salt, want, rev := make([]byte, 16), []byte(nil), int64(0)
	e := s.db.QueryRow("SELECT a.id,a.role,a.salt,a.hash,coalesce(x.rev,0) FROM accounts a LEFT JOIN account_security x ON x.account=a.id WHERE a.name=?", name).
		Scan(&a.ID, &a.Role, &salt, &want, &rev)
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return a, "", false, e
	}
	got, e := hashPassword(pw, salt)
	if e != nil {
		return a, "", false, e
	}
	ok = want != nil && subtle.ConstantTimeCompare(got, want) == 1
	if ok {
		state = stateOf(salt, want, rev)
	}
	return a, state, ok, nil
}

// Devices.

type Device struct {
	ID, Account, Name, CreatedAt, SeenAt string
	Revoked                              bool
}

// CreateDevice signs a device in; the token is returned once and only its SHA-256 is kept.
func (s *Store) CreateDevice(account, name string) (token string, d Device, err error) {
	return s.createDevice(s.db, account, name)
}

// CreateDeviceIn is CreateDevice for an account still in state; ErrStale otherwise.
func (s *Store) CreateDeviceIn(state, account, name string) (token string, d Device, err error) {
	err = s.inState(state, account, func(tx *sql.Tx) error {
		token, d, err = s.createDevice(tx, account, name)
		return err
	})
	return token, d, err
}

func (s *Store) createDevice(x execer, account, name string) (token string, d Device, err error) {
	raw := make([]byte, 32)
	rand.Read(raw)
	sum := sha256.Sum256(raw)
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 200 {
		name = "NextShell"
	}
	d = Device{ID: newID(), Account: account, Name: name, CreatedAt: stamp(s.Now())}
	_, err = x.Exec("INSERT INTO devices(id,account,name,verifier,created_at) VALUES(?,?,?,?,?)", d.ID, account, d.Name, sum[:], d.CreatedAt)
	return base64.RawURLEncoding.EncodeToString(raw), d, err
}

// DeviceByToken finds the device a bearer token belongs to. The device of a deleted account is gone,
// but is still found as a revoked one (without an ID or account).
func (s *Store) DeviceByToken(token string) (Device, Account, bool, error) {
	raw, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(raw) != 32 {
		return Device{}, Account{}, false, nil
	}
	sum := sha256.Sum256(raw)
	var d Device
	var a Account
	e = s.db.QueryRow("SELECT d.id,d.account,d.name,d.created_at,d.seen_at,d.revoked,a.name,a.role FROM devices d JOIN accounts a ON a.id=d.account WHERE d.verifier=?", sum[:]).
		Scan(&d.ID, &d.Account, &d.Name, &d.CreatedAt, &d.SeenAt, &d.Revoked, &a.Name, &a.Role)
	if errors.Is(e, sql.ErrNoRows) {
		e = s.db.QueryRow("SELECT count(*)>0 FROM revoked_tokens WHERE verifier=?", sum[:]).Scan(&d.Revoked)
		return d, a, d.Revoked, e
	}
	a.ID = d.Account
	return d, a, e == nil, e
}

func (s *Store) TouchDevice(id string) {
	s.db.Exec("UPDATE devices SET seen_at=? WHERE id=?", stamp(s.Now()), id)
}

func (s *Store) Devices(account string) ([]Device, error) {
	rows, e := s.db.Query("SELECT id,account,name,created_at,seen_at FROM devices WHERE account=? AND revoked=0 ORDER BY created_at", account)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if e = rows.Scan(&d.ID, &d.Account, &d.Name, &d.CreatedAt, &d.SeenAt); e != nil {
			return nil, e
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *Store) Device(id string) (Device, bool, error) {
	d := Device{ID: id}
	e := s.db.QueryRow("SELECT account,name,created_at,seen_at,revoked FROM devices WHERE id=?", id).Scan(&d.Account, &d.Name, &d.CreatedAt, &d.SeenAt, &d.Revoked)
	if errors.Is(e, sql.ErrNoRows) {
		return d, false, nil
	}
	return d, e == nil, e
}

func (s *Store) RevokeDevice(id string) error {
	_, e := s.db.Exec("UPDATE devices SET revoked=1 WHERE id=?", id)
	return e
}

// Spaces.

type Space struct {
	ID, Name, Owner string // Owner is the account of a personal space, "" for a shared one
	Seq, MinSeq     int64
}

func (s *Store) Space(id string) (Space, bool, error) {
	sp := Space{ID: id}
	e := s.db.QueryRow("SELECT name,owner,seq,min_seq FROM spaces WHERE id=?", id).Scan(&sp.Name, &sp.Owner, &sp.Seq, &sp.MinSeq)
	if errors.Is(e, sql.ErrNoRows) {
		return sp, false, nil
	}
	return sp, e == nil, e
}

func (s *Store) Spaces() ([]Space, error) {
	rows, e := s.db.Query("SELECT id,name,owner,seq,min_seq FROM spaces")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Space
	for rows.Next() {
		var sp Space
		if e = rows.Scan(&sp.ID, &sp.Name, &sp.Owner, &sp.Seq, &sp.MinSeq); e != nil {
			return nil, e
		}
		out = append(out, sp)
	}
	return out, rows.Err()
}

func (s *Store) IsViewer(space, account string) (bool, error) {
	var n int
	e := s.db.QueryRow("SELECT count(*) FROM viewers WHERE space=? AND account=?", space, account).Scan(&n)
	return n > 0, e
}

func (s *Store) CreateSpace(name string) (Space, error) {
	if !validName(name) {
		return Space{}, errBadName
	}
	sp := Space{ID: newID(), Name: strings.TrimSpace(name)}
	_, e := s.db.Exec("INSERT INTO spaces(id,name) VALUES(?,?)", sp.ID, sp.Name)
	return sp, e
}

var errBadName = errors.New("bad name")

// ErrBadName is a space name that is empty or too long.
func IsBadName(e error) bool { return errors.Is(e, errBadName) }

func (s *Store) RenameSpace(id, name string) error {
	if !validName(name) {
		return errBadName
	}
	_, e := s.db.Exec("UPDATE spaces SET name=? WHERE id=? AND owner=''", strings.TrimSpace(name), id)
	return e
}

func (s *Store) DeleteSpace(id string) error {
	_, e := s.db.Exec("DELETE FROM spaces WHERE id=? AND owner=''", id)
	return e
}

func (s *Store) Viewers(space string) ([]Account, error) {
	rows, e := s.db.Query("SELECT a.id,a.name,a.role FROM viewers v JOIN accounts a ON a.id=v.account WHERE v.space=? ORDER BY a.name", space)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		var a Account
		if e = rows.Scan(&a.ID, &a.Name, &a.Role); e != nil {
			return nil, e
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetViewers replaces a shared space's viewers; ok is false when an ID names no account.
func (s *Store) SetViewers(space string, accounts []string) (ok bool, err error) {
	tx, e := s.db.Begin()
	if e != nil {
		return false, e
	}
	defer tx.Rollback()
	if _, e = tx.Exec("DELETE FROM viewers WHERE space=?", space); e != nil {
		return false, e
	}
	for _, id := range accounts {
		var n int
		if e = tx.QueryRow("SELECT count(*) FROM accounts WHERE id=?", id).Scan(&n); e != nil {
			return false, e
		}
		if n == 0 {
			return false, nil
		}
		if _, e = tx.Exec("INSERT OR IGNORE INTO viewers(space,account) VALUES(?,?)", space, id); e != nil {
			return false, e
		}
	}
	return true, tx.Commit()
}

// Records.

func aad(space, kind, id string) string {
	return "nextshell-panel:record:" + space + ":" + kind + ":" + id
}

type body struct {
	Data   json.RawMessage `json:"data"`
	Secret *string         `json:"secret,omitempty"`
}

func (s *Store) unseal(space, kind, id string, box []byte) (body, error) {
	var b body
	plain, e := s.seal.open(box, aad(space, kind, id))
	if e != nil {
		return b, fmt.Errorf("record %s:%s: %w", kind, id, e)
	}
	return b, json.Unmarshal(plain, &b)
}

// ErrCursorExpired means changes after the cursor were collected: read the space from the start.
var ErrCursorExpired = errors.New("cursor expired")

// ErrBadCursor means a cursor that is malformed or ahead of the space.
var ErrBadCursor = errors.New("bad cursor")

// ChangesAt is Changes with the wire form of cursors (syncapi.ParseCursor): "" reads from the start,
// and the pages of such a read carry scan cursors, which never expire. Without them a read of more
// than one page failed with cursor_expired as soon as any tombstone above its first page had been
// collected, so new devices and full resyncs of larger spaces never finished.
func (s *Store) ChangesAt(space, after string, limit int) (out []syncapi.Record, cursor string, more bool, err error) {
	seq, scan := int64(-1), true
	if after != "" {
		n, sc, ok := syncapi.ParseCursor(after)
		if !ok {
			return nil, "", false, ErrBadCursor
		}
		sp, found, e := s.Space(space)
		if e != nil || !found {
			return nil, "", false, e
		}
		if n > sp.Seq {
			return nil, "", false, ErrBadCursor
		}
		seq, scan = n, sc
		if scan {
			seq = -1 - n // read on from n, as from the start: never expires
		}
	}
	out, cur, more, err := s.Changes(space, seq, limit)
	if err != nil {
		return nil, "", false, err
	}
	if more && scan {
		return out, syncapi.ScanCursor(cur), more, nil
	}
	return out, syncapi.PlainCursor(cur), more, nil
}

// Changes returns up to limit records of space changed after cursor after, in order. A negative after
// is a position within a read from the start, which never expires: -1 is the start, -1-n reads on
// from n.
func (s *Store) Changes(space string, after int64, limit int) (out []syncapi.Record, cursor int64, more bool, err error) {
	sp, ok, e := s.Space(space)
	if e != nil || !ok {
		return nil, 0, false, e
	}
	if after < 0 {
		after = -1 - after
	} else if after < sp.MinSeq {
		return nil, 0, false, ErrCursorExpired
	}
	rows, e := s.db.Query("SELECT kind,id,revision,seq,updated_at,updated_by,updated_by_name,deleted,body FROM records WHERE space=? AND seq>? ORDER BY seq LIMIT ?", space, after, limit+1)
	if e != nil {
		return nil, 0, false, e
	}
	defer rows.Close()
	out, cursor = []syncapi.Record{}, sp.Seq
	// A page ends at limit records or about syncapi.PageBytes of data and secrets, whichever comes
	// first, and always holds at least one record. Counting records alone let a page of large hosts
	// (long notes) pass the clients' 8 MiB response limit: no device could then read the space in full,
	// so new devices never got it and a device whose cursor expired lost it.
	size := 0
	for rows.Next() {
		var r syncapi.Record
		var seq int64
		var box []byte
		if e = rows.Scan(&r.Kind, &r.ID, &r.Revision, &seq, &r.UpdatedAt, &r.UpdatedBy.ID, &r.UpdatedBy.Name, &r.Deleted, &box); e != nil {
			return nil, 0, false, e
		}
		if len(out) == limit {
			more = true
			break
		}
		if !r.Deleted {
			b, e := s.unseal(space, r.Kind, r.ID, box)
			if e != nil {
				return nil, 0, false, e
			}
			r.Data, r.Secret = b.Data, b.Secret
		}
		if len(out) > 0 && size+r.Size() > syncapi.PageBytes {
			more = true
			break
		}
		size += r.Size()
		out = append(out, r)
		cursor = seq
	}
	if !more {
		cursor = sp.Seq
	}
	return out, cursor, more, rows.Err()
}

// Push applies changes to space in order, each on its own (Sync API v1 §5.3), as account by, made in
// NextShell.
func (s *Store) Push(space string, by Account, changes []syncapi.Change) ([]syncapi.Result, int64, error) {
	return s.PushVia(space, by, ViaSync, changes)
}

// PushVia is Push for changes made through via (ViaWeb, ViaSync); each applied change is logged.
//
// A folder may take a name that a later change of the same push gives up (a folder deleted and
// created again, two folders swapping names): names are judged by how the push ends. Should that
// later change not go through, the push is undone and made again without this allowance.
func (s *Store) PushVia(space string, by Account, via string, changes []syncapi.Change) ([]syncapi.Result, int64, error) {
	out, seq, settled, e := s.push(space, by, via, changes, true)
	if e == nil && !settled {
		out, seq, _, e = s.push(space, by, via, changes, false)
	}
	return out, seq, e
}

// push is one attempt at PushVia. ahead lets a folder take a name a later change gives up; settled
// is false, and nothing is written, when such a name was not given up after all.
func (s *Store) push(space string, by Account, via string, changes []syncapi.Change, ahead bool) (out []syncapi.Result, seq int64, settled bool, err error) {
	tx, e := s.db.Begin()
	if e != nil {
		return nil, 0, false, e
	}
	defer tx.Rollback()
	label := ""
	folders := &folderIndex{} // the space's folders, read once a folder change needs them
	out = make([]syncapi.Result, 0, len(changes))
	for i, c := range changes {
		if ahead {
			folders.later = changes[i+1:]
		}
		name := recordName(c.Data)
		if c.Deleted {
			if name, e = s.liveName(tx, space, c.Kind, c.ID); e != nil {
				return nil, 0, false, e
			}
		}
		r, e := s.apply(tx, space, by, c, folders)
		if e != nil {
			return nil, 0, false, e
		}
		out = append(out, r)
		if r.Status != syncapi.StatusOK {
			continue
		}
		if label == "" {
			if label, e = spaceLabel(tx, space); e != nil {
				return nil, 0, false, e
			}
		}
		action := ActionUpdate
		if c.Deleted {
			action = ActionDelete
		} else if c.BaseRevision == 0 {
			action = ActionCreate
		}
		if e = s.audit(tx, by, AuditEntry{Via: via, Action: action, Space: label, Kind: c.Kind, Target: name}); e != nil {
			return nil, 0, false, e
		}
	}
	if !folders.settled() {
		return nil, 0, false, nil
	}
	if e = tx.QueryRow("SELECT seq FROM spaces WHERE id=?", space).Scan(&seq); e != nil {
		return nil, 0, false, e
	}
	return out, seq, true, tx.Commit()
}

func (s *Store) apply(tx *sql.Tx, space string, by Account, c syncapi.Change, folders *folderIndex) (syncapi.Result, error) {
	res := syncapi.Result{Kind: c.Kind, ID: c.ID}
	reject := func(code, field string) (syncapi.Result, error) {
		res.Status, res.Error, res.Field = syncapi.StatusRejected, code, field
		return res, nil
	}
	if !syncapi.ValidKind(c.Kind) {
		return reject(syncapi.ErrInvalidRecord, "kind")
	}
	if _, e := uuid.Parse(c.ID); e != nil {
		return reject(syncapi.ErrInvalidRecord, "id")
	}
	if c.BaseRevision < 0 {
		return reject(syncapi.ErrInvalidRecord, "baseRevision")
	}
	if c.Deleted {
		if len(c.Data) > 0 || c.Secret != nil {
			return reject(syncapi.ErrInvalidRecord, "data")
		}
	} else {
		var data map[string]json.RawMessage
		if json.Unmarshal(c.Data, &data) != nil || data == nil {
			return reject(syncapi.ErrInvalidRecord, "data")
		}
		if c.Secret != nil && !syncapi.HasSecret(c.Kind) {
			return reject(syncapi.ErrInvalidRecord, "secret")
		}
		if c.Size() > syncapi.MaxRecord {
			return reject(syncapi.ErrTooLarge, "data")
		}
		if f := invalidField(c.Kind, data); f != "" {
			return reject(syncapi.ErrInvalidRecord, f)
		}
		for field, kind := range syncapi.RefFields {
			raw, ok := data[field]
			if !ok {
				continue
			}
			var id string
			if json.Unmarshal(raw, &id) != nil {
				return reject(syncapi.ErrInvalidRecord, field)
			}
			if id == "" {
				continue
			}
			var deleted bool
			e := tx.QueryRow("SELECT deleted FROM records WHERE space=? AND kind=? AND id=?", space, kind, id).Scan(&deleted)
			if errors.Is(e, sql.ErrNoRows) || e == nil && deleted {
				return reject(syncapi.ErrBadReference, field)
			}
			if e != nil {
				return res, e
			}
		}
	}
	var cur syncapi.Record
	var box []byte
	e := tx.QueryRow("SELECT revision,updated_at,updated_by,updated_by_name,deleted,body FROM records WHERE space=? AND kind=? AND id=?", space, c.Kind, c.ID).
		Scan(&cur.Revision, &cur.UpdatedAt, &cur.UpdatedBy.ID, &cur.UpdatedBy.Name, &cur.Deleted, &box)
	exists := e == nil
	if e != nil && !errors.Is(e, sql.ErrNoRows) {
		return res, e
	}
	if cur.Revision != c.BaseRevision {
		res.Status = syncapi.StatusConflict
		if exists {
			cur.Kind, cur.ID = c.Kind, c.ID
			if !cur.Deleted {
				b, e := s.unseal(space, c.Kind, c.ID, box)
				if e != nil {
					return res, e
				}
				cur.Data, cur.Secret = b.Data, b.Secret
			}
			res.Current = &cur
		}
		return res, nil
	}
	if c.Deleted && !exists {
		return reject(syncapi.ErrInvalidRecord, "deleted")
	}
	if c.Kind == "folder" && !c.Deleted {
		if code, field, e := s.folderFits(tx, space, c, folders); e != nil || code != "" {
			if e != nil {
				return res, e
			}
			return reject(code, field)
		}
	}
	if c.Deleted {
		// Deleting a key or credential a live record still names would leave that record unsavable in NextShell.
		used, e := s.inUse(tx, space, c.Kind, c.ID)
		if e != nil {
			return res, e
		}
		if used {
			return reject(syncapi.ErrBadReference, "id")
		}
	}
	var seq int64
	if e = tx.QueryRow("UPDATE spaces SET seq=seq+1 WHERE id=? RETURNING seq", space).Scan(&seq); e != nil {
		return res, e
	}
	now := stamp(s.Now())
	var sealed []byte
	deletedAt := ""
	if c.Deleted {
		deletedAt = now
	} else {
		plain, e := json.Marshal(body{Data: c.Data, Secret: c.Secret})
		if e != nil {
			return res, e
		}
		sealed = s.seal.seal(plain, aad(space, c.Kind, c.ID))
	}
	rev := cur.Revision + 1
	if _, e = tx.Exec(`INSERT INTO records(space,kind,id,revision,seq,updated_at,updated_by,updated_by_name,deleted,deleted_at,body) VALUES(?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(space,kind,id) DO UPDATE SET revision=excluded.revision,seq=excluded.seq,updated_at=excluded.updated_at,updated_by=excluded.updated_by,updated_by_name=excluded.updated_by_name,deleted=excluded.deleted,deleted_at=excluded.deleted_at,body=excluded.body`,
		space, c.Kind, c.ID, rev, seq, now, by.ID, by.Name, c.Deleted, deletedAt, sealed); e != nil {
		return res, e
	}
	if c.Kind == "folder" {
		folders.applied(c)
	}
	res.Status, res.Revision = syncapi.StatusOK, rev
	return res, nil
}

// Collect drops tombstones deleted before before; cursors older than them expire. It also drops
// expired web sessions, and log entries older than LogLife (sign-ins: LoginLogLife).
func (s *Store) Collect(before time.Time) error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	cut := stamp(before)
	if _, e = tx.Exec("UPDATE spaces SET min_seq=max(min_seq,(SELECT coalesce(max(seq),0) FROM records r WHERE r.space=spaces.id AND r.deleted=1 AND r.deleted_at<?))", cut); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM records WHERE deleted=1 AND deleted_at<?", cut); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM web_sessions WHERE expires_at<?", stamp(s.Now())); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM login_log WHERE at<?", stamp(s.Now().Add(-LoginLogLife))); e != nil {
		return e
	}
	old := stamp(s.Now().Add(-LogLife))
	if _, e = tx.Exec("DELETE FROM audit_log WHERE at<?", old); e != nil {
		return e
	}
	if _, e = tx.Exec("DELETE FROM terminal_log WHERE started_at<? AND ended_at<>''", old); e != nil {
		return e
	}
	return tx.Commit()
}

// Live records, for the web panel.

func (s *Store) record(space string, scan func(...any) error) (syncapi.Record, error) {
	var r syncapi.Record
	var box []byte
	if e := scan(&r.Kind, &r.ID, &r.Revision, &r.UpdatedAt, &r.UpdatedBy.ID, &r.UpdatedBy.Name, &box); e != nil {
		return r, e
	}
	b, e := s.unseal(space, r.Kind, r.ID, box)
	r.Data, r.Secret = b.Data, b.Secret
	return r, e
}

// Counts is how many live records of each kind space holds, without unsealing any.
func (s *Store) Counts(space string) (map[string]int, error) {
	rows, e := s.db.Query("SELECT kind,count(*) FROM records WHERE space=? AND deleted=0 GROUP BY kind", space)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k string
		var n int
		if e = rows.Scan(&k, &n); e != nil {
			return nil, e
		}
		out[k] = n
	}
	return out, rows.Err()
}

const recordCols = "kind,id,revision,updated_at,updated_by,updated_by_name,body"

// Records returns the live (not deleted) records of space.
func (s *Store) Records(space string) ([]syncapi.Record, error) {
	rows, e := s.db.Query("SELECT "+recordCols+" FROM records WHERE space=? AND deleted=0 ORDER BY kind,id", space)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []syncapi.Record
	for rows.Next() {
		r, e := s.record(space, rows.Scan)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Record returns one live record of space.
func (s *Store) Record(space, kind, id string) (syncapi.Record, bool, error) {
	r, e := s.record(space, s.db.QueryRow("SELECT "+recordCols+" FROM records WHERE space=? AND kind=? AND id=? AND deleted=0", space, kind, id).Scan)
	if errors.Is(e, sql.ErrNoRows) {
		return r, false, nil
	}
	return r, e == nil, e
}

// Web sessions: the browser holds a random token, the store its SHA-256.

const SessionLife = 7 * 24 * time.Hour

func (s *Store) CreateSession(account string) (token, csrf string, err error) {
	return s.createSession(s.db, account)
}

// CreateSessionIn is CreateSession for an account still in state; ErrStale otherwise.
func (s *Store) CreateSessionIn(state, account string) (token string, err error) {
	err = s.inState(state, account, func(tx *sql.Tx) error {
		token, _, err = s.createSession(tx, account)
		return err
	})
	return token, err
}

func (s *Store) createSession(x execer, account string) (token, csrf string, err error) {
	raw, c := make([]byte, 32), make([]byte, 32)
	rand.Read(raw)
	rand.Read(c)
	sum := sha256.Sum256(raw)
	csrf = base64.RawURLEncoding.EncodeToString(c)
	now := s.Now()
	_, err = x.Exec("INSERT INTO web_sessions(verifier,account,csrf,expires_at) VALUES(?,?,?,?)", sum[:], account, csrf, stamp(now.Add(SessionLife)))
	if err == nil {
		_, err = x.Exec("INSERT INTO session_starts(verifier,at) VALUES(?,?)", sum[:], stamp(now))
	}
	return base64.RawURLEncoding.EncodeToString(raw), csrf, err
}

// Session finds the account a session token belongs to, and the session's CSRF token.
func (s *Store) Session(token string) (a Account, csrf string, ok bool, err error) {
	raw, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(raw) != 32 {
		return a, "", false, nil
	}
	sum := sha256.Sum256(raw)
	err = s.db.QueryRow("SELECT a.id,a.name,a.role,w.csrf FROM web_sessions w JOIN accounts a ON a.id=w.account WHERE w.verifier=? AND w.expires_at>?", sum[:], stamp(s.Now())).
		Scan(&a.ID, &a.Name, &a.Role, &csrf)
	if errors.Is(err, sql.ErrNoRows) {
		return a, "", false, nil
	}
	return a, csrf, err == nil, err
}

// SessionFresh reports whether a session still stands and was signed in less than within ago.
func (s *Store) SessionFresh(token string, within time.Duration) (fresh bool, err error) {
	now := s.Now()
	err = s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM session_starts WHERE verifier=? AND at>? AND at<=?)", tokenHash(token), stamp(now.Add(-within)), stamp(now)).Scan(&fresh)
	return fresh, err
}

func (s *Store) DeleteSession(token string) {
	if raw, e := base64.RawURLEncoding.DecodeString(token); e == nil {
		sum := sha256.Sum256(raw)
		s.db.Exec("DELETE FROM web_sessions WHERE verifier=?", sum[:])
	}
}

// tokenHash is how a session token is stored; empty for what is none.
func tokenHash(token string) []byte {
	raw, e := base64.RawURLEncoding.DecodeString(token)
	if e != nil || len(raw) != 32 {
		return []byte{}
	}
	sum := sha256.Sum256(raw)
	return sum[:]
}

// AdminCount is how many admins there are; the panel never takes the last one away.
func (s *Store) AdminCount() (int, error) {
	var n int
	e := s.db.QueryRow("SELECT count(*) FROM accounts WHERE role=?", syncapi.RoleAdmin).Scan(&n)
	return n, e
}

// Terminal log: who opened a web terminal to which host, when, and how it ended. What the session
// showed is not kept. Host names and addresses are record contents, so they are sealed here too.

type TerminalEntry struct {
	ID, Account, AccountName, StartedAt, EndedAt string
	Space, Host, Address, Client, Result         string // sealed on disk
}

type terminalBody struct{ Space, Host, Address, Client, Result string }

func (s *Store) putTerminal(e TerminalEntry) error {
	plain, _ := json.Marshal(terminalBody{e.Space, e.Host, e.Address, e.Client, e.Result})
	_, err := s.db.Exec(`INSERT INTO terminal_log(id,account,account_name,started_at,ended_at,body) VALUES(?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET ended_at=excluded.ended_at,body=excluded.body`,
		e.ID, e.Account, e.AccountName, e.StartedAt, e.EndedAt, s.seal.seal(plain, "nextshell-panel:terminal:"+e.ID))
	return err
}

// TerminalStarted records a session being opened and returns its entry, for TerminalEnded.
func (s *Store) TerminalStarted(e TerminalEntry) (TerminalEntry, error) {
	e.ID, e.StartedAt = newID(), stamp(s.Now())
	return e, s.putTerminal(e)
}

func (s *Store) TerminalEnded(e TerminalEntry, result string) error {
	e.EndedAt, e.Result = stamp(s.Now()), result
	return s.putTerminal(e)
}

func (s *Store) TerminalCount(f LogFilter) (int, error) {
	return s.countLog("terminal_log", "started_at", f)
}
func (s *Store) TerminalNames() ([]string, error) { return s.logNames("terminal_log") }

// TerminalLog returns the latest entries, newest first.
func (s *Store) TerminalLog(limit int) ([]TerminalEntry, error) {
	return s.TerminalPage(LogFilter{}, 0, limit)
}

// TerminalPage is AuditPage for the terminal log.
func (s *Store) TerminalPage(f LogFilter, offset, limit int) ([]TerminalEntry, error) {
	q, args := f.where("started_at")
	rows, e := s.db.Query("SELECT id,account,account_name,started_at,ended_at,body FROM terminal_log"+q+" ORDER BY started_at DESC, rowid DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []TerminalEntry
	for rows.Next() {
		var t TerminalEntry
		var box []byte
		if e = rows.Scan(&t.ID, &t.Account, &t.AccountName, &t.StartedAt, &t.EndedAt, &box); e != nil {
			return nil, e
		}
		plain, e := s.seal.open(box, "nextshell-panel:terminal:"+t.ID)
		if e != nil {
			return nil, e
		}
		var b terminalBody
		json.Unmarshal(plain, &b)
		t.Space, t.Host, t.Address, t.Client, t.Result = b.Space, b.Host, b.Address, b.Client, b.Result
		out = append(out, t)
	}
	return out, rows.Err()
}
