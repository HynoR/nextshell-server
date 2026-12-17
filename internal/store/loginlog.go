package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"time"
)

// The sign-in log: who signed in, to the web panel or with NextShell, what failed and why, and which
// devices synced. Contents are sealed; only what the filters need (time, account, whether it worked) is
// plain. The caller batches what comes often (internal/gate).

const (
	LoginLogLife = 90 * 24 * time.Hour
	// MaxLoginLog bounds the table: anyone can make failures happen, so past it the oldest failures of
	// nobody in particular go first, then those of accounts, and what worked last.
	MaxLoginLog = 20000
	// SameWithin is how long equal failures go into one entry.
	SameWithin = 10 * time.Minute
)

// What happened.
const (
	LoginWeb    = "web"
	LoginDevice = "device" // NextShell signed in
	LoginOut    = "out"    // signed out of the web panel
	LoginSync   = "sync"   // one entry per device and day when it works
)

type LoginEntry struct {
	ID, At, First        string // the last and the first time, for entries that stand for several
	Account, AccountName string // empty when it was nobody's
	OK                   bool

	// Sealed on disk.
	Kind, Method   string
	Reason, Detail string // why it failed; what else there is to say
	Unknown        bool   // a name was typed that no account has; the name itself is never kept
	Device, IP     string
	Count          int // how often
	Changes        int // sync: how many changes were pushed

	DeviceID string // sync: whose day this is; not stored
}

type loginBody struct {
	Kind, Method, Reason, Detail string
	Unknown                      bool
	Device, IP                   string
	Count, Changes               int
}

// same is what entries to be merged have in common; nil for those that stand alone.
func (s *Store) same(e LoginEntry) []byte {
	switch {
	case e.OK && e.Kind == LoginSync:
		at, _ := time.Parse("2006-01-02T15:04:05.000Z", e.At)
		return s.keyed("sync", e.DeviceID, at.Local().Format("2006-01-02"))
	case e.OK:
		return nil
	}
	return s.keyed("failure", e.Kind, e.Method, e.Reason, e.Detail, strconv.FormatBool(e.Unknown), e.Account, e.Device, e.IP)
}

// Stamp is now as entries carry it.
func (s *Store) Stamp() string { return stamp(s.Now()) }

// AddLogins logs entries; At and First default to now, and Count to 1. Entries of the same kind as one
// already there are added to it.
func (s *Store) AddLogins(list ...LoginEntry) error {
	return s.inTx(func(tx *sql.Tx) error {
		for _, e := range list {
			if e.At == "" {
				e.At = s.Stamp()
			}
			if e.First == "" {
				e.First = e.At
			}
			if e.Kind != LoginSync || !e.OK {
				e.Count = max(e.Count, 1)
			}
			if err := s.addLogin(tx, e); err != nil {
				return err
			}
		}
		var n int
		if e := tx.QueryRow("SELECT count(*) FROM login_log").Scan(&n); e != nil || n <= MaxLoginLog {
			return e
		}
		// A few more than needed, so that a full table is not sorted again for every entry.
		_, e := tx.Exec("DELETE FROM login_log WHERE rowid IN (SELECT rowid FROM login_log ORDER BY ok,account<>'',at LIMIT ?)", n-MaxLoginLog+MaxLoginLog/100)
		return e
	})
}

func (s *Store) addLogin(tx *sql.Tx, e LoginEntry) error {
	same := s.same(e)
	if same != nil {
		var old LoginEntry
		var box []byte
		err := tx.QueryRow("SELECT id,first_at,body FROM login_log WHERE same=? ORDER BY at DESC,rowid DESC LIMIT 1", same).Scan(&old.ID, &old.First, &box)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		at, _ := time.Parse("2006-01-02T15:04:05.000Z", e.First)
		if err == nil && (e.OK || old.First > stamp(at.Add(-SameWithin))) {
			if err = s.openLogin(&old, box); err != nil {
				return err
			}
			e.ID, e.First, e.Count, e.Changes = old.ID, old.First, e.Count+old.Count, e.Changes+old.Changes
			_, err = tx.Exec("UPDATE login_log SET at=?,body=? WHERE id=?", e.At, s.sealLogin(e), e.ID)
			return err
		}
	}
	e.ID = newID()
	_, err := tx.Exec("INSERT INTO login_log(id,at,first_at,account,account_name,ok,same,body) VALUES(?,?,?,?,?,?,?,?)",
		e.ID, e.At, e.First, e.Account, e.AccountName, e.OK, same, s.sealLogin(e))
	return err
}

func (s *Store) sealLogin(e LoginEntry) []byte {
	b, _ := json.Marshal(loginBody{e.Kind, e.Method, e.Reason, e.Detail, e.Unknown, e.Device, e.IP, e.Count, e.Changes})
	return s.seal.seal(b, "nextshell-panel:login:"+e.ID)
}

func (s *Store) openLogin(e *LoginEntry, box []byte) error {
	plain, err := s.seal.open(box, "nextshell-panel:login:"+e.ID)
	if err != nil {
		return err
	}
	var b loginBody
	if err = json.Unmarshal(plain, &b); err != nil {
		return err
	}
	e.Kind, e.Method, e.Reason, e.Detail, e.Unknown, e.Device, e.IP, e.Count, e.Changes = b.Kind, b.Method, b.Reason, b.Detail, b.Unknown, b.Device, b.IP, b.Count, b.Changes
	return nil
}

func (s *Store) LoginCount(f LogFilter) (int, error) { return s.countLog("login_log", "at", f) }
func (s *Store) LoginNames() ([]string, error)       { return s.logNames("login_log") }

// LoginPage is AuditPage for the sign-in log.
func (s *Store) LoginPage(f LogFilter, offset, limit int) ([]LoginEntry, error) {
	q, args := f.where("at")
	rows, e := s.db.Query("SELECT id,at,first_at,account,account_name,ok,body FROM login_log"+q+" ORDER BY at DESC, rowid DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []LoginEntry
	for rows.Next() {
		var l LoginEntry
		var box []byte
		if e = rows.Scan(&l.ID, &l.At, &l.First, &l.Account, &l.AccountName, &l.OK, &box); e != nil {
			return nil, e
		}
		if e = s.openLogin(&l, box); e != nil {
			return nil, e
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
