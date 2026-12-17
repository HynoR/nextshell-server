package store

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"nextshell.dev/panel/internal/totp"
)

// Second factors: an authenticator app (TOTP), passkeys, and recovery codes. All are opt-in. An account
// with TOTP on, or that switched on "a password needs a second step", cannot sign in with its password
// alone.

// Security is which second factors an account has.
type Security struct {
	TOTP     bool
	Switch   bool // the account's own switch, which TOTP implies
	Codes    int  // recovery codes left
	Passkeys int
}

// TwoStep reports whether a right password needs a second step.
func (x Security) TwoStep() bool { return x.TOTP || x.Switch }

// Security reads an account's second factors.
func (s *Store) Security(account string) (Security, error) { return securityOf(s.db, account) }

type queryer interface {
	QueryRow(string, ...any) *sql.Row
}

func securityOf(x queryer, account string) (v Security, err error) {
	err = x.QueryRow(`SELECT EXISTS(SELECT 1 FROM account_security WHERE account=?1 AND totp IS NOT NULL),
EXISTS(SELECT 1 FROM account_security WHERE account=?1 AND require=1),
(SELECT count(*) FROM recovery_codes WHERE account=?1),(SELECT count(*) FROM passkeys WHERE account=?1)`, account).
		Scan(&v.TOTP, &v.Switch, &v.Codes, &v.Passkeys)
	return v, err
}

// ErrStale means the account's password or second factors changed, or it was deleted, since a step of a
// sign-in: that step no longer counts.
var ErrStale = errors.New("账号的密码或两步验证刚改过，请重新登录")

// State names an account's password and second factors as they are now. A ticket and a sign-in waiting
// for its second step carry it, and are worthless once it differs: also when the change was made by the
// command line, in another process. "" when there is no such account.
func (s *Store) State(account string) (string, error) { return currentState(s.db, account) }

func currentState(x queryer, account string) (string, error) {
	var salt, hash []byte
	var rev int64
	e := x.QueryRow("SELECT a.salt,a.hash,coalesce(x.rev,0) FROM accounts a LEFT JOIN account_security x ON x.account=a.id WHERE a.id=?", account).Scan(&salt, &hash, &rev)
	if errors.Is(e, sql.ErrNoRows) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	return stateOf(salt, hash, rev), nil
}

func stateOf(salt, hash []byte, rev int64) string {
	b, _ := json.Marshal([]any{salt, hash, rev})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (s *Store) inTx(f func(*sql.Tx) error) error {
	tx, e := s.db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	if e = f(tx); e != nil {
		return e
	}
	return tx.Commit()
}

// inState runs f in a transaction in which account is still in state.
func (s *Store) inState(state, account string, f func(*sql.Tx) error) error {
	return s.inTx(func(tx *sql.Tx) error {
		now, e := currentState(tx, account)
		if e != nil {
			return e
		}
		if now == "" || subtle.ConstantTimeCompare([]byte(now), []byte(state)) != 1 {
			return ErrStale
		}
		return f(tx)
	})
}

// changed notes a change of an account's second factors; it also makes the account's row.
func changed(tx *sql.Tx, account string) error {
	_, e := tx.Exec("INSERT INTO account_security(account,rev) VALUES(?,1) ON CONFLICT(account) DO UPDATE SET rev=rev+1", account)
	return e
}

// keyed is a hash only this panel can compute: recovery codes are short enough to be found by trying
// all of them against a plain one.
func (s *Store) keyed(what string, parts ...string) []byte {
	b, _ := json.Marshal(append([]string{what}, parts...))
	m := hmac.New(sha256.New, s.mac)
	m.Write(b)
	return m.Sum(nil)
}

// Recovery codes.

const (
	RecoveryCodes = 10
	codeLetters   = "abcdefghijkmnpqrstuvwxyz23456789" // 32, without l, o, 0 and 1
)

// NewRecoveryCodes makes a set of codes; nothing is stored until one of the calls below is given them.
func NewRecoveryCodes() []string {
	out := make([]string, RecoveryCodes)
	for i := range out {
		b := make([]byte, 8)
		rand.Read(b)
		for j := range b {
			b[j] = codeLetters[b[j]&31]
		}
		out[i] = string(b[:4]) + "-" + string(b[4:])
	}
	return out
}

func (s *Store) codeHash(account, code string) []byte {
	code = strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	return s.keyed("recovery", account, code)
}

func (s *Store) setCodes(tx *sql.Tx, account string, codes []string) error {
	if _, e := tx.Exec("DELETE FROM recovery_codes WHERE account=?", account); e != nil {
		return e
	}
	for _, c := range codes {
		if _, e := tx.Exec("INSERT INTO recovery_codes(account,hash) VALUES(?,?)", account, s.codeHash(account, c)); e != nil {
			return e
		}
	}
	return nil
}

// UseRecoveryCode takes a code from the account: of any number of tries with it, one succeeds.
func (s *Store) UseRecoveryCode(account, code string) (bool, error) {
	r, e := s.db.Exec("DELETE FROM recovery_codes WHERE account=? AND hash=?", account, s.codeHash(account, code))
	if e != nil {
		return false, e
	}
	n, e := r.RowsAffected()
	return n == 1, e
}

// ReplaceRecoveryCodes puts new codes in place of all old ones.
func (s *Store) ReplaceRecoveryCodes(account string, codes []string) error {
	return s.inTx(func(tx *sql.Tx) error {
		x, e := securityOf(tx, account)
		if e != nil {
			return e
		}
		if !x.TwoStep() {
			return errors.New("没有开启两步验证")
		}
		if e = changed(tx, account); e != nil {
			return e
		}
		return s.setCodes(tx, account, codes)
	})
}

// TOTP.

func totpAAD(account string) string { return "nextshell-panel:totp:" + account }

// EnableTOTP turns an authenticator app on with a secret whose code for step was just entered, and
// signs out the account's web sessions other than keep (a session token). NextShell devices stay.
func (s *Store) EnableTOTP(account string, secret []byte, step int64, codes []string, keep string) error {
	return s.inTx(func(tx *sql.Tx) error {
		if e := changed(tx, account); e != nil {
			return e
		}
		r, e := tx.Exec("UPDATE account_security SET totp=?,totp_step=? WHERE account=? AND totp IS NULL", s.seal.seal(secret, totpAAD(account)), step, account)
		if e != nil {
			return e
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return errors.New("两步验证已经开启了")
		}
		if e = s.setCodes(tx, account, codes); e != nil {
			return e
		}
		return dropSessions(tx, account, keep)
	})
}

func dropSessions(tx *sql.Tx, account, keep string) error {
	_, e := tx.Exec("DELETE FROM web_sessions WHERE account=? AND verifier<>?", account, tokenHash(keep))
	return e
}

// DisableTOTP turns the authenticator app off. The account's own switch stays as it was, with the
// recovery codes, if a passkey can still be the second step; otherwise the password is enough again.
func (s *Store) DisableTOTP(account string) error {
	return s.inTx(func(tx *sql.Tx) error {
		if e := changed(tx, account); e != nil {
			return e
		}
		if _, e := tx.Exec("UPDATE account_security SET totp=NULL WHERE account=?", account); e != nil {
			return e
		}
		x, e := securityOf(tx, account)
		if e != nil || x.Switch && x.Passkeys > 0 {
			return e
		}
		return s.passwordOnly(tx, account)
	})
}

func (s *Store) passwordOnly(tx *sql.Tx, account string) error {
	if _, e := tx.Exec("UPDATE account_security SET require=0 WHERE account=?", account); e != nil {
		return e
	}
	return s.setCodes(tx, account, nil)
}

// UseTOTP checks a code of the account's app. Each time step works once, and none before it after that.
func (s *Store) UseTOTP(account, code string) (bool, error) {
	var box []byte
	var rev int64
	e := s.db.QueryRow("SELECT totp,rev FROM account_security WHERE account=? AND totp IS NOT NULL", account).Scan(&box, &rev)
	if errors.Is(e, sql.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	secret, e := s.seal.open(box, totpAAD(account))
	if e != nil {
		return false, e
	}
	step, ok := totp.Check(secret, code, s.Now())
	if !ok {
		return false, nil
	}
	r, e := s.db.Exec("UPDATE account_security SET totp_step=?1 WHERE account=?2 AND rev=?3 AND totp_step<?1", step, account, rev)
	if e != nil {
		return false, e
	}
	n, e := r.RowsAffected()
	return n == 1, e
}

// The account's own switch: a password needs a second step.

// ErrNeedsPasskey refuses the switch to an account that would have no second factor.
var ErrNeedsPasskey = errors.New("先添加一个 passkey，或开启验证器 App")

// RequireSecond switches it on, with codes as the recovery codes if the account has none; issued says
// whether they were taken. It signs out the account's web sessions other than keep.
func (s *Store) RequireSecond(account string, codes []string, keep string) (issued bool, err error) {
	err = s.inTx(func(tx *sql.Tx) error {
		x, e := securityOf(tx, account)
		if e != nil {
			return e
		}
		if x.Passkeys == 0 && !x.TOTP {
			return ErrNeedsPasskey
		}
		if e = changed(tx, account); e != nil {
			return e
		}
		if _, e = tx.Exec("UPDATE account_security SET require=1 WHERE account=?", account); e != nil {
			return e
		}
		if x.Codes == 0 {
			issued = true
			if e = s.setCodes(tx, account, codes); e != nil {
				return e
			}
		}
		return dropSessions(tx, account, keep)
	})
	return issued, err
}

// UnrequireSecond switches it off; with TOTP on it cannot be.
func (s *Store) UnrequireSecond(account string) error {
	return s.inTx(func(tx *sql.Tx) error {
		x, e := securityOf(tx, account)
		if e != nil {
			return e
		}
		if x.TOTP {
			return errors.New("开启验证器 App 时，密码登录总要两步验证")
		}
		if e = changed(tx, account); e != nil {
			return e
		}
		return s.passwordOnly(tx, account)
	})
}

// ResetSecurity takes every second factor off an account, for one who lost them all.
func (s *Store) ResetSecurity(name string) error {
	return s.inTx(func(tx *sql.Tx) error {
		var id string
		e := tx.QueryRow("SELECT id FROM accounts WHERE name=?", name).Scan(&id)
		if errors.Is(e, sql.ErrNoRows) {
			return errors.New("没有这个账号")
		}
		if e != nil {
			return e
		}
		if e = changed(tx, id); e != nil {
			return e
		}
		if _, e = tx.Exec("UPDATE account_security SET totp=NULL WHERE account=?", id); e != nil {
			return e
		}
		if _, e = tx.Exec("DELETE FROM passkeys WHERE account=?", id); e != nil {
			return e
		}
		return s.passwordOnly(tx, id)
	})
}

// Passkeys.

// MaxPasskeys is how many one account may have.
const MaxPasskeys = 20

// Passkey is one registered credential. RPID is the domain it was made for: it works nowhere else.
type Passkey struct {
	ID, Account, RPID, CreatedAt, UsedAt string
	SignCount                            uint32
	Name                                 string          // sealed on disk
	Credential                           json.RawMessage // sealed too, so that nobody can add a key of their own to the file
}

type passkeyBody struct {
	Name       string
	Credential json.RawMessage
}

func (p Passkey) aad() string {
	return "nextshell-panel:passkey:" + p.ID + ":" + p.Account + ":" + p.RPID
}

func (s *Store) sealPasskey(p Passkey) []byte {
	b, _ := json.Marshal(passkeyBody{p.Name, p.Credential})
	return s.seal.seal(b, p.aad())
}

// AddPasskey registers a credential; credID is the authenticator's ID for it.
func (s *Store) AddPasskey(p Passkey, credID []byte) error {
	p.ID, p.CreatedAt = newID(), stamp(s.Now())
	p.Name = strings.TrimSpace(p.Name)
	if !validName(p.Name) || len([]rune(p.Name)) > 50 {
		return errors.New("请给它起个名字（50 字以内）")
	}
	sum := sha256.Sum256(credID)
	return s.inTx(func(tx *sql.Tx) error {
		x, e := securityOf(tx, p.Account)
		if e != nil {
			return e
		}
		if x.Passkeys >= MaxPasskeys {
			return errors.New("passkey 太多了，先移除不用的")
		}
		if e = changed(tx, p.Account); e != nil {
			return e
		}
		_, e = tx.Exec("INSERT INTO passkeys(id,account,cred,rpid,sign_count,created_at,body) VALUES(?,?,?,?,?,?,?)",
			p.ID, p.Account, sum[:], p.RPID, p.SignCount, p.CreatedAt, s.sealPasskey(p))
		if e != nil && strings.Contains(e.Error(), "UNIQUE") {
			return errors.New("这个 passkey 已经添加过了")
		}
		return e
	})
}

// Passkeys lists an account's passkeys, oldest first.
func (s *Store) Passkeys(account string) ([]Passkey, error) {
	rows, e := s.db.Query("SELECT id,rpid,sign_count,created_at,used_at,body FROM passkeys WHERE account=? ORDER BY created_at,rowid", account)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Passkey
	for rows.Next() {
		p := Passkey{Account: account}
		var box []byte
		if e = rows.Scan(&p.ID, &p.RPID, &p.SignCount, &p.CreatedAt, &p.UsedAt, &box); e != nil {
			return nil, e
		}
		plain, e := s.seal.open(box, p.aad())
		if e != nil {
			return nil, e
		}
		var b passkeyBody
		if e = json.Unmarshal(plain, &b); e != nil {
			return nil, e
		}
		p.Name, p.Credential = b.Name, b.Credential
		out = append(out, p)
	}
	return out, rows.Err()
}

// HasPasskeys reports whether anyone has a passkey for rpid.
func (s *Store) HasPasskeys(rpid string) (ok bool, err error) {
	err = s.db.QueryRow("SELECT EXISTS(SELECT 1 FROM passkeys WHERE rpid=?)", rpid).Scan(&ok)
	return ok, err
}

// PasskeyUsed notes a use of p, whose Credential and SignCount are now as the authenticator left them.
// It reports false when the passkey is gone, or when its counter did not go up: a copy of the key may
// have been used meanwhile. Authenticators that do not count always say 0.
func (s *Store) PasskeyUsed(p Passkey) (bool, error) {
	r, e := s.db.Exec("UPDATE passkeys SET sign_count=?1,used_at=?2,body=?3 WHERE id=?4 AND account=?5 AND (sign_count<?1 OR (sign_count=0 AND ?1=0))",
		p.SignCount, stamp(s.Now()), s.sealPasskey(p), p.ID, p.Account)
	if e != nil {
		return false, e
	}
	n, e := r.RowsAffected()
	return n == 1, e
}

// ErrLastFactor refuses to take away what a switched-on second step still needs.
var ErrLastFactor = errors.New("这是最后一个 passkey，而密码登录必须两步验证：先关掉「密码登录必须两步验证」，或开启验证器 App")

// RemovePasskey deletes one of the account's passkeys and returns its name.
func (s *Store) RemovePasskey(account, id string) (name string, err error) {
	all, e := s.Passkeys(account)
	if e != nil {
		return "", e
	}
	for _, p := range all {
		if p.ID == id {
			name = p.Name
		}
	}
	e = s.inTx(func(tx *sql.Tx) error {
		r, e := tx.Exec("DELETE FROM passkeys WHERE id=? AND account=?", id, account)
		if e != nil {
			return e
		}
		if n, _ := r.RowsAffected(); n != 1 {
			return errors.New("这个 passkey 已经不在了")
		}
		x, e := securityOf(tx, account)
		if e != nil {
			return e
		}
		if x.Passkeys == 0 && x.Switch && !x.TOTP {
			return ErrLastFactor
		}
		return changed(tx, account)
	})
	return name, e
}

// Panel-wide settings, sealed like everything else that is not an index.

func (s *Store) setting(name string, v any) error {
	var box []byte
	e := s.db.QueryRow("SELECT body FROM settings WHERE name=?", name).Scan(&box)
	if errors.Is(e, sql.ErrNoRows) {
		return nil
	}
	if e != nil {
		return e
	}
	plain, e := s.seal.open(box, "nextshell-panel:setting:"+name)
	if e != nil {
		return e
	}
	return json.Unmarshal(plain, v)
}

func (s *Store) setSetting(name string, v any) error {
	plain, _ := json.Marshal(v)
	_, e := s.db.Exec("INSERT INTO settings(name,body) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET body=excluded.body", name, s.seal.seal(plain, "nextshell-panel:setting:"+name))
	return e
}

// Turnstile is the human check on the web sign-in.
type Turnstile struct {
	On           bool
	Site, Secret string
}

func (s *Store) Turnstile() (t Turnstile, err error) {
	err = s.setting("turnstile", &t)
	return t, err
}
func (s *Store) SetTurnstile(t Turnstile) error { return s.setSetting("turnstile", t) }

// BrowserOnly is whether NextShell may sign in through the browser only, not with a password.
func (s *Store) BrowserOnly() (on bool, err error) {
	err = s.setting("browser_only", &on)
	return on, err
}
func (s *Store) SetBrowserOnly(on bool) error { return s.setSetting("browser_only", on) }

// AccountByName finds an account by its exact name.
func (s *Store) AccountByName(name string) (Account, bool, error) {
	a := Account{Name: name}
	e := s.db.QueryRow("SELECT id,role FROM accounts WHERE name=?", name).Scan(&a.ID, &a.Role)
	if errors.Is(e, sql.ErrNoRows) {
		return Account{}, false, nil
	}
	return a, e == nil, e
}
