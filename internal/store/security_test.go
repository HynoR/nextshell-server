package store

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nextshell.dev/panel/internal/totp"
)

func secured(t *testing.T, path string) (*Store, Account, *atomic.Int64) {
	t.Helper()
	st, e := Open(path, make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	clock := &atomic.Int64{}
	clock.Store(1_700_000_000)
	st.Now = func() time.Time { return time.Unix(clock.Load(), 0) }
	a, e := st.AddAccount("alice", "alice-password", "admin")
	if e != nil {
		t.Fatal(e)
	}
	return st, a, clock
}

// once runs f many times at once and returns how often it said yes.
func once(t *testing.T, f func() (bool, error)) int32 {
	var yes atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			ok, e := f()
			if e != nil {
				t.Error(e)
			}
			if ok {
				yes.Add(1)
			}
		})
	}
	wg.Wait()
	return yes.Load()
}

func TestCodesWorkOnce(t *testing.T) {
	st, a, clock := secured(t, ":memory:")
	secret, codes := totp.NewSecret(), NewRecoveryCodes()
	step := totp.Step(st.Now())
	if e := st.EnableTOTP(a.ID, secret, step, codes, ""); e != nil {
		t.Fatal(e)
	}
	if e := st.EnableTOTP(a.ID, totp.NewSecret(), step, codes, ""); e == nil {
		t.Fatal("enabled over an app that is on")
	}
	if ok, _ := st.UseTOTP(a.ID, totp.Code(secret, step)); ok {
		t.Fatal("the code that turned it on signs in too")
	}
	clock.Add(30)
	if n := once(t, func() (bool, error) { return st.UseTOTP(a.ID, totp.Code(secret, step+1)) }); n != 1 {
		t.Fatal("one code accepted", n, "times at once")
	}
	if ok, _ := st.UseTOTP(a.ID, totp.Code(secret, step+2)); !ok {
		t.Fatal("the next step was refused") // a clock a little ahead
	}
	if ok, _ := st.UseTOTP(a.ID, totp.Code(secret, step+1)); ok {
		t.Fatal("a step before the last used one was accepted")
	}
	if n := once(t, func() (bool, error) { return st.UseRecoveryCode(a.ID, codes[3]) }); n != 1 {
		t.Fatal("one recovery code accepted", n, "times at once")
	}
	if ok, _ := st.UseRecoveryCode(a.ID, " "+strings.ToUpper(strings.ReplaceAll(codes[4], "-", " "))); !ok {
		t.Fatal("a recovery code typed another way was refused")
	}
	if x, _ := st.Security(a.ID); x.Codes != 8 {
		t.Fatal("codes left:", x.Codes)
	}
	if e := st.ReplaceRecoveryCodes(a.ID, NewRecoveryCodes()); e != nil {
		t.Fatal(e)
	}
	if ok, _ := st.UseRecoveryCode(a.ID, codes[5]); ok {
		t.Fatal("a replaced code still works")
	}
	if e := st.DisableTOTP(a.ID); e != nil {
		t.Fatal(e)
	}
	if x, _ := st.Security(a.ID); x != (Security{}) {
		t.Fatalf("left after turning it off: %+v", x)
	}
}

// The switch, and what losing factors does to it.
func TestSecondStepIsNeverWithoutAFactor(t *testing.T) {
	st, a, _ := secured(t, ":memory:")
	codes := NewRecoveryCodes()
	if _, e := st.RequireSecond(a.ID, codes, ""); !errors.Is(e, ErrNeedsPasskey) {
		t.Fatal("switched on without any factor:", e)
	}
	add := func(id string) {
		if e := st.AddPasskey(Passkey{Account: a.ID, RPID: "panel.test", Name: id, Credential: []byte(`{}`)}, []byte(id)); e != nil {
			t.Fatal(e)
		}
	}
	add("one")
	if issued, e := st.RequireSecond(a.ID, codes, ""); e != nil || !issued {
		t.Fatal(issued, e)
	}
	keys, _ := st.Passkeys(a.ID)
	if _, e := st.RemovePasskey(a.ID, keys[0].ID); !errors.Is(e, ErrLastFactor) {
		t.Fatal("the last passkey went:", e)
	}
	if e := st.EnableTOTP(a.ID, totp.NewSecret(), 0, NewRecoveryCodes(), ""); e != nil {
		t.Fatal(e)
	}
	if st.UnrequireSecond(a.ID) == nil {
		t.Fatal("switched off with TOTP on")
	}
	// With the passkey still there the switch, put on before TOTP, outlives it.
	if e := st.DisableTOTP(a.ID); e != nil {
		t.Fatal(e)
	}
	if x, _ := st.Security(a.ID); !x.TwoStep() || x.Codes != RecoveryCodes {
		t.Fatalf("%+v", x)
	}
	// Without one it cannot.
	st.EnableTOTP(a.ID, totp.NewSecret(), 0, NewRecoveryCodes(), "")
	if _, e := st.RemovePasskey(a.ID, keys[0].ID); e != nil {
		t.Fatal(e)
	}
	st.DisableTOTP(a.ID)
	if x, _ := st.Security(a.ID); x.TwoStep() || x.Codes != 0 {
		t.Fatalf("%+v", x)
	}
	add("two")
	st.RequireSecond(a.ID, codes, "")
	if e := st.ResetSecurity("alice"); e != nil {
		t.Fatal(e)
	}
	if x, _ := st.Security(a.ID); x != (Security{}) {
		t.Fatalf("left after a reset: %+v", x)
	}
}

func TestStateChangesWithPasswordAndFactors(t *testing.T) {
	st, a, _ := secured(t, ":memory:")
	var was string
	for _, c := range []struct {
		name string
		f    func() error
	}{
		{"password", func() error { return st.SetPassword("alice", "another-password") }},
		{"totp on", func() error { return st.EnableTOTP(a.ID, totp.NewSecret(), 0, nil, "") }},
		{"codes", func() error { return st.ReplaceRecoveryCodes(a.ID, NewRecoveryCodes()) }},
		{"totp off", func() error { return st.DisableTOTP(a.ID) }},
		{"passkey", func() error {
			return st.AddPasskey(Passkey{Account: a.ID, RPID: "panel.test", Name: "k", Credential: []byte(`{}`)}, []byte("k"))
		}},
		{"reset", func() error { return st.ResetSecurity("alice") }},
	} {
		was, _ = st.State(a.ID)
		if e := c.f(); e != nil {
			t.Fatal(c.name, e)
		}
		if _, e := st.CreateSessionIn(was, a.ID); !errors.Is(e, ErrStale) {
			t.Errorf("%s: a session was made in the old state: %v", c.name, e)
		}
		if _, _, e := st.CreateDeviceIn(was, a.ID, "x"); !errors.Is(e, ErrStale) {
			t.Errorf("%s: a device was made in the old state: %v", c.name, e)
		}
	}
	was, _ = st.State(a.ID)
	if _, e := st.CreateSessionIn(was, a.ID); e != nil {
		t.Fatal(e)
	}
	st.AddAccount("bob", "bob-password", "admin")
	st.DeleteAccount("alice")
	if _, _, e := st.CreateDeviceIn(was, a.ID, "x"); !errors.Is(e, ErrStale) {
		t.Fatal("a device for a deleted account:", e)
	}
	if _, _, e := st.CreateDeviceIn("", a.ID, "x"); !errors.Is(e, ErrStale) {
		t.Fatal("no state matched no account:", e)
	}
}

func TestSessionFresh(t *testing.T) {
	st, a, clock := secured(t, ":memory:")
	tok, _, _ := st.CreateSession(a.ID)
	is := func(want bool) {
		t.Helper()
		if got, e := st.SessionFresh(tok, 10*time.Minute); e != nil || got != want {
			t.Fatal(got, e)
		}
	}
	is(true)
	clock.Add(599)
	is(true)
	clock.Add(1)
	is(false)
	clock.Add(-601) // a clock set back does not make it new
	is(false)
	clock.Add(1)
	is(true)
	st.DeleteSession(tok)
	is(false)
}

// A counting authenticator's counter only goes up; one that does not count always says 0.
func TestPasskeyCounter(t *testing.T) {
	st, a, _ := secured(t, ":memory:")
	st.AddPasskey(Passkey{Account: a.ID, RPID: "panel.test", Name: "counts", SignCount: 5, Credential: []byte(`{}`)}, []byte("1"))
	st.AddPasskey(Passkey{Account: a.ID, RPID: "panel.test", Name: "does not", Credential: []byte(`{}`)}, []byte("2"))
	if e := st.AddPasskey(Passkey{Account: a.ID, RPID: "panel.test", Name: "again", Credential: []byte(`{}`)}, []byte("2")); e == nil {
		t.Fatal("one credential added twice")
	}
	keys, _ := st.Passkeys(a.ID)
	use := func(i int, n uint32) bool {
		k := keys[i]
		k.SignCount = n
		ok, e := st.PasskeyUsed(k)
		if e != nil {
			t.Fatal(e)
		}
		return ok
	}
	for _, c := range []struct {
		i    int
		n    uint32
		want bool
	}{{0, 5, false}, {0, 4, false}, {0, 0, false}, {0, 6, true}, {0, 6, false}, {1, 0, true}, {1, 0, true}, {1, 1, true}, {1, 0, false}} {
		if use(c.i, c.n) != c.want {
			t.Errorf("%s at %d: want %v", keys[c.i].Name, c.n, c.want)
		}
	}
}

func TestSecretsAreSealed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "panel.db")
	st, a, _ := secured(t, path)
	secret, codes := totp.NewSecret(), NewRecoveryCodes()
	st.EnableTOTP(a.ID, secret, 0, codes, "")
	st.SetTurnstile(Turnstile{On: true, Site: "site-key-plain", Secret: "turnstile-secret-plain"})
	st.AddPasskey(Passkey{Account: a.ID, RPID: "panel.test", Name: "name-in-plain", Credential: []byte(`{"k":"credential-plain"}`)}, []byte("credential-id"))
	st.AddLogins(LoginEntry{Kind: LoginWeb, Device: "device-plain", IP: "203.0.113.77", Reason: "reason-plain"})
	if x, e := st.Turnstile(); e != nil || x.Secret != "turnstile-secret-plain" || !x.On {
		t.Fatal(x, e)
	}
	st.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	var all []byte
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		all = append(all, b...)
	}
	for _, s := range []string{string(secret), totp.Text(secret), codes[0], strings.ReplaceAll(codes[0], "-", ""), "site-key-plain", "turnstile-secret-plain", "name-in-plain", "credential-plain", "device-plain", "203.0.113.77", "reason-plain"} {
		if bytes.Contains(all, []byte(s)) {
			t.Errorf("%q is in the database file", s)
		}
	}
	// Moved to another account, a sealed secret does not open.
	b, _ := st.AddAccount("bob", "bob-password", "member")
	st.db.Exec("INSERT INTO account_security(account,totp) SELECT ?,totp FROM account_security WHERE account=?", b.ID, a.ID)
	if ok, e := st.UseTOTP(b.ID, totp.Code(secret, totp.Step(st.Now()))); ok || e == nil {
		t.Error("a secret copied to another account worked")
	}
}

// What version 0.1.0 made, with an account, a session and a device in it.
const oldSchema = `PRAGMA journal_mode=WAL;
CREATE TABLE accounts(id TEXT PRIMARY KEY,name TEXT NOT NULL UNIQUE,role TEXT NOT NULL,salt BLOB NOT NULL,hash BLOB NOT NULL,created_at TEXT NOT NULL);
CREATE TABLE devices(id TEXT PRIMARY KEY,account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,name TEXT NOT NULL,verifier BLOB NOT NULL UNIQUE,created_at TEXT NOT NULL,seen_at TEXT NOT NULL DEFAULT '',revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE web_sessions(verifier BLOB PRIMARY KEY,account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,csrf TEXT NOT NULL,expires_at TEXT NOT NULL);
PRAGMA user_version=1;`

func TestOldDatabaseOpens(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	salt := make([]byte, 16)
	hash, _ := hashPassword("old-password", salt)
	if _, e = db.Exec(oldSchema); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec("INSERT INTO accounts VALUES('id-1','olga','admin',?,?,'2025-01-01T00:00:00.000Z')", salt, hash); e != nil {
		t.Fatal(e)
	}
	db.Close()
	st, e := Open(path, make([]byte, 32))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	a, state, ok, e := st.Authenticate("olga", "old-password")
	if e != nil || !ok {
		t.Fatal(ok, e)
	}
	if x, e := st.Security(a.ID); e != nil || x.TwoStep() {
		t.Fatal("a second step out of nowhere:", x, e)
	}
	if tn, e := st.Turnstile(); e != nil || tn.On {
		t.Fatal(tn, e)
	}
	if only, e := st.BrowserOnly(); e != nil || only {
		t.Fatal(only, e)
	}
	if _, e = st.CreateSessionIn(state, a.ID); e != nil {
		t.Fatal(e)
	}
	// A session made by the old panel still works, but nobody knows how old it is.
	raw := make([]byte, 32)
	sum := sha256.Sum256(raw)
	st.db.Exec("INSERT INTO web_sessions(verifier,account,csrf,expires_at) VALUES(?,?,'c',?)", sum[:], a.ID, stamp(st.Now().Add(SessionLife)))
	old := base64.RawURLEncoding.EncodeToString(raw)
	if _, _, ok, _ := st.Session(old); !ok {
		t.Fatal("old session gone")
	}
	if fresh, e := st.SessionFresh(old, time.Hour); fresh || e != nil {
		t.Fatal("an old panel's session counts as new", e)
	}
	// What the old panel does to sessions still works with the rows beside them.
	if _, e = st.db.Exec("DELETE FROM web_sessions WHERE account=?", a.ID); e != nil {
		t.Fatal(e)
	}
	var v int
	if st.db.QueryRow("SELECT count(*) FROM session_starts").Scan(&v); v != 0 {
		t.Fatal(v, "starts left over")
	}
	if st.db.QueryRow("PRAGMA user_version").Scan(&v); v != 1 {
		t.Fatal("user_version", v, "would stop an older panel")
	}
}

func logins(t *testing.T, st *Store, f LogFilter) []LoginEntry {
	t.Helper()
	out, e := st.LoginPage(f, 0, 100000)
	if e != nil {
		t.Fatal(e)
	}
	if n, _ := st.LoginCount(f); n != len(out) {
		t.Fatal("count", n, "entries", len(out))
	}
	return out
}

func TestLoginLogMergesAndFilters(t *testing.T) {
	st, a, clock := secured(t, ":memory:")
	fail := LoginEntry{Kind: LoginWeb, Account: a.ID, AccountName: "alice", Reason: "密码不对", IP: "1.1.1.1"}
	st.AddLogins(fail)
	clock.Add(599)
	st.AddLogins(fail)
	other := fail
	other.IP = "2.2.2.2"
	st.AddLogins(other)
	clock.Add(2) // past ten minutes from the first
	st.AddLogins(fail)
	st.AddLogins(LoginEntry{Kind: LoginWeb, OK: true, Account: a.ID, AccountName: "alice", IP: "1.1.1.1"})
	st.AddLogins(LoginEntry{Kind: LoginWeb, OK: true, Account: a.ID, AccountName: "alice", IP: "1.1.1.1"})
	if got := logins(t, st, LogFilter{}); len(got) != 5 {
		t.Fatalf("%d entries: %+v", len(got), got)
	}
	got := logins(t, st, LogFilter{Failed: true, Account: "alice"})
	if len(got) != 3 || got[0].Count != 1 || got[2].Count != 2 || got[2].First == got[2].At {
		t.Fatalf("%+v", got)
	}
	sync := LoginEntry{Kind: LoginSync, OK: true, Account: a.ID, AccountName: "alice", DeviceID: "d1", Count: 3}
	st.AddLogins(sync)
	sync.Count, sync.Changes = 0, 7 // a push alone is no round
	st.AddLogins(sync)
	clock.Add(24 * 3600)
	sync.Count, sync.Changes = 2, 0
	st.AddLogins(sync)
	got = logins(t, st, LogFilter{})
	if len(got) != 7 || got[0].Count != 2 || got[1].Count != 3 || got[1].Changes != 7 {
		t.Fatalf("syncs: %+v", got[:2])
	}
	clock.Add(89*24*3600 + 1)
	st.Collect(st.Now())
	if got = logins(t, st, LogFilter{}); len(got) != 1 {
		t.Fatalf("%d entries left after 90 days", len(got))
	}
}

// A stranger's failures make room first; an account's after them; what worked stays.
func TestLoginLogIsBounded(t *testing.T) {
	st, a, clock := secured(t, ":memory:")
	var list []LoginEntry
	list = append(list, LoginEntry{Kind: LoginWeb, OK: true, Account: a.ID, AccountName: "alice"},
		LoginEntry{Kind: LoginWeb, Account: a.ID, AccountName: "alice", Reason: "密码不对"})
	for i := range MaxLoginLog + 50 {
		list = append(list, LoginEntry{Kind: LoginWeb, Unknown: true, IP: fmt.Sprint(i), At: stamp(time.Unix(clock.Load()+int64(i), 0))})
	}
	if e := st.AddLogins(list...); e != nil {
		t.Fatal(e)
	}
	got := logins(t, st, LogFilter{})
	if len(got) > MaxLoginLog {
		t.Fatal(len(got), "entries")
	}
	if own := logins(t, st, LogFilter{Account: "alice"}); len(own) != 2 {
		t.Fatalf("alice's entries were pushed out: %+v", own)
	}
	if got[0].IP != fmt.Sprint(MaxLoginLog+49) {
		t.Fatal("the newest went first")
	}
}
