// Package gate is what the panel's two doors, the web sign-in and the Sync API, share: how often a
// password or a code may be tried, the tickets a browser sign-in hands to NextShell, and the sign-in
// log.
package gate

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"regexp"
	"strings"
	"time"

	"nextshell.dev/panel/internal/authlimit"
	"nextshell.dev/panel/internal/clientip"
	"nextshell.dev/panel/internal/shelf"
	"nextshell.dev/panel/internal/store"
)

type Gate struct {
	Store   *store.Store
	Logins  *authlimit.Limiter // password checks, by the name typed
	Second  *authlimit.Second  // second-factor codes, by account
	Tickets *Tickets
	Log     *Journal
	Proxies clientip.Proxies
}

func New(st *store.Store) *Gate {
	now := func() time.Time { return st.Now() }
	return &Gate{Store: st, Logins: authlimit.New(now), Second: authlimit.NewSecond(now),
		Tickets: &Tickets{shelf.New[Grant](now, TicketLife, 10000, 5)}, Log: &Journal{st: st}}
}

// ClientIP is the address a request came from.
func (g *Gate) ClientIP(r *http.Request) string { return g.Proxies.Of(r) }

// Second-factor codes as the log names them.
const (
	ByCode     = "验证码"
	ByRecovery = "恢复码"
)

var totpRE = regexp.MustCompile(`^[0-9]{6}$`)

// CheckCode checks a second-factor code of an account whose password was right: one from its app, or a
// recovery code. by names which it was, "" when it was neither; retry is how many seconds to wait when
// there were too many wrong ones. A right code is used up.
func (g *Gate) CheckCode(account, code string) (by string, retry int, err error) {
	code = strings.NewReplacer(" ", "", " ", "", "-", "").Replace(strings.TrimSpace(code))
	ok, retry := g.Second.Begin(account)
	if ok == nil {
		return "", retry, nil
	}
	by, use := ByRecovery, g.Store.UseRecoveryCode
	if totpRE.MatchString(code) {
		by, use = ByCode, g.Store.UseTOTP
	}
	right, err := use(account, code)
	if err != nil || !right {
		return "", 0, err
	}
	ok()
	return by, 0, nil
}

// Tickets.

const TicketLife = 60 * time.Second

// Grant is what a ticket lets its holder do: sign a device in to an account, as long as that is still
// in the state it was when its owner allowed it.
type Grant struct {
	Account, AccountName, State string
	Challenge, Device           string
}

// Tickets are kept in memory: they outlive neither a minute nor the process.
type Tickets struct{ s *shelf.Shelf[Grant] }

func (t *Tickets) Issue(g Grant) (ticket string) { return t.s.Put(g.Account, g) }

// Live reports whether a ticket can still be used.
func (t *Tickets) Live(ticket string) bool { _, ok := t.s.Get(ticket); return ok }

// Redeem uses a ticket up, whether or not verifier is the one its sign-in was opened with. The grant
// is returned in both cases, for the log.
func (t *Tickets) Redeem(ticket, verifier string) (g Grant, ok bool) {
	g, ok = t.s.Take(ticket)
	sum := sha256.Sum256([]byte(verifier))
	return g, ok && subtle.ConstantTimeCompare([]byte(base64.RawURLEncoding.EncodeToString(sum[:])), []byte(g.Challenge)) == 1
}
