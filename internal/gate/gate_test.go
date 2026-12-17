package gate

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"nextshell.dev/panel/internal/authlimit"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/panel/internal/totp"
	"nextshell.dev/v2/syncapi"
)

func fixture(t *testing.T) (*Gate, store.Account, *atomic.Int64) {
	st, e := store.Open(":memory:", make([]byte, 32))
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
	return New(st), a, clock
}

func TestTickets(t *testing.T) {
	g, a, clock := fixture(t)
	issue := func() string {
		return g.Tickets.Issue(Grant{Account: a.ID, Challenge: syncapi.Challenge("verifier")})
	}
	if _, ok := g.Tickets.Redeem("", "verifier"); ok {
		t.Fatal("no ticket at all")
	}
	tk := issue()
	if _, ok := g.Tickets.Redeem(tk, "other"); ok {
		t.Fatal("wrong verifier")
	}
	if _, ok := g.Tickets.Redeem(tk, "verifier"); ok {
		t.Fatal("a wrong verifier did not use the ticket up")
	}
	tk = issue()
	clock.Add(60)
	if _, ok := g.Tickets.Redeem(tk, "verifier"); ok {
		t.Fatal("good after a minute")
	}
	tk = issue()
	var got atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, ok := g.Tickets.Redeem(tk, "verifier"); ok {
				got.Add(1)
			}
		})
	}
	wg.Wait()
	if got.Load() != 1 {
		t.Fatal("one ticket redeemed", got.Load(), "times")
	}
}

// Wrong codes add up over both kinds, and a right one does not start the count over.
func TestCheckCodeLimit(t *testing.T) {
	g, a, clock := fixture(t)
	secret, codes := totp.NewSecret(), store.NewRecoveryCodes()
	g.Store.EnableTOTP(a.ID, secret, 0, codes, "")
	check := func(code string) (string, int) {
		by, retry, e := g.CheckCode(a.ID, code)
		if e != nil {
			t.Fatal(e)
		}
		return by, retry
	}
	if by, _ := check(" 123 " + totp.Code(secret, 1)[:3]); by != "" {
		t.Skip("guessed it")
	}
	for range authlimit.SecondBurst - 2 {
		if by, retry := check("aaaa-aaaa"); by != "" || retry != 0 {
			t.Fatal(by, retry)
		}
	}
	c := totp.Code(secret, totp.Step(g.Store.Now()))
	if by, _ := check(c[:3] + " " + c[3:]); by != ByCode {
		t.Fatal("right code:", by)
	}
	if by, _ := check(codes[0]); by != ByRecovery {
		t.Fatal("recovery code:", by)
	}
	check("bbbb-bbbb")
	if by, retry := check(codes[1]); by != "" || retry == 0 {
		t.Fatal("not limited after five wrong codes")
	}
	clock.Add(60)
	if by, _ := check(codes[1]); by != ByRecovery {
		t.Fatal("a code refused for the limit was used up, or the limit stayed")
	}
}

func TestJournalBatches(t *testing.T) {
	g, a, clock := fixture(t)
	d := store.Device{ID: "d1", Name: "laptop"}
	for range 20 {
		g.Log.Sync(a, d, "1.1.1.1", 1, 0)
		clock.Add(30)
	}
	g.Log.Sync(a, d, "1.1.1.1", 0, 4)
	count := func() int { n, _ := g.Store.LoginCount(store.LogFilter{}); return n }
	if count() != 0 {
		t.Fatal("polls were written one by one")
	}
	g.Log.Flush()
	g.Log.Sync(a, d, "1.1.1.1", 1, 0)
	g.Log.Flush()
	got, _ := g.Store.LoginPage(store.LogFilter{}, 0, 10)
	if len(got) != 1 || got[0].Count != 21 || got[0].Changes != 4 || got[0].Device != "laptop" {
		t.Fatalf("%+v", got)
	}
	// Any number of made-up failures comes to a few hundred entries a minute, and an account's own
	// failures are not lost among a stranger's.
	for i := range 5000 {
		g.Log.Fail(store.LoginEntry{Kind: store.LoginWeb, Unknown: true, Reason: "密码不对", IP: fmt.Sprint(i)})
	}
	g.Log.Fail(store.LoginEntry{Kind: store.LoginWeb, Account: a.ID, AccountName: a.Name, Reason: "密码不对"})
	g.Log.Flush()
	if n := count(); n > maxNobodys+5 {
		t.Fatal(n, "entries")
	}
	total := 0
	got, _ = g.Store.LoginPage(store.LogFilter{Failed: true}, 0, 1000)
	own := 0
	for _, e := range got {
		total += e.Count
		if e.Account == a.ID {
			own++
		}
	}
	if total != 5001 || own != 1 {
		t.Fatal("counted", total, "failures,", own, "of the account's")
	}
}

// Failures as one account, from wherever, take nothing from what the log says of another.
func TestJournalKeepsAccountsApart(t *testing.T) {
	g, a, _ := fixture(t)
	fail := func(account, ip string) {
		g.Log.Fail(store.LoginEntry{Kind: store.LoginWeb, Account: account, AccountName: account, Reason: "密码不对", IP: ip})
	}
	for i := range 5000 {
		fail(a.ID, fmt.Sprint(i))
	}
	fail("bob", "1.1.1.1")
	g.Log.Flush()
	got, _ := g.Store.LoginPage(store.LogFilter{}, 0, 1000)
	if len(got) != maxPerAccount+1+1 {
		t.Fatal(len(got), "entries")
	}
	many := 0
	for _, e := range got {
		switch {
		case e.Account == "bob" && e.IP != "1.1.1.1", e.Account == "":
			t.Errorf("%+v", e)
		case e.IP == manyPlaces:
			many += e.Count
		}
	}
	if many != 5000-maxPerAccount {
		t.Error(many, "in the rest")
	}
	// And the whole stays bounded with any number of accounts.
	for i := range 3 * maxFails {
		fail(fmt.Sprint("account-", i), "1.1.1.1")
	}
	if n := len(g.Log.fails); n > maxFails+1 {
		t.Error(n, "kept")
	}
}
