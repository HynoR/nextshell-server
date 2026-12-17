package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"nextshell.dev/panel/internal/gate"
	"nextshell.dev/panel/internal/store"
)

// Signing a NextShell in through the browser (SYNC-PROTOCOL.md §3.1). NextShell opens /connect with
// the hash of a secret it keeps; whoever is signed in here allows it, and the browser carries a
// one-time ticket to NextShell on 127.0.0.1, which trades it, with the secret, for a device token.

type connection struct{ Challenge, State, Port, Device string }

var random32 = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // 32 bytes in base64url

func connectionOf(q url.Values) (c connection, ok bool) {
	c = connection{q.Get("challenge"), q.Get("state"), q.Get("port"), strings.TrimSpace(q.Get("device"))}
	if c.Device == "" {
		c.Device = "NextShell"
	}
	port, e := strconv.Atoi(c.Port)
	// The name is what the person goes by when allowing it: nothing in it may hide or turn around the rest.
	odd := func(r rune) bool {
		return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) || r == 0x2028 || r == 0x2029
	}
	return c, random32.MatchString(c.Challenge) && random32.MatchString(c.State) &&
		e == nil && port >= 1024 && port <= 65535 && strconv.Itoa(port) == c.Port &&
		len(c.Device) <= 200 && utf8.ValidString(c.Device) && !strings.ContainsFunc(c.Device, odd)
}

func (c connection) query() string {
	return url.Values{"challenge": {c.Challenge}, "state": {c.State}, "port": {c.Port}, "device": {c.Device}}.Encode()
}

// callback is where NextShell waits: always the literal 127.0.0.1.
func (c connection) callback(k, v string) string {
	return "http://127.0.0.1:" + c.Port + "/callback?" + url.Values{"state": {c.State}, k: {v}}.Encode()
}

// handoff is a sign-in that was answered, for as long as its ticket lives.
type handoff struct {
	Session string // only the browser session that answered sees it
	connection
	Ticket string // "" when it was refused
	Sent   bool   // the browser has been sent to NextShell once
}

// handoffID is the same for the same sign-in in the same session, so that coming back to the question
// finds the answer that was given, and a second click makes no second ticket.
func (s *Server) handoffID(v session, c connection) string {
	m := hmac.New(sha256.New, s.flashKey)
	m.Write([]byte("handoff\n" + v.token + "\n" + c.query()))
	return hex.EncodeToString(m.Sum(nil))
}

type connectData struct {
	connection
	Self                       string // this page again, after changing accounts
	Prove, NeedCode, ByPasskey bool
}

// freshSignIn is how long after signing in a session may let a NextShell in by itself. Its token reads
// every stored password in clear, which the panel never shows: a browser left open must not be enough.
const freshSignIn = 10 * time.Minute

func (s *Server) showConnect(w http.ResponseWriter, r *http.Request, v session, c connection, status int, msg string, prove bool) {
	d := connectData{connection: c, Self: "/connect?" + c.query(), Prove: prove}
	if prove {
		var e error
		if d.NeedCode, d.ByPasskey, e = s.proofWays(r, v); e != nil {
			s.internal(w, e)
			return
		}
	}
	s.render(w, r, status, "connect", v, page{Title: "允许 NextShell 登录", Bare: true, Error: msg, Passkey: d.ByPasskey, Data: d})
}

func (s *Server) connectPasskeyOptions(w http.ResponseWriter, r *http.Request, v session) {
	s.assertionOptions(w, r, proveConnect+v.token, v.Account)
}

func (s *Server) connectPage(w http.ResponseWriter, r *http.Request) {
	// Checked before signing in, so that nobody signs in for a link that leads nowhere.
	c, ok := connectionOf(r.URL.Query())
	if !ok {
		s.badConnect(w, r)
		return
	}
	s.auth(func(w http.ResponseWriter, r *http.Request, v session) {
		if h, ok := s.handoffs.Get(s.handoffID(v, c)); ok && h.Ticket != "" {
			http.Redirect(w, r, "/connect/done?id="+s.handoffID(v, c), http.StatusSeeOther)
			return
		}
		fresh, e := s.Store.SessionFresh(v.token, freshSignIn)
		if e != nil {
			s.internal(w, e)
			return
		}
		s.showConnect(w, r, v, c, http.StatusOK, "", !fresh)
	})(w, r)
}

func (s *Server) badConnect(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusBadRequest, "error", session{}, page{Title: "链接不对", Message: "这个登录链接不完整或不对，请回到 NextShell 重新点登录。"})
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request, v session) {
	c, ok := connectionOf(r.PostForm)
	if !ok {
		s.badConnect(w, r)
		return
	}
	id := s.handoffID(v, c)
	h := handoff{Session: v.token, connection: c}
	if r.PostFormValue("allow") == "1" {
		if old, ok := s.handoffs.Get(id); !ok || old.Ticket == "" {
			// The state first: with a password changed from here on, the ticket is worth nothing.
			state, e := s.Store.State(v.Account.ID)
			fresh := false
			if e == nil {
				fresh, e = s.Store.SessionFresh(v.token, freshSignIn)
			}
			if e != nil {
				s.internal(w, e)
				return
			}
			if !fresh {
				if r.PostFormValue("credential") == "" && r.PostFormValue("current") == "" { // it grew old on the page
					s.showConnect(w, r, v, c, http.StatusForbidden, "登录已经超过 10 分钟，请先确认是你", true)
					return
				}
				why, e := s.proven(r, v, proveConnect+v.token)
				if e != nil {
					s.internal(w, e)
					return
				}
				if why != "" {
					s.Log.Fail(store.LoginEntry{Kind: store.LoginDevice, Method: "浏览器", Reason: "没能确认是本人", Account: v.Account.ID, AccountName: v.Account.Name, Device: c.Device, IP: s.ClientIP(r)})
					s.showConnect(w, r, v, c, http.StatusForbidden, "没有允许："+why, true)
					return
				}
			}
			h.Ticket = s.Tickets.Issue(gate.Grant{Account: v.Account.ID, AccountName: v.Account.Name, State: state, Challenge: c.Challenge, Device: c.Device})
			s.handoffs.Set(v.Account.ID, id, h)
		}
	} else {
		s.Log.Fail(store.LoginEntry{Kind: store.LoginDevice, Method: "浏览器", Reason: "在网页上被拒绝", Account: v.Account.ID, AccountName: v.Account.Name, Device: c.Device, IP: s.ClientIP(r)})
		s.handoffs.Set(v.Account.ID, id, h)
	}
	http.Redirect(w, r, "/connect/done?id="+id, http.StatusSeeOther)
}

type doneData struct {
	Device, Ticket, Callback string
	Denied                   bool
}

// connectDone sends the browser on to NextShell, once, and stays to be come back to should that not
// work. It is a page of its own, not the answer to the form: form-action would stop a form's redirect
// to another address, and reloading would allow the sign-in again.
func (s *Server) connectDone(w http.ResponseWriter, r *http.Request, v session) {
	id := r.URL.Query().Get("id")
	h, ok := s.handoffs.Get(id)
	if !ok || h.Session != v.token {
		s.render(w, r, http.StatusOK, "connect_over", v, page{Title: "登录码已过期", Bare: true})
		return
	}
	d := doneData{Device: h.Device, Denied: h.Ticket == "", Callback: h.callback("error", "access_denied")}
	if !d.Denied {
		d.Callback = h.callback("ticket", h.Ticket)
		if s.Tickets.Live(h.Ticket) {
			d.Ticket = h.Ticket
		}
	}
	if r.Method == http.MethodGet && (d.Denied || d.Ticket != "") {
		if was, ok := s.handoffs.Update(id, func(h *handoff) { h.Sent = true }); ok && !was.Sent {
			// The header, and not a script: it works without one, and a page come back to is asked for anew
			// (no-store) and then has none.
			w.Header().Set("Refresh", "0; url="+d.Callback)
		}
	}
	title := "已允许 NextShell 登录"
	if d.Denied {
		title = "已拒绝"
	}
	s.render(w, r, http.StatusOK, "connect_done", v, page{Title: title, Bare: true, Data: d})
}
