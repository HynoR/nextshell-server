// Package api serves Sync API v1 (NextShell docs/v2/SYNC-PROTOCOL.md) from the panel's store.
package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"nextshell.dev/panel/internal/gate"
	"nextshell.dev/panel/internal/store"
	"nextshell.dev/v2/syncapi"
)

// Server is the Sync API over a store. Name is reported by /info. The command gives it and the web
// panel the same Gate.
type Server struct {
	*gate.Gate
	Name string

	pushes sync.Mutex // one push at a time: CAS and seq are per space, and SQLite has one writer
}

func New(s *store.Store, name string) *Server {
	return &Server{Gate: gate.New(s), Name: name}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path, ok := strings.CutPrefix(r.URL.Path, syncapi.Prefix)
	if !ok {
		fail(w, http.StatusNotFound, syncapi.ErrNotFound)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, syncapi.MaxBody)
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	switch {
	case path == "/info" && r.Method == http.MethodGet:
		s.info(w)
		return
	case path == "/auth/device" && r.Method == http.MethodPost:
		s.login(w, r)
		return
	case path == "/auth/ticket" && r.Method == http.MethodPost:
		s.loginTicket(w, r)
		return
	}
	a, d, code, e := s.authenticate(r)
	if e != nil {
		internal(w, e)
		return
	}
	ip := s.ClientIP(r)
	if code != "" {
		// Only a token that was sent can be refused; a request without one is a scanner or a person looking.
		if r.Header.Get("Authorization") != "" {
			reason := "令牌不认识"
			if code == syncapi.ErrTokenRevoked {
				reason = "设备已退出登录"
			}
			s.Log.Fail(store.LoginEntry{Kind: store.LoginSync, Account: a.ID, AccountName: a.Name, Reason: reason, Device: orNextShell(d.Name), IP: ip})
		}
		fail(w, http.StatusUnauthorized, code)
		return
	}
	s.Store.TouchDevice(d.ID)
	rec := &statusWriter{ResponseWriter: w}
	w = rec
	defer func() {
		if rec.status >= http.StatusInternalServerError {
			s.Log.Fail(store.LoginEntry{Kind: store.LoginSync, Account: a.ID, AccountName: a.Name, Reason: "服务器出错", Device: d.Name, IP: ip})
		}
	}()
	switch {
	case path == "/me" && r.Method == http.MethodGet:
		reply(w, http.StatusOK, syncapi.Me{ID: a.ID, Name: a.Name, Role: a.Role})
	case path == "/devices" && r.Method == http.MethodGet:
		s.listDevices(w, a, d)
	case len(parts) == 2 && parts[0] == "devices" && r.Method == http.MethodDelete:
		s.revoke(w, a, parts[1])
	case path == "/spaces" && r.Method == http.MethodGet:
		// NextShell begins every round of syncing with this.
		s.Log.Sync(a, d, ip, 1, 0)
		s.listSpaces(w, a)
	case path == "/spaces" && r.Method == http.MethodPost:
		s.createSpace(w, r, a)
	case len(parts) == 2 && parts[0] == "spaces":
		s.spaceItem(w, r, a, parts[1])
	case len(parts) == 3 && parts[0] == "spaces":
		sp, ok, e := s.Store.Space(parts[1])
		if e != nil {
			internal(w, e)
			return
		}
		if !ok {
			fail(w, http.StatusNotFound, syncapi.ErrSpaceNotFound)
			return
		}
		switch {
		case parts[2] == "viewers":
			s.viewers(w, r, a, sp)
		case parts[2] == "changes" && r.Method == http.MethodGet:
			s.changes(w, r, a, sp)
		case parts[2] == "records" && r.Method == http.MethodPost:
			s.push(w, r, a, d, sp)
		default:
			fail(w, http.StatusNotFound, syncapi.ErrNotFound)
		}
	default:
		fail(w, http.StatusNotFound, syncapi.ErrNotFound)
	}
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, code string) {
	reply(w, status, syncapi.Error{Code: code})
}

func failField(w http.ResponseWriter, status int, code, field string) {
	reply(w, status, syncapi.Error{Code: code, Field: field})
}

// internal answers 500 and logs the cause; the client sees no detail.
func internal(w http.ResponseWriter, e error) {
	log.Printf("sync api: %v", e)
	reply(w, http.StatusInternalServerError, syncapi.Error{Code: "internal"})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	raw, e := io.ReadAll(r.Body)
	if e != nil {
		var mb *http.MaxBytesError
		if errors.As(e, &mb) {
			fail(w, http.StatusRequestEntityTooLarge, syncapi.ErrTooLarge)
		} else {
			fail(w, http.StatusBadRequest, syncapi.ErrBadRequest)
		}
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(v) != nil {
		fail(w, http.StatusBadRequest, syncapi.ErrBadRequest)
		return false
	}
	return true
}

func (s *Server) authenticate(r *http.Request) (store.Account, store.Device, string, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return store.Account{}, store.Device{}, syncapi.ErrTokenInvalid, nil
	}
	d, a, found, e := s.Store.DeviceByToken(tok)
	switch {
	case e != nil:
		return a, d, "", e
	case !found:
		return a, d, syncapi.ErrTokenInvalid, nil
	case d.Revoked:
		return a, d, syncapi.ErrTokenRevoked, nil
	}
	return a, d, "", nil
}

// statusWriter remembers the status a handler answered with.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) info(w http.ResponseWriter) {
	only, e := s.Store.BrowserOnly()
	if e != nil {
		internal(w, e)
		return
	}
	ways := []string{syncapi.LoginPassword, syncapi.LoginBrowser}
	if only {
		ways = ways[1:]
	}
	reply(w, http.StatusOK, syncapi.Info{API: syncapi.API, Server: s.Name, Login: ways})
}

// Ways a device signs in, as the log names them.
const (
	byBrowser  = "浏览器"
	byPassword = "账号密码"
)

func orNextShell(device string) string {
	device = strings.TrimSpace(device)
	if device == "" || len(device) > 200 {
		return "NextShell" // as Store.CreateDevice has it
	}
	return device
}

// entry is a log entry for a sign-in as name; the name is kept only if it exists.
func (s *Server) entry(r *http.Request, name, device string) store.LoginEntry {
	e := store.LoginEntry{Kind: store.LoginDevice, Method: byPassword, Device: orNextShell(device), IP: s.ClientIP(r)}
	a, ok, err := s.Store.AccountByName(name)
	if err != nil {
		log.Printf("sync api: %v", err)
	}
	if ok {
		e.Account, e.AccountName = a.ID, a.Name
	} else {
		e.Unknown = true
	}
	return e
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	only, e := s.Store.BrowserOnly()
	if e != nil {
		internal(w, e)
		return
	}
	var l syncapi.DeviceLogin
	if only {
		json.NewDecoder(r.Body).Decode(&l) // for the log; whatever was sent, the answer is the same
	} else if !decode(w, r, &l) {
		return
	}
	device := "" // what it calls itself counts once the password was right: until then anyone may be typing
	refused := func(reason string) {
		le := s.entry(r, l.User, device)
		le.Reason = reason
		s.Log.Fail(le)
	}
	limited := func(retry int) {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		reply(w, http.StatusTooManyRequests, syncapi.Error{Code: syncapi.ErrRateLimited, RetryAfter: retry})
	}
	if only {
		refused("只允许浏览器登录")
		fail(w, http.StatusForbidden, syncapi.ErrBrowserOnly)
		return
	}
	// Names that do not exist are counted too, or the limit would tell which ones do.
	at, retry, busy := s.Logins.Begin(r.Context(), l.User)
	if at == nil {
		if !busy {
			refused("尝试太多")
		}
		limited(retry)
		return
	}
	a, state, ok, e := s.Store.Authenticate(l.User, l.Password)
	at.Done(e == nil && ok)
	if e != nil {
		internal(w, e)
		return
	}
	if !ok {
		refused("密码不对")
		fail(w, http.StatusUnauthorized, syncapi.ErrBadCredentials)
		return
	}
	device = l.DeviceName
	sec, e := s.Store.Security(a.ID)
	if e != nil {
		internal(w, e)
		return
	}
	method := byPassword
	if sec.TwoStep() {
		if strings.TrimSpace(l.OTP) == "" { // asked for only now: not a failure
			fail(w, http.StatusUnauthorized, syncapi.ErrOTPRequired)
			return
		}
		by, retry, e := s.CheckCode(a.ID, l.OTP)
		switch {
		case e != nil:
			internal(w, e)
			return
		case retry > 0:
			refused("尝试太多")
			limited(retry)
			return
		case by == "":
			refused("验证码不对")
			fail(w, http.StatusUnauthorized, syncapi.ErrOTPRequired)
			return
		}
		method += "+" + by
	}
	s.signIn(w, r, a, state, l.DeviceName, method, syncapi.ErrBadCredentials)
}

func (s *Server) loginTicket(w http.ResponseWriter, r *http.Request) {
	var l syncapi.TicketLogin
	if !decode(w, r, &l) {
		return
	}
	g, ok := s.Tickets.Redeem(l.Ticket, l.Verifier)
	if !ok {
		s.badTicket(w, r, g.Account, g.AccountName, g.Device)
		return
	}
	// The name may have nothing to do with the sign-in any more, but the ID and the state do.
	s.signIn(w, r, store.Account{ID: g.Account, Name: g.AccountName}, g.State, g.Device, byBrowser, syncapi.ErrBadTicket)
}

func (s *Server) badTicket(w http.ResponseWriter, r *http.Request, account, name, device string) {
	s.Log.Fail(store.LoginEntry{Kind: store.LoginDevice, Method: byBrowser, Reason: "登录码无效", Account: account, AccountName: name, Device: orNextShell(device), IP: s.ClientIP(r)})
	fail(w, http.StatusUnauthorized, syncapi.ErrBadTicket)
}

// signIn makes the device, unless the account has changed since the step that led here; that answers
// with code stale.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request, a store.Account, state, device, method, stale string) {
	tok, d, e := s.Store.CreateDeviceIn(state, a.ID, device)
	if errors.Is(e, store.ErrStale) {
		if stale == syncapi.ErrBadTicket {
			s.badTicket(w, r, a.ID, a.Name, device)
		} else {
			fail(w, http.StatusUnauthorized, stale)
		}
		return
	}
	if e != nil {
		internal(w, e)
		return
	}
	// A device's token reads every space the account sees, secrets included: who let one in is logged.
	s.Log.OK(store.LoginEntry{Kind: store.LoginDevice, Method: method, Account: a.ID, AccountName: a.Name, Device: d.Name, IP: s.ClientIP(r)})
	reply(w, http.StatusOK, syncapi.DeviceToken{Token: tok, DeviceID: d.ID, Account: syncapi.Account{ID: a.ID, Name: a.Name}})
}

// logPush counts the changes a device got in, and logs the ones it did not: they stay unsynced until
// someone does something about them. Conflicts are not failures, NextShell settles those itself.
func (s *Server) logPush(r *http.Request, a store.Account, d store.Device, results []syncapi.Result) {
	ip, done, rejected := s.ClientIP(r), 0, map[string]bool{}
	for _, x := range results {
		switch x.Status {
		case syncapi.StatusOK:
			done++
		case syncapi.StatusRejected:
			rejected[x.Error] = true
		}
	}
	if done > 0 {
		s.Log.Sync(a, d, ip, 0, done)
	}
	for code := range rejected {
		s.Log.Fail(store.LoginEntry{Kind: store.LoginSync, Account: a.ID, AccountName: a.Name, Reason: "修改被拒绝", Detail: rejections[code], Device: d.Name, IP: ip})
	}
}

var rejections = map[string]string{
	syncapi.ErrInvalidRecord: "数据不合法",
	syncapi.ErrBadReference:  "引用的内容不存在，或还在被使用",
	syncapi.ErrTooLarge:      "内容太大",
	syncapi.ErrFolderCycle:   "目录套进了自己",
	syncapi.ErrDuplicateName: "同名目录已存在",
}

func (s *Server) listDevices(w http.ResponseWriter, a store.Account, cur store.Device) {
	list, e := s.Store.Devices(a.ID)
	if e != nil {
		internal(w, e)
		return
	}
	out := syncapi.Devices{Devices: []syncapi.Device{}}
	for _, d := range list {
		out.Devices = append(out.Devices, syncapi.Device{ID: d.ID, Name: d.Name, CreatedAt: d.CreatedAt, LastSeenAt: d.SeenAt, Current: d.ID == cur.ID})
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) revoke(w http.ResponseWriter, a store.Account, id string) {
	d, ok, e := s.Store.Device(id)
	if e != nil {
		internal(w, e)
		return
	}
	if !ok || d.Revoked || (d.Account != a.ID && a.Role != syncapi.RoleAdmin) {
		fail(w, http.StatusNotFound, syncapi.ErrNotFound)
		return
	}
	if e = s.Store.RevokeDevice(id); e != nil {
		internal(w, e)
		return
	}
	detail := ""
	if d.Account != a.ID {
		// An admin cut off someone else: most devices are just "NextShell", so the entry names whose it was.
		owner, ok, e := s.Store.Account(d.Account)
		if e != nil {
			log.Printf("api: device owner: %v", e)
		}
		if !ok {
			owner.Name = d.Account
		}
		detail = "设备属于 " + owner.Name
	}
	s.audit(a, "device.revoke", d.Name, detail)
	w.WriteHeader(http.StatusNoContent)
}

// audit logs a device being signed out; a failure to log is reported but does not undo it.
func (s *Server) audit(by store.Account, action, device, detail string) {
	if e := s.Store.Audit(by, store.AuditEntry{Via: store.ViaSync, Action: action, Target: device, Detail: detail}); e != nil {
		log.Printf("api: audit %s: %v", action, e)
	}
}

func (s *Server) visible(a store.Account, sp store.Space) (bool, error) {
	if sp.Owner != "" {
		return sp.Owner == a.ID, nil
	}
	if a.Role == syncapi.RoleAdmin {
		return true, nil
	}
	return s.Store.IsViewer(sp.ID, a.ID)
}

func writable(a store.Account, sp store.Space) bool {
	if sp.Owner != "" {
		return sp.Owner == a.ID
	}
	return a.Role == syncapi.RoleAdmin
}

func cursor(seq int64) string { return strconv.FormatInt(seq, 10) }

func view(a store.Account, sp store.Space) syncapi.Space {
	return syncapi.Space{ID: sp.ID, Name: sp.Name, Personal: sp.Owner != "", Writable: writable(a, sp), Cursor: cursor(sp.Seq)}
}

func (s *Server) listSpaces(w http.ResponseWriter, a store.Account) {
	all, e := s.Store.Spaces()
	if e != nil {
		internal(w, e)
		return
	}
	out := syncapi.Spaces{Spaces: []syncapi.Space{}}
	for _, sp := range all {
		ok, e := s.visible(a, sp)
		if e != nil {
			internal(w, e)
			return
		}
		if ok {
			out.Spaces = append(out.Spaces, view(a, sp))
		}
	}
	sort.Slice(out.Spaces, func(i, j int) bool {
		x, y := out.Spaces[i], out.Spaces[j]
		if x.Personal != y.Personal {
			return x.Personal
		}
		return x.Name < y.Name
	})
	reply(w, http.StatusOK, out)
}

func (s *Server) createSpace(w http.ResponseWriter, r *http.Request, a store.Account) {
	if a.Role != syncapi.RoleAdmin {
		fail(w, http.StatusForbidden, syncapi.ErrAdminOnly)
		return
	}
	var n syncapi.NewSpace
	if !decode(w, r, &n) {
		return
	}
	sp, e := s.Store.CreateSpace(n.Name)
	if store.IsBadName(e) {
		failField(w, http.StatusBadRequest, syncapi.ErrBadRequest, "name")
		return
	}
	if e != nil {
		internal(w, e)
		return
	}
	reply(w, http.StatusCreated, view(a, sp))
}

// spaceItem is PATCH and DELETE on a shared space.
func (s *Server) spaceItem(w http.ResponseWriter, r *http.Request, a store.Account, id string) {
	sp, ok, e := s.Store.Space(id)
	if e == nil && ok {
		ok, e = s.visible(a, sp)
	}
	if e != nil {
		internal(w, e)
		return
	}
	if !ok {
		fail(w, http.StatusNotFound, syncapi.ErrSpaceNotFound)
		return
	}
	if r.Method != http.MethodPatch && r.Method != http.MethodDelete {
		fail(w, http.StatusNotFound, syncapi.ErrNotFound)
		return
	}
	if sp.Owner != "" || a.Role != syncapi.RoleAdmin {
		fail(w, http.StatusForbidden, syncapi.ErrAdminOnly)
		return
	}
	if r.Method == http.MethodDelete {
		if e = s.Store.DeleteSpace(id); e != nil {
			internal(w, e)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var n syncapi.NewSpace
	if !decode(w, r, &n) {
		return
	}
	e = s.Store.RenameSpace(id, n.Name)
	if store.IsBadName(e) {
		failField(w, http.StatusBadRequest, syncapi.ErrBadRequest, "name")
		return
	}
	if e != nil {
		internal(w, e)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) viewers(w http.ResponseWriter, r *http.Request, a store.Account, sp store.Space) {
	ok, e := s.visible(a, sp)
	if e != nil {
		internal(w, e)
		return
	}
	if !ok {
		fail(w, http.StatusNotFound, syncapi.ErrSpaceNotFound)
		return
	}
	if sp.Owner != "" || a.Role != syncapi.RoleAdmin {
		fail(w, http.StatusForbidden, syncapi.ErrAdminOnly)
		return
	}
	switch r.Method {
	case http.MethodGet:
		list, e := s.Store.Viewers(sp.ID)
		if e != nil {
			internal(w, e)
			return
		}
		out := syncapi.Viewers{Viewers: []syncapi.Account{}}
		for _, v := range list {
			out.Viewers = append(out.Viewers, syncapi.Account{ID: v.ID, Name: v.Name})
		}
		reply(w, http.StatusOK, out)
	case http.MethodPut:
		var set syncapi.SetViewers
		if !decode(w, r, &set) {
			return
		}
		ok, e := s.Store.SetViewers(sp.ID, set.Accounts)
		if e != nil {
			internal(w, e)
			return
		}
		if !ok {
			failField(w, http.StatusBadRequest, syncapi.ErrBadRequest, "accounts")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		fail(w, http.StatusNotFound, syncapi.ErrNotFound)
	}
}

func (s *Server) changes(w http.ResponseWriter, r *http.Request, a store.Account, sp store.Space) {
	ok, e := s.visible(a, sp)
	if e != nil {
		internal(w, e)
		return
	}
	if !ok {
		fail(w, http.StatusForbidden, syncapi.ErrNotMember)
		return
	}
	limit := syncapi.DefaultPage
	if v := r.URL.Query().Get("limit"); v != "" {
		n, e := strconv.Atoi(v)
		if e != nil || n < 1 {
			failField(w, http.StatusBadRequest, syncapi.ErrBadRequest, "limit")
			return
		}
		limit = min(n, syncapi.MaxPage)
	}
	recs, cur, more, e := s.Store.ChangesAt(sp.ID, r.URL.Query().Get("after"), limit)
	if errors.Is(e, store.ErrBadCursor) {
		failField(w, http.StatusBadRequest, syncapi.ErrBadRequest, "after")
		return
	}
	if errors.Is(e, store.ErrCursorExpired) {
		fail(w, http.StatusGone, syncapi.ErrCursorExpired)
		return
	}
	if e != nil {
		internal(w, e)
		return
	}
	reply(w, http.StatusOK, syncapi.Changes{Records: recs, Cursor: cur, More: more})
}

func (s *Server) push(w http.ResponseWriter, r *http.Request, a store.Account, d store.Device, sp store.Space) {
	ok, e := s.visible(a, sp)
	if e != nil {
		internal(w, e)
		return
	}
	if !ok {
		fail(w, http.StatusForbidden, syncapi.ErrNotMember)
		return
	}
	if !writable(a, sp) {
		fail(w, http.StatusForbidden, syncapi.ErrReadOnly)
		return
	}
	var p syncapi.Push
	if !decode(w, r, &p) {
		return
	}
	if len(p.Changes) == 0 || len(p.Changes) > syncapi.MaxBatch {
		failField(w, http.StatusBadRequest, syncapi.ErrBadRequest, "changes")
		return
	}
	s.pushes.Lock()
	results, seq, e := s.Store.Push(sp.ID, a, p.Changes)
	s.pushes.Unlock()
	if e != nil {
		internal(w, e)
		return
	}
	s.logPush(r, a, d, results)
	reply(w, http.StatusOK, syncapi.PushResult{Results: results, Cursor: cursor(seq)})
}
