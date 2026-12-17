package web

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"nextshell.dev/panel/internal/shelf"
	"nextshell.dev/panel/internal/store"
)

// Passkeys (WebAuthn). A credential belongs to one domain, the relying party ID, and the browser signs
// which address it was asked from, the origin.

type relyingParty struct{ ID, Origin string }

// relyingParty is who the panel is to the browser of r: --public-url when given, otherwise the address
// the request names. Without an ID, why says why passkeys do not work there.
//
// Anyone can send any Host, which gains nothing. The browser, not the request, decides which domain it
// signs for: a page elsewhere, even one that passes everything on to the panel, gets signatures for its
// own domain. Each passkey is stored with the domain it was made for, and only those of the request's
// domain are looked at, so a made-up Host needs a credential made under it, and a signature from it.
func (s *Server) relyingParty(r *http.Request) (rp relyingParty, why string) {
	if u := s.PublicURL; u != nil {
		rp.ID, rp.Origin = strings.ToLower(u.Hostname()), strings.ToLower(u.Scheme+"://"+u.Host)
	} else {
		u, e := url.Parse("//" + r.Host)
		if e != nil || u.Host == "" {
			return rp, "这个地址不能用 passkey"
		}
		rp.ID = strings.ToLower(u.Hostname())
		scheme := "http"
		if secure(r) {
			scheme = "https"
		}
		rp.Origin = scheme + "://" + strings.ToLower(u.Host)
	}
	switch {
	case net.ParseIP(rp.ID) != nil:
		return relyingParty{}, "passkey 要绑定域名，用 IP 地址打开的面板不能用。给面板配一个域名，再从域名打开。"
	case protocol.ValidateRPID(rp.ID) != nil:
		return relyingParty{}, "passkey 要绑定域名，这个地址不是。给面板配一个域名，再从域名打开。"
	case strings.HasPrefix(rp.Origin, "http://") && rp.ID != "localhost":
		return relyingParty{}, "passkey 只能在 HTTPS 下使用。"
	}
	return rp, ""
}

func (rp relyingParty) webauthn() (*webauthn.WebAuthn, error) {
	return webauthn.New(&webauthn.Config{RPID: rp.ID, RPDisplayName: "NextShell Panel", RPOrigins: []string{rp.Origin}})
}

// passkeyUser is an account with the passkeys it has for one relying party.
type passkeyUser struct {
	a     store.Account
	keys  []store.Passkey
	creds []webauthn.Credential
}

// The user handle is the account's ID, which is random and says nothing about the person.
func (u *passkeyUser) WebAuthnID() []byte                         { return []byte(u.a.ID) }
func (u *passkeyUser) WebAuthnName() string                       { return u.a.Name }
func (u *passkeyUser) WebAuthnDisplayName() string                { return u.a.Name }
func (u *passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func (u *passkeyUser) descriptors() []protocol.CredentialDescriptor {
	var out []protocol.CredentialDescriptor
	for _, c := range u.creds {
		out = append(out, c.Descriptor())
	}
	return out
}

func (s *Server) passkeyUserFor(rp relyingParty, a store.Account) (*passkeyUser, error) {
	u := &passkeyUser{a: a}
	all, e := s.Store.Passkeys(a.ID)
	for _, k := range all {
		if k.RPID != rp.ID {
			continue
		}
		var c webauthn.Credential
		if e = json.Unmarshal(k.Credential, &c); e != nil {
			return nil, e
		}
		c.Authenticator.SignCount = k.SignCount
		u.keys, u.creds = append(u.keys, k), append(u.creds, c)
	}
	return u, e
}

// passkeyUser is passkeyUserFor the address of r; why when there can be none.
func (s *Server) passkeyUser(r *http.Request, a store.Account) (u *passkeyUser, why string, err error) {
	rp, why := s.relyingParty(r)
	if why != "" {
		return &passkeyUser{a: a}, why, nil
	}
	u, err = s.passkeyUserFor(rp, a)
	return u, "", err
}

// challenge is a ceremony under way, shelved under the challenge itself. Purpose ties it to what it was
// begun for, and to the session or pending sign-in it was begun in.
type challenge struct {
	Purpose string
	RP      relyingParty
	Session webauthn.SessionData
}

// shelfOf is where challenges for a are kept. Those for sign-ins by nobody knows whom have a shelf of
// their own: anyone can fill it, and must not push out the others.
func (s *Server) shelfOf(a string) *shelf.Shelf[challenge] {
	if a == "" {
		return s.strangers
	}
	return s.challenges
}

func (s *Server) options(w http.ResponseWriter, owner, purpose string, rp relyingParty, d *webauthn.SessionData, opts any) {
	s.shelfOf(owner).Set(owner, d.Challenge, challenge{purpose, rp, *d})
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(opts)
}

// assertionOptions begins a use of a passkey: of account a, or of whichever account the passkey turns
// out to belong to.
func (s *Server) assertionOptions(w http.ResponseWriter, r *http.Request, purpose string, a store.Account) {
	rp, why := s.relyingParty(r)
	if why != "" {
		http.Error(w, why, http.StatusBadRequest)
		return
	}
	wa, e := rp.webauthn()
	if e != nil {
		s.internal(w, e)
		return
	}
	uv := webauthn.WithUserVerification(protocol.VerificationRequired)
	if a.ID == "" {
		opts, d, e := wa.BeginDiscoverableLogin(uv)
		if e != nil {
			s.internal(w, e)
			return
		}
		s.options(w, "", purpose, rp, d, opts)
		return
	}
	u, e := s.passkeyUserFor(rp, a)
	if e != nil {
		s.internal(w, e)
		return
	}
	if len(u.creds) == 0 {
		http.Error(w, "没有能在这个地址用的 passkey", http.StatusBadRequest)
		return
	}
	opts, d, e := wa.BeginLogin(u, uv)
	if e != nil {
		s.internal(w, e)
		return
	}
	s.options(w, a.ID, purpose, rp, d, opts)
}

const passkeyFailed = "passkey 没通过，请再试一次"

// checkAssertion finishes what assertionOptions began with the same purpose: the passkey's answer is in
// the form. why is what to tell the person when it does not count; the account is then who the answer
// claims to be from, if that can be told.
func (s *Server) checkAssertion(r *http.Request, purpose string, a store.Account) (who store.Account, why string, err error) {
	raw := r.PostFormValue("credential")
	if raw == "" {
		return a, "用 passkey 要打开 JavaScript", nil
	}
	p, e := protocol.ParseCredentialRequestResponseBytes([]byte(raw))
	if e != nil {
		return a, passkeyFailed, nil
	}
	// Taken whatever comes of it: a challenge is answered once.
	c, ok := s.shelfOf(a.ID).Take(p.Response.CollectedClientData.Challenge)
	if rp, _ := s.relyingParty(r); !ok || c.Purpose != purpose || c.RP != rp {
		return a, "passkey 等太久了，请再试一次", nil
	}
	wa, e := c.RP.webauthn()
	if e != nil {
		return a, "", e
	}
	var u *passkeyUser
	var cred *webauthn.Credential
	if a.ID != "" {
		if u, e = s.passkeyUserFor(c.RP, a); e != nil {
			return a, "", e
		}
		cred, e = wa.ValidateLogin(u, c.Session, p)
	} else {
		var broken error // the store's, as opposed to the answer's
		_, cred, e = wa.ValidatePasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
			found, ok, e := s.Store.Account(string(handle))
			if e == nil && ok {
				a = found
				u, e = s.passkeyUserFor(c.RP, a)
			}
			if e != nil || !ok {
				broken = e
				return nil, protocol.ErrBadRequest
			}
			return u, nil
		}, c.Session, p)
		if broken != nil {
			return a, "", broken
		}
	}
	if e != nil {
		return a, passkeyFailed, nil
	}
	for i, k := range u.keys {
		if string(u.creds[i].ID) != string(cred.ID) {
			continue
		}
		count := p.Response.AuthenticatorData.Counter
		if cred.Authenticator.CloneWarning {
			log.Print("web: passkey 的计数倒退了（可能被复制），已拒绝")
			return a, passkeyFailed, nil
		}
		k.SignCount = count
		if k.Credential, e = json.Marshal(cred); e != nil {
			return a, "", e
		}
		ok, e := s.Store.PasskeyUsed(k)
		if e != nil {
			return a, "", e
		}
		if !ok { // used or removed at the same moment
			return a, passkeyFailed, nil
		}
		return a, "", nil
	}
	return a, passkeyFailed, nil
}

// registrationOptions begins adding a passkey to a.
func (s *Server) registrationOptions(w http.ResponseWriter, r *http.Request, purpose string, a store.Account) {
	u, why, e := s.passkeyUser(r, a)
	if e != nil {
		s.internal(w, e)
		return
	}
	rp, _ := s.relyingParty(r)
	if why != "" {
		http.Error(w, why, http.StatusBadRequest)
		return
	}
	wa, e := rp.webauthn()
	if e != nil {
		s.internal(w, e)
		return
	}
	required := true
	opts, d, e := wa.BeginRegistration(u,
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, RequireResidentKey: &required, UserVerification: protocol.VerificationRequired}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExclusions(u.descriptors()))
	if e != nil {
		s.internal(w, e)
		return
	}
	s.options(w, a.ID, purpose, rp, d, opts)
}

// register finishes what registrationOptions began.
func (s *Server) register(r *http.Request, purpose string, a store.Account, name string) (why string, err error) {
	raw := r.PostFormValue("credential")
	if raw == "" {
		return "用 passkey 要打开 JavaScript", nil
	}
	p, e := protocol.ParseCredentialCreationResponseBytes([]byte(raw))
	if e != nil {
		return "没有添加：passkey 没通过，请再试一次", nil
	}
	c, ok := s.challenges.Take(p.Response.CollectedClientData.Challenge)
	if rp, _ := s.relyingParty(r); !ok || c.Purpose != purpose || c.RP != rp {
		return "没有添加：等太久了，请再试一次", nil
	}
	wa, e := c.RP.webauthn()
	if e != nil {
		return "", e
	}
	cred, e := wa.CreateCredential(&passkeyUser{a: a}, c.Session, p)
	if e != nil {
		return "没有添加：passkey 没通过，请再试一次", nil
	}
	body, e := json.Marshal(cred)
	if e != nil {
		return "", e
	}
	if e = s.Store.AddPasskey(store.Passkey{Account: a.ID, RPID: c.RP.ID, Name: name, SignCount: cred.Authenticator.SignCount, Credential: body}, cred.ID); e != nil {
		return "没有添加：" + e.Error(), nil
	}
	return "", nil
}
