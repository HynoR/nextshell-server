package web

import "encoding/json"

// lacks says what h is missing to log in without asking anyone: a key ("key": key login with no key,
// as FinalShell hosts arrive) or a password ("password": password login with none saved; NextShell
// would ask for it, the web terminal cannot). Agent login needs nothing stored.
func (c *contents) lacks(h host) string {
	auth, keyID, secret := h.Auth, h.KeyID, c.recs["connection:"+h.ID].Secret
	if h.CredentialID != "" {
		cr, ok := c.raw["credential:"+h.CredentialID]
		if !ok {
			return "password"
		}
		auth, keyID, secret = str(cr, "auth"), str(cr, "keyId"), c.recs["credential:"+h.CredentialID].Secret
	}
	switch auth {
	case "key":
		if _, ok := c.raw["key:"+keyID]; keyID == "" || !ok {
			return "key"
		}
	case "password", "keyboard":
		if secret == nil || *secret == "" {
			return "password"
		}
	}
	return ""
}

// bound clears what marks a host as waiting for its key, once it logs in some other settled way.
func bound(data map[string]json.RawMessage) {
	delete(data, "needsKeyRebind")
	delete(data, "originalAuth")
	delete(data, "sourceKeyRef")
}
