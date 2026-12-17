package web

import (
	"net/http"
	"sort"
	"strings"

	"nextshell.dev/panel/internal/store"
)

// The sidebar: which spaces there are, the one being looked at, and how much is in it.

type navSpace struct {
	ID, Name         string
	Personal, Locked bool
	Current          bool
}

type nav struct {
	Spaces           []navSpace
	Space            navSpace // the one the space links lead to; no ID when none is visible
	Counts           map[string]int
	Shared, Accounts int // admins only
}

// placeCookie remembers where in the spaces the browser last was: "<space>?<host list state>". It lets
// the admin pages keep showing that space, and a host page lead back to the list it was opened from.
// It comes from the browser, so it is only ever a hint: currentSpace checks it.
const placeCookie = "nsp_place"

func place(r *http.Request) (space, listState string) {
	c, e := r.Cookie(placeCookie)
	if e != nil {
		return "", ""
	}
	space, listState, _ = strings.Cut(c.Value, "?")
	return space, listState
}

func setPlace(w http.ResponseWriter, r *http.Request, space, listState string) {
	v := space
	if listState != "" && len(listState) <= 1000 {
		v += "?" + listState
	}
	http.SetCookie(w, &http.Cookie{Name: placeCookie, Value: v, Path: "/", HttpOnly: true, Secure: secure(r), SameSite: http.SameSiteStrictMode})
}

// listBack is the host list of space as the browser last had it.
func listBack(r *http.Request, space string) string {
	if at, st := place(r); at == space {
		return st
	}
	return ""
}

func (s *Server) navSpaces(v session) ([]navSpace, error) {
	all, e := s.Store.Spaces()
	if e != nil {
		return nil, e
	}
	var out []navSpace
	for _, sp := range all {
		ok, e := s.visible(v, sp)
		if e != nil {
			return nil, e
		}
		if ok {
			out = append(out, navOf(v, sp))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Personal != out[j].Personal {
			return out[i].Personal
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func navOf(v session, sp store.Space) navSpace {
	return navSpace{ID: sp.ID, Name: spaceName(sp), Personal: sp.Owner != "", Locked: !writable(v, sp)}
}

// currentSpace picks from the visible spaces: the wanted one, else the first that has hosts (an empty
// private space is a poor first screen), else the first.
func (s *Server) currentSpace(spaces []navSpace, want string) (navSpace, error) {
	for _, n := range spaces {
		if n.ID == want {
			return n, nil
		}
	}
	for _, n := range spaces {
		c, e := s.Store.Counts(n.ID)
		if e != nil {
			return navSpace{}, e
		}
		if c["connection"] > 0 {
			return n, nil
		}
	}
	if len(spaces) > 0 {
		return spaces[0], nil
	}
	return navSpace{}, nil
}

func (s *Server) nav(r *http.Request, v session) (n nav, e error) {
	if n.Spaces, e = s.navSpaces(v); e != nil {
		return n, e
	}
	want, _ := place(r)
	if strings.HasPrefix(r.URL.Path, "/s/") {
		want = r.PathValue("space")
	}
	if n.Space, e = s.currentSpace(n.Spaces, want); e != nil {
		return n, e
	}
	for i := range n.Spaces {
		n.Spaces[i].Current = n.Spaces[i].ID == n.Space.ID
		if !n.Spaces[i].Personal {
			n.Shared++ // an admin sees them all
		}
	}
	if n.Space.ID != "" {
		if n.Counts, e = s.Store.Counts(n.Space.ID); e != nil {
			return n, e
		}
	}
	if v.Admin() {
		n.Accounts, e = s.Store.AccountCount()
	}
	return n, e
}
