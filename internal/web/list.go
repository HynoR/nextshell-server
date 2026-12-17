package web

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Every list page works the same way: what it shows (search, filters, page, page size) and which drawer
// is open live in the URL, so links can be shared, the back button works, and no page needs JavaScript.

var pageSizes = []int{50, 100, 200} // the first is the default

type param struct{ Name, Value string }

// list is one list page's state: where it is, what it filters by, and which slice it shows.
type list struct {
	Path                     string
	Keep                     url.Values // search and filters in force
	Page, Pages, Size, Total int
	From, To                 int    // the rows shown, counted from 1
	Unit                     string // 台, 条, …
	What                     string // after the unit when everything fits on one page: "把密钥"
}

// state is a list page's parameters: the URL's, or, when a form posted from the page is shown again,
// those the form carried.
func state(r *http.Request) url.Values {
	if r.Method == http.MethodPost {
		q, _ := url.ParseQuery(r.PostFormValue("back"))
		return q
	}
	return r.URL.Query()
}

// newList reads the state for a list at path that understands the filters named.
func newList(r *http.Request, path, unit string, filters ...string) list {
	q := state(r)
	l := list{Path: path, Unit: unit, Keep: url.Values{}, Page: 1, Pages: 1, Size: pageSizes[0]}
	for _, k := range filters {
		if v := strings.TrimSpace(q.Get(k)); v != "" {
			l.Keep.Set(k, v)
		}
	}
	if n, e := strconv.Atoi(q.Get("page")); e == nil && n > 0 {
		l.Page = n
	}
	for _, n := range pageSizes {
		if q.Get("size") == strconv.Itoa(n) {
			l.Size = n
		}
	}
	return l
}

// cut settles the page for total rows (one past the end becomes the last) and returns the slice bounds.
func (l *list) cut(total int) (from, to int) {
	l.Total = total
	l.Pages = max(1, (total+l.Size-1)/l.Size)
	l.Page = min(l.Page, l.Pages)
	from = (l.Page - 1) * l.Size
	to = min(from+l.Size, total)
	l.From, l.To = from+1, to
	return from, to
}

func (l list) values() url.Values {
	q := url.Values{}
	for k, v := range l.Keep {
		q[k] = v
	}
	if l.Size != pageSizes[0] {
		q.Set("size", strconv.Itoa(l.Size))
	}
	if l.Page > 1 {
		q.Set("page", strconv.Itoa(l.Page))
	}
	return q
}

func join(path string, q url.Values) string {
	if len(q) == 0 {
		return path
	}
	return path + "?" + q.Encode()
}

// With links to the same page with k set: an open drawer.
func (l list) With(k, v string) string {
	q := l.values()
	q.Set(k, v)
	return join(l.Path, q)
}

// Filter links to the first page with filter k set to v, or lifted when v is "".
func (l list) Filter(k, v string) string {
	q := l.values()
	q.Del("page")
	q.Set(k, v)
	if v == "" {
		q.Del(k)
	}
	return join(l.Path, q)
}

func (l list) At(page int) string {
	l.Page = page
	return l.URL()
}

// URL is the page as it stands, with no drawer open.
func (l list) URL() string { return join(l.Path, l.values()) }

// Back is the state a form on the page carries, for backTo.
func (l list) Back() string { return l.values().Encode() }

// Hidden are the fields a GET form must carry so that changing what it changes keeps the rest. The page
// is never among them: a new search or size starts from the first.
func (l list) Hidden(except string) []param {
	var out []param
	q := l.values()
	q.Del("page")
	for _, k := range []string{"q", "folder", "need", "key", "cred", "proxy", "group", "who", "days", "fail", "size"} {
		if k != except && q.Get(k) != "" {
			out = append(out, param{k, q.Get(k)})
		}
	}
	return out
}

func (l list) Sizes() []int { return pageSizes }

// Paged reports whether the list is longer than the smallest page, so that the pager is worth showing.
func (l list) Paged() bool { return l.Total > pageSizes[0] }

// Numbers are the pages to link: the first, the last, and those around the current one; 0 is a gap.
func (l list) Numbers() []int {
	var out []int
	lo, hi := l.Page-1, l.Page+1
	if l.Page <= 2 {
		hi = 3
	}
	if l.Page >= l.Pages-1 {
		lo = l.Pages - 2
	}
	last := 0
	for n := 1; n <= l.Pages; n++ {
		if l.Pages > 6 && n != 1 && n != l.Pages && (n < lo || n > hi) {
			continue
		}
		if n != last+1 {
			out = append(out, 0)
		}
		out, last = append(out, n), n
	}
	return out
}

// backTo is the list at path in the state a form carried. Only known parameters are taken and the path
// is the server's, so a forged value leads nowhere else.
func backTo(path, carried string, set ...param) string {
	from, _ := url.ParseQuery(carried)
	q := url.Values{}
	for _, k := range []string{"q", "folder", "need", "key", "cred", "proxy", "group", "who", "days", "fail", "size", "page"} {
		if v := from.Get(k); v != "" && len(v) <= 500 {
			q.Set(k, v)
		}
	}
	for _, p := range set {
		q.Set(p.Name, p.Value)
	}
	return join(path, q)
}

// back is backTo for the form just posted.
func back(r *http.Request, path string, set ...param) string {
	return backTo(path, r.PostFormValue("back"), set...)
}
