package clientip

import (
	"net/http"
	"testing"
)

func TestOf(t *testing.T) {
	p, e := Parse("127.0.0.1, 10.0.0.0/8,::1")
	if e != nil {
		t.Fatal(e)
	}
	for _, c := range []struct {
		proxies Proxies
		peer    string
		xff     []string
		want    string
	}{
		{nil, "127.0.0.1:5", []string{"1.2.3.4"}, "127.0.0.1"}, // not opted in
		{p, "9.9.9.9:5", []string{"1.2.3.4"}, "9.9.9.9"},       // a stranger's header
		{p, "127.0.0.1:5", nil, "127.0.0.1"},
		{p, "127.0.0.1:5", []string{"1.2.3.4"}, "1.2.3.4"},
		{p, "127.0.0.1:5", []string{"6.6.6.6, 1.2.3.4, 10.1.1.1"}, "1.2.3.4"}, // 6.6.6.6 is what the client wrote
		{p, "127.0.0.1:5", []string{"6.6.6.6", "1.2.3.4"}, "1.2.3.4"},         // two headers are one list
		{p, "127.0.0.1:5", []string{"<script>"}, "127.0.0.1"},
		{p, "[::ffff:10.0.0.1]:5", []string{"2001:db8::1"}, "2001:db8::1"},
	} {
		r := &http.Request{RemoteAddr: c.peer, Header: http.Header{}}
		for _, x := range c.xff {
			r.Header.Add("X-Forwarded-For", x)
		}
		if got := c.proxies.Of(r); got != c.want {
			t.Errorf("%s %q: %s, want %s", c.peer, c.xff, got, c.want)
		}
	}
	if _, e := Parse("10.0.0.0/8,proxy"); e == nil {
		t.Error("a name was taken")
	}
}
