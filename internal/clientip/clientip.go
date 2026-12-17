// Package clientip tells which address a request came from, for the logs.
package clientip

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
)

// Proxies are the reverse proxies whose X-Forwarded-For is believed; none by default, since anyone can
// send that header.
type Proxies []netip.Prefix

// Parse reads a comma-separated list of addresses and CIDR ranges.
func Parse(list string) (Proxies, error) {
	var out Proxies
	for _, f := range strings.Split(list, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, e := netip.ParsePrefix(f)
		if e != nil {
			a, e := netip.ParseAddr(f)
			if e != nil {
				return nil, fmt.Errorf("%q 不是 IP 或 CIDR", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (p Proxies) trusted(a netip.Addr) bool {
	for _, x := range p {
		if x.Contains(a) {
			return true
		}
	}
	return false
}

// Of is the client's address: the peer's, or, when the peer is a trusted proxy, the last address in
// X-Forwarded-For that is not one. What the client itself wrote there comes before that and is ignored.
func (p Proxies) Of(r *http.Request) string {
	peer, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil {
		return r.RemoteAddr
	}
	at := peer.Addr().Unmap().WithZone("")
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0 && p.trusted(at); i-- {
		a, e := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if e != nil {
			break
		}
		at = a.Unmap().WithZone("")
	}
	return at.String()
}
