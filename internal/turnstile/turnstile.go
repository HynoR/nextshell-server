// Package turnstile checks Cloudflare Turnstile tokens with Cloudflare's server.
package turnstile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// Origin is where the widget's script and frame come from; Script is the script.
const (
	Origin = "https://challenges.cloudflare.com"
	Script = Origin + "/turnstile/v0/api.js"
	Field  = "cf-turnstile-response" // the form field the widget fills
)

type Verdict int

const (
	Refused Verdict = iota // no token, or one Cloudflare does not accept
	Passed
	BadSecret   // Cloudflare does not know the secret: no token can pass
	Unreachable // Cloudflare was asked and gave no verdict
	Busy        // too many checks under way, here or at Cloudflare; says nothing about the token
)

// Verifier asks Cloudflare. URL and Client are for tests to replace.
type Verifier struct {
	URL    string
	Client *http.Client
	slots  chan struct{}
	wait   time.Duration // for a slot
}

const timeout = 5 * time.Second // for Cloudflare's answer

func New() *Verifier {
	return &Verifier{
		URL:   Origin + "/turnstile/v0/siteverify",
		slots: make(chan struct{}, 16),
		wait:  3 * time.Second,
		Client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // the secret goes to Cloudflare only
		}},
	}
}

// Verify checks one token. Unreachable lets a sign-in on, so only Cloudflare can bring it about: not a
// crowd of requests here, nor a browser that hangs up.
func (v *Verifier) Verify(ctx context.Context, secret, token string) Verdict {
	if token == "" || len(token) > 2048 { // Cloudflare's own limit
		return Refused
	}
	queue, leave := context.WithTimeout(ctx, v.wait)
	defer leave()
	select {
	case v.slots <- struct{}{}:
		defer func() { <-v.slots }()
	case <-queue.Done():
		return Busy
	}
	// The whole time for the answer, however long the wait was.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, v.URL, strings.NewReader(url.Values{"secret": {secret}, "response": {token}}.Encode()))
	if e != nil {
		return Unreachable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, e := v.Client.Do(req)
	if errors.Is(e, syscall.EMFILE) || errors.Is(e, syscall.ENFILE) { // out of sockets here
		return Busy
	}
	if e != nil {
		return Unreachable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests { // a flood here can make Cloudflare say so
		return Busy
	}
	var a struct {
		Success bool     `json:"success"`
		Errors  []string `json:"error-codes"`
	}
	if res.StatusCode >= 500 || json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&a) != nil {
		return Unreachable
	}
	switch {
	case a.Success:
		return Passed
	case slices.Contains(a.Errors, "internal-error"):
		return Unreachable
	case slices.Contains(a.Errors, "invalid-input-secret"), slices.Contains(a.Errors, "missing-input-secret"):
		return BadSecret
	}
	return Refused
}
