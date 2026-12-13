// Package authlimit throttles password checks: how often one account name may be tried, and how many
// checks hash at once. The Sync API and the web sign-in share it, so a name gets one budget, not one
// per door.
package authlimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sync"
	"time"
)

const (
	MaxFailures = 5           // failed checks per name ...
	Window      = time.Minute // ... within this long
	MaxNames    = 100000      // names remembered at once; past this, unknown names wait instead of going uncounted
	MaxHashing  = 4           // password checks hashing at once: each scrypt run takes 32 MiB
	hashWait    = 3 * time.Second
)

// hashing is shared by every Limiter: memory is per process, not per door.
var hashing = make(chan struct{}, MaxHashing)

// Limiter counts failed password checks by account name.
type Limiter struct {
	now      func() time.Time
	mu       sync.Mutex
	failures map[string][]time.Time
	maxNames int
	hashing  chan struct{}
}

func New(now func() time.Time) *Limiter {
	return &Limiter{now: now, failures: map[string][]time.Time{}, maxNames: MaxNames, hashing: hashing}
}

// Attempt is a password check Begin let through. Its failure is already counted, so checks that run in
// parallel cannot all slip under the limit; Done(true) clears the name's count.
type Attempt struct {
	l    *Limiter
	name string
}

// Begin reserves a password check for name. When it may not run, Begin returns nil and how many
// seconds to wait; busy says it was refused because too many checks are hashing, not for this name.
func (l *Limiter) Begin(ctx context.Context, name string) (a *Attempt, retry int, busy bool) {
	name = key(name)
	at, retry := l.reserve(name)
	if retry > 0 {
		return nil, retry, false
	}
	t := time.NewTimer(hashWait)
	defer t.Stop()
	select {
	case l.hashing <- struct{}{}:
		return &Attempt{l: l, name: name}, 0, false
	case <-ctx.Done():
	case <-t.C:
	}
	l.unreserve(name, at) // it never hashed, so it was no guess
	return nil, 1, true
}

// Done ends the check: ok clears name's failures, otherwise the reserved failure stays counted.
func (a *Attempt) Done(ok bool) {
	<-a.l.hashing
	if ok {
		a.l.mu.Lock()
		delete(a.l.failures, a.name)
		a.l.mu.Unlock()
	}
}

func (l *Limiter) reserve(name string) (time.Time, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	recent := l.prune(name, now)
	if len(recent) >= MaxFailures {
		return now, int(Window.Seconds()-now.Sub(recent[0]).Seconds()) + 1
	}
	if len(recent) == 0 && len(l.failures) >= l.maxNames {
		for n := range l.failures {
			l.prune(n, now)
		}
		if len(l.failures) >= l.maxNames {
			// Never stop counting: a name that cannot be counted is refused, not let through unthrottled.
			return now, int(Window.Seconds())
		}
	}
	l.failures[name] = append(recent, now)
	return now, 0
}

func (l *Limiter) unreserve(name string, at time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.failures[name]
	for i, t := range list {
		if t.Equal(at) {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(l.failures, name)
	} else {
		l.failures[name] = list
	}
}

// prune drops name's failures older than Window and returns the rest. Called with mu held.
func (l *Limiter) prune(name string, now time.Time) []time.Time {
	recent := l.failures[name][:0]
	for _, t := range l.failures[name] {
		if now.Sub(t) < Window {
			recent = append(recent, t)
		}
	}
	if len(recent) == 0 {
		delete(l.failures, name)
	} else {
		l.failures[name] = recent
	}
	return recent
}

// key is what name is counted under: a long one by its hash, so a map full of names stays small.
func key(name string) string {
	if len(name) <= 64 {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return "#" + hex.EncodeToString(sum[:])
}
