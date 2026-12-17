package authlimit

import (
	"sync"
	"time"
)

// Second throttles second-factor codes by account: the password limit above is cleared by a right
// password, and whoever guesses codes has one. Only such checks are counted here, so someone without
// the password cannot use the limit up.
type Second struct {
	now   func() time.Time
	mu    sync.Mutex
	tries map[string][]time.Time
}

// Failed codes allowed per account.
const (
	SecondBurst       = 5
	SecondBurstWindow = time.Minute
	SecondMax         = 10
	SecondWindow      = 15 * time.Minute
)

func NewSecond(now func() time.Time) *Second {
	return &Second{now: now, tries: map[string][]time.Time{}}
}

// Begin counts a failure for account before its code is checked, so that checks in parallel cannot slip
// under the limit. It returns how many seconds to wait when there are too many. A right code gives
// ok, which takes back its own count and no other: a sign-in of the owner's does not hand a guesser a
// fresh budget.
func (l *Second) Begin(account string) (ok func(), retry int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	var recent []time.Time
	burst := 0
	for _, t := range l.tries[account] {
		if now.Sub(t) < SecondWindow {
			recent = append(recent, t)
			if now.Sub(t) < SecondBurstWindow {
				burst++
			}
		}
	}
	wait := func(t time.Time, w time.Duration) int { return int((w-now.Sub(t))/time.Second) + 1 }
	l.tries[account] = recent
	switch {
	case len(recent) >= SecondMax:
		return nil, wait(recent[len(recent)-SecondMax], SecondWindow)
	case burst >= SecondBurst:
		return nil, wait(recent[len(recent)-SecondBurst], SecondBurstWindow)
	}
	l.tries[account] = append(recent, now)
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		list := l.tries[account]
		for i, t := range list {
			if t.Equal(now) {
				list = append(list[:i:i], list[i+1:]...)
				break
			}
		}
		if len(list) == 0 {
			delete(l.tries, account)
		} else {
			l.tries[account] = list
		}
	}, 0
}
