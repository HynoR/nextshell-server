package authlimit

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestSecondLimits(t *testing.T) {
	now := time.Unix(1000, 0)
	l := NewSecond(func() time.Time { return now })
	fail := func() int { _, retry := l.Begin("a"); return retry }
	for i := range SecondBurst {
		if fail() != 0 {
			t.Fatal("refused try", i)
		}
	}
	if r := fail(); r < 1 || r > 61 {
		t.Fatal("sixth in a minute: wait", r)
	}
	if ok, _ := l.Begin("b"); ok == nil {
		t.Fatal("another account was limited too")
	}
	now = now.Add(time.Minute)
	ok, _ := l.Begin("a")
	ok() // a right code takes back its own count only
	for i := range SecondMax - SecondBurst {
		if fail() != 0 {
			t.Fatal("refused try", i)
		}
	}
	now = now.Add(2 * time.Minute)
	if r := fail(); r < 60 {
		t.Fatal("eleventh in 15 minutes: wait", r)
	}
	now = now.Add(SecondWindow)
	if fail() != 0 {
		t.Fatal("still limited after the window")
	}
}

func TestSecondCountsParallelChecks(t *testing.T) {
	l := NewSecond(time.Now)
	var let atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if ok, _ := l.Begin("a"); ok != nil {
				let.Add(1)
			}
		})
	}
	wg.Wait()
	if let.Load() != SecondBurst {
		t.Fatal(let.Load(), "checks let through")
	}
}
