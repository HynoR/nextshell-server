package authlimit

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixed(t time.Time) func() time.Time { return func() time.Time { return t } }

func TestFailuresPerNameAreLimited(t *testing.T) {
	now := time.Now()
	l := New(func() time.Time { return now })
	for i := 0; i < MaxFailures; i++ {
		a, retry, _ := l.Begin(context.Background(), "admin")
		if a == nil {
			t.Fatalf("attempt %d refused (retry %d)", i, retry)
		}
		a.Done(false)
	}
	if a, retry, busy := l.Begin(context.Background(), "admin"); a != nil || retry <= 0 || busy {
		t.Fatalf("sixth failure let through: %v %d %v", a, retry, busy)
	}
	now = now.Add(Window)
	a, _, _ := l.Begin(context.Background(), "admin")
	if a == nil {
		t.Fatal("still refused after the window")
	}
	a.Done(true)
	if len(l.failures) != 0 {
		t.Fatal("a success left failures behind", l.failures)
	}
}

// A map full of names must not switch the limit off; expired names make room, live ones mean waiting.
func TestFullMapStillCountsEveryName(t *testing.T) {
	now := time.Now()
	l := New(fixed(now))
	l.maxNames = 100
	for i := 0; i < l.maxNames; i++ {
		l.failures[fmt.Sprintf("junk%d", i)] = []time.Time{now.Add(-3 * time.Hour)}
	}
	for i := 0; i < MaxFailures; i++ {
		a, _, _ := l.Begin(context.Background(), "admin")
		if a == nil {
			t.Fatal("expired names were not swept to make room")
		}
		a.Done(false)
	}
	if a, _, _ := l.Begin(context.Background(), "admin"); a != nil {
		t.Fatal("admin not limited once the map had been full")
	}
	for i := 0; i < l.maxNames; i++ {
		l.failures[fmt.Sprintf("live%d", i)] = []time.Time{now}
	}
	if a, retry, _ := l.Begin(context.Background(), "newcomer"); a != nil || retry <= 0 {
		t.Fatal("a name that cannot be counted was let through")
	}
}

// Checks that run at once each count before they hash, so no more than MaxFailures get to guess.
func TestParallelAttemptsCountBeforeHashing(t *testing.T) {
	l := New(time.Now)
	var mu sync.Mutex
	ran := 0
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if a, _, _ := l.Begin(context.Background(), "admin"); a != nil {
				mu.Lock()
				ran++
				mu.Unlock()
				time.Sleep(10 * time.Millisecond) // a hash takes a while; others arrive meanwhile
				a.Done(false)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ran != MaxFailures {
		t.Fatalf("%d checks ran for admin at once, want %d", ran, MaxFailures)
	}
}

// When every hashing slot is taken, a check waits a little and is then refused as busy, uncounted.
func TestBusyHashingRefusesWithoutCounting(t *testing.T) {
	l := New(time.Now)
	l.hashing = make(chan struct{}, 1)
	a, _, _ := l.Begin(context.Background(), "a")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	b, retry, busy := l.Begin(ctx, "b")
	if b != nil || !busy || retry <= 0 {
		t.Fatalf("got %v %d %v while the slot was taken", b, retry, busy)
	}
	if _, ok := l.failures["b"]; ok {
		t.Fatal("a check that never hashed was counted")
	}
	a.Done(false)
}

// Long names are kept by their hash, and still counted as one name.
func TestLongNamesAreCountedSmall(t *testing.T) {
	l := New(time.Now)
	long := strings.Repeat("x", 1<<20)
	for i := 0; i < MaxFailures; i++ {
		a, _, _ := l.Begin(context.Background(), long)
		a.Done(false)
	}
	if a, _, _ := l.Begin(context.Background(), long); a != nil {
		t.Fatal("a long name was not limited")
	}
	for n := range l.failures {
		if len(n) > 65 {
			t.Fatalf("kept a %d-byte name", len(n))
		}
	}
}
