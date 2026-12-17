package shelf

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestShelf(t *testing.T) {
	now := time.Unix(1000, 0)
	s := New[int](func() time.Time { return now }, time.Minute, 4, 2)
	a := s.Put("", 1)
	if v, ok := s.Get(a); !ok || v != 1 {
		t.Fatal(v, ok)
	}
	now = now.Add(time.Minute)
	if _, ok := s.Take(a); ok || s.Len() != 0 {
		t.Fatal("outlived its time")
	}
	// The owner's oldest makes room for a third; other owners' items stay.
	x, o1, o2, o3 := s.Put("x", 0), s.Put("o", 1), s.Put("o", 2), s.Put("o", 3)
	if _, ok := s.Get(o1); ok {
		t.Fatal("an owner got more than its share")
	}
	for _, id := range []string{x, o2, o3} {
		if _, ok := s.Get(id); !ok {
			t.Fatal("lost one")
		}
	}
	for range 10 {
		s.Put("", 9)
	}
	if s.Len() != 4 {
		t.Fatal("grew to", s.Len())
	}
}

func TestTakeIsOnce(t *testing.T) {
	s := New[int](time.Now, time.Hour, 10, 10)
	id := s.Put("", 1)
	var got atomic.Int32
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			if _, ok := s.Take(id); ok {
				got.Add(1)
			}
		})
	}
	wg.Wait()
	if got.Load() != 1 {
		t.Fatal("taken", got.Load(), "times")
	}
}
