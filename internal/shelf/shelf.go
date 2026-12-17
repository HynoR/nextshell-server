// Package shelf keeps short-lived secrets and half-done steps in memory: sign-in tickets, WebAuthn
// challenges, sign-ins waiting for their second step. A shelf forgets what is past its time, and the
// oldest when it is full, so that nobody can fill the server's memory.
package shelf

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

type Shelf[T any] struct {
	now           func() time.Time
	life          time.Duration
	max, perOwner int

	mu    sync.Mutex
	order *list.List // of *item[T], oldest first; all live equally long, so also the first to expire
	byKey map[[32]byte]*list.Element
}

type item[T any] struct {
	key   [32]byte
	owner string
	until time.Time
	v     T
}

// New makes a shelf whose items live for life. It holds at most max, and perOwner of each named owner.
func New[T any](now func() time.Time, life time.Duration, max, perOwner int) *Shelf[T] {
	return &Shelf[T]{now: now, life: life, max: max, perOwner: perOwner, order: list.New(), byKey: map[[32]byte]*list.Element{}}
}

// Token is 32 random bytes in base64url.
func Token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Put shelves v under a new random ID. owner may be "", for what nobody is known to own.
func (s *Shelf[T]) Put(owner string, v T) (id string) {
	id = Token()
	s.Set(owner, id, v)
	return id
}

// Set shelves v under id, in place of what was there.
func (s *Shelf[T]) Set(owner, id string, v T) {
	key := sha256.Sum256([]byte(id)) // what is looked up is a hash, so timing tells nothing about IDs
	s.mu.Lock()
	defer s.mu.Unlock()
	s.remove(s.byKey[key])
	s.expire()
	if owner != "" {
		var first *list.Element
		n := 0
		for e := s.order.Front(); e != nil; e = e.Next() {
			if e.Value.(*item[T]).owner == owner {
				if n++; first == nil {
					first = e
				}
			}
		}
		if n >= s.perOwner {
			s.remove(first)
		}
	}
	if len(s.byKey) >= s.max {
		s.remove(s.order.Front())
	}
	s.byKey[key] = s.order.PushBack(&item[T]{key, owner, s.now().Add(s.life), v})
}

// Get finds an item without taking it.
func (s *Shelf[T]) Get(id string) (T, bool) { return s.Update(id, func(*T) {}) }

// Update changes an item in place and returns it as it was before.
func (s *Shelf[T]) Update(id string, f func(*T)) (v T, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	e := s.byKey[sha256.Sum256([]byte(id))]
	if e == nil {
		return v, false
	}
	it := e.Value.(*item[T])
	v = it.v
	f(&it.v)
	return v, true
}

// Take removes an item and returns it: of several callers only one gets it.
func (s *Shelf[T]) Take(id string) (v T, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	e := s.byKey[sha256.Sum256([]byte(id))]
	if e == nil {
		return v, false
	}
	s.remove(e)
	return e.Value.(*item[T]).v, true
}

func (s *Shelf[T]) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	return len(s.byKey)
}

func (s *Shelf[T]) expire() {
	now := s.now()
	for e := s.order.Front(); e != nil && !now.Before(e.Value.(*item[T]).until); e = s.order.Front() {
		s.remove(e)
	}
}

func (s *Shelf[T]) remove(e *list.Element) {
	if e != nil {
		delete(s.byKey, e.Value.(*item[T]).key)
		s.order.Remove(e)
	}
}
