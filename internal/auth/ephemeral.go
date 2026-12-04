package auth

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"time"
)

// ErrBusy means the ephemeral store is full of live entries.
var ErrBusy = errors.New("too many pending operations")

// Ephemeral keeps short-lived protocol state (OPAQUE login state, pending
// registrations, WebAuthn challenges) between the two halves of a ceremony.
// Entries are single use. It lives in memory, so a multi-instance
// deployment needs sticky sessions for these endpoints.
type Ephemeral[T any] struct {
	mu  sync.Mutex
	m   map[string]entry[T]
	max int
	now func() time.Time
}

type entry[T any] struct {
	v   T
	exp time.Time
}

func NewEphemeral[T any](max int) *Ephemeral[T] {
	return &Ephemeral[T]{m: make(map[string]entry[T]), max: max, now: time.Now}
}

// Put stores v and returns a random handle for it.
func (e *Ephemeral[T]) Put(v T, ttl time.Duration) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	if len(e.m) >= e.max {
		for k, x := range e.m {
			if now.After(x.exp) {
				delete(e.m, k)
			}
		}
		if len(e.m) >= e.max {
			return "", ErrBusy
		}
	}
	e.m[id] = entry[T]{v: v, exp: now.Add(ttl)}
	return id, nil
}

// Take removes and returns the entry if it exists and has not expired.
func (e *Ephemeral[T]) Take(id string) (T, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	x, ok := e.m[id]
	delete(e.m, id)
	var zero T
	if !ok || e.now().After(x.exp) {
		return zero, false
	}
	return x.v, true
}

// Sweep drops expired entries.
func (e *Ephemeral[T]) Sweep() {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for k, x := range e.m {
		if now.After(x.exp) {
			delete(e.m, k)
		}
	}
}
