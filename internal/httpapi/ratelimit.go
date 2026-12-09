package httpapi

import (
	"math"
	"sync"
	"time"
)

// Limiter throttles sensitive endpoints. Keys combine a scope with an IP
// address or an account (normalised email), so both are limited
// independently. The in-memory implementation is the default; a shared
// implementation (for several replicas) only has to satisfy this interface.
type Limiter interface {
	// Allow takes one request from key's budget. When it is refused, the
	// caller should wait retryAfter.
	Allow(key string) (ok bool, retryAfter time.Duration)
	// Fail records a failed attempt. Repeated failures lock the key out
	// with exponential back-off.
	Fail(key string)
	// Succeed clears the failure count.
	Succeed(key string)
}

// LimitPolicy configures a MemoryLimiter.
type LimitPolicy struct {
	Burst          float64       // requests allowed at once
	Per            time.Duration // time to regain one request
	FreeFailures   int           // failures before lockouts start
	BaseLockout    time.Duration // first lockout, doubled per further failure
	MaxLockout     time.Duration
	ForgetAfter    time.Duration // idle keys are dropped after this
	MaxKeys        int
	CleanEveryKeys int
}

// DefaultLimitPolicy allows a burst of 30 requests per key, refilled one
// every 2 seconds, and locks out after 5 failures for 1s, 2s, 4s ... up to
// 15 minutes.
func DefaultLimitPolicy() LimitPolicy {
	return LimitPolicy{
		Burst: 30, Per: 2 * time.Second, FreeFailures: 5,
		BaseLockout: time.Second, MaxLockout: 15 * time.Minute,
		ForgetAfter: time.Hour, MaxKeys: 100000, CleanEveryKeys: 1000,
	}
}

// AccountLimitPolicy is for failed sign-ins to one account from all
// networks together: no request budget to speak of, and lockouts only
// after 50 failures (1 minute, doubling to 15 minutes). Failures from one
// network lock out much sooner under the default policy, so locking an
// account out for everyone takes many networks.
func AccountLimitPolicy() LimitPolicy {
	return LimitPolicy{
		Burst: 1 << 20, Per: time.Millisecond, FreeFailures: 50,
		BaseLockout: time.Minute, MaxLockout: 15 * time.Minute,
		ForgetAfter: time.Hour, MaxKeys: 100000, CleanEveryKeys: 1000,
	}
}

type MemoryLimiter struct {
	mu     sync.Mutex
	p      LimitPolicy
	keys   map[string]*limitState
	now    func() time.Time
	writes int
}

type limitState struct {
	tokens      float64
	last        time.Time
	failures    int
	lockedUntil time.Time
}

func NewMemoryLimiter(p LimitPolicy) *MemoryLimiter {
	return &MemoryLimiter{p: p, keys: make(map[string]*limitState), now: time.Now}
}

func (l *MemoryLimiter) state(key string, now time.Time) *limitState {
	st, ok := l.keys[key]
	if !ok {
		l.writes++
		if l.writes%l.p.CleanEveryKeys == 0 || len(l.keys) >= l.p.MaxKeys {
			l.clean(now)
		}
		st = &limitState{tokens: l.p.Burst, last: now}
		l.keys[key] = st
		return st
	}
	// Refill.
	elapsed := now.Sub(st.last)
	st.tokens = math.Min(l.p.Burst, st.tokens+elapsed.Seconds()/l.p.Per.Seconds())
	st.last = now
	return st
}

func (l *MemoryLimiter) clean(now time.Time) {
	for k, st := range l.keys {
		if now.Sub(st.last) > l.p.ForgetAfter && now.After(st.lockedUntil) {
			delete(l.keys, k)
		}
	}
}

func (l *MemoryLimiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	st := l.state(key, now)
	if now.Before(st.lockedUntil) {
		return false, st.lockedUntil.Sub(now)
	}
	if st.tokens < 1 {
		wait := time.Duration((1 - st.tokens) * float64(l.p.Per))
		return false, wait
	}
	st.tokens--
	return true, 0
}

func (l *MemoryLimiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	st := l.state(key, now)
	st.failures++
	if over := st.failures - l.p.FreeFailures; over > 0 {
		d := l.p.BaseLockout << min(over-1, 30)
		if d <= 0 || d > l.p.MaxLockout {
			d = l.p.MaxLockout
		}
		st.lockedUntil = now.Add(d)
	}
}

func (l *MemoryLimiter) Succeed(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if st, ok := l.keys[key]; ok {
		st.failures = 0
		st.lockedUntil = time.Time{}
	}
}
