package httpapi_test

import (
	"net/http"
	"testing"
)

// Failed sign-ins lock out the account from that network only: someone
// else's guesses must not keep the owner out.
func TestLoginLockoutIsPerNetwork(t *testing.T) {
	env, _ := setupServer(t, "sqlite", "multi", map[string]string{"PASSLATCH_TRUSTED_PROXIES": "127.0.0.1/32,::1/128"})
	attacker := env.Client("admin@example.com", "admin password")
	attacker.Header = http.Header{"X-Forwarded-For": {"203.0.113.5"}}
	locked := false
	for range 12 {
		if r, _ := attacker.Login("bad guess"); r.Status == 429 {
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("repeated failures never locked out the attacker's network")
	}
	owner := env.Client("admin@example.com", "admin password")
	owner.Header = http.Header{"X-Forwarded-For": {"198.51.100.7"}}
	if r, si := owner.Login("admin password"); r.Status != 200 || si == nil {
		t.Fatalf("owner from another network: %d %s", r.Status, r.Body)
	}
	// One IPv6 /56 counts as one network.
	v6 := env.Client("admin@example.com", "admin password")
	v6.Header = http.Header{"X-Forwarded-For": {"2001:db8:1:100::1"}}
	for range 12 {
		v6.Login("bad guess")
	}
	v6.Header = http.Header{"X-Forwarded-For": {"2001:db8:1:1ff::2"}}
	if r, _ := v6.Login("admin password"); r.Status != 429 {
		t.Fatalf("another address in the same /56: %d", r.Status)
	}
}
