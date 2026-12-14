package main

import (
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func resetLoginThrottle(t *testing.T) {
	t.Helper()
	t.Setenv("ADMIN_THROTTLE_FILE", filepath.Join(t.TempDir(), "throttle.json"))
	loginMu.Lock()
	loginAttempts = map[string]*loginAttempt{}
	loginMu.Unlock()
}

// A burst of parallel attempts must not all get through before the first
// failure is recorded: only the free attempts plus the first penalised one.
func TestLoginBeginParallelBurst(t *testing.T) {
	resetLoginThrottle(t)
	var allowed atomic.Int32
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := loginBegin("203.0.113.9"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got, want := int(allowed.Load()), loginFreeAttempts+1; got != want {
		t.Fatalf("parallel burst: %d attempts allowed, want %d", got, want)
	}
}

// Addresses in one IPv6 /64 share a counter; another /64 and IPv4 do not.
func TestLoginBeginIPv6Prefix(t *testing.T) {
	resetLoginThrottle(t)
	for i := range loginFreeAttempts + 1 {
		ip := "2001:db8:1:2::" + string(rune('a'+i))
		if ok, _ := loginBegin(ip); !ok {
			t.Fatalf("attempt %d from %s refused too early", i, ip)
		}
	}
	if ok, _ := loginBegin("2001:db8:1:2:ffff::1"); ok {
		t.Fatal("a fresh address in the same /64 was not throttled")
	}
	if ok, _ := loginBegin("2001:db8:1:3::1"); !ok {
		t.Fatal("a different /64 was throttled")
	}
	if ok, _ := loginBegin("198.51.100.1"); !ok {
		t.Fatal("an IPv4 source was throttled")
	}
}

// A success clears the source, so the next attempt is free again.
func TestLoginSucceededResets(t *testing.T) {
	resetLoginThrottle(t)
	for range loginFreeAttempts + 1 {
		loginBegin("2001:db8::1")
	}
	if ok, _ := loginBegin("2001:db8::2"); ok {
		t.Fatal("expected backoff")
	}
	loginSucceeded("2001:db8::3") // same /64
	if ok, _ := loginBegin("2001:db8::1"); !ok {
		t.Fatal("success did not clear the /64's backoff")
	}
}
