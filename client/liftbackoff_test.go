package main

import (
	"net"
	"testing"
)

// A coordinated punch must get through a stale-endpoint backoff, and a failed
// attempt afterwards must still back off.
func TestLiftBackoffForCoordinatedPunch(t *testing.T) {
	st := NewSessionTable(nil)
	addr := &net.UDPAddr{IP: net.ParseIP("203.0.113.80"), Port: 57390}

	for i := 0; i < staleEndpointFailures; i++ {
		st.RecordFailure(addr)
	}
	if !st.ShouldSkip(addr) {
		t.Fatal("after repeated failures the endpoint should be backed off")
	}

	st.LiftBackoff(addr)
	if st.ShouldSkip(addr) {
		t.Fatal("LiftBackoff must let the coordinated attempt through")
	}

	st.RecordFailure(addr)
	if !st.ShouldSkip(addr) {
		t.Fatal("a failure after the lift must back off again")
	}

	// Unknown address and nil table are no-ops, not panics.
	st.LiftBackoff(&net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 1})
	var nilTable *SessionTable
	nilTable.LiftBackoff(addr)
}
