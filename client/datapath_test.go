package main

import "testing"

// The counters must ACCOUNT FOR every frame: rx_data == rx_ctl + keepalive +
// every drop + relay_out + delivered. If a future edit adds a `return` to the
// receive path without a counter, this identity breaks and the next person to
// debug a dead tunnel is back to guessing.
func TestDataPathVerdictNamesTheDominantDrop(t *testing.T) {
	olderNetwork(t)
	t.Cleanup(func() {
		statRxData.Store(0)
		statRxDelivered.Store(0)
		statRxDropAdmit.Store(0)
		statRxDropPQ.Store(0)
		statRxCtl.Store(0)
	})
	testNode(t, testKeypair(t), nil)
	testAdminKey(t) // so that a peer needs an approval
	peer := testKeypair(t)
	GlobalSessions.byAddr["192.0.2.7:6969"] = &session{peerStatic: peer.pub, established: true}
	oldApprovals := approvals
	t.Cleanup(func() { approvals = oldApprovals })
	approvals = &approvalStore{recs: map[[32]byte]storedApproval{gKP.pub: {Action: "approve"}}}

	statRxData.Store(100)
	statRxDelivered.Store(0)
	statRxDropAdmit.Store(90)
	statRxCtl.Store(10)
	if got := dataPathVerdict(); got == "" || !contains(got, "ADMISSION") {
		t.Errorf("verdict = %q, want it to name admission control", got)
	}

	// Once the peer is approved, what was dropped before no longer matters.
	approvals.recs[peer.pub] = storedApproval{Action: "approve"}
	statRxCtl.Store(100)
	if got := dataPathVerdict(); contains(got, "ADMISSION") {
		t.Errorf("verdict = %q for an approved peer", got)
	}
	statRxCtl.Store(10)

	statRxDropAdmit.Store(0)
	statRxDropPQ.Store(90)
	if got := dataPathVerdict(); !contains(got, "post-quantum") {
		t.Errorf("verdict = %q, want it to name the PQ unwrap", got)
	}

	statRxDropPQ.Store(0)
	statRxCtl.Store(100)
	if got := dataPathVerdict(); !contains(got, "CONTROL") {
		t.Errorf("verdict = %q, want it to say only control traffic arrives", got)
	}

	statRxDelivered.Store(5)
	if got := dataPathVerdict(); !contains(got, "normally") {
		t.Errorf("verdict = %q, want the healthy verdict", got)
	}
}

func contains(h, n string) bool {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return true
		}
	}
	return false
}
