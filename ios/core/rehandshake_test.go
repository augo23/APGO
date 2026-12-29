package overlaymobile

import (
	"net"
	"testing"
	"time"
)

// A device that restarted has forgotten its keys, and shakes hands with peers
// that still hold the old session. Both ends have to come out with the new one:
// the answering end used to throw the last message away because of the old
// session, and neither could read the other until both gave up.
func TestRestartedPeerReplacesTheOldSession(t *testing.T) {
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	restarting, staying := open(), open()
	rKey, sKey, psk := testKeypair(t), testKeypair(t), make([]byte, 32)

	old := GlobalSessions
	t.Cleanup(func() { GlobalSessions = old })
	GlobalSessions = NewSessionTable(staying) // handleResponder uses the global one

	tables := make(chan *SessionTable, 2)
	read := func(c *net.UDPConn, kp keypair, table func() *SessionTable) {
		buf := make([]byte, 2048)
		for {
			n, from, err := c.ReadFromUDP(buf)
			if err != nil {
				return
			}
			table().deliverPacket(from, buf[0], buf[1:n], kp, psk)
		}
	}
	answering := GlobalSessions
	go read(staying, sKey, func() *SessionTable { return answering })
	var current *SessionTable
	go read(restarting, rKey, func() *SessionTable {
		select {
		case current = <-tables:
		default:
		}
		return current
	})

	to, from := staying.LocalAddr().(*net.UDPAddr), restarting.LocalAddr().(*net.UDPAddr)
	var before *session
	for start := 1; start <= 2; start++ {
		table := NewSessionTable(restarting)
		tables <- table
		mine, err := table.EnsureSession(to, rKey, psk)
		if err != nil {
			t.Fatalf("start %d: %v", start, err)
		}
		theirs := before
		for end := time.Now().Add(3 * time.Second); theirs == before && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			theirs = answering.GetByAddr(from)
		}
		if theirs == before {
			t.Fatalf("start %d: the other end kept its old session", start)
		}
		sealed, err := mine.send.Encrypt(nil, nil, []byte("hello"))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := theirs.recv.Decrypt(nil, nil, sealed); err != nil || string(got) != "hello" {
			t.Fatalf("start %d: the two ends have different keys: %v", start, err)
		}
		before = theirs
	}
}
