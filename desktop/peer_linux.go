package main

// peer_linux.go tells which user of this computer is behind a connection to the
// panel. On Linux this replaces the page with the token (setuptoken.go): browsers
// installed as a snap, like Ubuntu's Firefox, or as a flatpak may not read
// ~/.apgo, and an address with the token in it would show in `ps`.

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const knowsPeers = true

// peerIsMe reports whether the other end of r's connection is a program of the
// user this app runs as.
func peerIsMe(r *http.Request) bool {
	here, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	me, err1 := netip.ParseAddrPort(r.RemoteAddr)
	us, err2 := netip.ParseAddrPort(here.String())
	if err1 != nil || err2 != nil || !me.Addr().Unmap().IsLoopback() {
		return false
	}
	uid, ok := socketOwner(me, us)
	return ok && uid == os.Getuid()
}

// socketOwner finds the socket from local to remote in the kernel's table, and
// the user it belongs to.
func socketOwner(local, remote netip.AddrPort) (int, bool) {
	for _, table := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f, err := os.Open(table)
		if err != nil {
			continue
		}
		s := bufio.NewScanner(f)
		for s.Scan() {
			//   sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt uid
			v := strings.Fields(s.Text())
			if len(v) < 8 || !sameAddr(v[1], local) || !sameAddr(v[2], remote) {
				continue
			}
			uid, err := strconv.Atoi(v[7])
			f.Close()
			return uid, err == nil
		}
		f.Close()
	}
	return 0, false
}

// sameAddr compares an address as the kernel prints it: 0100007F:1F90, each group
// of four bytes in the machine's own order.
func sameAddr(s string, want netip.AddrPort) bool {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil || uint16(p) != want.Port() {
		return false
	}
	b, err := hex.DecodeString(host)
	if err != nil || len(b)%4 != 0 {
		return false
	}
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
	}
	a, ok := netip.AddrFromSlice(b)
	return ok && a.Unmap() == want.Addr().Unmap()
}
