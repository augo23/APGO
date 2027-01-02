package main

// ztaddr.go keeps a device on the address its certificate names. The others drop
// everything it sends from any other one, so an address that it derived, was
// configured with or was assigned before is worth nothing.
//
// On the main network the admin panel also sends an address assignment
// (provision.go). That record names no network, so none is signed for a guest
// network, and there the certificate is all there is.

import (
	"encoding/base64"
	"log"
	"net"
	"sync"
	"time"
)

// ztOwnAddress is the address this device's valid certificate names.
func ztOwnAddress() (string, bool) {
	c, ok := ztCertFor(gKP.pub)
	if !ok || !inOverlaySubnet(c.rec.OverlayIP) {
		return "", false
	}
	// An admin who assigns a new address signs that first and the certificate a
	// moment later: wait for it instead of going back to the old address.
	if rec, have := provisions.get(gKP.pub); have && rec.Address != "" && rec.Seq > c.rec.Serial &&
		time.Since(time.Unix(0, rec.Seq)) < time.Minute {
		return stripMask(normalizeOverlayAddr(rec.Address)), true
	}
	return c.rec.OverlayIP, true
}

// ztWithMask writes ip the way the interface is configured.
func ztWithMask(ip string) string {
	_, n, err := net.ParseCIDR(overlayCIDR)
	if err != nil {
		return ip + "/24"
	}
	return (&net.IPNet{IP: net.ParseIP(ip), Mask: n.Mask}).String()
}

var ztAddrTry struct {
	sync.Mutex
	at time.Time
}

// ztKeepOwnAddress moves this device to its certified address if it is on
// another one. It reports whether a certificate decides the address at all.
func ztKeepOwnAddress() bool {
	if !ztActive() {
		return false
	}
	ip, ok := ztOwnAddress()
	if !ok {
		return false
	}
	mine := myOverlayIP()
	if ip == mine {
		clearIPConflictIfSettled()
		return true
	}
	ztAddrTry.Lock()
	wait := time.Since(ztAddrTry.at) < 15*time.Second
	if !wait {
		ztAddrTry.at = time.Now()
	}
	ztAddrTry.Unlock()
	if !wait {
		log.Printf("[zt] this device's certificate is for %s: moving there from %s", ip, mine)
		applyAddressLive(ztWithMask(ip))
	}
	return true
}

// ztAddressFor proposes the address to certify pub for: the one it has or will
// take by itself, or if another device has that, the next free one it can derive.
func ztAddressFor(pub [32]byte) string {
	if c, ok := ztCertFor(pub); ok {
		return c.rec.OverlayIP
	}
	free := func(ip string) bool {
		if ip == "" || (pub != gKP.pub && ip == myOverlayIP()) {
			return false
		}
		b64 := base64.StdEncoding.EncodeToString(pub[:])
		for _, c := range zt.snapshot().Certs {
			var other [32]byte
			copy(other[:], mustB64(c.PubKey))
			if c.OverlayIP == ip && c.PubKey != b64 && ztCertValid(other) {
				return false
			}
		}
		for _, c := range overlayIPClaims(ip) {
			if c.pub != pub {
				return false
			}
		}
		return true
	}
	if ip := ztDeviceAddress(pub); free(ip) {
		return ip
	}
	for salt := 1; salt <= ipBindingMaxSalt; salt++ {
		a, err := deriveOverlayIPSalted(overlayCIDR, pub, salt)
		if err != nil {
			break
		}
		if ip := stripMask(a); free(ip) {
			return ip
		}
	}
	return ""
}
