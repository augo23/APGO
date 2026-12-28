package main

// genkey.go implements `overlay-admin genkey` — the CLI path to create the
// admin signing key. The web dashboard's "Admin key" page uses the same
// genAdminKey() (in adminkey.go). Run the CLI via:
//
//   echo -n 'your-admin-password' | podman exec -i overlay-admin overlay-admin genkey

import (
	"fmt"
	"io"
	"os"
	"strings"
)

func runGenKey() {
	password := string(readPasswordFromStdin())
	pub, err := genAdminKey(password)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("Admin key created.")
	fmt.Println()
	if zeroTrustForNewNetworks() {
		fmt.Println(newNetworkZTMessage(password))
		fmt.Println("Nodes set up without the join QR need the admin key's fingerprint:")
		fmt.Println("  ADMIN_KEY_FP=" + adminKeyFingerprintB64(pub))
	} else {
		fmt.Println("Zero trust is off (ZERO_TRUST_DEFAULT=0): any device with the network key can connect.")
		fmt.Println("The key is auto-seeded to peers. You can also pin it on every node with:")
		fmt.Println("  ADMIN_PUBLIC_KEY=" + pub)
	}
	fmt.Println()
	fmt.Println("Store the password safely — it cannot be recovered and every revoke/restore needs it.")
}

// zeroTrustForNewNetworks is genkey's opt-out; the dashboard has a checkbox.
func zeroTrustForNewNetworks() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ZERO_TRUST_DEFAULT"))) {
	case "0", "false", "no", "off":
		return false
	}
	return true
}

func readPasswordFromStdin() []byte {
	data, _ := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	return []byte(strings.TrimRight(string(data), "\r\n"))
}

// runJoinCode prints the join code: everything a new machine needs, including
// which admin key to trust. It contains the network key (PSK).
func runJoinCode() {
	payload, jp, err := buildJoinPayload()
	if err == nil && (jp.NetworkName == "" || jp.PSK == "") {
		err = fmt.Errorf("this node has no network yet")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if jp.AdminKeyFP == "" {
		fmt.Fprintln(os.Stderr, "Warning: this network has no admin key yet. Create it first, or each new device has to be told to trust it by hand.")
	}
	fmt.Println(encodeJoinCode(payload))
}
