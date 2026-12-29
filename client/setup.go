package main

// setup.go lets an UNCONFIGURED node be set up from the web (parity with the
// macOS app's settings window). If the client starts with no network_name/PSK
// (no config file, no env/secret), instead of failing it serves a tiny setup API
// on the control socket and waits. The admin dashboard posts the network details
// to it; they're persisted to SETUP_FILE (on the state volume) and the client
// restarts into its configured state. Works the same for Compose and Kubernetes.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func setupFilePath() string {
	if p := os.Getenv("SETUP_FILE"); p != "" {
		return p
	}
	return "/state/setup.json"
}

const defaultOverlayCIDR = "10.22.55.0/24"

// setupFileVersion 2: overlay_cidr counts. Earlier versions wrote it but never
// applied it, so on those nodes the network really runs on the default subnet,
// and starting to honour the old value now would move them off it.
const setupFileVersion = 2

type setupData struct {
	Version      int    `json:"version,omitempty"`
	NetworkName  string `json:"network_name"`
	PSK          string `json:"psk"`
	OverlayCIDR  string `json:"overlay_cidr"`
	Address      string `json:"address"` // optional static overlay IP/CIDR
	FriendlyName string `json:"friendly_name"`
	PostQuantum  bool   `json:"post_quantum"`
	// AdminKeyFP and ZeroTrust are set when the panel CREATES the network: it
	// makes the admin key first, so this node is closed from its first packet
	// (admin/securestart.go).
	AdminKeyFP string `json:"admin_key_fp,omitempty"`
	ZeroTrust  bool   `json:"zero_trust,omitempty"`
	// Discovery server and its credential ("user:pass" or a bare token).
	RendezvousServers []string `json:"rendezvous_servers,omitempty"`
	RendezvousAuth    string   `json:"rendezvous_auth,omitempty"`
	// JoinCode is only ever in the request; Join is what it decoded to.
	JoinCode string       `json:"join_code,omitempty"`
	Join     *joinPayload `json:"join,omitempty"`
}

// applyJoinPayload configures cfg from a join code. Values already set stay,
// except that a different network, key or admin key is an error. The crypto
// settings must match the network's, so those come from the code.
func applyJoinPayload(cfg *ClientConfig, jp joinPayload) error {
	if cfg.NetworkName != "" && cfg.NetworkName != jp.NetworkName {
		return fmt.Errorf("the join code is for network %q, but network_name is set to %q", jp.NetworkName, cfg.NetworkName)
	}
	if cfg.PSK != "" && cfg.PSK != jp.PSK {
		return errors.New("the join code and the configured psk are different keys")
	}
	if cfg.AdminKeyFP != "" && jp.AdminKeyFP != "" && normalizeAdminKeyFP(cfg.AdminKeyFP) != jp.AdminKeyFP {
		return errors.New("the join code and the configured admin_key_fp name different admin keys")
	}
	cfg.NetworkName, cfg.PSK = jp.NetworkName, jp.PSK
	if jp.AdminKeyFP != "" {
		cfg.AdminKeyFP = jp.AdminKeyFP
	}
	cfg.ZeroTrust = cfg.ZeroTrust || jp.ZeroTrust
	if jp.OverlayCIDR != "" && (cfg.OverlayCIDR == "" || cfg.overlayCIDRDefaulted) {
		cfg.OverlayCIDR, cfg.overlayCIDRDefaulted = jp.OverlayCIDR, false
	}
	if len(cfg.RendezvousServers) == 0 {
		cfg.RendezvousServers = jp.RendezvousServers
		if cfg.RendezvousAuth == "" {
			cfg.RendezvousAuth = jp.RendezvousAuth
		}
	}
	if len(cfg.Trackers) == 0 {
		cfg.Trackers = jp.Trackers
	}
	if cfg.Cipher == "" {
		cfg.Cipher = jp.Cipher
	}
	if jp.PostQuantum != nil {
		cfg.PostQuantum = *jp.PostQuantum
	}
	if jp.PQAuth != nil {
		cfg.PQAuth = *jp.PQAuth
	}
	return nil
}

// applySetupFile fills any blanks in cfg from a persisted web-setup file.
func applySetupFile(cfg *ClientConfig) {
	data, err := readStateFile(setupFilePath())
	if err != nil {
		return
	}
	var s setupData
	if json.Unmarshal(data, &s) != nil {
		return
	}
	if s.Join != nil {
		if err := s.Join.check(); err != nil {
			log.Printf("[setup] ignoring the saved join code: %v", err)
		} else if err := applyJoinPayload(cfg, *s.Join); err != nil {
			// The environment or config file has since named another network:
			// that wins, and nothing of the saved one applies.
			log.Printf("[setup] ignoring the saved join code: %v", err)
			return
		} else if err := applyCipher(cfg.Cipher); err != nil {
			log.Printf("[setup] %v", err)
		}
	}
	if cfg.NetworkName == "" {
		cfg.NetworkName = s.NetworkName
	}
	if cfg.PSK == "" {
		cfg.PSK = s.PSK
	}
	if s.OverlayCIDR != "" && s.Version >= 2 && (cfg.OverlayCIDR == "" || cfg.overlayCIDRDefaulted) {
		cfg.OverlayCIDR, cfg.overlayCIDRDefaulted = s.OverlayCIDR, false
	}
	if cfg.FriendlyName == "" {
		cfg.FriendlyName = s.FriendlyName
	}
	if len(cfg.RendezvousServers) == 0 && len(s.RendezvousServers) > 0 {
		cfg.RendezvousServers = s.RendezvousServers
		if cfg.RendezvousAuth == "" {
			cfg.RendezvousAuth = s.RendezvousAuth
		}
	}
	if cfg.Tun.AddressCIDR == "" && s.Address != "" {
		cfg.Tun.AddressCIDR = s.Address
	}
	if s.PostQuantum {
		cfg.PostQuantum = true
	}
	if s.Join == nil && s.AdminKeyFP != "" && cfg.NetworkName == s.NetworkName {
		if cfg.AdminKeyFP == "" {
			cfg.AdminKeyFP = s.AdminKeyFP
		}
		cfg.ZeroTrust = cfg.ZeroTrust || s.ZeroTrust
	}
}

func needsSetup(cfg *ClientConfig) bool {
	return strings.TrimSpace(cfg.NetworkName) == "" || strings.TrimSpace(cfg.PSK) == ""
}

// runSetupServerAndWait serves the setup API on the control socket and blocks.
// On a successful POST it persists the config and exits(0) so the supervisor
// (Compose restart policy / Kubernetes) restarts the client, now configured.
func runSetupServerAndWait(sock string) {
	if sock == "" {
		log.Fatalf("no network config (network_name + psk) and no CONTROL_SOCKET for web setup — set them in config/env or via the admin dashboard")
	}
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatalf("[setup] cannot listen on %s: %v", sock, err)
	}
	secureControlSocket(sock)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/state-key", handleStateKeyGet)
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"needs_setup": true})
	})
	mux.HandleFunc("/api/setup", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var s setupData
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&s) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		s.Version, s.Join = setupFileVersion, nil
		if s.JoinCode != "" {
			jp, err := parseJoinCode(s.JoinCode)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.JoinCode, s.Join = "", &jp
			s.NetworkName, s.PSK, s.OverlayCIDR = jp.NetworkName, jp.PSK, jp.OverlayCIDR
			s.PostQuantum = jp.PostQuantum == nil || *jp.PostQuantum
			s.RendezvousServers, s.RendezvousAuth = nil, ""
			s.AdminKeyFP, s.ZeroTrust = "", false // the code says so itself
		}
		if s.AdminKeyFP != "" && normalizeAdminKeyFP(s.AdminKeyFP) == "" {
			http.Error(w, "that is not an admin key fingerprint", http.StatusBadRequest)
			return
		}
		if s.ZeroTrust && s.AdminKeyFP == "" {
			http.Error(w, "zero trust needs the network's admin key fingerprint", http.StatusBadRequest)
			return
		}
		s.NetworkName = strings.TrimSpace(s.NetworkName)
		s.PSK = strings.TrimSpace(s.PSK)
		if s.NetworkName == "" {
			http.Error(w, "network name is required", http.StatusBadRequest)
			return
		}
		// Generate a PSK if blank; otherwise require the base64: prefix.
		if s.PSK == "" {
			s.PSK = generatePSK()
		} else if !strings.HasPrefix(s.PSK, "base64:") {
			http.Error(w, "PSK must start with base64: (or leave blank to generate one)", http.StatusBadRequest)
			return
		}
		if s.OverlayCIDR == "" {
			s.OverlayCIDR = defaultOverlayCIDR
		}
		if _, _, err := net.ParseCIDR(s.OverlayCIDR); err != nil {
			http.Error(w, "the overlay subnet must look like "+defaultOverlayCIDR, http.StatusBadRequest)
			return
		}
		blob, _ := json.MarshalIndent(s, "", "  ")
		tmp := setupFilePath() + ".tmp"
		if writeFileNoFollow(tmp, blob, 0o600) != nil || os.Rename(tmp, setupFilePath()) != nil {
			http.Error(w, "could not save setup (is the state volume writable?)", http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "psk": s.PSK})
		if s.Join != nil && s.Join.AdminKeyFP != "" {
			log.Printf("[setup] joining with a join code: the network admin key is pinned to %s", s.Join.AdminKeyFP)
		}
		log.Printf("[setup] network configured via dashboard — restarting to apply")
		go func() { time.Sleep(500 * time.Millisecond); _ = ln.Close(); os.Exit(0) }()
	})

	// The web-setup POST is not the only way a parked node gets configured. On
	// desktop installs the menu-bar app writes CLIENT_CONFIG directly and then
	// checks /api/info before launching — and this instance answers, so the
	// app concluded "already connected" and never started anything. The result
	// was a deadlock: a valid config on disk, and a client parked here forever
	// logging "waiting". (Classic trigger: the macOS installer wipes ~/.apgo,
	// the KeepAlive boot daemon restarts the client unconfigured, THEN the
	// user fills in Settings.) So poll the config sources; the moment they
	// turn valid, exit(0) and let the supervisor (launchd KeepAlive / compose
	// restart policy / Kubernetes) restart the client configured.
	go func() {
		for {
			time.Sleep(2 * time.Second)
			cfg, err := loadConfig()
			if errors.Is(err, errSealed) {
				// The app saved it with a key this node does not have yet; a
				// fresh start asks for it (initStateKey).
				log.Printf("[setup] encrypted network configuration detected — restarting to unlock it")
				_ = ln.Close()
				os.Exit(0)
			}
			if err != nil || cfg == nil {
				continue
			}
			applySetupFile(cfg)
			if !needsSetup(cfg) {
				log.Printf("[setup] network configuration detected — restarting to apply")
				_ = ln.Close()
				os.Exit(0)
			}
		}
	}()

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute}
	log.Printf("[setup] node not configured — open the admin dashboard to set the network name + PSK (waiting)…")
	err = srv.Serve(ln)
	// Never return: this process has no network, and going on without one it got
	// as far as creating the node's key file before the exit above cut it off.
	time.Sleep(10 * time.Second)
	log.Fatalf("[setup] the setup server stopped: %v", err)
}
