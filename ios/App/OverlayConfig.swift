import Foundation

/// OverlayConfig is the user-facing network configuration. It serializes to the
/// same JSON shape the Go overlay core (mobile/bridge.go `Config`) parses.
struct OverlayConfig: Codable, Equatable {
    // Stable profile id: names this profile's Keychain item (SecretStore).
    // Optional so configs saved by older builds still decode (they decode as
    // nil and get an id in loadAll); a new profile gets one here.
    var id: String? = UUID().uuidString
    var networkName: String = ""          // shared network identity (info-hash seed)
    // "base64:..." pre-shared key. Held in memory like any other field, but
    // persisted only in the Keychain: saveAll blanks it (and rendezvousAuth)
    // in the copy written to UserDefaults.
    var psk: String = ""
    var friendlyName: String = ""         // human label shown to peers
    var useExit: Bool = false             // route ALL traffic via an exit node (full VPN)
    var exitPeer: String = ""             // pin ONE exit (overlay IP / device name / key / "public"); "" = fastest
    // Let Full VPN fall back to a PUBLIC exit node (another APGO user's
    // device) when this network has no internal exit online. Optional so
    // configs saved by older builds still decode; nil = off.
    var usePublicExits: Bool? = nil
    // Reach peers through a public relay when no direct path can be punched
    // (symmetric NAT / CGNAT). Optional: nil = the core's default, which is on.
    var usePublicRelays: Bool? = nil
    // Keep the sleeping phone reachable from other networks, at the cost of
    // battery (ios/core/power.go). Optional: nil = off.
    var stayReachable: Bool? = nil
    var postQuantum: Bool = true          // hybrid post-quantum layer (ML-KEM-768), on by default
    var pqAuth: Bool = true               // quantum-resistant handshake auth (XXpsk0), on by default
    // Pin for the network admin key ("sha256:..."), taken from the join QR.
    // The core refuses any other admin key a peer seeds. Optional so configs
    // saved by older builds still decode; nil = unpinned (legacy TOFU).
    var adminKeyFP: String? = nil
    // The network was never open, so the core gives it no time to move to device
    // certificates (ios/core ztmove.go). Set by the join QR. Every network is
    // closed in the end; nil only means that an older one may still be moving.
    var zeroTrust: Bool? = nil
    var cipher: String = ""               // transport cipher; "" = core default, set by join QR
    var ipv6: Bool = true                 // dual-stack transport (direct v6, no NAT), on by default
    var overlayIP: String = "10.22.55.30" // this node's overlay address
    var overlayCIDR: String = "10.22.55.0/24"
    // Leave empty: the Go core unions in its curated, currently-reachable
    // default tracker set. Shipping a single tracker here (as an old build did)
    // meant one flaky tracker starved discovery — the phone found LAN peers but
    // nothing from the wider swarm.
    var trackers: [String] = []
    // Set once the user edits the tracker list in Settings. When true, the
    // core treats `trackers` as the AUTHORITATIVE list (persisted to the same
    // managed trackers.txt the desktop app uses), so removals stick instead of
    // being unioned back with the defaults. Optional so configs saved by older
    // builds still decode (a missing key must not wipe the user's settings).
    var trackersEdited: Bool? = nil
    /// In-app diagnostic log capture: 0 = off, 1 = normal, 2 = verbose.
    /// Optional so configs saved by older builds still decode — a missing key
    /// must read as "off", not as some other level.
    var logLevel: Int? = nil
    var stunServers: [String] = ["stun.l.google.com:19302", "stun1.l.google.com:19302"]
    var rendezvousServers: [String] = []  // HTTPS discovery servers (join QR or Settings)
    // Credential for rendezvous servers that require one: "user:password"
    // (HTTP Basic) or a bearer token. Optional so older saved configs decode.
    var rendezvousAuth: String? = nil
    // Discover peers through the public BitTorrent DHT as well as trackers and
    // rendezvous. Optional so older saved configs decode; nil = off.
    var dht: Bool? = nil
    // Switch public trackers / the rendezvous servers off without forgetting
    // them. Optional so older saved configs decode; nil = ON (as before).
    // At least one of trackers, DHT and rendezvous stays on: Settings won't
    // let the last one be switched off, and the core enforces it as well.
    var trackersEnabled: Bool? = nil
    var rendezvousEnabled: Bool? = nil
    var mtu: Int = 1280

    /// The core's curated default trackers (keep in sync with
    /// ios/core/overlay.go defaultTrackers and config/trackers.txt). Shown in
    /// the Settings editor when the user hasn't customized the list.
    static let defaultTrackers = [
        "udp://tracker.opentrackr.org:1337/announce",
        "udp://open.demonii.com:1337/announce",
        "udp://open.stealth.si:80/announce",
        "udp://exodus.desync.com:6969/announce",
        "udp://tracker.torrent.eu.org:451/announce",
        "udp://explodie.org:6969/announce",
        "udp://opentracker.io:6969/announce",
        "udp://tracker.dler.org:6969/announce"
    ]

    // --- diagnostics ---------------------------------------------------------
    //
    // The overlay core runs inside the TUNNEL EXTENSION, and this app process
    // cannot read the extension's own container — which is why the node key
    // and provisions are unreachable from here (see requestStateWipe). A log
    // written beside them could never be exported, so diagnostics go to the
    // shared App Group container instead, where both targets can reach them.

    /// The App Group declared on BOTH targets (App/APGO.entitlements and
    /// Tunnel/APGOTunnel.entitlements). Changing it here alone will silently
    /// produce an unreadable log.
    static let appGroupID = "group.com.you.APGOverlay"

    static var logDirectoryURL: URL? {
        FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: appGroupID)?
            .appendingPathComponent("Logs", isDirectory: true)
    }

    /// Current file plus the single rotated generation behind it. Keep these
    /// names in sync with ios/core/mobilelog.go, which appends ".1" on rotate.
    static var logFileURL: URL? {
        logDirectoryURL?.appendingPathComponent("apgo.log")
    }

    static var rotatedLogFileURL: URL? {
        logDirectoryURL?.appendingPathComponent("apgo.log.1")
    }

    private static var logFilesOldestFirst: [URL] {
        [rotatedLogFileURL, logFileURL]
            .compactMap { $0 }
            .filter { FileManager.default.fileExists(atPath: $0.path) }
    }

    /// Total bytes captured across both generations.
    static func logSizeBytes() -> Int64 {
        logFilesOldestFirst.reduce(into: Int64(0)) { total, url in
            let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
            total += (attrs?[.size] as? NSNumber)?.int64Value ?? 0
        }
    }

    static func clearLogs() {
        for url in [rotatedLogFileURL, logFileURL].compactMap({ $0 }) {
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Merge both generations into ONE file for the share sheet, oldest first
    /// so the result reads chronologically. Returns nil when nothing has been
    /// captured yet.
    ///
    /// Copying rather than sharing the live file is deliberate: the extension
    /// may be appending to (or rotating) it at this instant, and the share
    /// sheet can hold its URL well past the moment the user tapped.
    static func exportLog() -> URL? {
        let sources = logFilesOldestFirst
        guard !sources.isEmpty else { return nil }

        let name = "apgo-log-\(Int(Date().timeIntervalSince1970)).txt"
        let dest = FileManager.default.temporaryDirectory.appendingPathComponent(name)
        try? FileManager.default.removeItem(at: dest)
        guard FileManager.default.createFile(atPath: dest.path, contents: nil),
              let out = try? FileHandle(forWritingTo: dest) else { return nil }
        defer { try? out.close() }

        for url in sources {
            if let data = try? Data(contentsOf: url, options: .mappedIfSafe) {
                try? out.write(contentsOf: data)
            }
        }
        return dest
    }

    // --- persistence ---------------------------------------------------------
    // The config MUST survive app relaunches and network changes (a dropped
    // Wi-Fi connection was wiping the scanned QR settings because config lived
    // only in @State). Configs persist as JSON in UserDefaults, WITHOUT their
    // secrets: the PSK and rendezvous credential go to the Keychain
    // (Shared/SecretStore.swift), one item per profile id.
    //
    // Multi-network: the app stores a LIST of network profiles plus the index
    // of the selected one, so the user can save several networks (home, work,
    // …) and switch between them. The legacy single-config key is migrated
    // into the list on first run of a new build.
    private static let storageKey = "apgo.overlayConfig"          // legacy (pre-profiles)
    private static let listKey = "apgo.networks"
    private static let selectedKey = "apgo.selectedNetwork"
    private static let wipeNonceKey = "apgo.stateWipeNonce"

    /// Deleting a network must also wipe the overlay state persisted in the
    /// TUNNEL EXTENSION's container (node key, admin-assigned IP provisions,
    /// admin key material) — the app can't reach those files, so it records a
    /// fresh nonce here; the Go core wipes once when it sees a new nonce on the
    /// next connect. Without this, rejoining a forgotten network re-adopted the
    /// stale provisioned IP: the core announced an address the OS tunnel didn't
    /// own and the device received no traffic until an admin re-assigned it.
    static func requestStateWipe() {
        UserDefaults.standard.set(UUID().uuidString, forKey: wipeNonceKey)
    }

    static func stateWipeNonce() -> String {
        UserDefaults.standard.string(forKey: wipeNonceKey) ?? ""
    }

    /// Display label for pickers: the network name, or a placeholder.
    var displayName: String {
        networkName.isEmpty ? "New network" : networkName
    }

    /// loadAll without holding up the caller: the Keychain answers from another
    /// process, once per network.
    static func loadInBackground() async -> [OverlayConfig] {
        await Task.detached(priority: .userInitiated) { loadAll() }.value
    }

    /// Guards unreadableIDs and keychainHolds, and keeps a load and a save
    /// apart. Recursive: loadAll saves what it migrated.
    private static let storeLock = NSRecursiveLock()

    /// Load all saved network profiles (never empty — creates/migrates one),
    /// with their secrets filled in from the Keychain.
    static func loadAll() -> [OverlayConfig] {
        storeLock.lock()
        defer { storeLock.unlock() }
        var list: [OverlayConfig]
        if let data = UserDefaults.standard.data(forKey: listKey),
           let decoded = try? JSONDecoder().decode([OverlayConfig].self, from: data),
           !decoded.isEmpty {
            list = decoded
        } else if let data = UserDefaults.standard.data(forKey: storageKey),
                  let cfg = try? JSONDecoder().decode(OverlayConfig.self, from: data) {
            // Migrate the pre-profiles single config.
            list = [cfg]
        } else {
            return [OverlayConfig()]
        }

        // A profile that still carries a secret in UserDefaults was saved by a
        // build before the Keychain move (or its Keychain write failed): keep
        // that copy and let saveAll below move it. Otherwise read the
        // Keychain. Assigning missing ids also needs a save.
        var needsSave = UserDefaults.standard.object(forKey: storageKey) != nil
        for i in list.indices {
            if list[i].id == nil {
                list[i].id = UUID().uuidString
                needsSave = true
            }
            if !list[i].secrets.isEmpty {
                needsSave = true
                continue
            }
            switch SecretStore.read(service: SecretStore.profileService, account: list[i].id!) {
            case .found(let s):
                list[i].secrets = s
                keychainHolds[list[i].id!] = s
                unreadableIDs.remove(list[i].id!)
            case .notFound:
                keychainHolds[list[i].id!] = OverlaySecrets()
                unreadableIDs.remove(list[i].id!)
            case .failed:
                keychainHolds[list[i].id!] = nil
                unreadableIDs.insert(list[i].id!)
            }
        }
        if needsSave { saveAll(list) }
        return list
    }

    /// Profiles whose Keychain item could not be read at load time. Their
    /// secrets are blank in memory only because of that, so saveAll must not
    /// take the blank for "cleared" and delete the item.
    private static var unreadableIDs = Set<String>()

    /// What each profile's Keychain item is known to hold (empty = no item).
    /// Only this app writes them, so saveAll, which runs on every keystroke in
    /// Settings, need not ask the Keychain about a key that did not change.
    private static var keychainHolds: [String: OverlaySecrets] = [:]

    /// The secret fields, as one value.
    var secrets: OverlaySecrets {
        get { OverlaySecrets(psk: psk, rendezvousAuth: rendezvousAuth ?? "") }
        set {
            psk = newValue.psk
            rendezvousAuth = newValue.rendezvousAuth.isEmpty ? nil : newValue.rendezvousAuth
        }
    }

    /// Persist all profiles: secrets to the Keychain, the rest to UserDefaults.
    static func saveAll(_ list: [OverlayConfig]) {
        storeLock.lock()
        defer { storeLock.unlock() }
        var stored = list
        var keep = Set<String>()
        for i in stored.indices {
            let id = stored[i].id ?? UUID().uuidString
            stored[i].id = id
            keep.insert(id)
            let s = stored[i].secrets
            // onChange saves on every keystroke: only touch the Keychain when
            // the value actually changed.
            var safe: Bool
            if s.isEmpty && unreadableIDs.contains(id) {
                safe = true   // unknown, not cleared: leave the item alone
            } else if keychainHolds[id] == s {
                safe = true
            } else {
                switch SecretStore.read(service: SecretStore.profileService, account: id) {
                case .found(let old) where old == s:
                    safe = true
                case .notFound where s.isEmpty:
                    safe = true
                case .found where s.isEmpty:
                    SecretStore.delete(service: SecretStore.profileService, account: id)
                    safe = true
                default:
                    safe = s.isEmpty || SecretStore.write(s, service: SecretStore.profileService, account: id)
                    if safe { unreadableIDs.remove(id) }
                }
                keychainHolds[id] = safe ? s : nil
            }
            // Blank the secrets in the UserDefaults copy only once the
            // Keychain holds them: losing the network key to a failed write
            // would be worse than leaving it where it was.
            if safe { stored[i].secrets = OverlaySecrets() }
        }
        if let data = try? JSONEncoder().encode(stored) {
            UserDefaults.standard.set(data, forKey: listKey)
            // The pre-profiles key still held a plaintext PSK after the old
            // migration; the list is authoritative now.
            UserDefaults.standard.removeObject(forKey: storageKey)
        }
        // Items of deleted profiles. Skipped while any item was unreadable:
        // listing would likely fail the same way, and a partial list must not
        // look like "everything else is orphaned".
        if unreadableIDs.isEmpty && keep != sweptFor {
            SecretStore.deleteAll(service: SecretStore.profileService, except: keep)
            sweptFor = keep
            keychainHolds = keychainHolds.filter { keep.contains($0.key) }
        }
    }

    /// The profiles the last clean-up in saveAll was made for.
    private static var sweptFor: Set<String>?

    /// Selected profile index (clamped by the caller against the list count).
    static func loadSelectedIndex() -> Int {
        UserDefaults.standard.integer(forKey: selectedKey)
    }

    static func saveSelectedIndex(_ i: Int) {
        UserDefaults.standard.set(i, forKey: selectedKey)
    }

    /// Network address (no host bits) for routing, e.g. "10.22.55.0".
    func overlayNetwork() -> String {
        overlayCIDR.split(separator: "/").first.map(String.init) ?? "10.22.55.0"
    }

    /// The first three octets of the subnet plus a trailing dot, e.g. "10.22.55.".
    func subnetPrefix() -> String {
        let parts = overlayNetwork().split(separator: ".")
        guard parts.count == 4 else { return "10.22.55." }
        return "\(parts[0]).\(parts[1]).\(parts[2])."
    }

    /// True when `servers` holds at least one http(s) URL: a rendezvous
    /// switched on with no server finds nothing, so it doesn't count as a way
    /// to find peers (same rule as the core's discovery.go).
    /// The one string the core takes from the sign-in boxes: "user:pass" =
    /// HTTP Basic, a bare value = Bearer token, "" = none. `problem` is set
    /// (and `value` must not be saved) when the boxes are half filled.
    static func rendezvousCredential(usesToken: Bool, user: String, pass: String, token: String) -> (value: String, problem: String?) {
        if usesToken {
            let t = token.trimmingCharacters(in: .whitespacesAndNewlines)
            if t.contains(":") { return ("", "A token can't contain \":\" (it would be read as username:password).") }
            return (t, nil)
        }
        let u = user.trimmingCharacters(in: .whitespacesAndNewlines)
        if u.isEmpty && pass.isEmpty { return ("", nil) }
        if u.isEmpty || pass.isEmpty { return ("", "Enter both the username and the password, or choose Token.") }
        if u.contains(":") { return ("", "A username can't contain \":\".") }
        return ("\(u):\(pass)", nil)
    }

    static func hasRendezvousServer(_ servers: [String]) -> Bool {
        servers.contains { s in
            let t = s.trimmingCharacters(in: .whitespaces).lowercased()
            return t.hasPrefix("https://") || t.hasPrefix("http://")
        }
    }

    /// Keep at least one discovery method on: if trackers, the DHT and the
    /// rendezvous are all off (or the rendezvous has no server), trackers go
    /// back on. Returns true when it had to.
    @discardableResult
    mutating func keepOneDiscoveryOn() -> Bool {
        let rv = (rendezvousEnabled ?? true) && Self.hasRendezvousServer(rendezvousServers)
        if (trackersEnabled ?? true) || (dht ?? false) || rv { return false }
        trackersEnabled = true
        return true
    }

    /// Recompute overlayIP from the subnet prefix and a last-octet string.
    mutating func applyLastOctet(_ octet: String) {
        overlayIP = subnetPrefix() + (octet.isEmpty ? "0" : octet)
    }

    /// JSON payload for the overlay core. The copy stored in the VPN
    /// profile's providerConfiguration is built with includeSecrets: false;
    /// the extension adds the secrets from the Keychain (SecretStore).
    func toJSON(includeSecrets: Bool = true) -> String {
        var dict: [String: Any] = [
            "network_name": networkName,
            "friendly_name": friendlyName,
            "use_exit": useExit,
            "use_public_exits": usePublicExits ?? false,
            "use_public_relays": usePublicRelays ?? true,
            "stay_reachable": stayReachable ?? false,
            "exit_peer": exitPeer.trimmingCharacters(in: .whitespacesAndNewlines),
            "post_quantum": postQuantum,
            "pq_auth": pqAuth,
            "ipv6": ipv6,
            "overlay_ip": overlayIP,
            "overlay_cidr": overlayCIDR,
            // This app reads the raw iOS utun fd, which carries a 4-byte AF
            // header on every packet; tell the Go core to strip/prepend it,
            // otherwise the tunnel forms sessions but can't move data.
            "utun_header": true,
            "trackers": trackers,
            "manage_trackers": trackersEdited ?? false,
            "stun_servers": stunServers,
            "rendezvous_servers": rendezvousServers,
            "dht": dht ?? false,
            "trackers_enabled": trackersEnabled ?? true,
            "rendezvous_enabled": rendezvousEnabled ?? true,
            "tun": ["mtu": mtu]
        ]
        if let fp = adminKeyFP?.trimmingCharacters(in: .whitespacesAndNewlines), !fp.isEmpty {
            dict["admin_key_fp"] = fp
            if zeroTrust == true { dict["zero_trust"] = true }
        }
        // In-app diagnostics. Sent ONLY when switched on, so an untouched
        // install gets exactly the previous behavior (stderr only) and never
        // writes a file it was not asked for.
        if let lvl = logLevel, lvl > 0, let path = Self.logFileURL?.path {
            dict["log_path"] = path
            dict["log_level"] = lvl
        }
        // One-shot state wipe (see requestStateWipe). Nonce-guarded in the
        // core, so resending it on every connect is harmless.
        let nonce = Self.stateWipeNonce()
        if !nonce.isEmpty { dict["wipe_state_nonce"] = nonce }
        let c = cipher.trimmingCharacters(in: .whitespacesAndNewlines)
        if !c.isEmpty { dict["cipher"] = c }
        if includeSecrets {
            dict[OverlaySecrets.pskKey] = psk
            dict[OverlaySecrets.rendezvousAuthKey] = (rendezvousAuth ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let data = try? JSONSerialization.data(withJSONObject: dict, options: [])
        return data.flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
    }
}
