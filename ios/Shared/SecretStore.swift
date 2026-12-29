import Foundation
import Security

// SecretStore keeps the network secrets (the PSK and the rendezvous
// credential) in the Keychain. Compiled into BOTH targets (project.yml lists
// Shared/ for the app and the tunnel extension).
//
// Before this, every network profile, PSK included, was JSON in UserDefaults
// (a plaintext plist in the app container, copied into device backups), and
// the PSK of the network being connected was also written into the VPN
// profile's providerConfiguration. Now:
//
//   - each saved profile's secrets live in one Keychain item, account = the
//     profile's id (service "apgo.profile"), and UserDefaults holds the
//     profile with those fields blank;
//   - on Connect the app writes the secrets of the network being connected to
//     a fresh item (service "apgo.tunnel", account = a new UUID) and puts only
//     that UUID in the VPN profile. The extension reads the item and adds the
//     secrets to the core's config JSON. A fresh UUID per Connect means the
//     VPN profile and the item it names always belong together, even if a
//     save fails half way.
//
// Items are kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: readable by the
// extension when iOS restarts the tunnel on demand after a reboot (once the
// phone has been unlocked once), and never copied into a backup or to another
// device. A phone restored from a backup therefore has its networks but not
// their keys, and asks for the join QR again.
//
// The access group is the App Group both targets already declare (on iOS an
// application group is also a keychain access group), so the extension can
// read what the app writes without a new entitlement.

/// The secret fields of an OverlayConfig.
struct OverlaySecrets: Codable, Equatable {
    var psk: String = ""
    var rendezvousAuth: String = ""

    var isEmpty: Bool { psk.isEmpty && rendezvousAuth.isEmpty }

    /// The core's config JSON keys for these fields (ios/core Config).
    static let pskKey = "psk"
    static let rendezvousAuthKey = "rendezvous_auth"

    /// Adds these secrets to a core config JSON. nil if `json` doesn't parse.
    func inject(into json: String) -> String? {
        guard let data = json.data(using: .utf8),
              var dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        dict[Self.pskKey] = psk
        dict[Self.rendezvousAuthKey] = rendezvousAuth
        guard let out = try? JSONSerialization.data(withJSONObject: dict) else { return nil }
        return String(data: out, encoding: .utf8)
    }

    /// Splits a core config JSON into its secrets and the JSON without them.
    /// nil if `json` doesn't parse.
    static func extract(from json: String) -> (secrets: OverlaySecrets, json: String)? {
        guard let data = json.data(using: .utf8),
              var dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        let s = OverlaySecrets(psk: dict[pskKey] as? String ?? "",
                               rendezvousAuth: dict[rendezvousAuthKey] as? String ?? "")
        dict.removeValue(forKey: pskKey)
        dict.removeValue(forKey: rendezvousAuthKey)
        guard let out = try? JSONSerialization.data(withJSONObject: dict),
              let str = String(data: out, encoding: .utf8) else { return nil }
        return (s, str)
    }
}

enum SecretStore {
    /// Must match OverlayConfig.appGroupID and the App Group in both
    /// entitlements files.
    static let accessGroup = "group.com.you.APGOverlay"
    static let profileService = "apgo.profile"
    static let tunnelService = "apgo.tunnel"
    static let stateService = "apgo.state"

    enum ReadResult {
        case found(OverlaySecrets)
        case notFound
        /// The Keychain refused (for example before the first unlock after a
        /// reboot). Not the same as "no secrets": callers must not treat it
        /// as an empty PSK.
        case failed(OSStatus)
    }

    private static func baseQuery(service: String, account: String? = nil) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let account { q[kSecAttrAccount as String] = account }
        return q
    }

    static func read(service: String, account: String) -> ReadResult {
        var q = baseQuery(service: service, account: account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: CFTypeRef?
        let st = SecItemCopyMatching(q as CFDictionary, &out)
        switch st {
        case errSecSuccess:
            guard let data = out as? Data,
                  let s = try? JSONDecoder().decode(OverlaySecrets.self, from: data) else {
                return .failed(errSecDecode)
            }
            return .found(s)
        case errSecItemNotFound:
            return .notFound
        default:
            return .failed(st)
        }
    }

    enum StateKeyResult {
        case found(String)
        /// As in ReadResult: not the same as "no key". Making a new one here
        /// would leave the phone unable to read its own files.
        case failed(OSStatus)
    }

    /// The key the core encrypts its files with (ios/core/statekey.go), made on
    /// first use. Like the network keys it never leaves this phone.
    static func stateKey() -> StateKeyResult {
        let account = "files"
        func readKey() -> (OSStatus, String?) {
            var q = baseQuery(service: stateService, account: account)
            q[kSecReturnData as String] = true
            q[kSecMatchLimit as String] = kSecMatchLimitOne
            var out: CFTypeRef?
            let st = SecItemCopyMatching(q as CFDictionary, &out)
            guard st == errSecSuccess else { return (st, nil) }
            guard let d = out as? Data, d.count == 32 else { return (errSecDecode, nil) }
            return (st, d.base64EncodedString())
        }
        let (st, key) = readKey()
        if let key { return .found(key) }
        guard st == errSecItemNotFound else { return .failed(st) }

        var bytes = [UInt8](repeating: 0, count: 32)
        let rnd = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard rnd == errSecSuccess else { return .failed(rnd) }
        var add = baseQuery(service: stateService, account: account)
        add[kSecValueData as String] = Data(bytes)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        let added = SecItemAdd(add as CFDictionary, nil)
        guard added == errSecSuccess || added == errSecDuplicateItem else { return .failed(added) }
        // Read it back: only a key the Keychain really holds may be used.
        let (st2, kept) = readKey()
        if let kept { return .found(kept) }
        return .failed(st2)
    }

    /// Adds the state key to a core config JSON. nil if `json` doesn't parse.
    static func inject(stateKey: String, into json: String) -> String? {
        guard let data = json.data(using: .utf8),
              var dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        dict["state_key"] = stateKey
        guard let out = try? JSONSerialization.data(withJSONObject: dict) else { return nil }
        return String(data: out, encoding: .utf8)
    }

    /// Creates or replaces one item. Returns false if the Keychain refused.
    @discardableResult
    static func write(_ secrets: OverlaySecrets, service: String, account: String) -> Bool {
        guard let data = try? JSONEncoder().encode(secrets) else { return false }
        let attrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let q = baseQuery(service: service, account: account)
        var st = SecItemUpdate(q as CFDictionary, attrs as CFDictionary)
        if st == errSecItemNotFound {
            st = SecItemAdd(q.merging(attrs) { _, new in new } as CFDictionary, nil)
        }
        return st == errSecSuccess
    }

    static func delete(service: String, account: String) {
        SecItemDelete(baseQuery(service: service, account: account) as CFDictionary)
    }

    /// Every account that has an item under `service`.
    static func accounts(service: String) -> [String] {
        var q = baseQuery(service: service)
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess,
              let items = out as? [[String: Any]] else { return [] }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    /// Deletes every item under `service` except `keep`.
    static func deleteAll(service: String, except keep: Set<String> = []) {
        for a in accounts(service: service) where !keep.contains(a) {
            delete(service: service, account: a)
        }
    }
}
