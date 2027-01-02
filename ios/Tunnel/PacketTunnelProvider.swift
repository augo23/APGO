import Foundation
import Network
import NetworkExtension
import Overlaymobile   // gomobile-generated framework (from ios/core)

// PacketTunnelProvider runs the APGO overlay inside the iOS NetworkExtension.
// The app stores the network config in the tunnel's providerConfiguration; here
// we apply the network settings, hand the utun file descriptor to the Go
// overlay core, and let it run.
//
// Getting the utun fd on iOS is undocumented but stable — the same technique
// WireGuard's iOS app uses: scan low fds for the one whose UTUN_OPT_IFNAME
// getsockopt succeeds and whose interface name matches the packetFlow's.
class PacketTunnelProvider: NEPacketTunnelProvider {

    // Tells the core when the phone moves to another network. One after the
    // other with sleep and wake, away from the queue iOS calls us on.
    private let powerQueue = DispatchQueue(label: "org.apgo.power")
    private var pathMonitor: NWPathMonitor?

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        guard
            let proto = protocolConfiguration as? NETunnelProviderProtocol,
            let conf = proto.providerConfiguration,
            var json = conf["configJSON"] as? String,
            let overlayIP = conf["overlayIP"] as? String,
            let overlayNet = conf["overlayNetwork"] as? String   // e.g. "10.22.55.0"
        else {
            completionHandler(NSError(domain: "APGO", code: 1,
                userInfo: [NSLocalizedDescriptionKey: "missing tunnel configuration"]))
            return
        }

        // The PSK and rendezvous credential are not in the VPN profile: the
        // app keeps them in the Keychain item named by secretsID
        // (Shared/SecretStore.swift). A profile saved by an older app build
        // has no secretsID and still carries them in configJSON.
        if let secretsID = conf["secretsID"] as? String {
            let fail = { (msg: String) in
                completionHandler(NSError(domain: "APGO", code: 3,
                    userInfo: [NSLocalizedDescriptionKey: msg]))
            }
            switch SecretStore.read(service: SecretStore.tunnelService, account: secretsID) {
            case .found(let secrets):
                guard let merged = secrets.inject(into: json) else {
                    fail("invalid tunnel configuration")
                    return
                }
                json = merged
            case .notFound:
                fail("the network key is missing — open APGO and connect again")
                return
            case .failed(let st):
                // Typically: restarted on demand after a reboot, before the
                // first unlock. iOS retries the on-demand connect later.
                fail("the network key is not readable yet (Keychain status \(st)) — unlock the device")
                return
            }
        }

        // The key the core encrypts its own files with. Never saved in the
        // VPN profile: read here on every start.
        switch SecretStore.stateKey() {
        case .found(let key):
            guard let merged = SecretStore.inject(stateKey: key, into: json) else {
                completionHandler(NSError(domain: "APGO", code: 3,
                    userInfo: [NSLocalizedDescriptionKey: "invalid tunnel configuration"]))
                return
            }
            json = merged
        case .failed(let st):
            completionHandler(NSError(domain: "APGO", code: 3,
                userInfo: [NSLocalizedDescriptionKey: "the file key is not readable yet (Keychain status \(st)) — unlock the device"]))
            return
        }

        // Assign the overlay IP. In full-VPN mode route EVERYTHING through the
        // tunnel (the Go core forwards internet traffic to the fastest exit);
        // otherwise route only the overlay subnet.
        let fullTunnel = (conf["fullTunnel"] as? Bool) ?? false
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: [overlayIP], subnetMasks: ["255.255.255.0"])
        if fullTunnel {
            ipv4.includedRoutes = [NEIPv4Route.default()]

            // Leak prevention — otherwise traffic doesn't egress ONLY via the
            // chosen exit:
            //  * DNS: force every lookup through the tunnel, or iOS resolves via
            //    the physical interface and DNS leaks past the exit.
            let dns = NEDNSSettings(servers: ["1.1.1.1", "1.0.0.1"])
            dns.matchDomains = [""]   // "" = match all domains
            settings.dnsSettings = dns

            //  * IPv6: the overlay is IPv4-only, so without capturing v6 the OS
            //    sends all v6 traffic straight out the real interface, bypassing
            //    the exit. Capture the v6 default too; the core has no v6 route,
            //    so apps fall back to v4 through the exit (no v6 leak).
            let ipv6 = NEIPv6Settings(addresses: ["fd00:28:55::1"], networkPrefixLengths: [64])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            settings.ipv6Settings = ipv6
        } else {
            ipv4.includedRoutes = [NEIPv4Route(destinationAddress: overlayNet,
                                               subnetMask: "255.255.255.0")]
        }
        settings.ipv4Settings = ipv4
        settings.mtu = 1280

        setTunnelNetworkSettings(settings) { [weak self] err in
            guard let self = self else { return }
            if let err = err { completionHandler(err); return }

            let fd = self.tunnelFileDescriptor
            if fd < 0 {
                completionHandler(NSError(domain: "APGO", code: 2,
                    userInfo: [NSLocalizedDescriptionKey: "could not obtain utun fd"]))
                return
            }
            // Start the Go overlay over the tunnel fd. OverlaymobileStart is the
            // gomobile-generated wrapper for overlaymobile.Start(fd, json). It is
            // a free C function with an NSError** out-parameter (gomobile does
            // NOT bridge free functions to Swift `throws`), so pass &error and
            // hand any failure straight to the completion handler.
            var startErr: NSError?
            OverlaymobileStart(Int(fd), json, &startErr)
            if startErr == nil {
                let monitor = NWPathMonitor()
                monitor.pathUpdateHandler = { path in
                    if path.status == .satisfied { OverlaymobileNetworkChanged() }
                }
                monitor.start(queue: self.powerQueue)
                self.pathMonitor?.cancel()
                self.pathMonitor = monitor
            }
            completionHandler(startErr)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        pathMonitor?.cancel()
        pathMonitor = nil
        OverlaymobileStop()
        completionHandler()
    }

    // iOS says when the device goes to sleep and wakes up. Asleep and unused, the
    // core asks its peers to hold their sessions and then sends nothing at all,
    // so the radio can power down (ios/core/power.go). It waits up to a second
    // for them to confirm. completionHandler must always be called: iOS waits for
    // it before it lets the device sleep.
    override func sleep(completionHandler: @escaping () -> Void) {
        powerQueue.async {
            OverlaymobileDeviceSleep()
            completionHandler()
        }
    }

    override func wake() {
        powerQueue.async { OverlaymobileDeviceWake() }
    }

    // The app asks the running extension for live data via sendProviderMessage.
    // "peers"   -> the Go core's current session list as JSON (SessionInfo array).
    // "pending" -> an admin-assigned overlay address (CIDR) waiting to be
    //              adopted, or "" if none. The Go core can't re-address the OS
    //              tunnel itself (the app configured NEIPv4Settings), so the app
    //              polls this, updates its stored config, and reconnects —
    //              without it, admin IP re-assignments were silently ignored on
    //              iOS.
    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)?) {
        let cmd = String(data: messageData, encoding: .utf8) ?? ""
        switch cmd {
        case "peers":
            completionHandler?(OverlaymobilePeersJSON().data(using: .utf8))
        case "pending":
            completionHandler?(OverlaymobilePendingAddress().data(using: .utf8))
        case "ipconflict":
            // The last overlay-address collision, or "null". The address the UI
            // shows may have MOVED (a taken address is vacated automatically),
            // and this is what lets the app say so instead of silently coming
            // back on a different IP.
            completionHandler?(OverlaymobileIPConflictJSON().data(using: .utf8))
        case "admission":
            // Three booleans the app needs before it can offer an Approve
            // button: does this network gate devices at all, is THIS device
            // approved, and can we sign (do we hold the sealed admin key yet).
            // admin_device: this phone holds a certified delegate key, so it
            // signs approvals (and device certificates) with no password.
            let adminDevice = OverlaymobileDelegateActive()
            let st: [String: Bool] = [
                "required": OverlaymobileAdmissionRequired(),
                "self_approved": OverlaymobileSelfApproved(),
                "can_sign": OverlaymobileAdminKeyAvailable() || adminDevice,
                "admin_device": adminDevice,
            ]
            completionHandler?(try? JSONSerialization.data(withJSONObject: st))
        case "zt":
            // Zero-trust status (ios/core ztcore.go ztStatus) as JSON.
            completionHandler?(OverlaymobileZeroTrustStatus().data(using: .utf8))
        case "battery":
            // What the overlay cost this phone, day by day, as text.
            completionHandler?(OverlaymobilePowerReport().data(using: .utf8))
        case "rendezvous":
            // Whether the rendezvous servers answer, one line each.
            completionHandler?(OverlaymobileRendezvousStatus().data(using: .utf8))
        case "adminoffers":
            // Admin keys other devices name while this one trusts none.
            completionHandler?(OverlaymobileAdminKeyOffersJSON().data(using: .utf8))
        case "delegatekey":
            // This phone's admin device public key (created on first ask).
            // An admin certifies it on the Zero trust page of an admin panel.
            var err: NSError?
            let k = OverlaymobileDelegatePublicKey(&err)
            completionHandler?((err == nil ? k : "").data(using: .utf8))
        default:
            // Structured commands arrive as JSON: "trustadmin" and "approve".
            // The plain-string cases above stay for compatibility with an
            // older app build talking to a newer extension.
            let parsed = try? JSONSerialization.jsonObject(with: messageData) as? [String: String]
            if let obj = parsed, obj["cmd"] == "trustadmin" {
                var err: NSError?
                _ = OverlaymobileTrustAdminKey(obj["fingerprint"] ?? "", &err)
                completionHandler?((err?.localizedDescription ?? "ok").data(using: .utf8))
                return
            }
            guard let obj = parsed, obj["cmd"] == "approve" else {
                completionHandler?(nil)
                return
            }
            let password = obj["password"] ?? ""
            let action = obj["action"] ?? "approve"
            let pubkey = obj["pubkey"] ?? ""
            guard !pubkey.isEmpty else {
                // A device cannot approve itself: an approval must be issued by
                // an admin on some OTHER node. Refuse rather than quietly
                // treating a missing key as "me".
                completionHandler?("no device key given".data(using: .utf8))
                return
            }
            var err: NSError?
            _ = OverlaymobileApproveDevice(password, pubkey, action, &err)
            let reply = err?.localizedDescription ?? "ok"
            completionHandler?(reply.data(using: .utf8))
        }
    }

    // Locate the utun file descriptor backing packetFlow (WireGuard-style):
    // scan low fds for the one whose UTUN_OPT_IFNAME getsockopt succeeds and
    // returns a "utun*" name. (No ctl_info needed — that was leftover from a
    // different approach and doesn't import cleanly on iOS anyway.)
    private var tunnelFileDescriptor: Int32 {
        for fd: Int32 in 0...1024 {
            var name = [CChar](repeating: 0, count: Int(IFNAMSIZ))
            var len = socklen_t(name.count)
            let ret = getsockopt(fd, 2 /* SYSPROTO_CONTROL */,
                                 2 /* UTUN_OPT_IFNAME */, &name, &len)
            if ret == 0 && String(cString: name).hasPrefix("utun") {
                return fd
            }
        }
        return -1
    }
}
