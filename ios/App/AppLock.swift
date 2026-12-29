import SwiftUI
import LocalAuthentication

/// AppLock gates the app's UI behind Face ID / Touch ID (with device-passcode
/// fallback) when "Require Face ID/Touch ID" is enabled in Settings. It
/// protects what's on screen — the PSK, peer list, and network settings — NOT
/// the tunnel: the VPN keeps running while the app is locked, exactly like
/// other VPN apps' app locks.
///
/// Behavior:
///   * Locks on launch and whenever the app leaves the foreground, so coming
///     back always re-prompts.
///   * Enabling the toggle requires a successful biometric check first — this
///     both confirms it works on this device and prevents flipping it on for
///     someone else's face/finger by accident.
///   * Uses .deviceOwnerAuthentication (biometics + passcode fallback) so a
///     failed Face ID scan can never permanently lock the user out.
@MainActor
final class AppLock: ObservableObject {
    private static let key = "appLockEnabled"

    /// Whether the UI is currently hidden behind the lock screen.
    @Published var isLocked: Bool
    /// Last auth failure, shown on the lock screen ("" = none).
    @Published var lastError = ""
    /// What this device unlocks with, for labels and icons.
    @Published private(set) var biometry = Biometry()
    /// Guard against overlapping evaluatePolicy calls (e.g. scene-phase churn).
    private var authInFlight = false

    init() {
        // Start locked only if the user enabled the lock. UserDefaults is fine
        // here: the toggle is a UI preference, not a secret — the actual gate
        // is the OS biometric check.
        isLocked = UserDefaults.standard.bool(forKey: Self.key)
    }

    var enabled: Bool {
        UserDefaults.standard.bool(forKey: Self.key)
    }

    /// What this device unlocks with. canEvaluatePolicy asks another process
    /// and can take a noticeable time, most of all right after launch, so the
    /// answer is fetched in the background and kept. The views used to ask for
    /// it several times each time they were drawn.
    struct Biometry: Equatable {
        /// "Face ID" / "Touch ID", or "device passcode" without biometrics.
        var label = "device passcode"
        /// Matching SF Symbol for the lock screen / settings row.
        var symbol = "lock"
        /// Whether the device can authenticate at all (biometrics OR passcode).
        var available = true
    }

    /// Not on the main actor: a nonisolated async function runs in the background.
    private nonisolated static func readBiometry() async -> Biometry {
        var b = Biometry()
        let ctx = LAContext()
        _ = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        switch ctx.biometryType {
        case .faceID: (b.label, b.symbol) = ("Face ID", "faceid")
        case .touchID: (b.label, b.symbol) = ("Touch ID", "touchid")
        default: break
        }
        b.available = LAContext().canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
        return b
    }

    /// Called whenever the app comes to the front: Face ID or a passcode may
    /// have been set up or removed meanwhile.
    func refreshBiometry() {
        Task {
            let b = await Self.readBiometry()
            if b != biometry { biometry = b }
        }
    }

    /// Flip the setting. Turning it ON prompts for authentication first and
    /// only persists on success (returns the state actually in effect).
    func setEnabled(_ on: Bool) async {
        if on {
            guard await authenticate(reason: "Confirm \(biometry.label) to enable the app lock") else {
                objectWillChange.send() // snap the toggle back
                return
            }
        }
        UserDefaults.standard.set(on, forKey: Self.key)
        if !on { isLocked = false }
        objectWillChange.send()
    }

    /// Called when the app leaves the foreground.
    func lockIfEnabled() {
        if enabled { isLocked = true }
    }

    /// Prompt and unlock (no-op when already unlocked or a prompt is showing).
    func unlock() {
        guard isLocked, !authInFlight else { return }
        Task {
            if await authenticate(reason: "Unlock APGO") {
                isLocked = false
                lastError = ""
            }
        }
    }

    /// One OS auth prompt: biometrics with automatic passcode fallback.
    private func authenticate(reason: String) async -> Bool {
        authInFlight = true
        defer { authInFlight = false }
        do {
            return try await Self.evaluate(reason)
        } catch LAError.passcodeNotSet {
            // No biometrics and no passcode set — nothing to check against.
            lastError = "No Face ID, Touch ID, or passcode is set up on this device."
            return false
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }
}

extension AppLock {
    /// The prompt itself, set up in the background like readBiometry.
    fileprivate nonisolated static func evaluate(_ reason: String) async throws -> Bool {
        try await LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
    }
}

/// Full-screen cover shown while locked. The tunnel status stays private —
/// nothing from the UI underneath is visible or tappable.
struct LockScreenView: View {
    @EnvironmentObject var appLock: AppLock

    var body: some View {
        ZStack {
            Rectangle().fill(.background).ignoresSafeArea()
            VStack(spacing: 18) {
                Image(systemName: appLock.biometry.symbol)
                    .font(.system(size: 52))
                    .foregroundStyle(.secondary)
                Text("APGO is locked")
                    .font(.headline)
                if !appLock.lastError.isEmpty {
                    Text(appLock.lastError)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)
                }
                Button {
                    appLock.unlock()
                } label: {
                    Label("Unlock with \(appLock.biometry.label)", systemImage: appLock.biometry.symbol)
                        .padding(.horizontal, 6)
                }
                .buttonStyle(.borderedProminent)
            }
        }
    }
}
