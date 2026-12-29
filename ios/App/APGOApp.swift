import SwiftUI

@main
struct APGOApp: App {
    // App lock (Face ID / Touch ID) — created here so the lock cover sits ABOVE
    // every screen, including sheets presented from ContentView.
    @StateObject private var appLock = AppLock()
    @Environment(\.scenePhase) private var scenePhase
    // The saved networks, once they are read. Their keys come from the
    // Keychain, which must not hold up the first frame. The main screen exists
    // only when they are here: it saves what it shows, and a list without keys
    // would delete them.
    @State private var networks: [OverlayConfig]?

    var body: some Scene {
        WindowGroup {
            ZStack {
                if let networks {
                    ContentView(networks: networks)
                        .environmentObject(appLock)
                } else {
                    Rectangle().fill(.background).ignoresSafeArea()
                }
                if appLock.isLocked {
                    LockScreenView()
                        .environmentObject(appLock)
                        .transition(.opacity)
                        .zIndex(1)
                }
            }
            .task {
                if networks == nil { networks = await OverlayConfig.loadInBackground() }
            }
            .onChange(of: scenePhase) { _, phase in
                switch phase {
                case .active:
                    appLock.refreshBiometry()
                    // Prompt as soon as we're frontmost again (also covers launch).
                    appLock.unlock()
                case .background:
                    // Re-lock when leaving, so returning always re-authenticates.
                    appLock.lockIfEnabled()
                default:
                    break
                }
            }
        }
    }
}
