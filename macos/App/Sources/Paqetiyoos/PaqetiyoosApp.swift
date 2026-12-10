import SwiftUI
import AppKit

let appVersion = "0.1.0-experimental.1"

final class AppDelegate: NSObject, NSApplicationDelegate {
    var model: AppModel?
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        // Clean shutdown: disconnect before quitting unless the user chose to keep the tunnel.
        if UserDefaults.standard.object(forKey: "disconnectOnQuit") as? Bool ?? true, model?.active == true {
            DispatchQueue.global().async {
                _ = try? HelperClient.post("/v1/disconnect", nil, OK.self, timeout: 60)
                DispatchQueue.main.async { sender.reply(toApplicationShouldTerminate: true) }
            }
            return .terminateLater
        }
        return .terminateNow
    }
}

@main
struct PaqetiyoosApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup("Paqetiyoos (experimental)", id: "main") {
            ContentView().environmentObject(model)
                .frame(minWidth: 760, minHeight: 540)
                .onAppear { delegate.model = model; model.start() }
        }
        MenuBarExtra {
            MenuBarContent().environmentObject(model)
        } label: {
            if let icon = menuBarIcon {
                Image(nsImage: icon)
            } else {
                Image(systemName: model.protected ? "lock.shield.fill" : (model.connected ? "lock.shield" : (model.active ? "arrow.triangle.2.circlepath" : "lock.shield")))
            }
        }
    }
}

/// Simplified monochrome menu-bar mark (template image: macOS tints it for
/// light/dark mode and the menu-bar selection state).
let menuBarIcon: NSImage? = {
    guard let p = Bundle.main.path(forResource: "MenuBarTemplate", ofType: "png"),
          let img = NSImage(contentsOfFile: p) else { return nil }
    img.isTemplate = true
    return img
}()

struct MenuBarContent: View {
    @EnvironmentObject var m: AppModel
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Text("Paqetiyoos (experimental): \(m.state)")
        if let p = m.st?.probe, let ip = p.ip, !ip.isEmpty { Text("\(flag(p.country ?? "")) \(ip)  \(p.country ?? "")") }
        if m.connected { Text("↓ \(fmtRate(m.downBps))   ↑ \(fmtRate(m.upBps))") }
        Divider()
        Button(m.active ? "Disconnect" : "Connect") { m.toggle() }.disabled(!m.helperUp || m.busy)
        if m.connected && !m.exits.isEmpty {
            Menu("Exit: \(m.selectedExit)") {
                ForEach(m.exits) { e in Button("\(flag(e.country)) \(e.label)") { m.selectExit(e.tag, reset: false) } }
            }
        }
        Divider()
        Button("Open Window") { NSApp.activate(ignoringOtherApps: true); openWindow(id: "main") }
        Button("Quit") { NSApp.terminate(nil) }
    }
}
