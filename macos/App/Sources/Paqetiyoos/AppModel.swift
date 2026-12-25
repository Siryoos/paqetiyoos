import Foundation
import SwiftUI

@MainActor
final class AppModel: ObservableObject {
    @Published var st: HState?
    @Published var helperError: String?
    @Published var exits: [ExitJ] = []
    @Published var selectedExit = ""
    @Published var downBps = 0.0
    @Published var upBps = 0.0
    @Published var message: String?
    @Published var verify: [VerifyJ.R] = []
    @Published var selfTest: [SelfTestJ.C] = []
    @Published var busy = false
    @Published var tab = "overview"
    @Published var exitChoice = ""
    @Published var exitReset = false
    @Published var logText = ""
    @Published var logFile = "helper"
    @Published var launchAtLogin = FileManager.default.fileExists(atPath: AppModel.agentPath)

    private var last: (t: Date, s: UInt64, r: UInt64)?
    private var timer: Timer?
    static let agentPath = NSHomeDirectory() + "/Library/LaunchAgents/com.paqetiyoos.app.plist"

    var state: String { st?.state ?? "unknown" }
    var connected: Bool { state == "connected" }
    // "no-internet" still has a live tunnel that the user must disconnect;
    // only a truly idle helper is inactive.
    var active: Bool { !["disconnected", "unknown"].contains(state) }
    var helperUp: Bool { helperError == nil }

    // Verified firewall enforcement: pf must be enabled, our anchor loaded,
    // and the main ruleset must evaluate the anchor. Configuration alone is
    // not sufficient.
    var pfEnforced: Bool {
        st?.pfEnabled == true && st?.anchorLoaded == true && st?.anchorWired == true
    }

    // Routing health: the tunnel is up and the transport session is healthy.
    var routingHealthy: Bool {
        connected && st?.engine?.sessions?.first?.state == "healthy"
    }

    // "Protected" requires verified firewall enforcement, routing health, and
    // an observed exit identity through the tunnel — not merely process
    // liveness or configuration.
    var protected: Bool {
        connected && pfEnforced && routingHealthy &&
            st?.probe?.ip != nil && !(st?.probe?.ip?.isEmpty ?? true)
    }

    func start() {
        poll()
        timer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in Task { @MainActor in self?.poll() } }
    }

    func poll() {
        Task.detached {
            do {
                let s = try HelperClient.get("/v1/state", HState.self)
                await MainActor.run { self.apply(s) }
            } catch {
                await MainActor.run { self.helperError = error.localizedDescription; self.st = nil }
            }
        }
    }

    private func apply(_ s: HState) {
        helperError = nil
        let wasConnected = connected
        st = s
        if let e = s.engine {
            let now = Date()
            if let l = last, now.timeIntervalSince(l.t) > 0.2, e.bytesSent >= l.s, e.bytesRecv >= l.r {
                let dt = now.timeIntervalSince(l.t)
                upBps = Double(e.bytesSent - l.s) / dt
                downBps = Double(e.bytesRecv - l.r) / dt
            }
            last = (now, e.bytesSent, e.bytesRecv)
        } else { last = nil; upBps = 0; downBps = 0 }
        if (connected || state == "no-internet") && (!wasConnected || exits.isEmpty) { refreshExits() }
        if let p = s.profile, selectedExit.isEmpty { selectedExit = p.exit }
    }

    // MARK: actions
    func run(_ label: String, _ f: @escaping @Sendable () async throws -> Void) {
        busy = true; message = nil
        Task.detached {
            do { try await f(); await MainActor.run { self.busy = false; self.poll() } }
            catch { await MainActor.run { self.busy = false; self.message = "\(label): \(error.localizedDescription)" } }
        }
    }

    func connect() { run("Connect") { _ = try HelperClient.post("/v1/connect", nil, OK.self) } }
    func disconnect() { run("Disconnect") { _ = try HelperClient.post("/v1/disconnect", nil, OK.self, timeout: 60) } }
    func toggle() { active ? disconnect() : connect() }

    func refreshExits() {
        Task.detached {
            if let e = try? HelperClient.get("/v1/exits", ExitsJ.self) {
                await MainActor.run { self.exits = e.exits; self.selectedExit = e.selected }
            }
        }
    }

    struct ExitReq: Encodable { var tag: String; var reset: Bool }
    func selectExit(_ tag: String, reset: Bool) {
        run("Exit change") {
            let r = try HelperClient.post("/v1/exit", ExitReq(tag: tag, reset: reset), ExitSet.self)
            await MainActor.run { self.selectedExit = r.selected; self.message = reset ? "Exit \(r.selected): \(r.streamsClosed) open connection(s) reset." : "Exit \(r.selected) applies to new connections; existing ones keep their old exit." }
        }
    }

    func verifyExits() {
        busy = true
        Task.detached {
            do {
                let v = try HelperClient.post("/v1/verify", nil, VerifyJ.self, timeout: 240)
                await MainActor.run { self.verify = v.results; self.busy = false }
            } catch { await MainActor.run { self.message = error.localizedDescription; self.busy = false } }
        }
    }

    func runSelfTest() {
        busy = true
        Task.detached {
            do {
                let v = try HelperClient.post("/v1/selftest", nil, SelfTestJ.self, timeout: 60)
                await MainActor.run { self.selfTest = v.checks; self.busy = false }
            } catch { await MainActor.run { self.message = error.localizedDescription; self.busy = false } }
        }
    }

    func save(settings: Settings) {
        run("Save settings") { _ = try HelperClient.post("/v1/settings", settings, OK.self) }
    }
    func save(profile: Profile) {
        run("Save profile") { _ = try HelperClient.post("/v1/profile", profile, OK.self) }
    }
    /// Sends a portable profile to the helper unchanged; the helper validates it.
    func importProfile(_ url: URL) {
        run("Import profile") {
            let d = try Data(contentsOf: url)
            _ = try HelperClient.request("POST", "/v1/import", body: d)
            await MainActor.run { self.message = "Profile imported (reconnect to apply). Delete the file: it contains your account secret." }
        }
    }
    func updateRules() { run("Rule update") { _ = try HelperClient.request("POST", "/v1/rules/update", body: Data("{}".utf8), timeout: 90) } }

    func loadLog() {
        let f = logFile
        Task.detached { let t = HelperClient.text("/v1/logs?f=\(f)"); await MainActor.run { self.logText = t } }
    }

    // MARK: start at login (user LaunchAgent, visible and reversible)
    func setLaunchAtLogin(_ on: Bool) {
        let path = Self.agentPath
        if on {
            let exe = Bundle.main.bundlePath
            let plist = """
            <?xml version="1.0" encoding="UTF-8"?>
            <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
            <plist version="1.0"><dict>
            <key>Label</key><string>com.paqetiyoos.app</string>
            <key>ProgramArguments</key><array><string>/usr/bin/open</string><string>-a</string><string>\(xmlEsc(exe))</string></array>
            <key>RunAtLoad</key><true/>
            </dict></plist>
            """
            try? FileManager.default.createDirectory(atPath: (path as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
            try? plist.write(toFile: path, atomically: true, encoding: .utf8)
        } else {
            try? FileManager.default.removeItem(atPath: path)
        }
        launchAtLogin = FileManager.default.fileExists(atPath: path)
    }

    // MARK: helper install (administrator prompt shown by macOS)
    func installHelper(uninstall: Bool = false) {
        guard let script = Bundle.main.path(forResource: "install-helper", ofType: "sh") else { message = "install-helper.sh missing from the app bundle"; return }
        let uid = getuid()
        let verb = uninstall ? "uninstall" : "install"
        let res = Bundle.main.resourcePath ?? ""
        // Every component is single-quoted for the shell that osascript runs.
        let cmd = "\(shq(script)) \(verb) \(uid) \(shq(res))"
        busy = true
        Task.detached {
            let ap = "do shell script \"\(cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\""))\" with administrator privileges"
            let p = Process(); p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript"); p.arguments = ["-e", ap]
            let pipe = Pipe(); p.standardError = pipe; p.standardOutput = pipe
            try? p.run(); p.waitUntilExit()
            let out = String(decoding: pipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            await MainActor.run {
                self.busy = false
                self.message = p.terminationStatus == 0 ? "Helper \(verb)ed." : "Helper \(verb) failed: \(out)"
                self.poll()
            }
        }
    }

    /// Import `HostName` entries from ~/.ssh/config into the always-direct list.
    func sshHosts() -> [String] {
        guard let t = try? String(contentsOfFile: NSHomeDirectory() + "/.ssh/config", encoding: .utf8) else { return [] }
        var out: [String] = []
        for l in t.split(separator: "\n") {
            let f = l.trimmingCharacters(in: .whitespaces).split(whereSeparator: { $0 == " " || $0 == "\t" })
            if f.count == 2, f[0].lowercased() == "hostname" { out.append(String(f[1])) }
        }
        var seen = Set<String>()
        return out.filter { h in
            if seen.contains(h) { return false }; seen.insert(h)
            let ip = h.split(separator: ".").count == 4 && h.allSatisfy { $0.isNumber || $0 == "." }
            return ip || h.range(of: "^[a-z0-9][a-z0-9.-]*$", options: [.regularExpression, .caseInsensitive]) != nil
        }.map { h in
            let isIP = h.split(separator: ".").count == 4 && h.allSatisfy { $0.isNumber || $0 == "." }
            return isIP ? h + "/32" : h
        }
    }
}

func fmtBytes(_ b: UInt64) -> String { ByteCountFormatter.string(fromByteCount: Int64(b), countStyle: .binary) }
func fmtRate(_ bps: Double) -> String { String(format: "%.2f Mbit/s", bps * 8 / 1e6) }
func fmtDur(_ s: Double) -> String {
    let i = Int(max(0, s)); return String(format: "%d:%02d:%02d", i / 3600, (i / 60) % 60, i % 60)
}
func fmtExpiry(_ raw: String) -> String {
    let f = ISO8601DateFormatter()
    f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let d = f.date(from: raw) ?? ISO8601DateFormatter().date(from: raw)
    guard let d else { return raw }
    let out = DateFormatter()
    out.dateStyle = .medium
    out.timeStyle = .short
    return out.string(from: d)
}
/// Single-quote a string for /bin/sh (`'` becomes `'\''`).
func shq(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }
func xmlEsc(_ s: String) -> String {
    s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
        .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
}
