import SwiftUI

struct ContentView: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        NavigationSplitView {
            List(selection: Binding(get: { m.tab }, set: { m.tab = $0 ?? "overview" })) {
                Label("Overview", systemImage: "gauge").tag("overview")
                Label("Exit locations", systemImage: "globe").tag("exits")
                Label("Settings", systemImage: "gearshape").tag("settings")
                Label("Diagnostics", systemImage: "stethoscope").tag("diag")
                Label("About", systemImage: "info.circle").tag("about")
            }.navigationSplitViewColumnWidth(190)
        } detail: {
            VStack(spacing: 0) {
                Banner()
                switch m.tab {
                case "exits": ExitsView()
                case "settings": SettingsView()
                case "diag": DiagnosticsView()
                case "about": AboutView()
                default: OverviewView()
                }
            }
        }
    }
}

struct Banner: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        VStack(spacing: 0) {
            if !m.helperUp {
                HStack {
                    Image(systemName: "exclamationmark.triangle.fill").foregroundColor(.yellow)
                    Text("Background helper is not running (\(m.helperError ?? "")).")
                    Spacer()
                    Button("Install helper…") { m.installHelper() }.disabled(m.busy)
                }.padding(8).background(Color.yellow.opacity(0.15))
            }
            if let v = m.st?.otherVpn {
                Text("Another VPN is active on \(v). Disconnect it before connecting; Paqetiyoos does not touch other VPN profiles.")
                    .padding(6).frame(maxWidth: .infinity, alignment: .leading).background(Color.red.opacity(0.15))
            }
            if let msg = m.message {
                HStack { Text(msg).textSelection(.enabled); Spacer(); Button("Dismiss") { m.message = nil } }.padding(6).background(Color.blue.opacity(0.12))
            }
        }
    }
}

struct Metric: View {
    let title: String; let value: String
    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundColor(.secondary)
            Text(value).font(.system(.title3, design: .rounded).monospacedDigit()).lineLimit(1).minimumScaleFactor(0.6)
        }.frame(maxWidth: .infinity, alignment: .leading).padding(10)
        .background(RoundedRectangle(cornerRadius: 8).fill(Color.secondary.opacity(0.1)))
    }
}

struct OverviewView: View {
    @EnvironmentObject var m: AppModel
    var protectionColor: Color {
        if m.protected { return .green }
        switch m.state {
        case "connected": return .orange        // connected but not yet verified
        case "connecting", "reconnecting": return .orange
        case "no-internet", "waiting": return .orange
        case "disconnecting": return .orange
        default: return .gray
        }
    }
    var protectionLabel: String {
        if m.protected { return "Protected" }
        switch m.state {
        case "connected":
            if !m.pfEnforced { return "Connected (firewall not enforced)" }
            if !m.routingHealthy { return "Connected (routing unhealthy)" }
            if m.st?.probe?.ip == nil || m.st?.probe?.ip?.isEmpty == true {
                return "Connected (exit not verified)"
            }
            return "Connected (verifying)"
        case "connecting": return "Connecting"
        case "reconnecting": return "Reconnecting"
        case "no-internet": return "Degraded (tunnel up, exit unreachable)"
        case "waiting": return "Degraded (no network route)"
        case "disconnecting": return "Disconnecting"
        default: return "Disconnected"
        }
    }
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 14) {
                    Circle().fill(protectionColor).frame(width: 18, height: 18)
                    VStack(alignment: .leading) {
                        Text(protectionLabel).font(.title.bold())
                        if let mode = m.st?.settings.mode {
                            Text("\(modeDisplayName(mode)) · \(m.st?.detail ?? "")").font(.callout).foregroundColor(.secondary).lineLimit(2)
                        } else {
                            Text(m.st?.detail ?? "").font(.callout).foregroundColor(.secondary).lineLimit(2)
                        }
                    }
                    Spacer()
                    Button(m.active ? "Disconnect" : "Connect") { m.toggle() }
                        .buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(!m.helperUp || m.busy || (m.st?.hasKey != true && !m.active))
                }
                if m.st?.hasKey != true && m.helperUp {
                    Text("No server profile yet — open Settings › Profile and enter the server address and key.").foregroundColor(.orange)
                }
                if let h = m.st?.hint, !h.isEmpty { Text(h).padding(8).frame(maxWidth: .infinity, alignment: .leading).background(Color.orange.opacity(0.15)).cornerRadius(6) }
                let p = m.st?.probe
                let e = m.st?.engine
                let rtt = e?.sessions?.first?.rttMs ?? 0
                let since = m.st?.since ?? 0
                LazyVGrid(columns: Array(repeating: GridItem(.flexible()), count: 3), spacing: 10) {
                    Metric(title: "Public IP (exit)", value: p?.ip?.isEmpty == false ? p!.ip! : "—")
                    Metric(title: "Exit country", value: p?.country?.isEmpty == false ? "\(flag(p!.country!)) \(p!.country!)" : "—")
                    Metric(title: "Selected exit", value: m.selectedExit.isEmpty ? "server default" : m.selectedExit)
                    Metric(title: "Download", value: fmtRate(m.downBps))
                    Metric(title: "Upload", value: fmtRate(m.upBps))
                    Metric(title: "Transport RTT", value: rtt > 0 ? String(format: "%.0f ms", rtt) : "—")
                    Metric(title: "End-to-end latency", value: (p?.latencyMs ?? 0) > 0 ? String(format: "%.0f ms", p!.latencyMs!) : "—")
                    Metric(title: "Connected for", value: m.connected ? fmtDur(Date().timeIntervalSince1970 - since) : "—")
                    Metric(title: "Session health", value: e?.sessions?.first.map { "\($0.state) · \($0.recoveries) recoveries" } ?? "—")
                    Metric(title: "Data received", value: e.map { fmtBytes($0.bytesRecv) } ?? "—")
                    Metric(title: "Data sent", value: e.map { fmtBytes($0.bytesSent) } ?? "—")
                    Metric(title: "Retransmit rate", value: e.map { $0.outSegs > 0 ? String(format: "%.2f %%", Double($0.retransSegs) * 100 / Double($0.outSegs)) : "0 %" } ?? "—")
                }
                if let a = e?.account {
                    GroupBox("Account") {
                        VStack(alignment: .leading, spacing: 4) {
                            if a.asOf != nil {
                                Text("Used on this server: \(fmtBytes(a.up)) up, \(fmtBytes(a.down)) down")
                                Text("Remaining: \(a.remainingBytes.map { fmtBytes($0) } ?? "no limit")")
                                if a.source == "last_known" { Text("Last known values: there is no session now.").foregroundColor(.orange) }
                            } else if !a.supported {
                                Text("This server does not report usage.").foregroundColor(.secondary)
                            }
                            if let x = a.expiresAt { Text("Expires: \(fmtExpiry(x))") }
                            else if a.asOf != nil { Text("Expires: never") }
                        }.font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
                GroupBox("Protection") {
                    VStack(alignment: .leading, spacing: 4) {
                        let s = m.st?.settings
                        Label("Transport: Paqetiyoos (KCP over raw TCP). TCP only; no UDP in the tunnel.", systemImage: "lock.shield")
                        Label(s?.iranSplit == true ? "Iran split: Iranian sites and IPs go direct via your local ISP." : "Iran split: off — all international traffic uses the tunnel.", systemImage: "arrow.triangle.branch")
                        Label(s?.killSwitch == true ? "Kill switch: on (non-tunnel traffic is blocked on the physical interface)." : "Kill switch: off.", systemImage: "hand.raised")
                        Label("IPv6 blocked; international UDP (incl. QUIC) rejected so apps fall back to TCP.", systemImage: "network.badge.shield.half.filled")
                        HStack(spacing: 12) {
                            Label(m.pfEnforced ? "PF enforced" : "PF not enforced",
                                  systemImage: m.pfEnforced ? "checkmark.shield" : "xmark.shield")
                                .foregroundColor(m.pfEnforced ? .green : .orange)
                            Label(m.routingHealthy ? "Routing healthy" : "Routing unhealthy",
                                  systemImage: m.routingHealthy ? "checkmark.shield" : "xmark.shield")
                                .foregroundColor(m.routingHealthy ? .green : .orange)
                        }.font(.caption2).foregroundColor(.secondary)
                    }.font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                }
                Text("“Direct” uses whatever network this Mac is on. Outside Iran it does not give an Iranian IP.").font(.caption).foregroundColor(.secondary)
            }.padding(16)
        }
    }
}

struct ExitsView: View {
    @EnvironmentObject var m: AppModel
    private var choice: String { m.exitChoice }
    private var autoExit: ExitJ? { m.exits.first { $0.tag == "auto" } }
    // Verified public IP -> tags: several tunnels can share one exit identity.
    private var sameIP: [String: [String]] {
        var d: [String: [String]] = [:]
        for v in m.verify where v.error.isEmpty && !v.ip.isEmpty { d[v.ip, default: []].append(v.tag) }
        return d
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Exit locations").font(.title2.bold())
            Text("Exits are defined on the server and authorised for this client. Changing the exit affects only this client's new connections; no server-wide routing changes. The MacBook-to-server transport stays Paqetiyoos.").font(.callout).foregroundColor(.secondary)
            if !m.connected { Text("Connect to load the authorised exit list.").foregroundColor(.orange) }
            HStack {
                Button("Automatic (health-aware)") { m.selectExit("auto", reset: m.exitReset) }
                    .disabled(!m.connected || m.busy || autoExit == nil || m.selectedExit == "auto")
                if m.selectedExit == "auto" { Text("in use").font(.caption).padding(4).background(Color.green.opacity(0.25)).cornerRadius(4) }
                Text("Tries a working exit first and fails over when one stops answering.").font(.caption).foregroundColor(.secondary)
            }
            List(m.exits, selection: Binding(get: { choice.isEmpty ? m.selectedExit : choice }, set: { m.exitChoice = $0 ?? "" })) { e in
                HStack {
                    Text(flag(e.country)).font(.title2)
                    VStack(alignment: .leading) { Text(e.label).bold(); Text("\(e.tag) · \(e.kind) · expected \(e.country.isEmpty ? "any" : e.country)").font(.caption).foregroundColor(.secondary) }
                    Spacer()
                    if e.tag == m.selectedExit { Text("in use").font(.caption).padding(4).background(Color.green.opacity(0.25)).cornerRadius(4) }
                    if let v = m.verify.first(where: { $0.tag == e.tag }) {
                        let dup = (sameIP[v.ip] ?? []).filter { $0 != e.tag }
                        Text(v.error.isEmpty
                             ? "\(v.ip) · \(v.country) \(v.match ? "✓" : "✗ unexpected")\(dup.isEmpty ? "" : " · same IP as \(dup.joined(separator: ", "))")"
                             : "✗ \(v.error)")
                            .font(.caption.monospaced())
                            .foregroundColor(v.error.isEmpty && v.match ? .secondary : .red)
                    }
                }.tag(e.tag)
            }.frame(minHeight: 220)
            Toggle("Also reset existing connections (apps reconnect through the new exit)", isOn: $m.exitReset)
            HStack {
                Button("Use selected exit") { m.selectExit(choice.isEmpty ? m.selectedExit : choice, reset: m.exitReset) }
                    .disabled(!m.connected || m.busy || choice.isEmpty || choice == m.selectedExit)
                Button("Verify every exit (IP + country)") { m.verifyExits() }.disabled(!m.connected || m.busy)
                if m.busy { ProgressView().controlSize(.small) }
            }
            Text("Without “reset”, connections already open keep the exit they started with; only new connections use the new exit. With “reset”, open connections are closed and apps reconnect.").font(.caption).foregroundColor(.secondary)
            Spacer()
        }.padding(16)
    }
}

struct SettingsView: View {
    @EnvironmentObject var m: AppModel
    @StateObject private var f = SettingsForm()
    @AppStorage("disconnectOnQuit") private var disconnectOnQuit = true
    var body: some View {
        Form {
            Section("Profile (Paqetiyoos server)") {
                Button("Import profile…") {
                    let panel = NSOpenPanel()
                    panel.allowsMultipleSelection = false
                    if panel.runModal() == .OK, let u = panel.url { m.importProfile(u) }
                }.disabled(!m.helperUp || m.busy)
                TextField("Server (IP:port)", text: $f.p.server)
                SecureField(m.st?.hasKey == true ? "Key (stored; leave empty to keep)" : "Key", text: $f.key)
                Picker("Cipher", selection: $f.p.block) { ForEach(["aes-128-gcm", "aes", "aes-128"], id: \.self) { Text($0) } }
                Stepper("Local raw-TCP port: \(f.p.localPort)", value: $f.p.localPort, in: 1024...65535)
            }
            Section("Privacy mode") {
                Picker("Mode", selection: $f.s.mode) {
                    Text("Smart Routing").tag("smart")
                    Text("Strict Privacy").tag("strict")
                    Text("Lockdown").tag("lockdown")
                }
                .pickerStyle(.segmented)
                Text(modeDescription(f.s.mode)).font(.caption).foregroundColor(.secondary)
                let (ip, ks, ar) = modePolicy(f.s.mode)
                Toggle("Iran split tunneling (Iranian domains and IP ranges go direct)", isOn: $f.s.iranSplit)
                    .disabled(!ip || f.s.mode == "lockdown")
                Toggle("International kill switch (block non-tunnel traffic if the tunnel drops)", isOn: $f.s.killSwitch)
                    .disabled(!ks || f.s.mode == "lockdown")
                Toggle("Automatic reconnection and network-change recovery", isOn: $f.s.autoReconnect)
                    .disabled(!ar || f.s.mode == "lockdown")
                if f.s.mode == "lockdown" {
                    Text("Lockdown keeps the kill switch enforced even if the helper, GUI or transport crashes. Disable only from this screen.").font(.caption).foregroundColor(.orange)
                }
            }
            Section("Routing") {
                Toggle("Connect automatically when the helper starts", isOn: $f.s.connectOnStart)
                Toggle("Disconnect when quitting the app", isOn: $disconnectOnQuit)
                Toggle("Start Paqetiyoos at login", isOn: Binding(get: { m.launchAtLogin }, set: { m.setLaunchAtLogin($0) }))
            }
            .onChange(of: f.s.mode) { newMode in
                let (ip, ks, ar) = modePolicy(newMode)
                f.s.iranSplit = ip
                f.s.killSwitch = ks
                f.s.autoReconnect = ar
            }
            Section("DNS (split)") {
                TextField("Domestic resolvers (comma-separated IPs; empty = ISP/DHCP resolvers)", text: $f.domestic)
                Picker("International resolver (DoH via tunnel)", selection: $f.s.internationalDns) {
                    ForEach(["1.1.1.1", "8.8.8.8", "9.0.0.9"], id: \.self) { Text($0) }
                }
                Text("Iranian names resolve via the domestic resolver directly; everything else via DNS-over-HTTPS inside the tunnel. AAAA answers are suppressed (IPv6 blocked).").font(.caption).foregroundColor(.secondary)
            }
            Section("Always direct (local network, Homelab, Raya, SSH…)") {
                Text("Private ranges (10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10) are always direct. Add public hosts or domain suffixes below, one per line.").font(.caption).foregroundColor(.secondary)
                TextEditor(text: $f.direct).font(.body.monospaced()).frame(height: 90)
                Button("Import hosts from ~/.ssh/config") { f.importHosts(m.sshHosts()) }
            }
            Section("Iranian rule sets") {
                ForEach(m.st?.rules ?? []) { r in Text("\(r.file)  \(r.bytes) B  sha256 \(r.sha256.prefix(12))…  updated \(Date(timeIntervalSince1970: r.updated).formatted())").font(.caption.monospaced()) }
                Text("Source: Chocolate4U/Iran-sing-box-rules (GPL-3.0). Update downloads, validates and atomically swaps the files.").font(.caption).foregroundColor(.secondary)
                Button("Update rule sets now") { m.updateRules() }.disabled(!m.helperUp || m.busy)
            }
            Section("Helper") {
                Text(m.helperUp ? "Running (\(m.st?.version ?? "?"))" : "Not running").foregroundColor(m.helperUp ? .green : .orange)
                HStack {
                    Button(m.helperUp ? "Reinstall helper…" : "Install helper…") { m.installHelper() }
                    Button("Uninstall helper & restore networking…") { m.installHelper(uninstall: true) }
                }
            }
            Button("Save and apply (reconnect to take effect)") {
                let ns = f.resolvedSettings()
                let np = f.resolvedProfile()
                m.save(settings: ns)
                if !np.server.isEmpty { m.save(profile: np) }
                f.key = ""
            }.buttonStyle(.borderedProminent).disabled(!m.helperUp || m.busy)
        }
        .formStyle(.grouped)
        .onAppear { f.load(m.st) }
        .onChange(of: m.st?.profile) { p in if let p = p { f.p = p } } // e.g. after an import
        .onChange(of: m.st?.hasKey) { _ in if !f.loaded { f.load(m.st) } }
    }
}

struct DiagnosticsView: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("Diagnostics").font(.title2.bold())
                Spacer()
                Button("Run leak & policy self-test") { m.runSelfTest() }.disabled(!m.connected || m.busy)
            }
            if !m.selfTest.isEmpty {
                GroupBox("Self-test") {
                    VStack(alignment: .leading) {
                        ForEach(m.selfTest) { c in
                            Label("\(c.name): \(c.detail)", systemImage: c.ok ? "checkmark.circle.fill" : "xmark.octagon.fill").foregroundColor(c.ok ? .green : .red).font(.callout)
                        }
                    }.frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if let ev = m.st?.events, !ev.isEmpty {
                GroupBox("Recent events") {
                    ScrollView { VStack(alignment: .leading) {
                        ForEach(ev.suffix(12).reversed()) { e in Text("\(Date(timeIntervalSince1970: e.t).formatted(date: .omitted, time: .standard))  \(e.msg)").font(.caption.monospaced()).foregroundColor(e.lvl == "error" ? .red : (e.lvl == "warn" ? .orange : .primary)) }
                    }.frame(maxWidth: .infinity, alignment: .leading) }.frame(height: 110)
                }
            }
            Picker("Log", selection: $m.logFile) { Text("Helper").tag("helper"); Text("Paqetiyoos engine").tag("engine"); Text("Routing engine").tag("routing") }
                .pickerStyle(.segmented).onChange(of: m.logFile) { _ in m.loadLog() }
            ScrollView { Text(m.logText).font(.caption.monospaced()).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading) }
                .background(Color.black.opacity(0.06))
            HStack { Button("Refresh log") { m.loadLog() }; Button("Copy") { NSPasteboard.general.clearContents(); NSPasteboard.general.setString(m.logText, forType: .string) } }
        }.padding(16).onAppear { m.loadLog() }
    }
}

struct AboutView: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 14) {
                if let icon = NSApp.applicationIconImage {
                    Image(nsImage: icon).resizable().frame(width: 72, height: 72)
                }
                VStack(alignment: .leading) {
                    Text("Paqetiyoos for macOS").font(.title.bold())
                    Text("Network privacy boundary between this Mac and internet services.").foregroundColor(.secondary)
                    Text("App \(appVersion)   Helper \(m.st?.version ?? "not running")").font(.caption.monospaced())
                }
            }
            Divider()
            Text("Transport: Paqetiyoos (KCP + smux over raw TCP, TCP-only).").font(.callout)
            Text("Routing engine: sing-box (GPL-3.0-or-later, https://github.com/SagerNet/sing-box), bundled as a separate helper process. License text is in the app bundle. It adds roughly 40–90 MB RAM while connected.").font(.callout)
            Text("Rule sets: Chocolate4U/Iran-sing-box-rules (GPL-3.0).").font(.callout)
            Text("It cannot hide browser fingerprints, cookies, account or device identifiers, timezone or application-level tracking.").font(.callout)
            Text("Nothing is changed in other VPN profiles. Networking is restored on disconnect, quit, and uninstall.").font(.callout)
            Spacer()
        }.padding(16)
    }
}

final class SettingsForm: ObservableObject {
    @Published var s = Settings()
    @Published var p = Profile()
    @Published var key = ""
    @Published var domestic = ""
    @Published var direct = ""
    @Published var loaded = false
    private func lines(_ t: String) -> [String] {
        var out: [String] = []
        for part in t.split(separator: "\n") {
            let x = part.trimmingCharacters(in: .whitespaces)
            if !x.isEmpty { out.append(x) }
        }
        return out
    }
    func resolvedSettings() -> Settings {
        var r = s
        var d: [String] = []
        for part in domestic.split(separator: ",") {
            let x = part.trimmingCharacters(in: .whitespaces)
            if !x.isEmpty { d.append(x) }
        }
        r.domesticDns = d
        r.alwaysDirect = lines(direct)
        return r
    }
    func resolvedProfile() -> Profile { var r = p; r.key = key; return r }
    func importHosts(_ hosts: [String]) {
        let cur = lines(direct)
        var all = cur
        for h in hosts where !cur.contains(h) { all.append(h) }
        direct = all.joined(separator: "\n")
    }
    func load(_ st: HState?) {
        guard let st = st else { return }
        s = st.settings
        domestic = st.settings.domesticDns.joined(separator: ", ")
        direct = st.settings.alwaysDirect.joined(separator: "\n")
        if let pr = st.profile { p = pr }
        loaded = true
    }
}
