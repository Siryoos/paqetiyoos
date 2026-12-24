import Foundation

struct OK: Decodable { var ok: String? }

struct NetJ: Decodable { var iface: String?; var ip: String?; var gateway: String?; var routerMac: String? }
struct ProbeJ: Decodable { var exit: String?; var ip: String?; var country: String?; var latencyMs: Double?; var error: String? }
struct EventJ: Decodable, Identifiable { var t: Double; var lvl: String; var msg: String; var id: Double { t + Double(msg.hashValue % 1000) / 1000 } }
struct RuleJ: Decodable, Identifiable { var file: String; var sha256: String; var bytes: Int; var updated: Double; var id: String { file } }

struct SessionJ: Decodable, Identifiable { var id: Int; var state: String; var rttMs: Double; var streams: Int; var recoveries: Int; var streamsKilled: Int }
struct EngineJ: Decodable {
    var exit: String?; var uptimeS: Double; var sessions: [SessionJ]?
    var bytesSent: UInt64; var bytesRecv: UInt64; var retransSegs: UInt64; var outSegs: UInt64
    var exitStreamsOpen: Int; var streamsOpened: Int; var streamsFailed: Int; var exitChanges: Int
    var account: AccountJ?
}
// The server's view of the account. Totals count since that server started counting, not per billing period.
struct AccountJ: Decodable {
    var source: String; var supported: Bool; var up: UInt64; var down: UInt64
    var remainingBytes: UInt64?; var expiresAt: String?; var asOf: String?
}

struct Settings: Codable, Equatable {
    var mode = "smart"          // smart | strict | lockdown
    var iranSplit = true
    var killSwitch = true
    var autoReconnect = true
    var connectOnStart = false
    var domesticDns: [String] = []
    var internationalDns = "1.1.1.1"
    var alwaysDirect: [String] = []
    init() {}
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: K.self)
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "smart"
        iranSplit = try c.decodeIfPresent(Bool.self, forKey: .iranSplit) ?? true
        killSwitch = try c.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? true
        autoReconnect = try c.decodeIfPresent(Bool.self, forKey: .autoReconnect) ?? true
        connectOnStart = try c.decodeIfPresent(Bool.self, forKey: .connectOnStart) ?? false
        domesticDns = try c.decodeIfPresent([String].self, forKey: .domesticDns) ?? []
        internationalDns = try c.decodeIfPresent(String.self, forKey: .internationalDns) ?? "1.1.1.1"
        alwaysDirect = try c.decodeIfPresent([String].self, forKey: .alwaysDirect) ?? []
    }
    enum K: String, CodingKey { case mode, iranSplit, killSwitch, autoReconnect, connectOnStart, domesticDns, internationalDns, alwaysDirect }
}

// modePolicy returns the effective toggles for a privacy mode, mirroring the
// helper's modePolicy so the GUI and helper stay in sync.
func modePolicy(_ m: String) -> (iranSplit: Bool, killSwitch: Bool, autoReconnect: Bool) {
    switch m {
    case "strict", "lockdown":
        return (false, true, true)
    case "smart":
        return (true, true, true)
    default:
        return (true, true, true)
    }
}

func modeDisplayName(_ m: String) -> String {
    switch m {
    case "smart": return "Smart Routing"
    case "strict": return "Strict Privacy"
    case "lockdown": return "Lockdown"
    default: return m
    }
}

func modeDescription(_ m: String) -> String {
    switch m {
    case "smart":
        return "Daily use on Iranian networks. Iranian sites and IPs go direct via your local ISP; international traffic uses the tunnel."
    case "strict":
        return "Maximum network privacy. Iran split tunneling is off; all supported traffic uses the tunnel; existing connections reset on exit change."
    case "lockdown":
        return "Strict privacy plus fail-closed protection that survives helper, GUI and transport crashes. Only an explicit action disables it."
    default:
        return ""
    }
}

struct Profile: Codable, Equatable {
    var name = "Paqetiyoos canary"
    var server = ""
    var key = ""
    var block = "aes-128-gcm"
    var exit = ""
    var localPort = 32101
    init() {}
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: K.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "Paqetiyoos canary"
        server = try c.decodeIfPresent(String.self, forKey: .server) ?? ""
        key = try c.decodeIfPresent(String.self, forKey: .key) ?? ""
        block = try c.decodeIfPresent(String.self, forKey: .block) ?? "aes-128-gcm"
        exit = try c.decodeIfPresent(String.self, forKey: .exit) ?? ""
        localPort = try c.decodeIfPresent(Int.self, forKey: .localPort) ?? 32101
    }
    enum K: String, CodingKey { case name, server, key, block, exit, localPort }
}

struct HState: Decodable {
    var state: String
    var detail: String?
    var hint: String?
    var since: Double
    var version: String?
    var net: NetJ?
    var probe: ProbeJ?
    var settings: Settings
    var profile: Profile?
    var hasKey: Bool
    var events: [EventJ]?
    var engine: EngineJ?
    var rules: [RuleJ]?
    var otherVpn: String?
    var attempts: Int?
    // Verified firewall enforcement (not just configuration).
    var pfEnabled: Bool?
    var anchorLoaded: Bool?
    var anchorWired: Bool?
}

struct ExitJ: Decodable, Identifiable, Hashable { var tag: String; var label: String; var country: String; var kind: String; var id: String { tag } }
struct ExitsJ: Decodable { var selected: String; var exits: [ExitJ] }
struct ExitSet: Decodable { var selected: String; var streamsClosed: Int }
struct VerifyJ: Decodable { struct R: Decodable, Identifiable { var tag: String; var expected: String; var ip: String; var country: String; var latencyMs: Double; var error: String; var match: Bool; var id: String { tag } }; var results: [R] }
struct SelfTestJ: Decodable { struct C: Decodable, Identifiable { var name: String; var ok: Bool; var detail: String; var id: String { name } }; var checks: [C] }

func flag(_ cc: String) -> String {
    let u = cc.uppercased().unicodeScalars
    guard u.count == 2 else { return "🌐" }
    return String(u.compactMap { Unicode.Scalar(127397 + $0.value) }.map(Character.init))
}
