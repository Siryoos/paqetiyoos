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
}

struct Settings: Codable, Equatable {
    var iranSplit = true
    var killSwitch = true
    var autoReconnect = true
    var connectOnStart = false
    var domesticDns: [String] = []
    var internationalDns = "1.1.1.1"
    var alwaysDirect: [String] = []
    var lanDirect = true
    init() {}
    init(from d: Decoder) throws {
        let c = try d.container(keyedBy: K.self)
        iranSplit = try c.decodeIfPresent(Bool.self, forKey: .iranSplit) ?? true
        killSwitch = try c.decodeIfPresent(Bool.self, forKey: .killSwitch) ?? true
        autoReconnect = try c.decodeIfPresent(Bool.self, forKey: .autoReconnect) ?? true
        connectOnStart = try c.decodeIfPresent(Bool.self, forKey: .connectOnStart) ?? false
        domesticDns = try c.decodeIfPresent([String].self, forKey: .domesticDns) ?? []
        internationalDns = try c.decodeIfPresent(String.self, forKey: .internationalDns) ?? "1.1.1.1"
        alwaysDirect = try c.decodeIfPresent([String].self, forKey: .alwaysDirect) ?? []
        lanDirect = try c.decodeIfPresent(Bool.self, forKey: .lanDirect) ?? true
    }
    enum K: String, CodingKey { case iranSplit, killSwitch, autoReconnect, connectOnStart, domesticDns, internationalDns, alwaysDirect, lanDirect }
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
