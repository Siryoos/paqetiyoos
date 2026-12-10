import Foundation

/// Minimal HTTP/1.0 client over the helper's unix socket. The socket is owned by the
/// logged-in user (mode 0600), which is the only authentication the helper needs.
enum HelperError: Error, LocalizedError {
    case unreachable(String)
    case api(String, String?)
    var errorDescription: String? {
        switch self {
        case .unreachable(let m): return m
        case .api(let m, let hint): return hint.map { $0.isEmpty ? m : "\(m)\n\($0)" } ?? m
        }
    }
}

struct HelperClient {
    static let socketPath = ProcessInfo.processInfo.environment["PAQETIYOOS_SOCK"] ?? "/var/run/paqetiyoos/helper.sock"

    static func request(_ method: String, _ path: String, body: Data? = nil, timeout: Int = 30) throws -> Data {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw HelperError.unreachable("socket() failed") }
        defer { close(fd) }
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { p in
            for (i, b) in bytes.enumerated() { p[i] = b }
        }
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard rc == 0 else { throw HelperError.unreachable("Helper not running (\(String(cString: strerror(errno))))") }
        var req = "\(method) \(path) HTTP/1.0\r\nHost: helper\r\nConnection: close\r\n"
        if let b = body { req += "Content-Type: application/json\r\nContent-Length: \(b.count)\r\n" }
        req += "\r\n"
        var out = Data(req.utf8)
        if let b = body { out.append(b) }
        try out.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            var off = 0
            while off < raw.count {
                let n = write(fd, raw.baseAddress!.advanced(by: off), raw.count - off)
                if n < 0 && errno == EINTR { continue }
                guard n > 0 else { throw HelperError.unreachable("write failed (\(String(cString: strerror(errno))))") }
                off += n
            }
        }
        var resp = Data()
        var buf = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            resp.append(buf, count: n)
        }
        guard let sep = resp.range(of: Data("\r\n\r\n".utf8)) else { throw HelperError.unreachable("empty reply") }
        let head = String(decoding: resp[..<sep.lowerBound], as: UTF8.self)
        let payload = resp[sep.upperBound...]
        let code = Int(head.split(separator: " ").dropFirst().first ?? "0") ?? 0
        if code != 200 {
            let o = try? JSONSerialization.jsonObject(with: payload) as? [String: Any]
            throw HelperError.api((o?["error"] as? String) ?? "HTTP \(code)", o?["hint"] as? String)
        }
        return Data(payload)
    }

    static func get<T: Decodable>(_ path: String, _ t: T.Type) throws -> T {
        let d = try request("GET", path)
        let dec = JSONDecoder(); dec.keyDecodingStrategy = .convertFromSnakeCase
        return try dec.decode(T.self, from: d)
    }
    static func post<T: Decodable>(_ path: String, _ body: Encodable? = nil, _ t: T.Type, timeout: Int = 30) throws -> T {
        let enc = JSONEncoder(); enc.keyEncodingStrategy = .convertToSnakeCase
        let d = try request("POST", path, body: body.map { try! enc.encode(AnyEnc($0)) } ?? Data("{}".utf8), timeout: timeout)
        let dec = JSONDecoder(); dec.keyDecodingStrategy = .convertFromSnakeCase
        return try dec.decode(T.self, from: d)
    }
    static func text(_ path: String) -> String {
        guard let d = try? request("GET", path) else { return "(helper unreachable)" }
        return String(decoding: d, as: UTF8.self)
    }
}

struct AnyEnc: Encodable {
    let v: Encodable
    init(_ v: Encodable) { self.v = v }
    func encode(to encoder: Encoder) throws { try v.encode(to: encoder) }
}
