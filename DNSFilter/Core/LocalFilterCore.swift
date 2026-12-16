import Foundation

struct LocalFilterList: Identifiable, Codable, Equatable {
    var id: UUID
    var name: String
    var url: String?
    var enabled: Bool

    init(id: UUID = UUID(), name: String, url: String? = nil, enabled: Bool = true) {
        self.id = id
        self.name = name
        self.url = url
        self.enabled = enabled
    }
}

struct LocalFilterConfiguration: Codable {
    var lists: [LocalFilterList] = []
    var blacklist: [String] = []
    var whitelist: [String] = []
    var updateIntervalHours: Int = 24
    var upstreamURL: String = "https://1.1.1.1/dns-query"
}

struct LocalFilterCacheInfo: Codable, Equatable {
    var lastUpdated: Date
    var acceptedRules: Int
    var unsupportedRules: Int
}

enum LocalRuleMatch: String, Codable {
    case allowed, blocked
}

struct LocalDNSLogEntry: Identifiable, Codable {
    var id: UUID
    var date: Date
    var domain: String
    var queryType: UInt16
    var result: String

    init(id: UUID = UUID(), date: Date, domain: String, queryType: UInt16, result: String) {
        self.id = id
        self.date = date
        self.domain = domain
        self.queryType = queryType
        self.result = result
    }
}

struct LocalDNSTelemetry: Codable {
    var totalQueries: Int = 0
    var blockedQueries: Int = 0
    var failedQueries: Int = 0
    var startedAt: Date = Date()
    var updatedAt: Date = Date()
    var logs: [LocalDNSLogEntry] = []
    var ruleCount: Int = 0
    var lastUpdateError: String? = nil
}

enum LocalFilterError: LocalizedError {
    case invalidName, invalidEncoding, unsupportedContent, invalidInterval, invalidUpstream
    case missingCache(String), corruptCache, oversizedList, oversizedCollection, corruptTelemetry

    var errorDescription: String? {
        switch self {
        case .invalidName: return "Tên danh sách phải có từ 1 đến 120 ký tự."
        case .invalidEncoding: return "Danh sách phải là văn bản UTF-8 hợp lệ, không chứa byte NUL."
        case .unsupportedContent: return "Không tìm thấy quy tắc DNS được hỗ trợ. Chỉ nhận tên miền, hosts và ||domain^ / @@||domain^."
        case .invalidInterval: return "Chu kỳ cập nhật phải là 6, 12 hoặc 24 giờ."
        case .invalidUpstream: return "DoH phải dùng HTTPS với địa chỉ IP trực tiếp, không có tài khoản hoặc mật khẩu."
        case .missingCache(let name): return "Thiếu bộ nhớ đệm cho danh sách \(name). Hãy cập nhật trước khi bật VPN."
        case .corruptCache: return "Bộ nhớ đệm danh sách bị hỏng. Hãy cập nhật lại danh sách."
        case .oversizedList: return "Danh sách vượt quá giới hạn 32 MiB."
        case .oversizedCollection: return "Tổng danh sách đang bật vượt quá giới hạn an toàn 64 MiB."
        case .corruptTelemetry: return "Dữ liệu thống kê DNS không hợp lệ."
        }
    }
}

// Sorted byte arenas avoid a String/Set object per installed domain. Lookup compares
// UTF-8 slices directly, and parsing never materializes an array of every input line.
private struct LocalDomainIndex {
    private var bytes: [UInt8] = []
    private var offsets: [Int32] = []
    var count: Int { offsets.count }

    mutating func append(_ domain: String) {
        offsets.append(Int32(bytes.count))
        bytes.append(contentsOf: domain.utf8)
        bytes.append(0)
    }

    private func compare(_ lhs: Int32, _ rhs: Int32) -> Int {
        var a = Int(lhs)
        var b = Int(rhs)
        while bytes[a] == bytes[b] {
            if bytes[a] == 0 { return 0 }
            a += 1
            b += 1
        }
        return bytes[a] < bytes[b] ? -1 : 1
    }

    mutating func prepare() {
        // Capture only the byte arena: capturing self would copy the offset array
        // during its in-place sort through Swift's copy-on-write exclusivity rules.
        let arena = bytes
        offsets.sort { lhs, rhs in
            var a = Int(lhs)
            var b = Int(rhs)
            while arena[a] == arena[b] {
                if arena[a] == 0 { return false }
                a += 1
                b += 1
            }
            return arena[a] < arena[b]
        }
        var retained = 0
        for index in offsets.indices {
            if retained == 0 || compare(offsets[retained - 1], offsets[index]) != 0 {
                offsets[retained] = offsets[index]
                retained += 1
            }
        }
        offsets.removeLast(offsets.count - retained)
    }

    func contains(_ domain: ArraySlice<UInt8>) -> Bool {
        var low = 0
        var high = offsets.count
        while low < high {
            let middle = low + (high - low) / 2
            var cursor = Int(offsets[middle])
            var comparison = 0
            for byte in domain {
                if bytes[cursor] != byte {
                    comparison = bytes[cursor] < byte ? -1 : 1
                    break
                }
                cursor += 1
            }
            if comparison == 0 {
                if bytes[cursor] == 0 { return true }
                comparison = 1
            }
            if comparison < 0 { low = middle + 1 } else { high = middle }
        }
        return false
    }
}

struct LocalRuleEngine {
    private var blocked = LocalDomainIndex()
    private var allowed = LocalDomainIndex()
    private(set) var unsupportedRules = 0
    var ruleCount: Int { blocked.count + allowed.count }

    init(config: LocalFilterConfiguration, texts: [String]) throws {
        for domain in config.blacklist { blocked.append(try Validation.domain(domain)) }
        for domain in config.whitelist { allowed.append(try Validation.domain(domain)) }
        for text in texts { try append(text: text) }
        prepare()
    }

    mutating func append(text: String) throws {
        guard text.utf8.count <= LocalFilterStore.maximumListBytes else { throw LocalFilterError.oversizedList }
        guard !text.utf8.contains(0) else { throw LocalFilterError.invalidEncoding }
        // Walk the text one line at a time without materializing an array of lines.
        // (String.enumerateLines takes an escaping closure, which cannot mutate self.)
        var start = text.startIndex
        while start < text.endIndex {
            let end = text[start...].firstIndex(where: { $0.isNewline }) ?? text.endIndex
            appendLine(text[start..<end])
            start = end < text.endIndex ? text.index(after: end) : end
        }
    }

    private mutating func appendLine(_ line: Substring) {
        var value = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.hasPrefix("\u{FEFF}") { value.removeFirst() }
        guard !value.isEmpty, !value.hasPrefix("!"), !value.hasPrefix("#") else { return }
        guard value.utf8.count <= 8192 else { unsupportedRules += 1; return }
        if value == "[Adblock Plus 2.0]" || value == "[Adblock Plus 1.1]" { return }
        let exception = value.hasPrefix("@@||")
        if exception || value.hasPrefix("||") {
            guard value.hasSuffix("^") else { unsupportedRules += 1; return }
            let raw = String(value.dropFirst(exception ? 4 : 2).dropLast())
            guard raw == raw.trimmingCharacters(in: .whitespacesAndNewlines),
                  let domain = try? Validation.domain(raw) else { unsupportedRules += 1; return }
            if exception { allowed.append(domain) } else { blocked.append(domain) }
            return
        }
        // A hosts line may contain several aliases and an inline # comment.
        // Other IP addresses, modifiers, wildcards and browser syntax are rejected.
        let content = value.split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false)[0]
        let fields = content.split(whereSeparator: { $0 == " " || $0 == "\t" })
        guard let first = fields.first else { return }
        if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" {
            guard fields.count > 1 else { unsupportedRules += 1; return }
            // Validate the entire line before inserting anything.
            var domains: [String] = []
            for field in fields.dropFirst() {
                guard let domain = try? Validation.domain(String(field)) else {
                    unsupportedRules += 1
                    return
                }
                domains.append(domain)
            }
            for domain in domains { blocked.append(domain) }
        } else if fields.count == 1, !value.contains("#"),
                  let domain = try? Validation.domain(String(first)) {
            blocked.append(domain)
        } else {
            unsupportedRules += 1
        }
    }

    mutating func prepare() {
        blocked.prepare()
        allowed.prepare()
    }

    func match(domain: String) -> LocalRuleMatch {
        guard let domain = try? Validation.domain(domain) else { return .allowed }
        let bytes = Array(domain.utf8)
        var didBlock = false
        var start = 0
        while start < bytes.count {
            let suffix = bytes[start...]
            if allowed.contains(suffix) { return .allowed }
            if !didBlock { didBlock = blocked.contains(suffix) }
            guard let dot = suffix.firstIndex(of: 46) else { break }
            start = dot + 1
        }
        return didBlock ? .blocked : .allowed
    }
}
