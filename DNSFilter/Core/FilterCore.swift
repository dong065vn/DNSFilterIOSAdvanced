import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

enum FilterError: LocalizedError {
    case invalidURL, invalidDomain, invalidCredentials, invalidResponse, responseTooLarge
    case http(Int), duplicate, missingList, customRulesUnavailable, oppositeRule, staleList, disconnected
    case invalidDNSResponse, authRedirect, intervalUnavailable

    var errorDescription: String? {
        switch self {
        case .invalidURL: return "Nhập URL HTTPS hợp lệ, không chứa tài khoản, mật khẩu hoặc fragment."
        case .invalidDomain: return "Nhập tên miền hợp lệ (ví dụ example.com), không nhập URL, wildcard hoặc đường dẫn. IDN: dùng dạng Punycode."
        case .invalidCredentials: return "Nhập tên đăng nhập và mật khẩu AdGuard Home hợp lệ."
        case .invalidResponse: return "Phản hồi không đúng định dạng API AdGuard Home."
        case .responseTooLarge: return "Phản hồi vượt giới hạn an toàn của ứng dụng."
        case .http(401), .http(403): return "Máy chủ từ chối truy cập (401/403). Kiểm tra tài khoản quản trị và quyền."
        case .http(let code): return "Máy chủ trả HTTP \(code). Kiểm tra URL, phiên bản AdGuard Home và cấu hình TLS."
        case .duplicate: return "URL này đã được thêm. Hãy bật hoặc tắt bộ lọc hiện có."
        case .missingList: return "Không tìm thấy bộ lọc trên máy chủ. Hãy đồng bộ lại."
        case .customRulesUnavailable: return "Máy chủ không trả về danh sách quy tắc tùy chỉnh, nên ứng dụng không ghi đè."
        case .oppositeRule: return "Đã có quy tắc ngược lại cho domain này. Hãy gỡ quy tắc cũ trước khi thêm."
        case .staleList: return "Danh sách đã thay đổi trên máy chủ. Hãy đồng bộ và thử lại."
        case .disconnected: return "Chưa kết nối máy chủ AdGuard Home."
        case .invalidDNSResponse: return "Endpoint không trả về một phản hồi DNS-over-HTTPS hợp lệ cho truy vấn kiểm tra."
        case .intervalUnavailable: return "Máy chủ không trả lịch cập nhật; ứng dụng sẽ không ghi đè cấu hình chung."
        case .authRedirect: return "Endpoint chuyển hướng. Nhập URL HTTPS cuối cùng; ứng dụng không chuyển thông tin đăng nhập qua redirect."
        }
    }
}

enum Validation {
    static func httpsURL(_ raw: String, adminRoot: Bool = false) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.utf8.count <= 2048,
              let parts = URLComponents(string: trimmed),
              parts.scheme?.lowercased() == "https",
              let host = parts.host, !host.isEmpty,
              parts.user == nil, parts.password == nil, parts.fragment == nil,
              !adminRoot || parts.query == nil,
              let url = parts.url
        else { throw FilterError.invalidURL }
        return url
    }

    static func domain(_ raw: String) throws -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if value.hasSuffix(".") { value.removeLast() }
        guard value.utf8.count <= 253 else { throw FilterError.invalidDomain }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, labels.allSatisfy({ label in
            guard (1...63).contains(label.utf8.count), label.first != "-", label.last != "-" else { return false }
            return label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
        }), let tld = labels.last, tld.utf8.contains(where: { (97...122).contains($0) }) else {
            throw FilterError.invalidDomain
        }
        return value
    }

    static func credentials(_ user: String, _ pass: String) throws {
        guard !user.isEmpty, !user.contains(":"), !pass.isEmpty,
              !user.contains("\n"), !user.contains("\r"), !pass.contains("\n"), !pass.contains("\r")
        else { throw FilterError.invalidCredentials }
    }

    static func canonicalListURL(_ value: String) -> String {
        guard var parts = URLComponents(string: value) else { return value }
        parts.scheme = parts.scheme?.lowercased()
        parts.host = parts.host?.lowercased()
        if parts.scheme == "https" && parts.port == 443 { parts.port = nil }
        if parts.path.isEmpty { parts.path = "/" }
        return parts.string ?? value
    }
}

struct FilterPreset: Identifiable {
    let name: String
    let url: String
    let note: String
    var id: String { url }

    static let catalog: [FilterPreset] = [
        // MARK: - Ad Blocking Lists
        .init(name: "AdGuard DNS Filter", url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt", note: "Bộ lọc DNS chính thức, quảng cáo và tracking."),
        .init(name: "AdGuard Mobile Ads", url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/mobile.txt", note: "Chặn quảng cáo di động (toàn ứng dụng)"),
        .init(name: "OISD Small", url: "https://small.oisd.nl", note: "Gọn nhẹ, ưu tiên quảng cáo."),
        .init(name: "OISD Big", url: "https://big.oisd.nl", note: "Rộng hơn Small; không cần bật cả hai."),
        .init(name: "HaGeZi Multi Light", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt", note: "Bản nhẹ; hạn chế chặn nhầm."),
        .init(name: "HaGeZi Multi Normal", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt", note: "Bảo vệ rộng hơn; không cần thêm Multi Light."),

        // MARK: - Privacy & Tracking Protection
        .init(name: "EasyList", url: "https://easylist.to/easylist/easylist.txt", note: "Danh sách quảng cáo phổ biến (EasyList)"),
        .init(name: "Tracking Protection", url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tracking.txt", note: "Chặn trang theo dõi (Tracking)"),

        // MARK: - Security & Malware Protection
        .init(name: "Phishing Army Extended", url: "https://phishing.army/download/phishing_army_blocklist_extended.txt", note: "Chặn trang lừa đảo, phishing, malware"),
        .init(name: "URLhaus Malware", url: "https://urlhaus-api.abuse.ch/downloads/csv_recent/", note: "Chặn trang web chứa malware"),
        .init(name: "Cryptomining & Botnet", url: "https://raw.githubusercontent.com/jakejarvis/blocklists/master/blocklists/all.txt", note: "Chặn trang đào tiền mã hóa, botnet"),

        // MARK: - Vietnam-specific Protection
        .init(name: "VNPHISHING Blocklist", url: "https://raw.githubusercontent.com/kvm1419/vnphishing/main/phishing.txt", note: "Danh sách lừa đảo Tiếng Việt")
    ]
}

struct ServerFilter: Decodable, Equatable {
    let id: Int64
    let name: String
    let url: String
    let enabled: Bool
    let rulesCount: Int
    let lastUpdated: String?

    enum CodingKeys: String, CodingKey {
        case id, name, url, enabled
        case rulesCount = "rules_count"
        case lastUpdated = "last_updated"
    }
}

struct FilterItem: Identifiable, Equatable {
    let filter: ServerFilter
    let isAllow: Bool
    var id: String { "\(isAllow ? "allow" : "block"):\(filter.id)" }
}

struct FilterStatus: Decodable {
    let enabled: Bool
    let interval: Int?
    let filters: [ServerFilter]
    let whitelistFilters: [ServerFilter]
    // nil means the key was omitted, not an empty rules list.
    let userRules: [String]?

    enum CodingKeys: String, CodingKey {
        case enabled, interval, filters
        case whitelistFilters = "whitelist_filters"
        case userRules = "user_rules"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decode(Bool.self, forKey: .enabled)
        interval = try c.decodeIfPresent(Int.self, forKey: .interval)
        guard c.contains(.filters), c.contains(.whitelistFilters) else { throw FilterError.invalidResponse }
        filters = try c.decodeIfPresent([ServerFilter].self, forKey: .filters) ?? []
        whitelistFilters = try c.decodeIfPresent([ServerFilter].self, forKey: .whitelistFilters) ?? []
        if c.contains(.userRules) {
            userRules = try c.decodeIfPresent([String].self, forKey: .userRules) ?? []
        } else {
            userRules = nil
        }
    }

    var items: [FilterItem] {
        filters.map { FilterItem(filter: $0, isAllow: false) } +
        whitelistFilters.map { FilterItem(filter: $0, isAllow: true) }
    }

    var enabledCount: Int { items.filter { $0.filter.enabled }.count }
    var approximateRuleCount: Int64 {
        // Sum of reported rule counts, not the number of unique rules.
        items.lazy.filter { $0.filter.enabled }.reduce(Int64(0)) { total, item in
            let (next, overflow) = total.addingReportingOverflow(Int64(clamping: max(0, item.filter.rulesCount)))
            return overflow ? Int64.max : next
        }
    }

    func find(_ id: String) throws -> FilterItem {
        guard let item = items.first(where: { $0.id == id }) else { throw FilterError.missingList }
        return item
    }

    func containsURL(_ url: String, allow: Bool) -> Bool {
        let canonical = Validation.canonicalListURL(url)
        return items.contains { $0.isAllow == allow && Validation.canonicalListURL($0.filter.url) == canonical }
    }
}

enum DomainRule {
    static func make(_ domain: String, allow: Bool) throws -> String {
        (allow ? "@@||" : "||") + (try Validation.domain(domain)) + "^"
    }

    static func parse(_ rule: String) -> (domain: String, allow: Bool)? {
        let allow = rule.hasPrefix("@@||")
        guard allow || rule.hasPrefix("||"), rule.hasSuffix("^") else { return nil }
        let domain = String(rule.dropFirst(allow ? 4 : 2).dropLast())
        guard let canonical = try? make(domain, allow: allow), canonical == rule else { return nil }
        return (domain, allow)
    }

    static func adding(_ existing: [String], domain: String, allow: Bool) throws -> [String] {
        let item = try make(domain, allow: allow)
        let opposite = try make(domain, allow: !allow)
        if existing.contains(opposite) { throw FilterError.oppositeRule }
        if existing.contains(item) { return existing }
        return existing + [item]
    }

    static func removing(_ existing: [String], rule: String) -> [String] {
        guard parse(rule) != nil else { return existing }
        return existing.filter { $0 != rule }
    }
}

struct HostCheck: Decodable {
    struct AppliedRule: Decodable {
        let text: String?
        let filterListID: Int64?
        enum CodingKeys: String, CodingKey {
            case text
            case filterListID = "filter_list_id"
        }
    }
    let reason: String
    let rules: [AppliedRule]?

    var summary: String {
        if reason.hasPrefix("Filtered") { return "Máy chủ báo đã lọc/chặn" }
        if reason == "NotFilteredWhiteList" || reason == "NotFilteredAllowList" { return "Máy chủ báo được phép bởi ngoại lệ" }
        if reason == "NotFilteredNotFound" { return "Không khớp quy tắc chặn" }
        if reason.contains("Rewrite") { return "Có quy tắc thay đổi DNS" }
        return "Kết quả từ máy chủ"
    }
}

// GET /control/stats. Totals cover the server's own statistics retention period.
struct ServerStats: Decodable {
    struct DomainCount: Identifiable, Equatable {
        let domain: String
        let count: Int
        var id: String { domain }
    }

    let timeUnits: String
    let totalQueries: Int
    let blockedByFilters: Int
    let blockedBySafeBrowsing: Int
    let blockedByParental: Int
    let averageProcessingSeconds: Double
    let queriesSeries: [Int]
    let blockedSeries: [Int]
    let topBlockedDomains: [DomainCount]

    enum CodingKeys: String, CodingKey {
        case timeUnits = "time_units"
        case totalQueries = "num_dns_queries"
        case blockedByFilters = "num_blocked_filtering"
        case blockedBySafeBrowsing = "num_replaced_safebrowsing"
        case blockedByParental = "num_replaced_parental"
        case averageProcessingSeconds = "avg_processing_time"
        case queriesSeries = "dns_queries"
        case blockedSeries = "blocked_filtering"
        case topBlockedDomains = "top_blocked_domains"
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        // The two headline counters are required: never turn a wrong response into zeros.
        totalQueries = try c.decode(Int.self, forKey: .totalQueries)
        blockedByFilters = try c.decode(Int.self, forKey: .blockedByFilters)
        timeUnits = try c.decodeIfPresent(String.self, forKey: .timeUnits) ?? "hours"
        blockedBySafeBrowsing = try c.decodeIfPresent(Int.self, forKey: .blockedBySafeBrowsing) ?? 0
        blockedByParental = try c.decodeIfPresent(Int.self, forKey: .blockedByParental) ?? 0
        averageProcessingSeconds = try c.decodeIfPresent(Double.self, forKey: .averageProcessingSeconds) ?? 0
        queriesSeries = try c.decodeIfPresent([Int].self, forKey: .queriesSeries) ?? []
        blockedSeries = try c.decodeIfPresent([Int].self, forKey: .blockedSeries) ?? []
        let top = try c.decodeIfPresent([[String: Int]].self, forKey: .topBlockedDomains) ?? []
        topBlockedDomains = top.compactMap { entry in
            entry.first.map { DomainCount(domain: $0.key, count: $0.value) }
        }
    }

    // nil when there is nothing to divide by.
    var blockRate: Double? {
        totalQueries > 0 ? Double(blockedByFilters) / Double(totalQueries) : nil
    }

    var csv: String {
        var lines = ["metric,value",
                     "total_queries,\(totalQueries)",
                     "blocked_by_filters,\(blockedByFilters)",
                     "blocked_by_safebrowsing,\(blockedBySafeBrowsing)",
                     "blocked_by_parental,\(blockedByParental)",
                     "average_processing_ms,\(averageProcessingSeconds * 1000)",
                     "", "blocked_domain,count"]
        // Quote domains so a server-supplied value cannot add columns or spreadsheet formulas.
        lines += topBlockedDomains.map { item in
            let safe = item.domain.replacingOccurrences(of: "\"", with: "\"\"")
            let prefix = safe.first.map { "=+-@".contains($0) } == true ? "'" : ""
            return "\"\(prefix)\(safe)\",\(item.count)"
        }
        return lines.joined(separator: "\n")
    }
}

// Injectable transport makes API tests deterministic without live servers.
protocol HTTPTransport {
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse)
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

final class EphemeralTransport: HTTPTransport {
    private let session: URLSession
    private let maxBytes: Int

    init(maxBytes: Int = 2 * 1024 * 1024) {
        self.maxBytes = maxBytes
        let c = URLSessionConfiguration.ephemeral
        c.urlCache = nil
        c.requestCachePolicy = .reloadIgnoringLocalCacheData
        c.httpShouldSetCookies = false
        c.httpCookieStorage = nil
        c.urlCredentialStorage = nil
        c.timeoutIntervalForRequest = 25
        c.timeoutIntervalForResource = 120
        c.httpMaximumConnectionsPerHost = 2
        session = URLSession(configuration: c, delegate: NoRedirect(), delegateQueue: nil)
    }

    deinit { session.invalidateAndCancel() }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        #if canImport(Darwin)
        let (bytes, response) = try await session.bytes(for: request)
        defer { bytes.task.cancel() }
        guard let http = response as? HTTPURLResponse else { throw FilterError.invalidResponse }
        guard response.expectedContentLength <= Int64(maxBytes) else { throw FilterError.responseTooLarge }
        var data = Data()
        let estimate = max(0, Int(clamping: response.expectedContentLength))
        data.reserveCapacity(min(estimate, maxBytes))
        for try await byte in bytes {
            guard data.count < maxBytes else { throw FilterError.responseTooLarge }
            data.append(byte)
        }
        return (data, http)
        #else
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw FilterError.invalidResponse }
        guard data.count <= maxBytes else { throw FilterError.responseTooLarge }
        return (data, http)
        #endif
    }
}

struct AGHClient {
    let root: URL
    private let authorization: String
    private let transport: HTTPTransport

    init(root: URL, username: String, password: String, transport: HTTPTransport = EphemeralTransport()) throws {
        self.root = try Validation.httpsURL(root.absoluteString, adminRoot: true)
        try Validation.credentials(username, password)
        self.authorization = "Basic " + Data("\(username):\(password)".utf8).base64EncodedString()
        self.transport = transport
    }

    private func request(_ path: String, method: String = "GET", body: Data? = nil,
                         query: [URLQueryItem] = []) async throws -> Data {
        let endpoint = (["control"] + path.split(separator: "/").map(String.init)).reduce(root) {
            $0.appendingPathComponent($1)
        }
        guard var parts = URLComponents(url: endpoint, resolvingAgainstBaseURL: false) else { throw FilterError.invalidURL }
        if !query.isEmpty { parts.queryItems = query }
        guard let url = parts.url else { throw FilterError.invalidURL }
        var req = URLRequest(url: url)
        req.httpMethod = method
        req.setValue(authorization, forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.cachePolicy = .reloadIgnoringLocalCacheData
        if let body = body {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = body
        }
        let (data, response) = try await transport.send(req)
        if (300...399).contains(response.statusCode) { throw FilterError.authRedirect }
        guard (200...299).contains(response.statusCode) else { throw FilterError.http(response.statusCode) }
        return data
    }

    private func decode<T: Decodable>(_ type: T.Type, _ data: Data) throws -> T {
        do { return try JSONDecoder().decode(type, from: data) }
        catch { throw FilterError.invalidResponse }
    }

    private func post<T: Encodable>(_ path: String, _ body: T) async throws -> Data {
        try await request(path, method: "POST", body: JSONEncoder().encode(body))
    }

    func status() async throws -> FilterStatus {
        let data = try await request("filtering/status")
        return try decode(FilterStatus.self, data)
    }

    func stats() async throws -> ServerStats {
        let data = try await request("stats")
        return try decode(ServerStats.self, data)
    }

    func setFilteringEnabled(_ enabled: Bool, preservingInterval interval: Int) async throws {
        struct Body: Encodable { let enabled: Bool; let interval: Int }
        _ = try await post("filtering/config", Body(enabled: enabled, interval: interval))
    }

    func addList(name: String, url: URL, allow: Bool) async throws {
        struct Body: Encodable { let name: String; let url: String; let whitelist: Bool }
        let validated = try Validation.httpsURL(url.absoluteString)
        _ = try await post("filtering/add_url", Body(name: name, url: validated.absoluteString, whitelist: allow))
    }

    func setEnabled(_ item: FilterItem, enabled: Bool) async throws {
        struct Details: Encodable { let name: String; let url: String; let enabled: Bool }
        struct Body: Encodable { let url: String; let whitelist: Bool; let data: Details }
        // Retain the server's existing name and URL rather than rewriting its configuration.
        let f = item.filter
        _ = try await post("filtering/set_url", Body(url: f.url, whitelist: item.isAllow, data: Details(name: f.name, url: f.url, enabled: enabled)))
    }

    func remove(_ item: FilterItem) async throws {
        struct Body: Encodable { let url: String; let whitelist: Bool }
        _ = try await post("filtering/remove_url", Body(url: item.filter.url, whitelist: item.isAllow))
    }

    func refresh(allow: Bool) async throws -> Int {
        struct Body: Encodable { let whitelist: Bool }
        struct Result: Decodable { let updated: Int }
        let data = try await post("filtering/refresh", Body(whitelist: allow))
        return try decode(Result.self, data).updated
    }

    func setRules(_ rules: [String]) async throws {
        struct Body: Encodable { let rules: [String] }
        _ = try await post("filtering/set_rules", Body(rules: rules))
    }

    func check(_ domain: String, qtype: String) async throws -> HostCheck {
        let host = try Validation.domain(domain)
        let data = try await request("filtering/check_host", query: [
            URLQueryItem(name: "name", value: host),
            URLQueryItem(name: "qtype", value: qtype == "AAAA" ? "AAAA" : "A")
        ])
        return try decode(HostCheck.self, data)
    }
}

struct DNSProbeResult {
    let milliseconds: Double
    let rcode: Int
    let answers: Int
}

enum DNSProbe {
    // RFC 8484 wire format, ID=0, recursion desired, QDCOUNT=1, example.com A IN.
    static let query = Data([0,0,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1])

    static func parse(_ payload: Data) throws -> (rcode: Int, answers: Int) {
        let octets = [UInt8](payload.prefix(12))
        guard octets.count == 12, octets[0] == 0, octets[1] == 0,
              octets[2] & 0x80 != 0, octets[2] & 0x78 == 0,
              octets[2] & 0x02 == 0, octets[4] == 0, octets[5] == 1
        else { throw FilterError.invalidDNSResponse }
        // Require the echoed question; a truncated header alone is not a valid test answer.
        guard payload.count >= query.count, payload.dropFirst(12).prefix(query.count - 12).elementsEqual(query.dropFirst(12))
        else { throw FilterError.invalidDNSResponse }
        let answerCount = (Int(octets[6]) << 8) | Int(octets[7])
        // Every answer RR minimally needs root label, type, class, TTL and RDLENGTH (11 bytes).
        guard answerCount <= (payload.count - query.count) / 11 else { throw FilterError.invalidDNSResponse }
        return (Int(octets[3] & 0x0f), answerCount)
    }

    static func run(url: URL, transport: HTTPTransport = EphemeralTransport(maxBytes: 65535)) async throws -> DNSProbeResult {
        let endpoint = try Validation.httpsURL(url.absoluteString)
        var req = URLRequest(url: endpoint)
        req.httpMethod = "POST"
        req.httpBody = query
        req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        let start = ProcessInfo.processInfo.systemUptime
        let (data, response) = try await transport.send(req)
        let duration = (ProcessInfo.processInfo.systemUptime - start) * 1000
        guard response.statusCode == 200 else { throw FilterError.http(response.statusCode) }
        let contentType = response.value(forHTTPHeaderField: "Content-Type")?.lowercased() ?? ""
        guard let mediaType = contentType.split(separator: ";").first,
              String(mediaType).trimmingCharacters(in: .whitespaces) == "application/dns-message"
        else { throw FilterError.invalidDNSResponse }
        let result = try parse(data)
        return DNSProbeResult(milliseconds: duration, rcode: result.rcode, answers: result.answers)
    }
}
