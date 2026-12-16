import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// Reads what the installed signature grants. Re-signing tools often rename or drop App Groups and bundle IDs.
enum SigningInfo {
    static let appGroupKey = "com.apple.security.application-groups"
    static let networkKey = "com.apple.developer.networking.networkextension"

    /// Entitlements listed in an `embedded.mobileprovision` (a signed container around an XML plist).
    static func entitlements(inProfile data: Data) -> [String: Any]? {
        guard let start = data.range(of: Data("<?xml".utf8)),
              let end = data.range(of: Data("</plist>".utf8), in: start.lowerBound..<data.endIndex) else { return nil }
        let xml = data.subdata(in: start.lowerBound..<end.upperBound)
        let plist = (try? PropertyListSerialization.propertyList(from: xml, options: [], format: nil)) as? [String: Any]
        return plist?["Entitlements"] as? [String: Any]
    }

    static func entitlements(of bundle: Bundle) -> [String: Any]? {
        let url = bundle.bundleURL.appendingPathComponent("embedded.mobileprovision")
        guard let data = try? Data(contentsOf: url) else { return nil }
        return entitlements(inProfile: data)
    }

    /// Order matters: app and extension must arrive at the same group.
    static func appGroupCandidates(preferred: String?, configured: String, declared: [String]) -> [String] {
        let renamed = declared.filter { $0.contains(configured) }.sorted()
        var seen: Set<String> = []
        return ([preferred, configured].compactMap { $0 } + renamed + declared.sorted())
            .filter { !$0.isEmpty && !$0.contains("$(") && seen.insert($0).inserted }
    }

    static func declaredAppGroups(of bundle: Bundle) -> [String] {
        let renamed = bundle.object(forInfoDictionaryKey: "ALTAppGroups") as? [String] ?? []
        return renamed + (entitlements(of: bundle)?[appGroupKey] as? [String] ?? [])
    }

    /// First candidate that iOS actually opens for this process.
    static func sharedContainer(preferred: String? = nil, bundle: Bundle = .main) -> (group: String, url: URL)? {
        let configured = bundle.object(forInfoDictionaryKey: "LocalFilterAppGroup") as? String ?? ""
        for group in appGroupCandidates(preferred: preferred, configured: configured, declared: declaredAppGroups(of: bundle)) {
            if let url = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: group) {
                return (group, url)
            }
        }
        return nil
    }

    static func tunnelExtension(in bundle: Bundle = .main) -> Bundle? {
        guard let plugins = bundle.builtInPlugInsURL else { return nil }
        return Bundle(url: plugins.appendingPathComponent("DNSFilterTunnel.appex"))
    }
}

private struct LocalFilterCacheHeader: Codable {
    var info: LocalFilterCacheInfo
    var checksum: UInt64
}

actor LocalFilterStore {
    static let maximumListBytes = 32 * 1024 * 1024
    static let maximumCollectionBytes = 64 * 1024 * 1024
    static let maximumLogEntries = 300

    private let directory: URL
    private let transport: HTTPTransport
    private var updating: Set<UUID> = []
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    init(directory: URL, transport: HTTPTransport = EphemeralTransport(maxBytes: LocalFilterStore.maximumListBytes)) throws {
        self.directory = directory
        self.transport = transport
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        #if os(iOS)
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUntilFirstUserAuthentication], ofItemAtPath: directory.path)
        #endif
    }

    func loadConfiguration() throws -> LocalFilterConfiguration {
        let url = directory.appendingPathComponent("configuration.json")
        guard FileManager.default.fileExists(atPath: url.path) else { return LocalFilterConfiguration() }
        return try validated(decoder.decode(LocalFilterConfiguration.self, from: boundedRead(url, maximum: 4 * 1024 * 1024)))
    }

    func saveConfiguration(_ value: LocalFilterConfiguration) throws {
        let data = try encoder.encode(validated(value))
        guard data.count <= 4 * 1024 * 1024 else { throw LocalFilterError.oversizedCollection }
        try atomicWrite(data, to: directory.appendingPathComponent("configuration.json"))
    }

    func addRemoteList(name: String, url: String) async throws -> LocalFilterList {
        let name = try normalizedName(name)
        let url = try normalizedURL(url)
        guard !(try loadConfiguration()).lists.contains(where: { $0.url == url }) else { throw FilterError.duplicate }
        let downloaded = try await download(url)
        // The actor is reentrant while downloading. Never persist the pre-await config.
        var config = try loadConfiguration()
        guard !config.lists.contains(where: { $0.url == url }) else { throw FilterError.duplicate }
        let list = LocalFilterList(name: name, url: url)
        try writeCache(id: list.id, text: downloaded.text, info: downloaded.info)
        config.lists.append(list)
        do { try saveConfiguration(config) } catch {
            try? FileManager.default.removeItem(at: cacheURL(list.id))
            throw error
        }
        return list
    }

    func importList(name: String, data: Data) throws -> LocalFilterList {
        let name = try normalizedName(name)
        let parsed = try parse(data)
        var config = try loadConfiguration()
        // Compare exact text without keeping all existing file imports in memory.
        for list in config.lists where list.url == nil {
            if try readCache(id: list.id).text == parsed.text { throw FilterError.duplicate }
        }
        let list = LocalFilterList(name: name)
        try writeCache(id: list.id, text: parsed.text, info: parsed.info)
        config.lists.append(list)
        do { try saveConfiguration(config) } catch {
            try? FileManager.default.removeItem(at: cacheURL(list.id))
            throw error
        }
        return list
    }

    func removeList(id: UUID) throws {
        var config = try loadConfiguration()
        guard config.lists.contains(where: { $0.id == id }) else { throw FilterError.missingList }
        config.lists.removeAll { $0.id == id }
        try saveConfiguration(config)
        let url = cacheURL(id)
        if FileManager.default.fileExists(atPath: url.path) { try FileManager.default.removeItem(at: url) }
    }

    func setListEnabled(id: UUID, enabled: Bool) throws {
        var config = try loadConfiguration()
        guard let index = config.lists.firstIndex(where: { $0.id == id }) else { throw FilterError.missingList }
        if enabled { _ = try readCache(id: id) }
        config.lists[index].enabled = enabled
        try saveConfiguration(config)
    }

    func setRules(blacklist: [String], whitelist: [String]) throws {
        var config = try loadConfiguration()
        config.blacklist = try normalizedDomains(blacklist)
        config.whitelist = try normalizedDomains(whitelist)
        try saveConfiguration(config)
    }

    func setUpdateInterval(hours: Int) throws {
        guard [6, 12, 24].contains(hours) else { throw LocalFilterError.invalidInterval }
        var config = try loadConfiguration()
        config.updateIntervalHours = hours
        try saveConfiguration(config)
    }

    func setUpstream(url: String) throws {
        let url = try validatedUpstream(url)
        var config = try loadConfiguration()
        config.upstreamURL = url
        try saveConfiguration(config)
    }

    func cacheInfo(id: UUID) throws -> LocalFilterCacheInfo? {
        let url = cacheURL(id)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard let data = try handle.read(upToCount: 4096), let end = data.firstIndex(of: 10) else {
            throw LocalFilterError.corruptCache
        }
        return try decodeInfo(Data(data[..<end]))
    }

    func refresh(force: Bool) async -> [String] {
        var errors: [String] = []
        do {
            let snapshot = try loadConfiguration()
            for list in snapshot.lists where list.url != nil && (force || list.enabled) {
                guard !updating.contains(list.id), let url = list.url else { continue }
                do {
                    if !force, let info = try? cacheInfo(id: list.id),
                       Date().timeIntervalSince(info.lastUpdated) < Double(snapshot.updateIntervalHours * 3600) {
                        continue
                    }
                    updating.insert(list.id)
                    defer { updating.remove(list.id) }
                    let downloaded = try await download(url)
                    let current = try loadConfiguration()
                    guard let stillInstalled = current.lists.first(where: { $0.id == list.id }),
                          stillInstalled.url == url, force || stillInstalled.enabled else { continue }
                    try writeCache(id: list.id, text: downloaded.text, info: downloaded.info)
                } catch {
                    errors.append("\(list.name): \(error.localizedDescription)")
                }
            }
        } catch {
            errors.append(error.localizedDescription)
        }
        return errors
    }

    func loadEngine() throws -> LocalRuleEngine {
        let config = try loadConfiguration()
        var engine = try LocalRuleEngine(config: config, texts: [])
        var loadedBytes = 0
        for list in config.lists where list.enabled {
            guard FileManager.default.fileExists(atPath: cacheURL(list.id).path) else {
                throw LocalFilterError.missingCache(list.name)
            }
            let cached = try readCache(id: list.id)
            loadedBytes += cached.text.utf8.count
            guard loadedBytes <= Self.maximumCollectionBytes else { throw LocalFilterError.oversizedCollection }
            // One source at a time: don't retain every full list beside the compact index.
            try engine.append(text: cached.text)
        }
        engine.prepare()
        return engine
    }

    func readTelemetry() throws -> LocalDNSTelemetry {
        let url = directory.appendingPathComponent("telemetry.json")
        guard FileManager.default.fileExists(atPath: url.path) else { return LocalDNSTelemetry() }
        let value = try decoder.decode(LocalDNSTelemetry.self, from: boundedRead(url, maximum: 1024 * 1024))
        try validateTelemetry(value)
        return value
    }

    func writeTelemetry(_ value: LocalDNSTelemetry) throws {
        var value = value
        value.logs = Array(value.logs.suffix(Self.maximumLogEntries))
        try validateTelemetry(value)
        let data = try encoder.encode(value)
        guard data.count <= 1024 * 1024 else { throw LocalFilterError.corruptTelemetry }
        try atomicWrite(data, to: directory.appendingPathComponent("telemetry.json"))
    }

    func clearTelemetry() throws {
        try writeTelemetry(LocalDNSTelemetry())
    }

    private func validateTelemetry(_ value: LocalDNSTelemetry) throws {
        guard value.totalQueries >= 0, value.blockedQueries >= 0, value.failedQueries >= 0,
              value.blockedQueries <= value.totalQueries, value.failedQueries <= value.totalQueries,
              value.ruleCount >= 0, value.logs.count <= Self.maximumLogEntries,
              value.logs.allSatisfy({ ["allowed", "blocked", "error"].contains($0.result) && $0.domain.utf8.count <= 253 }) else {
            throw LocalFilterError.corruptTelemetry
        }
    }

    private func download(_ raw: String) async throws -> (text: String, info: LocalFilterCacheInfo) {
        let url = try Validation.httpsURL(raw)
        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        request.setValue("text/plain, application/octet-stream;q=0.8, */*;q=0.1", forHTTPHeaderField: "Accept")
        let (data, response) = try await transport.send(request)
        guard (200...299).contains(response.statusCode) else { throw FilterError.http(response.statusCode) }
        guard let responseURL = response.url,
              Validation.canonicalListURL(responseURL.absoluteString) == Validation.canonicalListURL(url.absoluteString) else {
            throw FilterError.authRedirect
        }
        let mime = response.mimeType?.lowercased() ?? ""
        guard !mime.contains("html"), !mime.contains("json"), !mime.contains("xml") else {
            throw LocalFilterError.unsupportedContent
        }
        return try parse(data)
    }

    private func parse(_ data: Data) throws -> (text: String, info: LocalFilterCacheInfo) {
        guard data.count <= Self.maximumListBytes else { throw LocalFilterError.oversizedList }
        guard let text = String(data: data, encoding: .utf8), !text.utf8.contains(0) else {
            throw LocalFilterError.invalidEncoding
        }
        let rules = try LocalRuleEngine(config: LocalFilterConfiguration(), texts: [text])
        guard rules.ruleCount > 0 else { throw LocalFilterError.unsupportedContent }
        return (text, LocalFilterCacheInfo(lastUpdated: Date(), acceptedRules: rules.ruleCount, unsupportedRules: rules.unsupportedRules))
    }

    private func cacheURL(_ id: UUID) -> URL {
        directory.appendingPathComponent(id.uuidString + ".rules")
    }

    private func writeCache(id: UUID, text: String, info: LocalFilterCacheInfo) throws {
        // A single atomic file commits metadata and content together. A failed download
        // never changes either half of the previous known-good cache.
        let header = LocalFilterCacheHeader(info: info, checksum: checksum(text.utf8))
        var data = try encoder.encode(header)
        data.reserveCapacity(data.count + 1 + text.utf8.count)
        data.append(10)
        data.append(contentsOf: text.utf8)
        try atomicWrite(data, to: cacheURL(id))
    }

    private func readCache(id: UUID) throws -> (text: String, info: LocalFilterCacheInfo) {
        let data = try boundedRead(cacheURL(id), maximum: Self.maximumListBytes + 4096)
        guard let end = data.prefix(4096).firstIndex(of: 10) else { throw LocalFilterError.corruptCache }
        let header = try decoder.decode(LocalFilterCacheHeader.self, from: Data(data[..<end]))
        _ = try decodeInfo(Data(data[..<end]))
        let body = data[data.index(after: end)...]
        guard body.count <= Self.maximumListBytes, checksum(body) == header.checksum,
              let text = String(data: body, encoding: .utf8), !text.utf8.contains(0) else {
            throw LocalFilterError.corruptCache
        }
        return (text, header.info)
    }

    private func decodeInfo(_ data: Data) throws -> LocalFilterCacheInfo {
        let info = try decoder.decode(LocalFilterCacheHeader.self, from: data).info
        guard info.acceptedRules > 0, info.unsupportedRules >= 0 else { throw LocalFilterError.corruptCache }
        return info
    }

    // Integrity check, not authentication. Detect damaged cache bytes without building
    // a second full rule engine while the running engine is still resident.
    private func checksum<Bytes: Sequence>(_ bytes: Bytes) -> UInt64 where Bytes.Element == UInt8 {
        var hash: UInt64 = 14695981039346656037
        for byte in bytes { hash = (hash ^ UInt64(byte)) &* 1099511628211 }
        return hash
    }

    private func boundedRead(_ url: URL, maximum: Int) throws -> Data {
        let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard size <= maximum else { throw LocalFilterError.oversizedList }
        let data = try Data(contentsOf: url, options: .mappedIfSafe)
        guard data.count <= maximum else { throw LocalFilterError.oversizedList }
        return data
    }

    private func atomicWrite(_ data: Data, to url: URL) throws {
        #if os(iOS)
        try data.write(to: url, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
        #else
        try data.write(to: url, options: .atomic)
        #endif
    }

    private func normalizedName(_ name: String) throws -> String {
        let name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty, name.count <= 120, !name.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) }) else {
            throw LocalFilterError.invalidName
        }
        return name
    }

    private func normalizedURL(_ value: String) throws -> String {
        Validation.canonicalListURL(try Validation.httpsURL(value).absoluteString)
    }

    private func normalizedDomains(_ values: [String]) throws -> [String] {
        var seen: Set<String> = []
        return try values.map { try Validation.domain($0) }.filter { seen.insert($0).inserted }
    }

    private func validated(_ value: LocalFilterConfiguration) throws -> LocalFilterConfiguration {
        var value = value
        guard [6, 12, 24].contains(value.updateIntervalHours) else { throw LocalFilterError.invalidInterval }
        value.upstreamURL = try validatedUpstream(value.upstreamURL)
        value.blacklist = try normalizedDomains(value.blacklist)
        value.whitelist = try normalizedDomains(value.whitelist)
        var ids: Set<UUID> = []
        var urls: Set<String> = []
        for index in value.lists.indices {
            guard ids.insert(value.lists[index].id).inserted else { throw FilterError.duplicate }
            value.lists[index].name = try normalizedName(value.lists[index].name)
            if let raw = value.lists[index].url {
                let url = try normalizedURL(raw)
                guard urls.insert(url).inserted else { throw FilterError.duplicate }
                value.lists[index].url = url
            }
        }
        return value
    }

    private func validatedUpstream(_ raw: String) throws -> String {
        guard let url = try? Validation.httpsURL(raw), var host = URLComponents(url: url, resolvingAgainstBaseURL: false)?.host else {
            throw LocalFilterError.invalidUpstream
        }
        if host.hasPrefix("["), host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
        guard Self.isIPv4(host) || Self.isIPv6(host) else { throw LocalFilterError.invalidUpstream }
        return Validation.canonicalListURL(url.absoluteString)
    }

    private static func isIPv4(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts.allSatisfy {
            !$0.isEmpty && $0.count <= 3 && ($0.count == 1 || $0.first != "0") &&
            $0.utf8.allSatisfy { (48...57).contains($0) } && (Int($0) ?? 256) <= 255
        }
    }

    private static func isIPv6(_ value: String) -> Bool {
        guard value.contains(":"), !value.contains("%") else { return false }
        let halves = value.components(separatedBy: "::")
        guard halves.count <= 2 else { return false }
        var groups = 0
        for (halfIndex, half) in halves.enumerated() {
            if half.isEmpty { continue }
            let parts = half.split(separator: ":", omittingEmptySubsequences: false)
            for (index, part) in parts.enumerated() {
                if part.contains(".") {
                    guard halfIndex == halves.count - 1, index == parts.count - 1, isIPv4(String(part)) else { return false }
                    groups += 2
                } else {
                    guard (1...4).contains(part.count), part.utf8.allSatisfy({
                        (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0)
                    }) else { return false }
                    groups += 1
                }
            }
        }
        return halves.count == 2 ? groups < 8 : groups == 8
    }
}
