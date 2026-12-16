import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import DNSFilterCore

private actor LocalListTransport: HTTPTransport {
    struct Reply {
        var text: String
        var status: Int = 200
        var mime: String = "text/plain"
    }
    private var replies: [Reply]
    private var requestCount = 0

    init(_ replies: [Reply] = []) { self.replies = replies }

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requestCount += 1
        guard !replies.isEmpty else { throw URLError(.notConnectedToInternet) }
        let reply = replies.removeFirst()
        return (Data(reply.text.utf8), HTTPURLResponse(url: request.url!, statusCode: reply.status,
            httpVersion: "HTTP/1.1", headerFields: ["Content-Type": reply.mime])!)
    }

    func count() -> Int { requestCount }
}

// Continuations make the network-await race deterministic, without sleeps or sockets.
private actor PausedLocalListTransport: HTTPTransport {
    private var requested = false
    private var observer: CheckedContinuation<Void, Never>?
    private var response: CheckedContinuation<String, Never>?

    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requested = true
        observer?.resume()
        observer = nil
        let text = await withCheckedContinuation { response = $0 }
        return (Data(text.utf8), HTTPURLResponse(url: request.url!, statusCode: 200,
            httpVersion: "HTTP/1.1", headerFields: ["Content-Type": "text/plain"])!)
    }

    func waitForRequest() async {
        if !requested { await withCheckedContinuation { observer = $0 } }
    }

    func finish(_ text: String) {
        response?.resume(returning: text)
        response = nil
    }
}

final class LocalFilterTests: XCTestCase {
    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("LocalFilterTests-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try FileManager.default.removeItem(at: url) }
        return url
    }

    func testSupportedRulesDeduplicationAndSuffixBoundaries() throws {
        let text = """
        \u{FEFF}! Comment
        [Adblock Plus 2.0]
        ||Ads.Example.COM^
        ads.example.com
        0.0.0.0 tracker.example.com alias.example.com # hosts comment
        127.0.0.1 ads.example.com
        :: ipv6.example.com
        @@||safe.ads.example.com^
        # Another comment
        """
        let engine = try LocalRuleEngine(config: LocalFilterConfiguration(), texts: [text, text])
        XCTAssertEqual(engine.ruleCount, 5)
        XCTAssertEqual(engine.unsupportedRules, 0)
        XCTAssertEqual(engine.match(domain: "Ads.Example.COM."), .blocked)
        XCTAssertEqual(engine.match(domain: "deep.ads.example.com"), .blocked)
        XCTAssertEqual(engine.match(domain: "notads.example.com"), .allowed)
        XCTAssertEqual(engine.match(domain: "ads.example.com.evil.org"), .allowed)
        XCTAssertEqual(engine.match(domain: "child.safe.ads.example.com"), .allowed)
        XCTAssertEqual(engine.match(domain: "tracker.example.com"), .blocked)
        XCTAssertEqual(engine.match(domain: "alias.example.com"), .blocked)
        XCTAssertEqual(engine.match(domain: "ipv6.example.com"), .blocked)
    }

    func testWhitelistOverridesBlacklistAndListRulesAtAnyDepth() throws {
        var config = LocalFilterConfiguration()
        config.blacklist = ["blocked.example.com", "safe.blocked.example.com", "child.allow.example.com"]
        config.whitelist = ["safe.blocked.example.com", "allow.example.com"]
        let engine = try LocalRuleEngine(config: config, texts: ["||allow.example.com^\n@@||blocked.example.com^"])
        XCTAssertEqual(engine.match(domain: "safe.blocked.example.com"), .allowed)
        XCTAssertEqual(engine.match(domain: "blocked.example.com"), .allowed)
        XCTAssertEqual(engine.match(domain: "deep.child.allow.example.com"), .allowed)
    }

    func testUnsupportedSyntaxIsCountedAndNeverPartiallyInstalled() throws {
        let text = """
        ||good.example^
        ||bad.example^$important
        ||bad.example^$dnsrewrite=NOERROR;A;1.2.3.4
        @@||bad.example^$client=1.2.3.4
        bad.example##.banner
        bad.example#@#.banner
        /tracking[0-9]+/
        *.bad.example
        https://bad.example/path
        192.168.1.1 bad.example
        0.0.0.0 partial.example invalid
        || spaced.example^
        """
        let engine = try LocalRuleEngine(config: LocalFilterConfiguration(), texts: [text])
        XCTAssertEqual(engine.ruleCount, 1)
        XCTAssertEqual(engine.unsupportedRules, 11)
        XCTAssertEqual(engine.match(domain: "bad.example"), .allowed)
        XCTAssertEqual(engine.match(domain: "partial.example"), .allowed)
        XCTAssertEqual(engine.match(domain: "spaced.example"), .allowed)
    }

    func testBinaryIndexMatchesAnIndependentSuffixOracle() throws {
        let domains = (0..<500).map { "host\($0).example.com" }
        let engine = try LocalRuleEngine(config: LocalFilterConfiguration(), texts: [domains.reversed().joined(separator: "\n")])
        XCTAssertEqual(engine.ruleCount, domains.count)
        let candidates = domains + domains.map { "sub." + $0 } + ["host500.example.com", "xhost12.example.com", "example.com", "host1.example.com.invalid"]
        for candidate in candidates {
            let expected = domains.contains { candidate == $0 || candidate.hasSuffix("." + $0) }
            XCTAssertEqual(engine.match(domain: candidate), expected ? .blocked : .allowed, candidate)
        }
    }

    func testOfflineImportPersistsConfigurationRulesAndMetadata() async throws {
        let directory = try directory()
        let transport = LocalListTransport()
        let store = try LocalFilterStore(directory: directory, transport: transport)
        let initial = try await store.loadConfiguration()
        XCTAssertTrue(initial.lists.isEmpty)
        let list = try await store.importList(name: " Hosts ", data: Data("0.0.0.0 ads.example\n||ignored.example^$important\n".utf8))
        try await store.setRules(blacklist: [" Extra.Example. ", "extra.example"], whitelist: ["safe.ads.example"])
        try await store.setUpdateInterval(hours: 12)
        try await store.setUpstream(url: "https://[2606:4700:4700::1111]/dns-query")
        let reopened = try LocalFilterStore(directory: directory, transport: transport)
        let config = try await reopened.loadConfiguration()
        let info = try await reopened.cacheInfo(id: list.id)
        let engine = try await reopened.loadEngine()
        XCTAssertEqual(config.lists.first?.name, "Hosts")
        XCTAssertEqual(config.blacklist, ["extra.example"])
        XCTAssertEqual(config.updateIntervalHours, 12)
        XCTAssertEqual(info?.acceptedRules, 1)
        XCTAssertEqual(info?.unsupportedRules, 1)
        XCTAssertEqual(engine.match(domain: "ads.example"), .blocked)
        XCTAssertEqual(engine.match(domain: "safe.ads.example"), .allowed)
        XCTAssertEqual(engine.match(domain: "extra.example"), .blocked)
        let count = await transport.count()
        XCTAssertEqual(count, 0)
    }

    func testMalformedImportsLeaveConfigurationEmpty() async throws {
        let store = try LocalFilterStore(directory: directory(), transport: LocalListTransport())
        for data in [Data([0xff, 0xfe]), Data("example.com\0".utf8), Data("<html>failure</html>".utf8), Data("! comment only\n".utf8), Data("||x.example^$important".utf8)] {
            do { _ = try await store.importList(name: "Invalid", data: data); XCTFail("Accepted invalid input") }
            catch { }
        }
        let config = try await store.loadConfiguration()
        XCTAssertTrue(config.lists.isEmpty)
    }

    func testDuplicateImportsAndCanonicalRemoteURLsAreRejected() async throws {
        let transport = LocalListTransport([.init(text: "remote.example")])
        let store = try LocalFilterStore(directory: directory(), transport: transport)
        let data = Data("file.example".utf8)
        _ = try await store.importList(name: "One", data: data)
        do { _ = try await store.importList(name: "Two", data: data); XCTFail("Duplicate import") } catch { }
        _ = try await store.addRemoteList(name: "Remote", url: "https://LISTS.example:443")
        do { _ = try await store.addRemoteList(name: "Duplicate", url: "https://lists.example/"); XCTFail("Duplicate URL") } catch { }
        let count = await transport.count()
        XCTAssertEqual(count, 1)
        let config = try await store.loadConfiguration()
        XCTAssertEqual(config.lists.count, 2)
    }

    func testFailedUpdatesRetainGoodCacheAndTimestamp() async throws {
        let transport = LocalListTransport([
            .init(text: "old.example"), .init(text: "failure", status: 503),
            .init(text: "||new.example^$important"), .init(text: "<html>new.example</html>", mime: "text/html")
        ])
        let store = try LocalFilterStore(directory: directory(), transport: transport)
        let list = try await store.addRemoteList(name: "Remote", url: "https://lists.example/filter.txt")
        let original = try await store.cacheInfo(id: list.id)
        for _ in 0..<4 {
            let errors = await store.refresh(force: true)
            XCTAssertEqual(errors.count, 1)
            let info = try await store.cacheInfo(id: list.id)
            let engine = try await store.loadEngine()
            XCTAssertEqual(info, original)
            XCTAssertEqual(engine.match(domain: "old.example"), .blocked)
            XCTAssertEqual(engine.match(domain: "new.example"), .allowed)
        }
    }

    func testHTTPRedirectIsNotAcceptedAsAList() async throws {
        let store = try LocalFilterStore(directory: directory(), transport: LocalListTransport([.init(text: "ads.example", status: 302)]))
        do { _ = try await store.addRemoteList(name: "Redirect", url: "https://lists.example/"); XCTFail("Accepted redirect") } catch { }
        let config = try await store.loadConfiguration()
        XCTAssertTrue(config.lists.isEmpty)
    }

    func testFreshAndDisabledListsAreSkippedUnlessForced() async throws {
        let transport = LocalListTransport([.init(text: "old.example"), .init(text: "new.example")])
        let store = try LocalFilterStore(directory: directory(), transport: transport)
        let list = try await store.addRemoteList(name: "Remote", url: "https://lists.example/")
        for hours in [6, 12, 24] {
            try await store.setUpdateInterval(hours: hours)
            let errors = await store.refresh(force: false)
            XCTAssertTrue(errors.isEmpty)
        }
        var count = await transport.count()
        XCTAssertEqual(count, 1)
        try await store.setListEnabled(id: list.id, enabled: false)
        let skipped = await store.refresh(force: false)
        XCTAssertTrue(skipped.isEmpty)
        count = await transport.count()
        XCTAssertEqual(count, 1)
        let refreshed = await store.refresh(force: true)
        XCTAssertTrue(refreshed.isEmpty)
        try await store.setListEnabled(id: list.id, enabled: true)
        let engine = try await store.loadEngine()
        XCTAssertEqual(engine.match(domain: "new.example"), .blocked)
        XCTAssertEqual(engine.match(domain: "old.example"), .allowed)
    }

    func testDueEnabledListRefreshesWithoutForce() async throws {
        let directory = try directory()
        let transport = LocalListTransport([.init(text: "old.example"), .init(text: "new.example")])
        let store = try LocalFilterStore(directory: directory, transport: transport)
        let list = try await store.addRemoteList(name: "Remote", url: "https://lists.example/")
        let cache = directory.appendingPathComponent(list.id.uuidString + ".rules")
        var data = try Data(contentsOf: cache)
        let newline = try XCTUnwrap(data.firstIndex(of: 10))
        var header = try XCTUnwrap(JSONSerialization.jsonObject(with: data[..<newline]) as? [String: Any])
        var info = try XCTUnwrap(header["info"] as? [String: Any])
        info["lastUpdated"] = Date().addingTimeInterval(-25 * 3600).timeIntervalSinceReferenceDate
        header["info"] = info
        var replacement = try JSONSerialization.data(withJSONObject: header)
        replacement.append(10)
        replacement.append(data[data.index(after: newline)...])
        data = replacement
        try data.write(to: cache, options: .atomic)
        let errors = await store.refresh(force: false)
        XCTAssertTrue(errors.isEmpty)
        let engine = try await store.loadEngine()
        XCTAssertEqual(engine.match(domain: "new.example"), .blocked)
    }

    func testConfigurationChangesDuringDownloadAreNotLost() async throws {
        let transport = PausedLocalListTransport()
        let store = try LocalFilterStore(directory: directory(), transport: transport)
        let addition = Task { try await store.addRemoteList(name: "Remote", url: "https://lists.example/") }
        await transport.waitForRequest()
        try await store.setRules(blacklist: ["concurrent.example"], whitelist: [])
        try await store.setUpdateInterval(hours: 6)
        await transport.finish("downloaded.example")
        _ = try await addition.value
        let config = try await store.loadConfiguration()
        XCTAssertEqual(config.blacklist, ["concurrent.example"])
        XCTAssertEqual(config.updateIntervalHours, 6)
        XCTAssertEqual(config.lists.count, 1)
    }

    func testRemovedListIsNotResurrectedByInflightRefresh() async throws {
        let directory = try directory()
        let initial = try LocalFilterStore(directory: directory, transport: LocalListTransport([.init(text: "old.example")]))
        let list = try await initial.addRemoteList(name: "Remote", url: "https://lists.example/")
        let transport = PausedLocalListTransport()
        let store = try LocalFilterStore(directory: directory, transport: transport)
        let refresh = Task { await store.refresh(force: true) }
        await transport.waitForRequest()
        try await store.removeList(id: list.id)
        await transport.finish("new.example")
        let errors = await refresh.value
        XCTAssertTrue(errors.isEmpty)
        let config = try await store.loadConfiguration()
        let info = try await store.cacheInfo(id: list.id)
        XCTAssertTrue(config.lists.isEmpty)
        XCTAssertNil(info)
    }

    func testMissingAndDamagedEnabledCachesFailClosed() async throws {
        let directory = try directory()
        let store = try LocalFilterStore(directory: directory, transport: LocalListTransport())
        let list = try await store.importList(name: "File", data: Data("ads.example".utf8))
        let cache = directory.appendingPathComponent(list.id.uuidString + ".rules")
        var data = try Data(contentsOf: cache)
        data[data.count - 1] ^= 1
        try data.write(to: cache, options: .atomic)
        do { _ = try await store.loadEngine(); XCTFail("Corrupt cache was accepted") } catch { }
        try await store.setListEnabled(id: list.id, enabled: false)
        _ = try await store.loadEngine()
        do { try await store.setListEnabled(id: list.id, enabled: true); XCTFail("Enabled corrupt cache") } catch { }
        try FileManager.default.removeItem(at: cache)
        var config = try await store.loadConfiguration()
        config.lists[0].enabled = true
        try await store.saveConfiguration(config)
        do { _ = try await store.loadEngine(); XCTFail("Missing enabled cache was accepted") } catch { }
    }

    func testInvalidSettingsDoNotReplaceGoodConfiguration() async throws {
        let store = try LocalFilterStore(directory: directory(), transport: LocalListTransport())
        for hours in [0, 1, 7, 48] {
            do { try await store.setUpdateInterval(hours: hours); XCTFail("Accepted invalid interval") } catch { }
        }
        for url in ["http://1.1.1.1/dns-query", "https://dns.example/dns-query", "https://user:pass@1.1.1.1/", "https://1.1.1.1/#fragment", "https://[1::2::3]/", "https://999.1.1.1/"] {
            do { try await store.setUpstream(url: url); XCTFail("Accepted \(url)") } catch { }
        }
        do { try await store.setRules(blacklist: ["||bad.example^"], whitelist: []); XCTFail("Accepted syntax as a domain") } catch { }
        let config = try await store.loadConfiguration()
        XCTAssertEqual(config.updateIntervalHours, 24)
        XCTAssertEqual(config.upstreamURL, "https://1.1.1.1/dns-query")
        XCTAssertTrue(config.blacklist.isEmpty)
    }

    func testTelemetryPersistsRealCountersBoundsLogsAndClears() async throws {
        let directory = try directory()
        let store = try LocalFilterStore(directory: directory, transport: LocalListTransport())
        var telemetry = LocalDNSTelemetry()
        telemetry.totalQueries = 400
        telemetry.blockedQueries = 200
        telemetry.failedQueries = 3
        telemetry.ruleCount = 17
        telemetry.lastUpdateError = "Offline"
        telemetry.logs = (0..<400).map {
            LocalDNSLogEntry(date: Date(timeIntervalSince1970: Double($0)), domain: "host\($0).example", queryType: 1, result: "allowed")
        }
        try await store.writeTelemetry(telemetry)
        let reopened = try LocalFilterStore(directory: directory, transport: LocalListTransport())
        let recorded = try await reopened.readTelemetry()
        XCTAssertEqual(recorded.totalQueries, 400)
        XCTAssertEqual(recorded.blockedQueries, 200)
        XCTAssertEqual(recorded.failedQueries, 3)
        XCTAssertEqual(recorded.ruleCount, 17)
        XCTAssertEqual(recorded.lastUpdateError, "Offline")
        XCTAssertEqual(recorded.logs.count, 300)
        XCTAssertEqual(recorded.logs.first?.domain, "host100.example")
        XCTAssertEqual(recorded.logs.last?.id, telemetry.logs.last?.id)
        try await reopened.clearTelemetry()
        let cleared = try await reopened.readTelemetry()
        XCTAssertEqual(cleared.totalQueries, 0)
        XCTAssertTrue(cleared.logs.isEmpty)
    }

    func testCorruptTelemetryAndConfigurationAreNotSilentlyReset() async throws {
        let directory = try directory()
        let store = try LocalFilterStore(directory: directory, transport: LocalListTransport())
        try Data("broken".utf8).write(to: directory.appendingPathComponent("telemetry.json"))
        do { _ = try await store.readTelemetry(); XCTFail("Corrupt telemetry silently reset") } catch { }
        try Data("broken".utf8).write(to: directory.appendingPathComponent("configuration.json"))
        do { _ = try await store.loadConfiguration(); XCTFail("Corrupt configuration silently reset") } catch { }
    }
}
