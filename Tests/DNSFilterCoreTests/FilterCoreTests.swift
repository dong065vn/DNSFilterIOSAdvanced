import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import DNSFilterCore

private final class MockTransport: HTTPTransport {
    let responder: (URLRequest) throws -> (Data, Int, [String: String]?)
    private(set) var requests: [URLRequest] = []
    init(_ responder: @escaping (URLRequest) throws -> (Data, Int, [String: String]?)) {
        self.responder = responder
    }
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let (data, code, headers) = try responder(request)
        return (data, HTTPURLResponse(url: request.url!, statusCode: code, httpVersion: "HTTP/1.1", headerFields: headers)!)
    }
}

final class FilterCoreTests: XCTestCase {
    private let fixture = Data("""
    {
      "enabled": true, "interval": 24,
      "filters":[
        {"enabled":true,"id":1,"name":"Test ads","url":"https://lists.example.com/ads.txt","rules_count":3},
        {"enabled":false,"id":2,"name":"Other","url":"https://lists.example.com/other.txt","rules_count":10}
      ],
      "whitelist_filters":[
        {"enabled":true,"id":1,"name":"Allow","url":"https://lists.example.com/allow.txt","rules_count":2}
      ],
      "user_rules":["! keep note","||foo.example^$important","@@||example.com^"]
    }
    """.utf8)

    func testURLValidationAndCanonicalization() throws {
        XCTAssertEqual(try Validation.httpsURL(" https://dns.example.com/dns-query ").host, "dns.example.com")
        XCTAssertThrowsError(try Validation.httpsURL("http://dns.example.com"))
        XCTAssertThrowsError(try Validation.httpsURL("https://user:pass@dns.example.com"))
        XCTAssertThrowsError(try Validation.httpsURL("https://dns.example.com#fragment"))
        XCTAssertThrowsError(try Validation.httpsURL("https://dns.example.com?token=value", adminRoot: true))
        XCTAssertEqual(Validation.canonicalListURL("HTTPS://LISTS.EXAMPLE.COM:443"), "https://lists.example.com/")
        XCTAssertThrowsError(try Validation.credentials("user:admin", "test"))
    }

    func testDomainNormalizationAndPreservation() throws {
        XCTAssertEqual(try Validation.domain(" Example.COM. "), "example.com")
        XCTAssertEqual(try Validation.domain("xn--bcher-kva.example"), "xn--bcher-kva.example")
        for bad in ["https://example.com", "*.example.com", "-a.example", "one", "127.0.0.1", "a..com", "a/b.com", "foo.example^$important"] {
            XCTAssertThrowsError(try Validation.domain(bad), bad)
        }
        let original = ["! note", "||foo.example^$important"]
        let updated = try DomainRule.adding(original, domain: "example.com", allow: true)
        XCTAssertEqual(updated, original + ["@@||example.com^"])
        XCTAssertEqual(try DomainRule.adding(updated, domain: "example.com", allow: true), updated)
        XCTAssertThrowsError(try DomainRule.adding(updated, domain: "example.com", allow: false))
        XCTAssertEqual(DomainRule.removing(updated, rule: "@@||example.com^"), original)
        XCTAssertEqual(DomainRule.removing(updated, rule: "||foo.example^$important"), updated)
        XCTAssertNil(DomainRule.parse("||foo.example^$important"))
    }

    func testStatusDecodeAndStableIdentity() throws {
        let status = try JSONDecoder().decode(FilterStatus.self, from: fixture)
        XCTAssertEqual(status.enabledCount, 2)
        XCTAssertEqual(status.approximateRuleCount, 5)
        XCTAssertEqual(Set(status.items.map(\.id)).count, 3)
        XCTAssertEqual(try status.find("allow:1").filter.name, "Allow")
        XCTAssertTrue(status.containsURL("https://LISTS.example.com/ads.txt", allow: false))
        XCTAssertFalse(status.containsURL("https://LISTS.example.com/ads.txt", allow: true))
        XCTAssertEqual(status.userRules?.count, 3)
        let absent = try JSONDecoder().decode(FilterStatus.self, from: Data(#"{"enabled":true,"filters":[],"whitelist_filters":[]}"#.utf8))
        XCTAssertNil(absent.userRules)
        let empty = try JSONDecoder().decode(FilterStatus.self, from: Data(#"{"enabled":true,"filters":[],"whitelist_filters":[],"user_rules":null}"#.utf8))
        XCTAssertEqual(empty.userRules, [])
        XCTAssertThrowsError(try JSONDecoder().decode(FilterStatus.self, from: Data(#"{"enabled":true}"#.utf8)))
    }

    func testAPIFlowAndBodies() async throws {
        let mock = MockTransport { [fixture = self.fixture] req in
            let p = req.url!.path
            if p.hasSuffix("/filtering/status") { return (fixture, 200, ["Content-Type":"application/json"]) }
            if p.hasSuffix("/filtering/refresh") { return (Data(#"{"updated":2}"#.utf8), 200, nil) }
            if p.hasSuffix("/filtering/check_host") { return (Data(#"{"reason":"FilteredBlackList","rules":[{"text":"||example.com^","filter_list_id":1}]}"#.utf8), 200, nil) }
            return (Data(), 200, nil)
        }
        let api = try AGHClient(root: URL(string: "https://dns.example.com/prefix")!, username: "alice", password: "not-real", transport: mock)
        let state = try await api.status()
        try await api.addList(name: "Extra", url: URL(string:"https://lists.example.com/list.txt")!, allow: true)
        try await api.setEnabled(try state.find("block:1"), enabled: false)
        try await api.remove(try state.find("allow:1"))
        let updated = try await api.refresh(allow: true)
        XCTAssertEqual(updated, 2)
        try await api.setRules(["! note", "@@||example.com^"])
        let result = try await api.check("Example.COM.", qtype: "AAAA")
        XCTAssertEqual(result.reason, "FilteredBlackList")
        try await api.setFilteringEnabled(false, preservingInterval: 24)
        XCTAssertEqual(mock.requests.map { $0.url!.path }, [
            "/prefix/control/filtering/status",
            "/prefix/control/filtering/add_url",
            "/prefix/control/filtering/set_url",
            "/prefix/control/filtering/remove_url",
            "/prefix/control/filtering/refresh",
            "/prefix/control/filtering/set_rules",
            "/prefix/control/filtering/check_host",
            "/prefix/control/filtering/config"
        ])
        let auth = "Basic " + Data("alice:not-real".utf8).base64EncodedString()
        XCTAssertTrue(mock.requests.allSatisfy { $0.value(forHTTPHeaderField: "Authorization") == auth })
        func json(_ index: Int) throws -> [String: Any] {
            try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(mock.requests[index].httpBody)) as? [String:Any])
        }
        let add = try json(1)
        XCTAssertEqual(add["whitelist"] as? Bool, true)
        XCTAssertEqual(add["url"] as? String, "https://lists.example.com/list.txt")
        let toggle = try json(2)
        let details = try XCTUnwrap(toggle["data"] as? [String:Any])
        XCTAssertEqual(details["name"] as? String, "Test ads")
        XCTAssertEqual(details["enabled"] as? Bool, false)
        XCTAssertEqual(try json(3)["whitelist"] as? Bool, true)
        XCTAssertEqual(try json(4)["whitelist"] as? Bool, true)
        XCTAssertEqual(try json(5)["rules"] as? [String], ["! note", "@@||example.com^"])
        XCTAssertEqual(URLComponents(url: mock.requests[6].url!, resolvingAgainstBaseURL:false)?.queryItems,
                       [URLQueryItem(name:"name",value:"example.com"), URLQueryItem(name:"qtype",value:"AAAA")])
        XCTAssertEqual(try json(7)["enabled"] as? Bool, false)
        XCTAssertEqual(try json(7)["interval"] as? Int, 24)
    }

    func testSigningInfoReadsProfileAndOrdersAppGroups() {
        let profile = Data("\u{1}junk<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>Entitlements</key><dict><key>com.apple.security.application-groups</key><array><string>group.a.TEAM</string></array></dict></dict></plist>junk".utf8)
        XCTAssertEqual(SigningInfo.entitlements(inProfile: profile)?[SigningInfo.appGroupKey] as? [String], ["group.a.TEAM"])
        XCTAssertNil(SigningInfo.entitlements(inProfile: Data("none".utf8)))
        XCTAssertEqual(SigningInfo.appGroupCandidates(preferred: nil, configured: "group.a", declared: ["group.0", "group.a.TEAM", "group.a"]),
                       ["group.a", "group.a.TEAM", "group.0"])
    }

    func testServerStatsUsesReportedNumbersOnly() async throws {
        let body = Data(#"{"time_units":"hours","num_dns_queries":200,"num_blocked_filtering":50,"avg_processing_time":0.012,"dns_queries":[120,80],"blocked_filtering":[30,20],"top_blocked_domains":[{"ads.example.com":40},{"=bad.example":10}]}"#.utf8)
        let mock = MockTransport { _ in (body, 200, ["Content-Type":"application/json"]) }
        let api = try AGHClient(root: URL(string: "https://dns.example.com")!, username: "u", password: "p", transport: mock)
        let stats = try await api.stats()
        XCTAssertEqual(mock.requests.first?.url?.path, "/control/stats")
        XCTAssertEqual(stats.totalQueries, 200)
        XCTAssertEqual(stats.blockRate, 0.25)
        XCTAssertEqual(stats.blockedBySafeBrowsing, 0)
        XCTAssertEqual(stats.topBlockedDomains.map(\.domain), ["ads.example.com", "=bad.example"])
        XCTAssertTrue(stats.csv.contains("\"'=bad.example\",10"))
        XCTAssertThrowsError(try JSONDecoder().decode(ServerStats.self, from: Data("{}".utf8)))
    }

    func testRedirectAndHTTPFailure() async throws {
        for status in [302,401,500] {
            let mock = MockTransport { _ in (Data(), status, nil) }
            let api = try AGHClient(root: URL(string:"https://dns.example.com")!, username:"u", password:"p", transport:mock)
            do { _ = try await api.status(); XCTFail("expected failure") }
            catch FilterError.authRedirect { XCTAssertEqual(status,302) }
            catch FilterError.http(let code) { XCTAssertEqual(code,status) }
            catch { XCTFail("wrong error: \(error)") }
        }
    }

    func testDNSProbeWireFormat() async throws {
        XCTAssertEqual(DNSProbe.query.count,29)
        var response = DNSProbe.query
        response[2] = 0x81
        response[3] = 0x80
        response[7] = 1
        response.append(contentsOf: [0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,192,0,2,1])
        let parsed = try DNSProbe.parse(response)
        XCTAssertEqual(parsed.rcode,0)
        XCTAssertEqual(parsed.answers,1)
        XCTAssertThrowsError(try DNSProbe.parse(DNSProbe.query))
        XCTAssertThrowsError(try DNSProbe.parse(response.prefix(29)))
        let mock = MockTransport { _ in (response,200,["Content-Type":"application/dns-message"]) }
        let result = try await DNSProbe.run(url: URL(string:"https://dns.example.com/dns-query")!, transport:mock)
        XCTAssertEqual(result.answers,1)
        XCTAssertGreaterThanOrEqual(result.milliseconds,0)
        XCTAssertEqual(mock.requests.first?.httpMethod,"POST")
        XCTAssertEqual(mock.requests.first?.httpBody,DNSProbe.query)
        XCTAssertNil(mock.requests.first?.value(forHTTPHeaderField:"Authorization"))
    }
}
