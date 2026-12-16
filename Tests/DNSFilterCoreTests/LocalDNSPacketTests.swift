import XCTest
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
@testable import DNSFilterCore

private final class PacketTestTransport: HTTPTransport {
    var requests: [URLRequest] = []
    let respond: (URLRequest) throws -> (Data, Int, String)
    init(_ respond: @escaping (URLRequest) throws -> (Data, Int, String)) { self.respond = respond }
    func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        requests.append(request)
        let (data, status, mime) = try respond(request)
        return (data, HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                     headerFields: ["Content-Type": mime])!)
    }
}

final class LocalDNSPacketTests: XCTestCase {
    private func query(_ domain: String = "ads.example.com", id: UInt16 = 0x1234) -> Data {
        var bytes: [UInt8] = [UInt8(id >> 8), UInt8(truncatingIfNeeded: id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in domain.split(separator: ".") { bytes.append(UInt8(label.utf8.count)); bytes += label.utf8 }
        bytes += [0, 0, 1, 0, 1]
        return Data(bytes)
    }
    private func framed(_ data: Data) -> Data {
        var frame = Data([UInt8(data.count >> 8), UInt8(truncatingIfNeeded: data.count)])
        frame.append(data); return frame
    }
    private func segment(_ seq: UInt32, ack: UInt32 = 901, flags: UInt8 = 16,
                         payload: Data = Data(), window: UInt16 = 65535) -> DNSTCPSegment {
        DNSTCPSegment(sequence: seq, acknowledgement: ack, flags: flags, window: window, payload: payload)
    }
    private func established(sequence: UInt32 = 100) throws -> DNSTCPFlow {
        let flow = try XCTUnwrap(DNSTCPFlow(syn: segment(sequence, ack: 0, flags: 2), initialSequence: 900, now: 0))
        let synACK = try XCTUnwrap(flow.takeOutput().first)
        XCTAssertEqual(synACK.flags, 18); XCTAssertEqual(synACK.acknowledgement, sequence &+ 1)
        flow.receive(segment(sequence &+ 1), now: 0.1)
        _ = flow.takeOutput()
        return flow
    }
    private func engine(blocked: Bool = false) throws -> LocalRuleEngine {
        var config = LocalFilterConfiguration()
        if blocked { config.blacklist = ["example.com"] }
        return try LocalRuleEngine(config: config, texts: [])
    }

    func testQuestionAndNXDOMAINPreserveIdentity() throws {
        let wire = query()
        let parsed = try DNSPacketCodec.message(wire)
        XCTAssertEqual(parsed.id, 0x1234); XCTAssertEqual(parsed.question.domain, "ads.example.com")
        XCTAssertEqual(parsed.question.type, 1); XCTAssertEqual(parsed.udpLimit, 512)
        let response = try XCTUnwrap(DNSPacketCodec.response(to: wire, code: 3))
        let reply = try DNSPacketCodec.message(response, response: true)
        XCTAssertEqual(reply.id, parsed.id); XCTAssertEqual(reply.question, parsed.question)
        XCTAssertEqual(reply.flags & 15, 3); XCTAssertEqual(reply.flags & 0x8180, 0x8180)
        XCTAssertEqual(response.count, wire.count)
    }
    func testRejectsMalformedDNSAndCompressionLoops() throws {
        var loop = query(); loop[12] = 0xc0; loop[13] = 12
        XCTAssertThrowsError(try DNSPacketCodec.message(loop))
        var count = query(); count[5] = 2
        XCTAssertThrowsError(try DNSPacketCodec.message(count))
        var trailing = query(); trailing.append(0)
        XCTAssertThrowsError(try DNSPacketCodec.message(trailing))
        for n in 0..<query().count { XCTAssertThrowsError(try DNSPacketCodec.message(Data(query().prefix(n)))) }
        var answer = try XCTUnwrap(DNSPacketCodec.response(to: query(), code: 0))
        answer[7] = 1
        answer.append(contentsOf: [0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3])
        XCTAssertThrowsError(try DNSPacketCodec.message(answer, response: true))
    }
    func testUDPRoundTripChecksumsAndFragmentRejection() throws {
        let wire = DNSPacketCodec.packet(source: DNSPacketCodec.clientAddress, destination: DNSPacketCodec.serverAddress,
                                        sourcePort: 12345, destinationPort: 53, payload: query())
        let packet = try DNSPacketCodec.decodeIPv4(wire)
        XCTAssertEqual(packet.payload, query()); XCTAssertNil(packet.tcp)
        let reply = try DNSPacketCodec.decodeIPv4(DNSPacketCodec.reply(to: packet, payload: query()))
        XCTAssertEqual(reply.source, DNSPacketCodec.serverAddress); XCTAssertEqual(reply.destinationPort, 12345)
        var corrupted = wire; corrupted[corrupted.count - 1] ^= 1
        XCTAssertThrowsError(try DNSPacketCodec.decodeIPv4(corrupted))
        var fragment = [UInt8](wire); fragment[6] = 0x20
        fragment[10] = 0; fragment[11] = 0
        let sum = DNSPacketCodec.checksum(fragment[0..<20]); DNSPacketCodec.put16(sum, into: &fragment, at: 10)
        XCTAssertThrowsError(try DNSPacketCodec.decodeIPv4(Data(fragment)))
        for n in 0..<28 { XCTAssertThrowsError(try DNSPacketCodec.decodeIPv4(Data(wire.prefix(n)))) }
    }
    func testTCPPacketChecksumRoundTrip() throws {
        let tcp = segment(321, payload: framed(query()))
        let wire = DNSPacketCodec.packet(source: DNSPacketCodec.clientAddress, destination: DNSPacketCodec.serverAddress,
                                        sourcePort: 33333, destinationPort: 53, payload: tcp.payload, tcp: tcp)
        let decoded = try DNSPacketCodec.decodeIPv4(wire)
        XCTAssertEqual(decoded.tcp?.sequence, 321); XCTAssertEqual(decoded.tcp?.acknowledgement, 901)
        XCTAssertEqual(decoded.payload, tcp.payload)
        var corrupted = wire; corrupted[36] ^= 1
        XCTAssertThrowsError(try DNSPacketCodec.decodeIPv4(corrupted))
    }
    func testBlockedQueryNeverReachesUpstream() async throws {
        let transport = PacketTestTransport { _ in XCTFail("Blocked DNS reached upstream"); throw URLError(.badServerResponse) }
        let resolver = try LocalDNSResolver(engine: engine(blocked: true), upstreamURL: "https://1.1.1.1/dns-query", transport: transport)
        let result = try await resolver.resolve(query(), tcp: false)
        XCTAssertEqual(result.result, "blocked"); XCTAssertTrue(transport.requests.isEmpty)
        XCTAssertEqual(try DNSPacketCodec.message(result.response, response: true).flags & 15, 3)
    }
    func testAllowedForwardingAndWrongReplyProduceSERVFAIL() async throws {
        let transport = PacketTestTransport { request in
            XCTAssertEqual(request.httpMethod, "POST")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/dns-message")
            return (DNSPacketCodec.response(to: request.httpBody!, code: 0)!, 200, "application/dns-message")
        }
        let resolver = try LocalDNSResolver(engine: engine(), upstreamURL: "https://1.1.1.1/dns-query", transport: transport)
        let result = try await resolver.resolve(query(), tcp: false)
        XCTAssertEqual(result.result, "allowed"); XCTAssertEqual(transport.requests.count, 1)
        for mode in 0..<5 {
            let bad = PacketTestTransport { request in
                var response = DNSPacketCodec.response(to: request.httpBody!, code: 0)!
                if mode == 0 { response[0] ^= 1 }
                if mode == 1 { response = DNSPacketCodec.response(to: self.query("different.example"), code: 0)! }
                if mode == 4 { throw URLError(.timedOut) }
                return (response, mode == 2 ? 503 : 200, mode == 3 ? "text/html" : "application/dns-message")
            }
            let invalid = try LocalDNSResolver(engine: engine(), upstreamURL: "https://1.1.1.1/dns-query", transport: bad)
            let failure = try await invalid.resolve(query(), tcp: false)
            XCTAssertEqual(failure.result, "error"); XCTAssertNotNil(failure.error)
            XCTAssertEqual(try DNSPacketCodec.message(failure.response, response: true).flags & 15, 2)
        }
        XCTAssertThrowsError(try LocalDNSResolver(engine: engine(), upstreamURL: "https://dns.example.com/dns-query"))
        XCTAssertThrowsError(try LocalDNSResolver(engine: engine(), upstreamURL: "http://1.1.1.1/dns-query"))
    }
    func testUDPTruncationEnablesTCPRetry() async throws {
        let transport = PacketTestTransport { request in
            var response = DNSPacketCodec.response(to: request.httpBody!, code: 0)!
            response[7] = 1
            response.append(contentsOf: [0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 2, 88])
            response.append(Data(repeating: 0, count: 600))
            return (response, 200, "application/dns-message")
        }
        let resolver = try LocalDNSResolver(engine: engine(), upstreamURL: "https://1.1.1.1/dns-query", transport: transport)
        let udp = try await resolver.resolve(query(), tcp: false)
        XCTAssertLessThanOrEqual(udp.response.count, 512)
        XCTAssertEqual(try DNSPacketCodec.message(udp.response, response: true).flags & 0x200, 0x200)
        let tcp = try await resolver.resolve(query(), tcp: true)
        XCTAssertGreaterThan(tcp.response.count, 512)
    }
    func testTCPOutOfOrderReassemblyDuplicateAndTeardown() throws {
        let flow = try established()
        let frame = framed(query())
        flow.receive(segment(111, payload: Data(frame.dropFirst(10))), now: 1)
        XCTAssertTrue(flow.takeQueries().isEmpty)
        flow.receive(segment(101, payload: Data(frame.prefix(10))), now: 2)
        XCTAssertEqual(flow.takeQueries(), [query()])
        flow.receive(segment(101, payload: frame), now: 3)
        XCTAssertTrue(flow.takeQueries().isEmpty)
        _ = flow.takeOutput()
        let response = try XCTUnwrap(DNSPacketCodec.response(to: query(), code: 3))
        flow.complete(response: response, now: 4)
        let sent = flow.takeOutput().filter { !$0.payload.isEmpty }
        XCTAssertEqual(sent.reduce(Data()) { $0 + $1.payload }, framed(response))
        let next = 101 + UInt32(frame.count)
        flow.receive(segment(next, ack: flow.sendNext, flags: 17), now: 5)
        let finish = flow.takeOutput()
        XCTAssertTrue(finish.contains { $0.flags & 1 == 1 })
        flow.receive(segment(next + 1, ack: flow.sendNext), now: 6)
        XCTAssertTrue(flow.closed)
    }
    func testTCPRetransmissionPartialACKAndSequenceWrap() throws {
        let flow = try established(sequence: UInt32.max - 2)
        let frame = framed(query())
        flow.receive(segment(UInt32.max - 1, payload: frame), now: 1)
        XCTAssertEqual(flow.takeQueries(), [query()])
        _ = flow.takeOutput()
        flow.complete(response: query(), now: 2)
        let first = try XCTUnwrap(flow.takeOutput().first)
        flow.receive(segment(flow.receiveNext, ack: first.sequence + 3), now: 2.1)
        _ = flow.takeOutput()
        flow.tick(now: 3.1)
        let resent = try XCTUnwrap(flow.takeOutput().first)
        XCTAssertEqual(resent.sequence, first.sequence); XCTAssertEqual(resent.payload, first.payload)
        flow.receive(segment(flow.receiveNext, ack: flow.sendNext), now: 3.2)
        _ = flow.takeOutput(); flow.tick(now: 10)
        XCTAssertTrue(flow.takeOutput().isEmpty)
    }
    func testTCPConflictingOverlapAndFINBeyondDataAreRejected() throws {
        let flow = try established()
        flow.receive(segment(111, payload: Data([1, 2, 3])), now: 1)
        flow.receive(segment(112, payload: Data([9, 3])), now: 2)
        XCTAssertTrue(flow.closed)
        let ending = try established()
        ending.receive(segment(111, flags: 17), now: 1)
        ending.receive(segment(101, payload: Data(repeating: 0, count: 20)), now: 2)
        XCTAssertTrue(ending.closed)
    }
    func testTCPRespectsDefaultMSSAndZeroWindow() throws {
        let flow = try established()
        flow.receive(segment(101, payload: framed(query())), now: 1)
        _ = flow.takeQueries(); _ = flow.takeOutput()
        flow.complete(response: Data(repeating: 0, count: 2000), now: 2)
        let segments = flow.takeOutput().filter { !$0.payload.isEmpty }
        XCTAssertEqual(segments.reduce(0) { $0 + $1.payload.count }, 2002)
        XCTAssertTrue(segments.allSatisfy { $0.payload.count <= 536 })
        let zero = try established()
        zero.receive(segment(101, payload: framed(query()), window: 0), now: 1)
        _ = zero.takeQueries(); _ = zero.takeOutput()
        zero.complete(response: query(), now: 2)
        XCTAssertTrue(zero.takeOutput().isEmpty)
        zero.receive(segment(zero.receiveNext, window: 1000), now: 3)
        XCTAssertTrue(zero.takeOutput().contains { !$0.payload.isEmpty })
    }
    func testTCPHandshakeRetriesAndIdleBounds() throws {
        let flow = try XCTUnwrap(DNSTCPFlow(syn: segment(100, ack: 0, flags: 2), initialSequence: 900, now: 0))
        let original = try XCTUnwrap(flow.takeOutput().first)
        flow.receive(segment(100, ack: 0, flags: 2), now: 0.2)
        XCTAssertEqual(flow.takeOutput().first?.sequence, original.sequence)
        flow.tick(now: 1.1); XCTAssertEqual(flow.takeOutput().first?.flags, 18)
        flow.tick(now: 61); XCTAssertTrue(flow.closed)
        XCTAssertNil(DNSTCPFlow(syn: segment(100, flags: 16), initialSequence: 900, now: 0))
    }
}
