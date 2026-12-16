import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

struct LocalDNSResolution {
    let response: Data
    let question: DNSQuestion
    let result: String
    let error: String?
}

struct LocalDNSResolver {
    let engine: LocalRuleEngine
    let upstream: URL
    private let transport: HTTPTransport
    private let timeoutNanoseconds: UInt64

    init(engine: LocalRuleEngine, upstreamURL: String,
         transport: HTTPTransport = EphemeralTransport(maxBytes: 65535), timeoutSeconds: Double = 10) throws {
        let url = try Validation.httpsURL(upstreamURL)
        let host = (url.host ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        var v4 = in_addr(), v6 = in6_addr()
        guard inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1,
              timeoutSeconds.isFinite, timeoutSeconds > 0, timeoutSeconds <= 30 else {
            throw LocalDNSError.upstream("Cần HTTPS với địa chỉ IP trực tiếp và thời hạn hợp lệ")
        }
        self.engine = engine; upstream = url; self.transport = transport
        timeoutNanoseconds = UInt64(timeoutSeconds * 1_000_000_000)
    }

    func resolve(_ query: Data, tcp: Bool) async throws -> LocalDNSResolution {
        let parsed = try DNSPacketCodec.message(query)
        if engine.match(domain: parsed.question.domain) == .blocked {
            return LocalDNSResolution(response: DNSPacketCodec.response(to: query, code: 3)!,
                                      question: parsed.question, result: "blocked", error: nil)
        }
        do {
            var request = URLRequest(url: upstream)
            request.httpMethod = "POST"; request.httpBody = query
            request.timeoutInterval = Double(timeoutNanoseconds) / 1_000_000_000
            request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
            request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
            // The wall deadline also covers an upstream trickling bytes indefinitely.
            let outgoing = request // Child tasks may not capture a mutable variable.
            let (data, http) = try await withThrowingTaskGroup(of: (Data, HTTPURLResponse).self) { group in
                group.addTask { try await transport.send(outgoing) }
                group.addTask {
                    try await Task.sleep(nanoseconds: timeoutNanoseconds)
                    throw LocalDNSError.upstream("Hết thời gian chờ")
                }
                defer { group.cancelAll() }
                guard let result = try await group.next() else { throw CancellationError() }
                return result
            }
            try Task.checkCancellation()
            guard http.statusCode == 200,
                  http.value(forHTTPHeaderField: "Content-Type")?.split(separator: ";").first?.trimmingCharacters(in: .whitespaces).lowercased() == "application/dns-message" else {
                throw LocalDNSError.upstream("HTTP \(http.statusCode) hoặc Content-Type không hợp lệ")
            }
            let reply = try DNSPacketCodec.message(data, response: true)
            guard reply.id == parsed.id, reply.question == parsed.question else {
                throw LocalDNSError.upstream("ID hoặc câu hỏi trả về không khớp")
            }
            let failed = reply.flags & 15 == 2
            let response = !tcp && data.count > parsed.udpLimit
                ? DNSPacketCodec.response(to: query, code: reply.flags & 15, truncated: true)! : data
            return LocalDNSResolution(response: response, question: parsed.question,
                                      result: failed ? "error" : "allowed", error: failed ? "Upstream SERVFAIL" : nil)
        } catch is CancellationError { throw CancellationError() }
        catch {
            return LocalDNSResolution(response: DNSPacketCodec.response(to: query, code: 2)!,
                                      question: parsed.question, result: "error", error: error.localizedDescription)
        }
    }
}
