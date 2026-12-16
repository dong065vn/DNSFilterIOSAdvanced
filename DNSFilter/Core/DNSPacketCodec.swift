import Foundation

enum LocalDNSError: LocalizedError {
    case malformed(String)
    case upstream(String)
    var errorDescription: String? {
        switch self {
        case .malformed(let reason): return "DNS không hợp lệ: \(reason)"
        case .upstream(let reason): return "DNS upstream: \(reason)"
        }
    }
}

struct DNSQuestion: Equatable {
    let domain: String
    let type: UInt16
    let dnsClass: UInt16
}

struct DNSMessage {
    let id: UInt16
    let flags: UInt16
    let question: DNSQuestion
    let questionEnd: Int
    let udpLimit: Int
}

struct DNSIPPacket {
    let source: UInt32
    let destination: UInt32
    let sourcePort: UInt16
    let destinationPort: UInt16
    let payload: Data
    let tcp: DNSTCPSegment?
}

struct DNSTCPSegment {
    let sequence: UInt32
    let acknowledgement: UInt32
    let flags: UInt8
    let window: UInt16
    let payload: Data
    static let fin: UInt8 = 1, syn: UInt8 = 2, rst: UInt8 = 4, psh: UInt8 = 8, ack: UInt8 = 16
}

// Deliberately accepts only complete, checksum-valid IPv4 UDP/TCP packets.
// Fragmented IP datagrams are dropped, never forwarded or partially interpreted.
enum DNSPacketCodec {
    static let serverAddress: UInt32 = 0xc6120001 // 198.18.0.1
    static let clientAddress: UInt32 = 0xc6120002 // 198.18.0.2

    static func u16(_ b: [UInt8], _ i: Int) -> UInt16 { UInt16(b[i]) << 8 | UInt16(b[i + 1]) }
    static func u32(_ b: [UInt8], _ i: Int) -> UInt32 { UInt32(u16(b, i)) << 16 | UInt32(u16(b, i + 2)) }
    static func put16(_ value: UInt16, into b: inout [UInt8], at i: Int) {
        b[i] = UInt8(truncatingIfNeeded: value >> 8); b[i + 1] = UInt8(truncatingIfNeeded: value)
    }
    static func put32(_ value: UInt32, into b: inout [UInt8], at i: Int) {
        put16(UInt16(truncatingIfNeeded: value >> 16), into: &b, at: i)
        put16(UInt16(truncatingIfNeeded: value), into: &b, at: i + 2)
    }
    static func checksum(_ bytes: ArraySlice<UInt8>, seed: UInt32 = 0) -> UInt16 {
        var sum = seed
        var i = bytes.startIndex
        while i + 1 < bytes.endIndex {
            sum += UInt32(bytes[i]) << 8 | UInt32(bytes[i + 1]); i += 2
        }
        if i < bytes.endIndex { sum += UInt32(bytes[i]) << 8 }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        return ~UInt16(sum)
    }
    private static func pseudo(_ source: UInt32, _ destination: UInt32, _ proto: UInt8, _ length: Int) -> UInt32 {
        (source >> 16) + (source & 0xffff) + (destination >> 16) + (destination & 0xffff) + UInt32(proto) + UInt32(length)
    }
    static func decodeIPv4(_ data: Data) throws -> DNSIPPacket {
        let b = [UInt8](data)
        guard b.count >= 20, b[0] >> 4 == 4 else { throw LocalDNSError.malformed("IPv4") }
        let header = Int(b[0] & 15) * 4
        let total = Int(u16(b, 2))
        guard header >= 20, header <= b.count, total == b.count,
              total >= header, u16(b, 6) & 0xbfff == 0,
              checksum(b[0..<header]) == 0 else { throw LocalDNSError.malformed("IPv4 length/checksum/fragment") }
        let source = u32(b, 12), destination = u32(b, 16)
        let size = total - header, proto = b[9]
        guard (proto == 17 && size >= 8) || (proto == 6 && size >= 20) else {
            throw LocalDNSError.malformed("transport")
        }
        let sport = u16(b, header), dport = u16(b, header + 2)
        let seed = pseudo(source, destination, proto, size)
        if proto == 17 {
            guard Int(u16(b, header + 4)) == size,
                  u16(b, header + 6) == 0 || checksum(b[header..<total], seed: seed) == 0 else {
                throw LocalDNSError.malformed("UDP length/checksum")
            }
            return DNSIPPacket(source: source, destination: destination, sourcePort: sport,
                               destinationPort: dport, payload: Data(b[(header + 8)..<total]), tcp: nil)
        }
        let tcpHeader = Int(b[header + 12] >> 4) * 4
        guard tcpHeader >= 20, tcpHeader <= size, b[header + 12] & 15 == 0,
              checksum(b[header..<total], seed: seed) == 0 else { throw LocalDNSError.malformed("TCP header/checksum") }
        let payload = Data(b[(header + tcpHeader)..<total])
        let tcp = DNSTCPSegment(sequence: u32(b, header + 4), acknowledgement: u32(b, header + 8),
                                flags: b[header + 13], window: u16(b, header + 14), payload: payload)
        return DNSIPPacket(source: source, destination: destination, sourcePort: sport,
                           destinationPort: dport, payload: payload, tcp: tcp)
    }
    static func packet(source: UInt32, destination: UInt32, sourcePort: UInt16,
                       destinationPort: UInt16, payload: Data, tcp: DNSTCPSegment? = nil) -> Data {
        let proto: UInt8 = tcp == nil ? 17 : 6
        let transportHeader = tcp == nil ? 8 : 20
        let length = 20 + transportHeader + payload.count
        guard length <= 65535 else { return Data() }
        var b = [UInt8](repeating: 0, count: length)
        b[0] = 0x45; b[8] = 64; b[9] = proto
        put16(UInt16(length), into: &b, at: 2); put16(0x4000, into: &b, at: 6)
        put32(source, into: &b, at: 12); put32(destination, into: &b, at: 16)
        put16(sourcePort, into: &b, at: 20); put16(destinationPort, into: &b, at: 22)
        if let tcp = tcp {
            put32(tcp.sequence, into: &b, at: 24); put32(tcp.acknowledgement, into: &b, at: 28)
            b[32] = 0x50; b[33] = tcp.flags; put16(tcp.window, into: &b, at: 34)
        } else { put16(UInt16(length - 20), into: &b, at: 24) }
        b.replaceSubrange((20 + transportHeader)..<length, with: payload)
        var transportSum = checksum(b[20..<length], seed: pseudo(source, destination, proto, length - 20))
        if tcp == nil && transportSum == 0 { transportSum = 0xffff }
        put16(transportSum, into: &b, at: tcp == nil ? 26 : 36)
        let ipSum = checksum(b[0..<20]); put16(ipSum, into: &b, at: 10)
        return Data(b)
    }
    static func reply(to packet: DNSIPPacket, payload: Data, tcp: DNSTCPSegment? = nil) -> Data {
        self.packet(source: packet.destination, destination: packet.source, sourcePort: packet.destinationPort,
                    destinationPort: packet.sourcePort, payload: payload, tcp: tcp)
    }

    private static func name(_ b: [UInt8], cursor: inout Int) throws -> String {
        var labels: [String] = []
        var position = cursor, jumped = false, hops = 0, length = 1
        while true {
            guard position < b.count, hops < 128 else { throw LocalDNSError.malformed("DNS name") }
            hops += 1
            let count = Int(b[position])
            if count & 0xc0 == 0xc0 {
                guard position + 1 < b.count else { throw LocalDNSError.malformed("DNS pointer") }
                let next = (count & 0x3f) << 8 | Int(b[position + 1])
                guard next >= 12, next < position else { throw LocalDNSError.malformed("DNS pointer cycle") }
                if !jumped { cursor = position + 2; jumped = true }
                position = next; continue
            }
            guard count <= 63 else { throw LocalDNSError.malformed("DNS label") }
            position += 1
            if count == 0 { if !jumped { cursor = position }; break }
            guard position + count <= b.count else { throw LocalDNSError.malformed("DNS label length") }
            length += count + 1
            guard length <= 255 else { throw LocalDNSError.malformed("DNS name length") }
            let label = b[position..<(position + count)]
            guard label.allSatisfy({ $0 >= 33 && $0 <= 126 && $0 != 46 && $0 != 92 }) else {
                throw LocalDNSError.malformed("DNS label characters")
            }
            labels.append(String(decoding: label, as: UTF8.self).lowercased())
            position += count
        }
        return labels.joined(separator: ".")
    }
    static func message(_ data: Data, response: Bool = false) throws -> DNSMessage {
        let b = [UInt8](data)
        guard b.count >= 12, b.count <= 65535 else { throw LocalDNSError.malformed("DNS header") }
        let flags = u16(b, 2)
        guard (flags & 0x8000 != 0) == response, flags & 0x7800 == 0, u16(b, 4) == 1 else {
            throw LocalDNSError.malformed("DNS opcode/question count")
        }
        var cursor = 12
        let domain = try name(b, cursor: &cursor)
        guard cursor + 4 <= b.count else { throw LocalDNSError.malformed("DNS question") }
        let question = DNSQuestion(domain: domain, type: u16(b, cursor), dnsClass: u16(b, cursor + 2))
        cursor += 4
        let questionEnd = cursor
        var udpLimit = 512
        let records = Int(u16(b, 6)) + Int(u16(b, 8)) + Int(u16(b, 10))
        guard records <= (b.count - cursor) / 11 else { throw LocalDNSError.malformed("DNS record count") }
        for _ in 0..<records {
            _ = try name(b, cursor: &cursor)
            guard cursor + 10 <= b.count else { throw LocalDNSError.malformed("DNS record") }
            let type = u16(b, cursor), size = Int(u16(b, cursor + 8))
            if type == 41 { udpLimit = min(1232, max(512, Int(u16(b, cursor + 2)))) }
            cursor += 10
            guard cursor + size <= b.count else { throw LocalDNSError.malformed("DNS record data") }
            let end = cursor + size
            // Validate compressed names in the most common name-bearing RDATA.
            if [UInt16(2), 5, 12, 39].contains(type) {
                _ = try name(b, cursor: &cursor)
                guard cursor == end else { throw LocalDNSError.malformed("DNS RDATA name") }
            } else if type == 15 || type == 33 {
                cursor += type == 15 ? 2 : 6
                guard cursor < end else { throw LocalDNSError.malformed("DNS RDATA prefix") }
                _ = try name(b, cursor: &cursor)
                guard cursor == end else { throw LocalDNSError.malformed("DNS RDATA name") }
            } else if type == 6 {
                _ = try name(b, cursor: &cursor); _ = try name(b, cursor: &cursor)
                guard cursor + 20 == end else { throw LocalDNSError.malformed("DNS SOA") }
            } else if (type == 1 && size != 4) || (type == 28 && size != 16) {
                throw LocalDNSError.malformed("DNS address length")
            }
            cursor = end
        }
        guard cursor == b.count else { throw LocalDNSError.malformed("DNS trailing data") }
        if !response {
            guard u16(b, 6) == 0, u16(b, 8) == 0, question.dnsClass == 1 else {
                throw LocalDNSError.malformed("DNS query sections/class")
            }
        }
        return DNSMessage(id: u16(b, 0), flags: flags, question: question, questionEnd: questionEnd, udpLimit: udpLimit)
    }
    static func response(to query: Data, code: UInt16, truncated: Bool = false) -> Data? {
        guard let parsed = try? message(query) else { return nil }
        // Re-encode the question so compressed input can never point outside this reply.
        var b = [UInt8](repeating: 0, count: 12)
        put16(parsed.id, into: &b, at: 0)
        put16(0x8080 | (parsed.flags & 0x0110) | (truncated ? 0x0200 : 0) | (code & 15), into: &b, at: 2)
        put16(1, into: &b, at: 4)
        if !parsed.question.domain.isEmpty {
            for label in parsed.question.domain.split(separator: ".") { b.append(UInt8(label.utf8.count)); b.append(contentsOf: label.utf8) }
        }
        b.append(0)
        b.append(UInt8(truncatingIfNeeded: parsed.question.type >> 8)); b.append(UInt8(truncatingIfNeeded: parsed.question.type))
        b.append(UInt8(truncatingIfNeeded: parsed.question.dnsClass >> 8)); b.append(UInt8(truncatingIfNeeded: parsed.question.dnsClass))
        return Data(b)
    }
}
