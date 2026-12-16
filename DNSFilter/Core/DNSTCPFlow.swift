import Foundation

// A small TCP endpoint, not an IP proxy. All mutation is serialized by the provider.
// No TCP options are negotiated (including window scaling or timestamps).
final class DNSTCPFlow {
    let id = UUID()
    private(set) var closed = false
    private(set) var lastActivity: TimeInterval
    private(set) var receiveNext: UInt32
    private(set) var sendNext: UInt32
    private var sendAcknowledged: UInt32
    private var established = false
    private var peerWindow: Int
    private var peerFIN = false
    private var pendingFIN: UInt32?
    private var sentFIN = false
    private var receiveBuffer = Data()
    private var sendBuffer = Data()
    private var chunks: [(sequence: UInt32, bytes: [UInt8])] = []
    private var queries: [Data] = []
    private var outstandingQueries = 0
    private var output: [DNSTCPSegment] = []
    private struct Pending {
        let segment: DNSTCPSegment
        let end: UInt32
        var sentAt: TimeInterval
        var retries: Int
    }
    private var pending: [Pending] = []
    private static let bufferLimit = 131072
    // No MSS option is negotiated, so the peer only guarantees the IPv4 default (RFC 9293).
    private static let segmentLimit = 536
    private static func distance(_ a: UInt32, _ b: UInt32) -> Int { Int(Int32(bitPattern: a &- b)) }
    private var bufferedReceiveBytes: Int { receiveBuffer.count + chunks.reduce(0) { $0 + $1.bytes.count } }
    private var window: UInt16 { UInt16(min(65535, max(0, Self.bufferLimit - bufferedReceiveBytes))) }

    init?(syn: DNSTCPSegment, initialSequence: UInt32, now: TimeInterval) {
        guard syn.flags & (DNSTCPSegment.syn | DNSTCPSegment.ack | DNSTCPSegment.rst | DNSTCPSegment.fin) == DNSTCPSegment.syn,
              syn.payload.isEmpty else { return nil }
        receiveNext = syn.sequence &+ 1
        sendNext = initialSequence; sendAcknowledged = initialSequence
        peerWindow = Int(syn.window); lastActivity = now
        transmit(flags: DNSTCPSegment.syn | DNSTCPSegment.ack, payload: Data(), now: now)
    }

    private func transmit(flags: UInt8, payload: Data, now: TimeInterval) {
        let segment = DNSTCPSegment(sequence: sendNext, acknowledgement: receiveNext,
                                    flags: flags, window: window, payload: payload)
        output.append(segment)
        let consumed = payload.count + (flags & DNSTCPSegment.syn == 0 ? 0 : 1) + (flags & DNSTCPSegment.fin == 0 ? 0 : 1)
        if consumed > 0 {
            sendNext &+= UInt32(consumed)
            pending.append(Pending(segment: segment, end: sendNext, sentAt: now, retries: 0))
        }
    }
    private func acknowledge() {
        output.append(DNSTCPSegment(sequence: sendNext, acknowledgement: receiveNext,
                                    flags: DNSTCPSegment.ack, window: window, payload: Data()))
    }
    func abort() {
        guard !closed else { return }
        output.append(DNSTCPSegment(sequence: sendNext, acknowledgement: receiveNext,
                                    flags: DNSTCPSegment.rst | DNSTCPSegment.ack, window: 0, payload: Data()))
        closed = true; pending.removeAll(); chunks.removeAll(); queries.removeAll()
        receiveBuffer.removeAll(); sendBuffer.removeAll()
    }

    func receive(_ segment: DNSTCPSegment, now: TimeInterval) {
        guard !closed else { return }
        lastActivity = now
        if segment.flags & DNSTCPSegment.rst != 0 {
            // An off-sequence reset must not tear down an established connection.
            if segment.sequence == receiveNext { closed = true; pending.removeAll() }
            else { acknowledge() }
            return
        }
        if segment.flags & DNSTCPSegment.syn != 0 {
            if !established && segment.sequence &+ 1 == receiveNext {
                if let synACK = pending.first { output.append(synACK.segment) }
            } else { acknowledge() }
            return
        }
        guard segment.flags & DNSTCPSegment.ack != 0 else { return }
        let ackAdvance = Self.distance(segment.acknowledgement, sendAcknowledged)
        guard ackAdvance >= 0, Self.distance(segment.acknowledgement, sendNext) <= 0 else {
            acknowledge(); return
        }
        let sequenceOffset = Self.distance(segment.sequence, receiveNext)
        guard sequenceOffset <= Int(window), sequenceOffset + segment.payload.count >= 0 else {
            acknowledge(); return
        }
        if !established {
            guard segment.acknowledgement == sendNext, segment.sequence == receiveNext else { return }
            established = true
        }
        sendAcknowledged = segment.acknowledgement
        peerWindow = Int(segment.window)
        pending.removeAll { Self.distance($0.end, sendAcknowledged) <= 0 }
        if sentFIN && pending.isEmpty { closed = true; return }

        if !segment.payload.isEmpty {
            guard !peerFIN else { acknowledge(); return }
            let skip = max(0, -sequenceOffset)
            if skip < segment.payload.count {
                let bytes = Array(segment.payload.dropFirst(skip))
                let sequence = segment.sequence &+ UInt32(skip)
                let offset = Self.distance(sequence, receiveNext)
                guard offset + bytes.count <= Int(window) else { acknowledge(); return }
                // Conflicting overlapping retransmissions are rejected rather than allowing
                // packet ordering to choose which DNS name is filtered.
                for chunk in chunks {
                    let start = Self.distance(chunk.sequence, sequence)
                    let low = max(0, start), high = min(bytes.count, start + chunk.bytes.count)
                    if low < high {
                        for i in low..<high where bytes[i] != chunk.bytes[i - start] { abort(); return }
                    }
                }
                if !chunks.contains(where: { $0.sequence == sequence && $0.bytes == bytes }) {
                    guard chunks.count < 32, bufferedReceiveBytes + bytes.count <= Self.bufferLimit else { abort(); return }
                    chunks.append((sequence, bytes))
                }
                chunks.sort { Self.distance($0.sequence, receiveNext) < Self.distance($1.sequence, receiveNext) }
                while let first = chunks.first, Self.distance(first.sequence, receiveNext) <= 0 {
                    let already = max(0, Self.distance(receiveNext, first.sequence))
                    if already < first.bytes.count {
                        receiveBuffer.append(contentsOf: first.bytes.dropFirst(already))
                        receiveNext &+= UInt32(first.bytes.count - already)
                    }
                    chunks.removeFirst()
                }
            }
        }
        if segment.flags & DNSTCPSegment.fin != 0 {
            let end = segment.sequence &+ UInt32(segment.payload.count)
            if Self.distance(end, receiveNext) >= 0, Self.distance(end, receiveNext) <= Int(window) { pendingFIN = end }
        }
        if pendingFIN == receiveNext {
            receiveNext &+= 1; pendingFIN = nil; peerFIN = true
        }
        parseFrames()
        if !segment.payload.isEmpty || segment.flags & DNSTCPSegment.fin != 0 { acknowledge() }
        flush(now: now)
    }

    private func parseFrames() {
        while !closed && outstandingQueries < 4 && receiveBuffer.count >= 2 {
            let start = receiveBuffer.startIndex
            let length = Int(receiveBuffer[start]) << 8 | Int(receiveBuffer[start + 1])
            guard length >= 12 else { abort(); return }
            guard receiveBuffer.count >= length + 2 else { break }
            queries.append(Data(receiveBuffer.dropFirst(2).prefix(length)))
            receiveBuffer.removeFirst(length + 2); outstandingQueries += 1
        }
        if peerFIN && outstandingQueries == 0 && !receiveBuffer.isEmpty { abort() }
    }
    func takeQueries() -> [Data] { let result = queries; queries.removeAll(keepingCapacity: true); return result }
    func takeOutput() -> [DNSTCPSegment] { let result = output; output.removeAll(keepingCapacity: true); return result }

    func complete(response: Data, now: TimeInterval) {
        guard !closed else { return }
        outstandingQueries = max(0, outstandingQueries - 1)
        guard response.count <= 65535, sendBuffer.count + response.count + 2 <= Self.bufferLimit else { abort(); return }
        sendBuffer.append(UInt8(truncatingIfNeeded: response.count >> 8))
        sendBuffer.append(UInt8(truncatingIfNeeded: response.count))
        sendBuffer.append(response)
        parseFrames(); flush(now: now)
    }
    private func flush(now: TimeInterval) {
        guard established, !closed else { return }
        while !sendBuffer.isEmpty {
            let available = peerWindow - max(0, Self.distance(sendNext, sendAcknowledged))
            guard available > 0 else { break }
            let count = min(Self.segmentLimit, min(available, sendBuffer.count))
            let bytes = Data(sendBuffer.prefix(count)); sendBuffer.removeFirst(count)
            transmit(flags: DNSTCPSegment.ack | DNSTCPSegment.psh, payload: bytes, now: now)
        }
        if peerFIN && outstandingQueries == 0 && receiveBuffer.isEmpty && sendBuffer.isEmpty && !sentFIN && pending.isEmpty {
            sentFIN = true; transmit(flags: DNSTCPSegment.fin | DNSTCPSegment.ack, payload: Data(), now: now)
        }
    }
    func tick(now: TimeInterval) {
        guard !closed else { return }
        if now - lastActivity >= 60 { abort(); return }
        for i in pending.indices {
            let delay = min(8.0, pow(2.0, Double(pending[i].retries)))
            if now - pending[i].sentAt >= delay {
                guard pending[i].retries < 5 else { abort(); return }
                let original = pending[i].segment
                output.append(DNSTCPSegment(sequence: original.sequence, acknowledgement: receiveNext,
                                            flags: original.flags, window: window, payload: original.payload))
                pending[i].sentAt = now; pending[i].retries += 1
            }
        }
        // A lost window-update must not deadlock a zero-window connection.
        if peerWindow == 0 && !sendBuffer.isEmpty && pending.isEmpty && now - lastActivity >= 1 {
            output.append(DNSTCPSegment(sequence: sendNext &- 1, acknowledgement: receiveNext,
                                        flags: DNSTCPSegment.ack, window: window, payload: Data()))
        }
        flush(now: now)
    }
}
