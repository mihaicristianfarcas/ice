import Foundation
import Synchronization
import Testing
@testable import IceKit

@Suite("What the filter promises")
struct FlowFilterTests {
    // MARK: Watching

    @Test("While only watching, nothing is dropped, paused or held back, whatever the rules say")
    func watchingNeverInterferes() {
        let bench = FilterBench(.observeOnly, rules: [block("blocked.example"), block(app: "com.example.app"), block(ip: "93.184.216.34")])
        bench.filter.setAnybodyThere(true)
        let hello = Wire.records(Wire.hello("blocked.example", padding: 6_000))
        for size in [1, 7, 500, 1_460, .max] {
            let opening = bench.opening(hostname: "blocked.example")
            guard case .look = bench.filter.open(opening) else { Issue.record("not looked at"); continue }
            var offset = 0
            // Every piece must leave at once, in full.
            while offset < hello.count {
                let piece = hello[offset..<min(hello.count, offset + min(size, FlowFilter.firstLook))]
                switch bench.filter.sent(opening.id, Data(piece), at: offset) {
                case .allow: offset = hello.count
                case .more(let pass, _): #expect(pass == piece.count); offset += pass
                case .drop: Issue.record("dropped"); offset = hello.count
                }
            }
        }
        #expect(bench.questions.isEmpty && bench.filter.blockedConnections == 0)
        #expect(bench.started.allSatisfy { $0.state == .active })
    }

    @Test("Incoming connections, calls and games pass at once")
    func passesAtOnce() {
        for mode in FirewallMode.allCases where mode != .strictLockdown {
            let bench = FilterBench(mode)
            bench.filter.setAnybodyThere(true)
            #expect(bench.filter.open(bench.opening(port: 51_820, .udp)) == .allow)
            #expect(bench.filter.open(bench.opening(port: 443, .udp)) == .allow)
            #expect(bench.filter.open(bench.opening(port: 22, .tcp, .inbound)) == .allow)
            #expect(bench.filter.open(bench.opening(port: 0, .other(1))) == .allow)
            #expect(bench.questions.isEmpty)
        }
    }

    @Test("Learns the name, the protocol and the fingerprint from the first bytes")
    func readsHello() throws {
        let bench = FilterBench()
        let opening = bench.opening()
        #expect(bench.filter.open(opening) == .look(.outbound, upTo: 4_096))
        let hello = Wire.records(Wire.hello("api.example.com", padding: 1_200))
        #expect(bench.filter.sent(opening.id, hello, at: 0) == .allow(often: true))
        let update = try #require(bench.updates.first)
        #expect(update.resolvedDomain == "api.example.com" && update.tlsInfo?.sni == "api.example.com")
        #expect(update.tlsInfo?.alpnProtocols == ["h2"] && update.bytesOutDelta == UInt64(hello.count))
    }

    @Test("Bytes are counted once, whether they were shown first or reported later")
    func countsBytesOnce() throws {
        let bench = FilterBench()
        let opening = bench.opening()
        _ = bench.filter.open(opening)
        let hello = Wire.records(Wire.hello("api.example.com"))
        _ = bench.filter.sent(opening.id, hello, at: 0)
        bench.filter.moved(opening.id, out: UInt64(hello.count), in: 0)
        bench.filter.moved(opening.id, out: 5_000, in: 90_000)
        bench.filter.moved(opening.id, out: 5_000, in: 90_000)
        bench.filter.closed(opening.id, out: 5_100, in: 90_500)
        #expect(bench.updates.map(\.bytesOutDelta).reduce(0, +) == 5_000 && bench.updates.map(\.bytesInDelta).reduce(0, +) == 90_000)
        let close = try #require(bench.closes.first)
        #expect(close.totalBytesOut == 5_100 && close.totalBytesIn == 90_500 && !close.wasBlocked)
        #expect(bench.filter.openConnections == 0)
        bench.filter.closed(opening.id, out: 5_100, in: 90_500)
        #expect(bench.closes.count == 1)
    }

    // MARK: Rules

    @Test("A blocked app, address or name is stopped before anything leaves")
    func dropsAtOpening() {
        let bench = FilterBench(.enforceRules, rules: [block(app: "com.example.bad"), block(ip: "203.0.113.0/24"), block("tracker.example")])
        #expect(bench.filter.open(bench.opening(app: FilterBench.app("com.example.bad"))) == .drop)
        #expect(bench.filter.open(bench.opening("203.0.113.9")) == .drop)
        #expect(bench.filter.open(bench.opening("::ffff:203.0.113.9")) == .drop)
        #expect(bench.filter.open(bench.opening(hostname: "cdn.tracker.example")) == .drop)
        #expect(bench.filter.open(bench.opening()) != .drop)
        #expect(bench.filter.blockedConnections == 4)
        #expect(bench.started.filter { $0.state == .blocked && $0.endedAt != nil && $0.blockedByRuleName != nil }.count == 4)
        #expect(bench.filter.openConnections == 1)
    }

    @Test("A blocked name is found however the app cuts its first bytes", arguments: [1, 2, 3, 5, 6, 64, 1_460, 4_096, Int.max], [true, false])
    func dropsCutHello(size: Int, repeatsHeld: Bool) {
        for (padding, record) in [(0, 16_384), (1_200, 16_384), (9_000, 16_384), (300, 40), (30_000, 4_000)] {
            let bench = FilterBench(.enforceRules, rules: [block("tracker.example")])
            let opening = bench.opening()
            _ = bench.filter.open(opening)
            let bytes = Wire.records(Wire.hello("a.tracker.example", padding: padding), size: record)
            if size < 64, bytes.count > 5_000 { continue } // Byte by byte takes long and shows nothing new.
            let result = bench.send(bytes, on: opening, pieces: size, repeatsHeld: repeatsHeld)
            #expect(result.verdict == .drop && result.passed == 0, "padding \(padding), records of \(record)")
            #expect(bench.closes.first?.wasBlocked == true && bench.filter.openConnections == 0)
        }
    }

    @Test("A name that isn't blocked passes, however it is cut", arguments: [1, 3, 700, Int.max])
    func passesOtherNames(size: Int) {
        let bench = FilterBench(.enforceRules, rules: [block("tracker.example")])
        let opening = bench.opening()
        _ = bench.filter.open(opening)
        #expect(bench.send(Wire.records(Wire.hello("fine.example", padding: 900), size: 400), on: opening, pieces: size).verdict == .allow(often: true))
        #expect(bench.updates.last?.resolvedDomain == "fine.example")
    }

    @Test("A plain request is checked by its Host header, also when requests aren't recorded", arguments: [1, 4, 9, 40, Int.max], [true, false])
    func dropsPlainHost(size: Int, isRecorded: Bool) {
        for host in ["tracker.example", "TRACKER.example:8080", "a.tracker.example"] {
            let bench = FilterBench(.enforceRules, rules: [block("tracker.example")], capturesPlainHTTP: isRecorded)
            // The address was looked up under another name, so only the header tells.
            let opening = bench.opening(port: 80, hostname: "innocent.example")
            _ = bench.filter.open(opening)
            let result = bench.send(Wire.request(host: host), on: opening, pieces: size)
            #expect(result.verdict == .drop && result.passed == 0)
            #expect(bench.exchanges.isEmpty)
        }
    }

    @Test("Other protocols aren't held back while rules are enforced")
    func otherProtocolsPass() {
        for start in ["SSH-2.0-OpenSSH_9.9\r\n", "EHLO mail\r\n", "\u{0}\u{0}\u{0}\u{4}", "x", "\u{16}\u{4}", "GOT IT"] {
            let bench = FilterBench(.enforceRules, rules: [block("tracker.example")])
            let opening = bench.opening(port: 22)
            _ = bench.filter.open(opening)
            #expect(bench.filter.sent(opening.id, Data(start.utf8), at: 0) == .allow(often: true), "\(start)")
        }
    }

    @Test("Lockdown lets out only what a rule allows, and the name has to stay the same")
    func lockdown() {
        let bench = FilterBench(.strictLockdown, rules: [allow("good.example")])
        #expect(bench.filter.open(bench.opening()) == .drop)
        #expect(bench.filter.open(bench.opening("192.168.1.9")) != .drop)
        #expect(bench.filter.open(bench.opening("::ffff:192.168.1.9")) != .drop)
        let good = bench.opening(hostname: "good.example"), liar = bench.opening(hostname: "good.example")
        #expect(bench.filter.open(good) != .drop && bench.filter.open(liar) != .drop)
        #expect(bench.send(Wire.records(Wire.hello("good.example")), on: good).verdict == .allow(often: true))
        #expect(bench.send(Wire.records(Wire.hello("evil.example")), on: liar).verdict == .drop)
    }

    @Test("A ClientHello over QUIC is put together from two datagrams, in either order")
    func readsQUIC() throws {
        let message = Wire.hello("video.example", padding: 1_400), half = 1_000, id = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let first = try #require(QUICInitialParser.buildSyntheticInitialPacket(dcid: id, tlsClientHelloHandshake: Data(message.prefix(half)), packetNumber: 0))
        let second = try #require(QUICInitialParser.buildSyntheticInitialPacket(dcid: id, tlsClientHelloHandshake: Data(message.dropFirst(half)), at: half, packetNumber: 1))
        for datagrams in [[first, second], [second, first], [first + second]] {
            for isBlocked in [false, true] {
                let bench = FilterBench(.enforceRules, rules: isBlocked ? [block("video.example")] : [], looksIntoQUIC: true)
                let opening = bench.opening(port: 443, .udp)
                #expect(bench.filter.open(opening) == .look(.outbound, upTo: 1_500))
                var verdict = FlowFilter.DataVerdict.drop, offset = 0
                for datagram in datagrams {
                    verdict = bench.filter.sent(opening.id, datagram, at: offset)
                    offset += datagram.count
                }
                #expect(verdict == (isBlocked ? .drop : .allow(often: true)))
                #expect(bench.updates.last?.resolvedDomain == "video.example")
            }
        }
    }

    // MARK: Lookups

    @Test("An answer to a lookup names the connections that follow, also over TCP in two pieces")
    func learnsNames() throws {
        for isTCP in [false, true] {
            let bench = FilterBench()
            let lookup = bench.opening("192.168.1.1", port: 53, isTCP ? .tcp : .udp)
            let expected: FlowFilter.OpenVerdict = isTCP ? .lookBoth(inbound: 4_096, outbound: 4_096) : .look(.inbound, upTo: 4_096)
            #expect(bench.filter.open(lookup) == expected)
            if isTCP {
                // A normal DNS-over-TCP query passes on its first piece without waiting.
                let query = Data([0, 29, 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 3]) + Data("www".utf8)
                #expect(bench.filter.sent(lookup.id, query, at: 0) == .allow(often: true))
            }
            var answer = Wire.dnsAnswer("www.example.com", [93, 184, 216, 34])
            if isTCP {
                answer = Data([0, UInt8(answer.count)]) + answer
                #expect(bench.filter.received(lookup.id, answer.prefix(1), at: 0) == .more(pass: 1, peek: 1))
                #expect(bench.filter.received(lookup.id, Data(answer[1..<9]), at: 1) == .more(pass: 8, peek: answer.count - 9))
                answer = answer.dropFirst(9)
            }
            #expect(bench.filter.received(lookup.id, Data(answer), at: isTCP ? 9 : 0) == .allow(often: false))
            #expect(bench.updates.last?.dnsInfo?.answers.first?.value == "93.184.216.34")
            _ = bench.filter.open(bench.opening())
            #expect(bench.started.last?.resolvedDomain == "www.example.com")
        }
    }

    @Test("Keeping one app from one site doesn’t stop macOS from looking the name up, which everybody else would wait for")
    func leavesSharedLookupsAlone() throws {
        func asks(_ app: String = "com.example.app", by resolver: String? = "/usr/sbin/mDNSResponder") -> ProcessSnapshot {
            ProcessSnapshot(pid: 100, name: "app", executablePath: "/Applications/App.app/Contents/MacOS/app", bundleIdentifier: app, actingProcessPID: resolver == nil ? nil : 9, actingExecutablePath: resolver)
        }
        var mine = block("shop.example")
        mine.bundleIdentifier = "com.example.app"
        let bench = FilterBench(.enforceRules, rules: [mine])
        for transport in [TransportProtocol.udp, .tcp] {
            #expect(bench.filter.open(bench.opening("192.168.1.1", port: 53, transport, hostname: "shop.example", app: asks())) != .drop)
            #expect(bench.filter.open(bench.opening("192.168.1.1", port: 53, transport, hostname: "shop.example", app: asks(by: nil))) == .drop, "It asks by itself")
            #expect(bench.filter.open(bench.opening("192.168.1.1", port: 53, transport, hostname: "shop.example", app: asks(by: "/tmp/mDNSResponder"))) == .drop)
        }
        // What counts is stopped: by the name the app gave, by the one that was looked up, and by what it says itself.
        #expect(bench.filter.open(bench.opening(hostname: "shop.example", app: asks(by: nil))) == .drop)
        let greeting = bench.opening("198.51.100.7", app: asks(by: nil))
        #expect(bench.filter.open(greeting) != .drop && bench.send(Wire.records(Wire.hello("shop.example")), on: greeting).verdict == .drop)
        let packet = try #require(QUICInitialParser.buildSyntheticInitialPacket(dcid: Data([1, 2, 3, 4, 5, 6, 7, 8]), tlsClientHelloHandshake: Wire.hello("shop.example"), packetNumber: 0))
        let quick = bench.opening("198.51.100.7", port: 443, .udp, app: asks(by: nil))
        #expect(bench.filter.open(quick) == .look(.outbound, upTo: 1_500) && bench.filter.sent(quick.id, packet, at: 0) == .drop)
        #expect(bench.filter.open(bench.opening("198.51.100.7", port: 443, .udp, app: asks("com.example.other", by: nil))) == .allow, "Nobody else is looked at")
        // For everybody, the question goes nowhere either.
        #expect(FilterBench(.enforceRules, rules: [block("shop.example")]).filter.open(bench.opening("192.168.1.1", port: 53, .udp, hostname: "shop.example", app: asks())) == .drop)
    }

    @Test("TLS and HTTP tunneled over TCP port 53 are checked by server name and blocked when matched", arguments: [7, Int.max])
    func checksServerNameOnTCPPort53(pieces: Int) {
        let bench = FilterBench(.enforceRules, rules: [block("blocked.example")])

        let tlsBlocked = bench.opening("198.51.100.53", port: 53, .tcp)
        #expect(bench.filter.open(tlsBlocked) == .lookBoth(inbound: 4_096, outbound: 4_096))
        let tlsResult = bench.send(Wire.records(Wire.hello("sub.blocked.example")), on: tlsBlocked, pieces: pieces)
        #expect(tlsResult.verdict == .drop && tlsResult.passed == 0)

        let httpBlocked = bench.opening("198.51.100.53", port: 53, .tcp)
        _ = bench.filter.open(httpBlocked)
        let httpResult = bench.send(Wire.request(host: "blocked.example"), on: httpBlocked, pieces: pieces)
        #expect(httpResult.verdict == .drop && httpResult.passed == 0)

        let allowed = bench.opening("198.51.100.53", port: 53, .tcp)
        _ = bench.filter.open(allowed)
        let allowedResult = bench.send(Wire.records(Wire.hello("ok.example")), on: allowed, pieces: pieces)
        #expect(allowedResult.verdict == .allow(often: true))
        #expect(bench.updates.last?.resolvedDomain == "ok.example")
    }

    @Test("Another server on the port for lookups isn't held up, whatever it says first")
    func otherServersOnPort53() {
        for mode in [FirewallMode.observeOnly, .enforceRules] {
            let bench = FilterBench(mode), opening = bench.opening(port: 53)
            _ = bench.filter.open(opening)
            let greeting = Data("SSH-2.0-OpenSSH_9.9\r\n".utf8)
            guard case .more(greeting.count, _) = bench.filter.received(opening.id, greeting, at: 0) else { Issue.record("held"); return }
        }
    }

    /// It says 0 when a program that uses Apple's networking ends together with its connection.
    @Test("Says so when macOS didn't count what moved, and only then")
    func uncounted() {
        func end(_ opening: FlowFilter.Opening, sends: Bool, out: UInt64, in incoming: UInt64, _ bench: FilterBench = FilterBench()) -> FlowClose? {
            _ = bench.filter.open(opening)
            if sends { _ = bench.filter.sent(opening.id, Wire.records(Wire.hello("a.example")), at: 0) }
            bench.filter.closed(opening.id, out: out, in: incoming)
            return bench.closes.first
        }
        let bench = FilterBench()
        let quit = end(bench.opening(), sends: true, out: 0, in: 0)
        #expect(quit?.isUncounted == true && (quit?.totalBytesOut ?? 0) > 0)
        #expect(end(bench.opening(port: 443, .udp), sends: false, out: 0, in: 0)?.isUncounted == true)
        #expect(end(bench.opening(port: 22, .tcp, .inbound), sends: false, out: 0, in: 0)?.isUncounted == true)
        // Refused, before anything was sent.
        #expect(end(bench.opening(), sends: false, out: 0, in: 0)?.isUncounted == nil)
        #expect(end(bench.opening(), sends: true, out: 900, in: 5_000)?.isUncounted == nil)
        #expect(end(bench.opening(port: 22, .tcp, .inbound), sends: false, out: 11, in: 3)?.isUncounted == nil)
    }

    // MARK: Holding back

    /// Every write takes a buffer of the kernel, however small. Once the app's send buffer is full, the rest can't come.
    @Test("First bytes are let go after a quarter of a second, and the rules are still asked before the last ones leave")
    func letsGoOfHeldBytes() throws {
        for host in ["fine.example", "blocked.example"] {
            let bench = FilterBench(.enforceRules, rules: [block("blocked.example")]), opening = bench.opening()
            _ = bench.filter.open(opening)
            let hello = Wire.records(Wire.hello(host, padding: 900))
            for at in 0..<254 {
                guard case .more(pass: 0, _) = bench.filter.sent(opening.id, hello.subdata(in: at..<at + 1), at: at, now: bench.start) else { Issue.record("not held"); return }
            }
            #expect(bench.wake == bench.start + .milliseconds(250))
            bench.filter.wake(at: bench.start + .milliseconds(200))
            #expect(bench.letGo.isEmpty)
            bench.filter.wake(at: bench.start + .milliseconds(250))
            #expect(bench.letGo.map(\.0) == [opening.id])
            guard case .more(pass: 254, _)? = bench.letGo.first?.1 else { Issue.record("not let go"); return }

            // From here on nothing waits, up to the piece that says where it goes.
            var at = 254, last = FlowFilter.DataVerdict.more(pass: 0, peek: 0)
            while at < hello.count {
                last = bench.filter.sent(opening.id, hello.subdata(in: at..<at + 1), at: at, now: bench.start + .seconds(3))
                guard case .more(let pass, _) = last else { break }
                #expect(pass == 1)
                at += 1
            }
            #expect(last == (host == "fine.example" ? .allow(often: true) : .drop))
            #expect(at < hello.count, "the greeting was complete before the rule was asked")
            bench.filter.wake(at: bench.start + .seconds(60))
            #expect(bench.letGo.count == 1)
        }
    }

    // MARK: Plain requests

    @Test("Records a plain request, also when its body is longer than one look")
    func recordsRequest() throws {
        let bench = FilterBench()
        let opening = bench.opening(port: 80)
        _ = bench.filter.open(opening)
        let bytes = Data("POST /up HTTP/1.1\r\nHost: files.example\r\nContent-Length: 50000\r\n\r\n".utf8) + Data(repeating: 65, count: 4_000)
        #expect(bench.filter.sent(opening.id, Data(bytes.prefix(4_096)), at: 0) == .allow(often: true))
        let exchange = try #require(bench.exchanges.first)
        #expect(exchange.method == "POST" && exchange.path == "/up" && exchange.host == "files.example")
        #expect(exchange.requestBodyTotalBytes == 50_000 && exchange.requestBody.count > 3_900 && !exchange.isDecrypted)
        #expect(bench.updates.last?.resolvedDomain == "files.example")
    }

    @Test("A request with a broken chunk size does no harm", arguments: ["-1", "-7fffffffffffffff", "7fffffffffffffff", "zz", ""])
    func brokenChunkSize(size: String) {
        let bytes = Data("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n\(size)\r\nabc\r\n0\r\n\r\n".utf8)
        #expect(HTTPStreamParser.parseRequest(from: bytes) == nil || size.isEmpty)
        let bench = FilterBench(.enforceRules)
        let opening = bench.opening(port: 80)
        _ = bench.filter.open(opening)
        #expect(bench.filter.sent(opening.id, bytes, at: 0) == .allow(often: true))
    }

    // MARK: Questions

    @Test("Asks once, and one answer is enough for the same app, place and port")
    func asks() throws {
        let bench = FilterBench(.askOnUnknown)
        #expect(bench.filter.open(bench.opening(), at: bench.start) != .pause) // Nobody there to answer.
        bench.filter.setAnybodyThere(true)
        let first = bench.opening(hostname: "new.example"), second = bench.opening(hostname: "new.example")
        #expect(bench.filter.open(first, at: bench.start) == .pause && bench.filter.open(second, at: bench.start) == .pause)
        #expect(bench.questions.count == 2 && bench.questions[0].resolvedDomain == "new.example")
        bench.filter.answer(first.id, allow: true, at: bench.start + .seconds(1))
        #expect(Set(bench.resumed.map(\.0)) == [first.id, second.id])
        #expect(bench.resumed.allSatisfy { $0.1 == .look(.outbound, upTo: 4_096) })
        #expect(bench.filter.open(bench.opening(hostname: "new.example"), at: bench.start + .seconds(200)) != .pause)
        #expect(bench.filter.open(bench.opening(hostname: "new.example"), at: bench.start + .seconds(400)) == .pause)
        #expect(bench.filter.open(bench.opening("192.168.1.9"), at: bench.start) != .pause)
    }

    @Test("A no drops the connection, and it shows up as blocked")
    func saysNo() {
        let bench = FilterBench(.askOnUnknown)
        bench.filter.setAnybodyThere(true)
        let opening = bench.opening()
        _ = bench.filter.open(opening, at: bench.start)
        bench.filter.answer(opening.id, allow: false, at: bench.start + .seconds(2))
        #expect(bench.resumed.count == 1 && bench.resumed[0].1 == .drop)
        #expect(bench.started.last?.state == .blocked && bench.filter.blockedConnections == 1)
        bench.filter.answer(opening.id, allow: true)
        #expect(bench.resumed.count == 1)
    }

    @Test("Without an answer the connection goes on by itself after 8 seconds")
    func answersItself() throws {
        let bench = FilterBench(.askOnUnknown)
        bench.filter.setAnybodyThere(true)
        let opening = bench.opening()
        _ = bench.filter.open(opening, at: bench.start)
        #expect(bench.wake == bench.start + .seconds(8))
        bench.filter.wake(at: bench.start + .seconds(7))
        #expect(bench.resumed.isEmpty)
        bench.filter.wake(at: bench.start + .seconds(8))
        #expect(bench.resumed.count == 1 && bench.resumed[0].1 == .look(.outbound, upTo: 4_096))
    }

    @Test("Switching to lockdown while a question is open doesn't let the connection through")
    func lockdownDuringQuestion() {
        for mode in [FirewallMode.strictLockdown, .enforceRules] {
            let bench = FilterBench(.askOnUnknown)
            bench.filter.setAnybodyThere(true)
            let opening = bench.opening(hostname: "new.example")
            _ = bench.filter.open(opening, at: bench.start)
            bench.use(mode, rules: [block("new.example")], at: .seconds(1))
            #expect(bench.resumed.count == 1 && bench.resumed[0].1 == .drop)
        }
    }

    @Test("Questions end when the app goes away or the filter stops, and never before the pause has taken hold")
    func questionsEnd() {
        let bench = FilterBench(.askOnUnknown)
        bench.filter.setAnybodyThere(true)
        let opening = bench.opening()
        _ = bench.filter.open(opening, at: bench.start)
        bench.filter.setAnybodyThere(false, at: bench.start + .milliseconds(10))
        #expect(bench.resumed.isEmpty && bench.wake == bench.start + .milliseconds(250))
        bench.filter.wake(at: bench.start + .milliseconds(250))
        #expect(bench.resumed.count == 1)

        bench.filter.setAnybodyThere(true)
        let other = bench.opening("93.184.216.35")
        #expect(bench.filter.open(other, at: bench.start + .seconds(1)) == .pause)
        bench.filter.stop()
        #expect(bench.resumed.last?.0 == other.id && bench.resumed.last?.1 == .allow)
        #expect(bench.filter.openConnections == 0)
    }

    // MARK: Silence

    @Test("A connection that stays silent is given up, and taken back in when it speaks after all")
    func silence() {
        let bench = FilterBench(.enforceRules, rules: [block("tracker.example")])
        let opening = bench.opening()
        _ = bench.filter.open(opening, at: bench.start)
        #expect(bench.wake == bench.start + .seconds(15))
        bench.filter.wake(at: bench.start + .seconds(15))
        #expect(bench.closes.count == 1 && bench.filter.openConnections == 0)
        // Waiting before the first byte must not be a way around a rule.
        let hello = Wire.records(Wire.hello("tracker.example"))
        #expect(bench.filter.sent(opening.id, hello, at: 0, again: { opening }) == .drop)
        #expect(bench.started.count == 2 && bench.started[1].id == opening.id)
    }

    // MARK: Reading along

    @Test("A connection that Ice reads along with is reported by one of the two, not by both")
    func readsAreReportedOnce() {
        let bench = FilterBench()
        bench.readAlong()
        let opening = bench.opening()
        _ = bench.filter.open(opening, at: bench.start)
        #expect(bench.filter.process(of: opening.id) == opening.process)
        _ = bench.filter.sent(opening.id, Wire.records(Wire.hello("api.example.com")), at: 0)
        bench.filter.isReported(opening.id)
        bench.filter.moved(opening.id, out: 5_000, in: 90_000)
        bench.filter.wake(at: bench.start + .seconds(20))
        bench.filter.closed(opening.id, out: 5_000, in: 90_000)
        #expect(bench.events.isEmpty && bench.filter.openConnections == 0)
    }

    @Test("When nobody takes it over, the filter reports everything after all, in order")
    func readsThatNobodyTook() throws {
        for ending in ["wake", "closed", "endedEarly", "stop"] {
            let bench = FilterBench()
            bench.readAlong()
            let opening = bench.opening()
            _ = bench.filter.open(opening, at: bench.start)
            #expect(bench.wake == bench.start + .seconds(3))
            if ending != "endedEarly" {
                _ = bench.filter.sent(opening.id, Wire.records(Wire.hello("api.example.com")), at: 0, now: bench.start)
                bench.filter.moved(opening.id, out: 5_000, in: 90_000)
            }
            bench.filter.wake(at: bench.start + .milliseconds(2_900))
            #expect(bench.events.isEmpty)
            switch ending {
            case "wake": bench.filter.wake(at: bench.start + .seconds(3)); bench.filter.closed(opening.id, out: 5_000, in: 90_000)
            case "closed": bench.filter.closed(opening.id, out: 5_000, in: 90_000)
            case "endedEarly": bench.filter.endedEarly(opening.id)
            default: bench.filter.stop()
            }
            guard case .flowStarted? = bench.events.first else { Issue.record("\(ending): didn't start first"); continue }
            #expect(bench.started.map(\.id) == [opening.id])
            #expect(bench.closes.count == (ending == "stop" ? 0 : 1))
            if ending != "endedEarly" {
                #expect(bench.updates.first?.resolvedDomain == "api.example.com")
                #expect(bench.updates.map(\.bytesOutDelta).reduce(0, +) == 5_000 && bench.updates.map(\.bytesInDelta).reduce(0, +) == 90_000)
            }
            // It is told once. Being taken over later changes nothing.
            let count = bench.events.count
            bench.filter.isReported(opening.id)
            bench.filter.wake(at: bench.start + .seconds(60))
            #expect(bench.events.count == count)
        }
    }

    @Test("A server that takes long to answer doesn’t put its connection into the list twice")
    func slowReadsAreReportedOnce() {
        for comesAbout in [true, false] {
            let bench = FilterBench()
            bench.readAlong()
            let opening = bench.opening()
            _ = bench.filter.open(opening, at: bench.start)
            bench.filter.isTakenOver(opening.id)
            bench.filter.wake(at: bench.start + .seconds(3))
            bench.filter.wake(at: bench.start + .seconds(20))
            #expect(bench.events.isEmpty)
            if comesAbout {
                bench.filter.isReported(opening.id)
                bench.filter.closed(opening.id, out: 5_000, in: 90_000)
                #expect(bench.events.isEmpty)
            } else {
                bench.filter.endedEarly(opening.id)
                #expect(bench.started.map(\.id) == [opening.id] && bench.closes.count == 1)
            }
            #expect(bench.filter.openConnections == 0)
        }
    }

    @Test("A rule stops a connection that Ice reads along with, and the record says so", arguments: [false, true])
    func readsAreStillBlocked(isReported: Bool) throws {
        let bench = FilterBench()
        bench.readAlong(.enforceRules, rules: [block("tracker.example")])
        let opening = bench.opening()
        _ = bench.filter.open(opening, at: bench.start)
        if isReported { bench.filter.isReported(opening.id) }
        let result = bench.send(Wire.records(Wire.hello("tracker.example", padding: 500)), on: opening, pieces: 200)
        #expect(result.verdict == .drop && result.passed == 0)
        #expect(bench.started.map(\.id) == [opening.id] && bench.closes.map(\.wasBlocked) == [true])
        #expect(bench.updates.first?.blockedByRuleName != nil && bench.filter.blockedConnections == 1)
    }

    @Test("Only what may be read along with waits to be reported")
    func othersAreReportedAtOnce() {
        let bench = FilterBench()
        bench.readAlong()
        let others = [
            bench.opening(app: FilterBench.app("com.example.other")), bench.opening(port: 22), bench.opening(port: 443, .udp),
            bench.opening(port: 443, .tcp, .inbound), bench.opening("127.0.0.1", port: 3_000), bench.opening("::1", port: 3_000)
        ]
        for opening in others { _ = bench.filter.open(opening, at: bench.start) }
        #expect(bench.started.map(\.id) == others.map(\.id))
    }

    @Test("What is said about a connection stays in order while another thread tells what was kept")
    func keepsTheOrder() async {
        for _ in 0..<300 {
            let bench = FilterBench()
            bench.readAlong()
            let opening = bench.opening()
            _ = bench.filter.open(opening, at: bench.start)
            _ = bench.filter.sent(opening.id, Wire.records(Wire.hello("api.example.com")), at: 0, now: bench.start)
            await withTaskGroup(of: Void.self) { group in
                group.addTask { bench.filter.wake(at: bench.start + .seconds(3)) }
                group.addTask {
                    for step in 1...5 { bench.filter.moved(opening.id, out: 1_000 * UInt64(step), in: 0) }
                    bench.filter.closed(opening.id, out: 5_000, in: 0)
                }
            }
            let events = bench.events
            guard case .flowStarted? = events.first, case .flowClosed? = events.last else { Issue.record("out of order"); continue }
            #expect(bench.started.count == 1 && bench.closes.count == 1 && bench.updates.map(\.bytesOutDelta).reduce(0, +) == 5_000)
        }
    }

    @Test("The network isn't guessed. It is told once macOS knows from where on this Mac a connection starts")
    func learnsThePlace() throws {
        let bench = FilterBench()
        var opening = bench.opening()
        (opening.localHost, opening.localPort) = ("0.0.0.0", 0)
        _ = bench.filter.open(opening)
        #expect(bench.started.first?.interfaceName == nil && bench.started.first?.isVPNInterface == nil)
        _ = bench.filter.sent(opening.id, Wire.records(Wire.hello("api.example.com")), at: 0, from: { ("0.0.0.0", 0) })
        #expect(bench.updates.allSatisfy { $0.localHost == nil })
        bench.filter.moved(opening.id, out: 1_000, in: 0, from: { ("127.0.0.1", 50_123) })
        // Once is enough.
        bench.filter.moved(opening.id, out: 2_000, in: 0, from: { Issue.record("asked again"); return nil })
        bench.filter.closed(opening.id, out: 2_000, in: 0, from: { Issue.record("asked again"); return nil })
        let learned = bench.updates.filter { $0.localHost != nil }
        #expect(learned.map(\.localHost) == ["127.0.0.1"] && learned.map(\.localPort) == [50_123] && learned.map(\.interfaceName) == ["lo0"])

        // It isn't lost where updates are put together, and survives the way to the app.
        let folded = EventBatch.folded(bench.events)
        guard case .flowStarted(let flow)? = folded.first else { Issue.record("no start"); return }
        #expect(flow.localHost == "127.0.0.1" && flow.localPort == 50_123 && flow.interfaceName == "lo0" && flow.isVPNInterface == false)
        #expect(flow.bytesOut == 2_000)
    }

    @Test("No timer runs once nothing is waiting")
    func noIdleTimer() {
        let bench = FilterBench()
        for index in 0..<200 {
            let opening = bench.opening()
            _ = bench.filter.open(opening, at: bench.start + .milliseconds(index))
            _ = bench.filter.sent(opening.id, Wire.records(Wire.hello("a.example")), at: 0)
        }
        #expect(bench.wake == bench.start + .seconds(15))
        bench.filter.wake(at: bench.start + .seconds(15))
        #expect(bench.wake == bench.start + .seconds(15) && bench.closes.isEmpty)
    }

    @Test("A connection that ends before it says anything is closed once")
    func endsEarly() {
        let bench = FilterBench()
        let silent = bench.opening(), talking = bench.opening()
        _ = bench.filter.open(silent)
        _ = bench.filter.open(talking)
        _ = bench.filter.sent(talking.id, Wire.records(Wire.hello("a.example")), at: 0)
        bench.filter.endedEarly(silent.id)
        bench.filter.endedEarly(silent.id)
        bench.filter.endedEarly(talking.id)
        #expect(bench.closes.map(\.flowID) == [silent.id])
        #expect(bench.filter.openConnections == 1)
    }

    @Test("Many threads at once: every connection starts once, closes once, and nothing is left behind")
    func manyAtOnce() async {
        let bench = FilterBench(.enforceRules, rules: [block("tracker.example")])
        await withTaskGroup(of: Void.self) { group in
            for worker in 0..<8 {
                group.addTask {
                    for index in 0..<400 {
                        let opening = bench.opening("93.184.\(worker).\(index % 250)")
                        _ = bench.filter.open(opening)
                        let name = index % 4 == 0 ? "tracker.example" : "fine.example"
                        let result = bench.send(Wire.records(Wire.hello(name, padding: 500)), on: opening, pieces: index % 3 == 0 ? 200 : .max)
                        #expect(result.verdict == (index % 4 == 0 ? .drop : .allow(often: true)))
                        bench.filter.moved(opening.id, out: 10_000, in: 20_000)
                        bench.filter.closed(opening.id, out: 10_000, in: 20_000)
                    }
                }
                group.addTask { for _ in 0..<200 { bench.filter.wake(); bench.use(.enforceRules, rules: [block("tracker.example")]) } }
            }
        }
        #expect(bench.started.count == 3_200 && bench.closes.count == 3_200)
        #expect(Set(bench.closes.map(\.flowID)).count == 3_200)
        #expect(bench.filter.openConnections == 0 && bench.filter.blockedConnections == 800)
    }

    @Test("Opt-in HTTP/3 fallback switches targeted apps to TCP while leaving untargeted apps and bypassed sites untouched")
    func optInHTTP3Fallback() throws {
        let bench = FilterBench(.observeOnly)
        var policy = DeepInspectPolicy(isEnabled: true, inspectedBundleIDs: ["com.example.app"], fallbackHTTP3: false)
        bench.filter.use(.init(firewall: FirewallPolicy(mode: .observeOnly), reads: policy), at: bench.start)

        // Off by default: UDP/443 passes immediately even for targeted apps.
        #expect(bench.filter.open(bench.opening(port: 443, .udp, hostname: "api.example.com")) == .allow)

        // Turn on HTTP/3 fallback.
        policy.fallbackHTTP3 = true
        bench.filter.use(.init(firewall: FirewallPolicy(mode: .observeOnly), reads: policy), at: bench.start)

        // 1. Known targeted domain drops immediately at open without inflating firewall block count.
        let known = bench.opening(port: 443, .udp, hostname: "api.example.com")
        #expect(bench.filter.open(known) == .drop)
        #expect(bench.started.last?.blockedByRuleName == FlowFilter.http3FallbackReason)
        #expect(bench.filter.blockedConnections == 0)

        // 2. Known bypassed domain (Apple/iCloud) passes at wire speed.
        let bypassedKnown = bench.opening(port: 443, .udp, hostname: "gateway.icloud.com")
        #expect(bench.filter.open(bypassedKnown) == .allow)

        // 3. Untargeted app passes at wire speed with zero peeking.
        let otherApp = bench.opening(port: 443, .udp, app: FilterBench.app("com.other.app"))
        #expect(bench.filter.open(otherApp) == .allow)

        // 4. Unknown domain (raw IP): peeks QUIC Initial SNI before deciding.
        let id = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let targetedRaw = bench.opening("93.184.216.34", port: 443, .udp)
        #expect(bench.filter.open(targetedRaw) == .look(.outbound, upTo: FlowFilter.largestDatagram))
        let targetedQUIC = try #require(QUICInitialParser.buildSyntheticInitialPacket(dcid: id, tlsClientHelloHandshake: Wire.hello("api.example.com"), packetNumber: 0))
        #expect(bench.filter.sent(targetedRaw.id, targetedQUIC, at: 0) == .drop)
        #expect(bench.closes.last?.blockedByRuleName == FlowFilter.http3FallbackReason)
        #expect(bench.filter.blockedConnections == 0)

        // 5. Unknown domain whose QUIC SNI turns out to be bypassed (icloud.com) passes untouched!
        let bypassedRaw = bench.opening("17.253.144.10", port: 443, .udp)
        #expect(bench.filter.open(bypassedRaw) == .look(.outbound, upTo: FlowFilter.largestDatagram))
        let bypassedQUIC = try #require(QUICInitialParser.buildSyntheticInitialPacket(dcid: id, tlsClientHelloHandshake: Wire.hello("p12-caldav.icloud.com"), packetNumber: 0))
        #expect(bench.filter.sent(bypassedRaw.id, bypassedQUIC, at: 0) == .allow(often: true))
    }

    @Test("A team-pinned Allow rule verifies an unseen binary's certificate chain before allowing its first connection")
    func teamPinnedRuleVerifiesFirstConnection() {
        let verifiedCalls = Mutex(0)
        let notes = FilterBench.Notes()
        let filter = FlowFilter(
            checkSigning: { process in
                verifiedCalls.withLock { $0 += 1 }
                // Simulate a forged self-signed certificate claiming GOODTEAM: verification downgrades it to ad-hoc.
                if process.executablePath == "/tmp/forged" {
                    return CodeSigningInfo(status: .adHoc, teamID: nil, signingIdentifier: process.codeSigning.signingIdentifier)
                }
                return process.codeSigning
            },
            outlet: .init(event: { event in notes.log.withLock { $0.events.append(event) } })
        )
        let allowGenuine = FirewallRule(
            name: "Allow Genuine",
            action: .allow,
            bundleIdentifier: "com.vendor.App",
            codeSigning: CodeSigningMatch(authority: .team("GOODTEAM"), signingIdentifier: "com.vendor.App")
        )
        filter.use(.init(firewall: FirewallPolicy(mode: .strictLockdown, rules: [allowGenuine])))

        // Forged binary claiming bundleID + GOODTEAM (unverified, binaryModifiedAt == nil) is blocked in Lockdown!
        let forged = ProcessSnapshot(
            pid: 201,
            name: "App",
            executablePath: "/tmp/forged",
            bundleIdentifier: "com.vendor.App",
            codeSigning: CodeSigningInfo(status: .developerID, teamID: "GOODTEAM", signingIdentifier: "com.vendor.App"),
            runtimeCodeSigningValid: true
        )
        let forgedOpening = FlowFilter.Opening(id: UUID(), direction: .outbound, transport: .tcp, remoteHost: "93.184.216.34", remotePort: 443, process: forged)
        #expect(filter.open(forgedOpening) == .drop)

        // Genuine binary passes verification and is allowed!
        let genuine = ProcessSnapshot(
            pid: 202,
            name: "App",
            executablePath: "/Applications/App.app/Contents/MacOS/App",
            bundleIdentifier: "com.vendor.App",
            codeSigning: CodeSigningInfo(status: .developerID, teamID: "GOODTEAM", signingIdentifier: "com.vendor.App"),
            runtimeCodeSigningValid: true
        )
        let genuineOpening = FlowFilter.Opening(id: UUID(), direction: .outbound, transport: .tcp, remoteHost: "93.184.216.34", remotePort: 443, process: genuine)
        #expect(filter.open(genuineOpening) != .drop)
        #expect(verifiedCalls.withLock { $0 } == 2)
    }
}
