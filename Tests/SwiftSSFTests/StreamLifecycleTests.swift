import Testing
@testable import SwiftSSF
import Foundation
@preconcurrency import Crypto
import NIO
import NIOHTTP1
import Synchronization

/// A minimal in-process SSF transmitter used to drive lifecycle reactions:
/// serves discovery, answers verification requests with 204, and hands out
/// queued SETs from its poll endpoint.
final class MockTransmitter: @unchecked Sendable {
    private let group: EventLoopGroup
    private var channel: Channel?
    private let state: SharedState

    /// Thread-safe backing store shared with the channel handlers.
    ///
    /// One `Mutex` over a single struct, rather than an `NSLock` guarding a
    /// pile of `_`-prefixed vars: scoped locking makes it impossible to hold
    /// the lock across an `await`, and the type is genuinely `Sendable`
    /// instead of `@unchecked`.
    final class SharedState: Sendable {
        private struct Storage {
            var queued: [String] = []
            /// Staged poll responses, each a set of SETs plus a moreAvailable
            /// flag. Consumed one per poll before the flat `queued` fallback.
            var batches: [(sets: [String], more: Bool)] = []
            /// SET to enqueue for delivery whenever a verification request arrives.
            var onVerify: String?
            var verifyCount = 0
            /// Bodies of ack-only poll requests (maxEvents: 0), for asserting
            /// that delivered SETs were acknowledged.
            var ackBodies: [String] = []
            /// When true, ack-only requests fail with 500.
            var failAcks = false
            /// When true, the discovery document omits `verification_endpoint`.
            var omitVerificationEndpoint = false
            /// How many discovery requests have been served, for asserting that
            /// concurrent callers share a single fetch.
            var discoveryCount = 0
        }

        private let storage = Mutex(Storage())

        func recordDiscovery() { storage.withLock { $0.discoveryCount += 1 } }
        var discoveryCount: Int { storage.withLock { $0.discoveryCount } }

        func enqueue(_ set: String) { storage.withLock { $0.queued.append(set) } }
        func enqueueBatch(_ sets: [String], more: Bool) {
            storage.withLock { $0.batches.append((sets, more)) }
        }

        func recordAck(_ body: String) { storage.withLock { $0.ackBodies.append(body) } }
        var ackBodies: [String] { storage.withLock { $0.ackBodies } }

        func setFailAcks(_ value: Bool) { storage.withLock { $0.failAcks = value } }
        var failAcks: Bool { storage.withLock { $0.failAcks } }

        func setOmitVerificationEndpoint(_ value: Bool) {
            storage.withLock { $0.omitVerificationEndpoint = value }
        }
        var omitVerificationEndpoint: Bool {
            storage.withLock { $0.omitVerificationEndpoint }
        }

        func setOnVerify(_ set: String?) { storage.withLock { $0.onVerify = set } }
        var verifyCount: Int { storage.withLock { $0.verifyCount } }

        /// Called by the /verify handler.
        func recordVerify() {
            storage.withLock {
                $0.verifyCount += 1
                if let set = $0.onVerify { $0.queued.append(set) }
            }
        }

        /// The next poll response: a staged batch if any, else all flat-queued
        /// SETs (with moreAvailable = false).
        func nextResponse() -> (sets: [String], more: Bool) {
            storage.withLock { storage in
                if !storage.batches.isEmpty {
                    return storage.batches.removeFirst()
                }
                let out = storage.queued
                storage.queued.removeAll()
                return (out, false)
            }
        }
    }

    init() {
        self.group = MultiThreadedEventLoopGroup(numberOfThreads: 1)
        self.state = SharedState()
    }

    var baseURL: URL {
        let port = channel?.localAddress?.port ?? 0
        return URL(string: "http://127.0.0.1:\(port)")!
    }

    func enqueue(_ set: String) { state.enqueue(set) }
    func enqueueBatch(_ sets: [String], more: Bool) { state.enqueueBatch(sets, more: more) }
    func deliverOnVerify(_ set: String?) { state.setOnVerify(set) }
    var verifyCount: Int { state.verifyCount }
    var discoveryCount: Int { state.discoveryCount }
    var ackBodies: [String] { state.ackBodies }
    func failAcks(_ value: Bool = true) { state.setFailAcks(value) }
    func omitVerificationEndpoint(_ value: Bool = true) { state.setOmitVerificationEndpoint(value) }

    func start() async throws {
        let state = self.state
        let bootstrap = ServerBootstrap(group: group)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.configureHTTPServerPipeline().flatMap {
                    channel.pipeline.addHandler(Handler(state: state))
                }
            }
        channel = try await bootstrap.bind(host: "127.0.0.1", port: 0).get()
    }

    func stop() async throws {
        try await channel?.close()
        try await group.shutdownGracefully()
    }

    /// Discovery document that points every endpoint back at this server.
    private static func configJSON(base: String, omitVerification: Bool) -> String {
        let verificationLine = omitVerification ? "" : ",\n          \"verification_endpoint\": \"\(base)/verify\""
        return """
        {
          "issuer": "\(base)",
          "jwks_uri": "\(base)/jwks",
          "configuration_endpoint": "\(base)/streams",
          "status_endpoint": "\(base)/status"\(verificationLine)
        }
        """
    }

    final class Handler: ChannelInboundHandler, @unchecked Sendable {
        typealias InboundIn = HTTPServerRequestPart
        typealias OutboundOut = HTTPServerResponsePart

        private let state: SharedState
        private var head: HTTPRequestHead?
        private var body: ByteBuffer?

        init(state: SharedState) { self.state = state }

        func channelRead(context: ChannelHandlerContext, data: NIOAny) {
            switch unwrapInboundIn(data) {
            case .head(let head):
                self.head = head
                self.body = context.channel.allocator.buffer(capacity: 0)
            case .body(var buffer):
                self.body?.writeBuffer(&buffer)
            case .end:
                respond(context: context)
            }
        }

        private func respond(context: ChannelHandlerContext) {
            guard let head = head else { return }
            let base = "http://127.0.0.1:\(context.channel.localAddress?.port ?? 0)"
            let path = head.uri.split(separator: "?").first.map(String.init) ?? head.uri

            switch path {
            case "/.well-known/ssf-configuration":
                state.recordDiscovery()
                writeJSON(context: context, status: .ok,
                          body: MockTransmitter.configJSON(base: base, omitVerification: state.omitVerificationEndpoint))

            case "/verify":
                state.recordVerify()
                writeEmpty(context: context, status: .noContent)

            case "/poll":
                // Ack-only requests (maxEvents: 0) return nothing further.
                let bodyString = body.map { String(buffer: $0) } ?? ""
                if bodyString.contains("\"maxEvents\":0") {
                    state.recordAck(bodyString)
                    if state.failAcks {
                        writeJSON(context: context, status: .internalServerError,
                                  body: "{\"error\":\"server_error\"}")
                    } else {
                        writeJSON(context: context, status: .ok, body: "{\"sets\":{}}")
                    }
                    return
                }
                let response = state.nextResponse()
                var entries: [String] = []
                for (i, set) in response.sets.enumerated() {
                    entries.append("\"jti-\(i)\":\"\(set)\"")
                }
                let moreField = response.more ? ",\"moreAvailable\":true" : ""
                writeJSON(context: context, status: .ok,
                          body: "{\"sets\":{\(entries.joined(separator: ","))}\(moreField)}")

            default:
                writeEmpty(context: context, status: .notFound)
            }
        }

        private func writeJSON(context: ChannelHandlerContext, status: HTTPResponseStatus, body: String) {
            var headers = HTTPHeaders()
            headers.add(name: "Content-Type", value: "application/json")
            headers.add(name: "Content-Length", value: String(body.utf8.count))
            headers.add(name: "Connection", value: "close")
            context.write(wrapOutboundOut(.head(HTTPResponseHead(version: .http1_1, status: status, headers: headers))), promise: nil)
            var buffer = context.channel.allocator.buffer(capacity: body.utf8.count)
            buffer.writeString(body)
            context.write(wrapOutboundOut(.body(.byteBuffer(buffer))), promise: nil)
            do {
                let channel = context.channel
                context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in channel.close(promise: nil) }
            }
        }

        private func writeEmpty(context: ChannelHandlerContext, status: HTTPResponseStatus) {
            var headers = HTTPHeaders()
            headers.add(name: "Content-Length", value: "0")
            headers.add(name: "Connection", value: "close")
            context.write(wrapOutboundOut(.head(HTTPResponseHead(version: .http1_1, status: status, headers: headers))), promise: nil)
            do {
                let channel = context.channel
                context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in channel.close(promise: nil) }
            }
        }
    }
}

@Suite struct StreamLifecycleTests {
    private let signingKey = P256.Signing.PrivateKey()

    /// Build a signed SET carrying a single framework event, optionally naming
    /// the stream it applies to via an opaque `sub_id`.
    private func makeSET(
        issuer: URL,
        events: [String: [String: JSONValue]],
        streamID: String? = nil
    ) async throws -> String {
        let processor = JWTProcessor()
        let token = try processor.createSecurityEventToken(
            issuer: issuer,
            audience: ["receiver"],
            events: events,
            subject: streamID.map { SubjectIdentifier.opaque(id: $0) },
            privateKey: signingKey
        )
        return token.rawToken
    }

    private func makeReceiver(transmitter: MockTransmitter) -> SSFReceiver {
        SSFReceiver(configuration: .init(
            transmitterURL: transmitter.baseURL,
            allowUnverifiedTokens: true
        ))
    }

    // MARK: - Broadcasting

    @Test func broadcastsStreamUpdatedEvent() async throws {
        let issuer = URL(string: "https://tr.example.com")!
        let receiver = SSFReceiver(configuration: .init(transmitterURL: issuer, allowUnverifiedTokens: true))

        var iterator = await receiver.lifecycleEvents().makeAsyncIterator()

        let set = try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("paused"), "reason": .string("maintenance")]
        ])
        _ = try await receiver.processSecurityEventToken(set, handler: RecordingEventHandler())

        let event = await iterator.next()
        guard case .statusChanged(let updated)? = event?.payload else {
            Issue.record("Expected statusChanged, got \(String(describing: event?.payload))")
            return
        }
        #expect(updated.status == .paused)
        #expect(updated.reason == "maintenance")
        #expect(event?.pollEndpoint == nil) // processed directly, no poll context
    }

    @Test func broadcastsVerificationEvent() async throws {
        let issuer = URL(string: "https://tr.example.com")!
        let receiver = SSFReceiver(configuration: .init(transmitterURL: issuer, allowUnverifiedTokens: true))

        var iterator = await receiver.lifecycleEvents().makeAsyncIterator()

        let set = try await makeSET(issuer: issuer, events: [
            SSFEventTypes.verification: ["state": .string("abc-123")]
        ])
        _ = try await receiver.processSecurityEventToken(set, handler: RecordingEventHandler())

        let event = await iterator.next()
        guard case .verified(let verification)? = event?.payload else {
            Issue.record("Expected verified, got \(String(describing: event?.payload))")
            return
        }
        #expect(verification.state == "abc-123")
    }

    @Test func nonFrameworkEventIsNotBroadcast() async throws {
        let issuer = URL(string: "https://tr.example.com")!
        let receiver = SSFReceiver(configuration: .init(transmitterURL: issuer, allowUnverifiedTokens: true))

        var iterator = await receiver.lifecycleEvents().makeAsyncIterator()

        // A CAEP event carries no framework lifecycle signal.
        let caep = try await makeSET(issuer: issuer, events: [CAEPEventTypes.sessionRevoked: [:]])
        _ = try await receiver.processSecurityEventToken(caep, handler: RecordingEventHandler())

        // Then a framework event; the iterator should yield the framework one first.
        let updated = try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("disabled")]
        ])
        _ = try await receiver.processSecurityEventToken(updated, handler: RecordingEventHandler())

        let event = await iterator.next()
        guard case .statusChanged(let status)? = event?.payload else {
            Issue.record("Expected statusChanged, got \(String(describing: event?.payload))")
            return
        }
        #expect(status.status == .disabled)
    }

    // MARK: - verifyStreamAndAwaitEvent

    @Test func verifyStreamAndAwaitEventReturnsCorrelatedEvent() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // The transmitter delivers a verification event echoing our state and
        // naming our stream once a verification request arrives.
        let state = "correlation-42"
        let verificationSET = try await makeSET(issuer: issuer, events: [
            SSFEventTypes.verification: ["state": .string(state)]
        ], streamID: "stream-1")
        transmitter.deliverOnVerify(verificationSET)

        // A poll loop must be running to actually receive the event.
        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: RecordingEventHandler()
        )
        defer { Task { await poller.stop() } }

        let event = try await receiver.verifyStreamAndAwaitEvent(id: "stream-1", state: state, timeout: .seconds(10))
        #expect(event.state == state)
        #expect(transmitter.verifyCount == 1)
    }

    @Test func verifyStreamAndAwaitEventIgnoresOtherStreamsEvent() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // A verification event with a matching state but a DIFFERENT stream id
        // must not satisfy a wait on "stream-1".
        let state = "shared-state"
        transmitter.deliverOnVerify(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.verification: ["state": .string(state)]
        ], streamID: "stream-2"))

        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: RecordingEventHandler()
        )
        defer { Task { await poller.stop() } }

        do {
            _ = try await receiver.verifyStreamAndAwaitEvent(id: "stream-1", state: state, timeout: .seconds(1))
            Issue.record("Expected timeout: the event named a different stream")
        } catch let error as SSFError {
            guard case .verificationTimeout = error else {
                Issue.record("Expected .verificationTimeout, got \(error)")
                return
            }
        }
    }

    @Test func verifyStreamAndAwaitEventTimesOut() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)

        // No verification event is ever delivered, so the await must time out.
        do {
            _ = try await receiver.verifyStreamAndAwaitEvent(id: "stream-1", state: "never", timeout: .milliseconds(500))
            Issue.record("Expected a verification timeout")
        } catch let error as SSFError {
            guard case .verificationTimeout = error else {
                Issue.record("Expected .verificationTimeout, got \(error)")
                return
            }
        }
    }

    @Test func failedVerifyDoesNotLeakSubscription() async throws {
        let transmitter = MockTransmitter()
        transmitter.omitVerificationEndpoint()  // discovery lacks verification_endpoint
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)

        do {
            _ = try await receiver.verifyStreamAndAwaitEvent(id: "stream-1", state: "x", timeout: .seconds(1))
            Issue.record("Expected verifyStream to fail without a verification endpoint")
        } catch {
            // Expected: the transmitter metadata has no verification_endpoint.
        }

        // The preflight subscription must be torn down, not left dangling.
        // (Cleanup runs via onTermination on a hop, so allow a moment.)
        try await waitFor(timeout: 5) { await receiver.lifecycleSubscriberCount == 0 }
        let count = await receiver.lifecycleSubscriberCount
        #expect(count == 0, "Failed verification left a lifecycle subscription registered")
    }

    // MARK: - PollEventDelivery auto-reaction

    @Test func pollDeliveryStopsOnStreamPaused() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // The first poll delivers a stream-updated(paused) event.
        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("paused"), "reason": .string("rate limit")]
        ]))

        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: RecordingEventHandler()
        )
        defer { Task { await poller.stop() } }

        // Wait for the reaction to stop the loop.
        try await waitFor(timeout: 5) { await !poller.running }

        let running = await poller.running
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(!(running), "Poller should stop after a paused status")
        #expect(stoppedBy == .paused)

        // The status SET must have been acknowledged before the poller stopped,
        // otherwise the transmitter would redeliver it and re-trigger the stop.
        let acks = transmitter.ackBodies
        #expect(acks.contains { $0.contains("jti-0") }, "Expected the stream-updated SET (jti-0) to be acked; acks=\(acks)")
    }

    @Test func pollDeliveryKeepsRunningOnEnabledStatus() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // An `enabled` stream-updated event must not stop the poller.
        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("enabled")]
        ], streamID: "stream-1"))

        let handler = RecordingEventHandler()
        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: handler
        )
        defer { Task { await poller.stop() } }

        // Let it deliver and poll a few more times.
        try await waitFor(timeout: 5) { handler.events.isEmpty == false }
        try await Task.sleep(nanoseconds: 300_000_000)

        let running = await poller.running
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(running, "An enabled status must not stop the poller")
        #expect(stoppedBy == nil)
    }

    @Test func pollDeliveryDrainsMoreAvailableBeforeStopping() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // A paused update arrives with moreAvailable=true; the follow-up enabled
        // is only in the next response. The poller must drain that before acting,
        // so the enabled clears the pending stop and it keeps running.
        transmitter.enqueueBatch([try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("paused")]
        ], streamID: "stream-1")], more: true)
        transmitter.enqueueBatch([try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("enabled")]
        ], streamID: "stream-1")], more: false)

        let handler = RecordingEventHandler()
        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            streamID: "stream-1",
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: handler
        )
        defer { Task { await poller.stop() } }

        // Both SETs delivered; give the loop a moment past the drain.
        try await waitFor(timeout: 5) { handler.events.count >= 2 }
        try await Task.sleep(nanoseconds: 300_000_000)
        let running = await poller.running
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(running, "A follow-up enabled in the drained batch must keep the poller running")
        #expect(stoppedBy == nil)
    }

    @Test func statusStopDoesNotStopOnAckFailure() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // The paused SET is delivered, but the follow-up ack request fails.
        transmitter.failAcks()
        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("paused")]
        ]))

        let handler = RecordingEventHandler()
        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: handler
        )
        defer { Task { await poller.stop() } }

        // The ack failure must be reported to the handler, not swallowed...
        try await waitFor(timeout: 5) { handler.errors.isEmpty == false }
        #expect(!(handler.errors.isEmpty), "Ack failure should be reported")

        // ...and the poller must NOT publish a stopped state on an unacked SET:
        // a stop would let a restart redeliver the same SET and stop again.
        try await Task.sleep(nanoseconds: 300_000_000)
        let stoppedBy = await poller.stoppedByTransmitterStatus
        let running = await poller.running
        #expect(stoppedBy == nil, "Must not stop on a status SET whose ack failed")
        #expect(running, "Poller should keep running (retrying) after an ack failure")
    }

    @Test func restartAfterStatusStopResumesCleanly() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // First run: a paused status stops the poller.
        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("paused")]
        ]))
        let handler = RecordingEventHandler()
        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: handler
        )
        defer { Task { await poller.stop() } }

        try await waitFor(timeout: 5) { await poller.stoppedByTransmitterStatus == .paused }
        let countAfterStop = handler.events.count

        // Restart per the documented recovery path and deliver a normal event;
        // the fresh loop should pick it up and the stopped status should clear.
        transmitter.enqueue(try await makeSET(issuer: issuer, events: [CAEPEventTypes.sessionRevoked: [:]]))
        await poller.start()

        try await waitFor(timeout: 5) { handler.events.count > countAfterStop }

        let running = await poller.running
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(running, "Poller should be running again after restart")
        #expect(stoppedBy == nil, "Restart should clear the stopped status")
    }

    @Test func pollDeliveryStopsOnStreamDisabled() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("disabled")]
        ]))

        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: RecordingEventHandler()
        )
        defer { Task { await poller.stop() } }

        try await waitFor(timeout: 5) { await !poller.running }
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(stoppedBy == .disabled)
    }

    @Test func pollDeliveryIgnoresOtherStreamsStatus() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // A disabled update naming a DIFFERENT stream on the same endpoint must
        // not stop this poller.
        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("disabled")]
        ], streamID: "stream-2"))

        let handler = RecordingEventHandler()
        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            streamID: "stream-1",
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: handler
        )
        defer { Task { await poller.stop() } }

        // Wait for the SET to be delivered, then confirm we kept running.
        try await waitFor(timeout: 5) { handler.events.isEmpty == false }
        try await Task.sleep(nanoseconds: 300_000_000)
        let running = await poller.running
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(running, "A status for another stream must not stop this poller")
        #expect(stoppedBy == nil)
    }

    @Test func pollDeliveryIgnoresStatusWithoutStreamIDWhenStreamKnown() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        // A disabled update with no opaque sub_id is invalid for stream-updated;
        // a poller that knows its stream id must not let it stop it.
        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("disabled")]
        ]))  // no streamID

        let handler = RecordingEventHandler()
        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            streamID: "stream-1",
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100)),
            eventHandler: handler
        )
        defer { Task { await poller.stop() } }

        try await waitFor(timeout: 5) { handler.events.isEmpty == false }
        try await Task.sleep(nanoseconds: 300_000_000)
        let running = await poller.running
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(running, "A status SET without a stream sub_id must not stop a stream-aware poller")
        #expect(stoppedBy == nil)
    }

    @Test func pollDeliveryIgnoresStatusWhenReactionDisabled() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = makeReceiver(transmitter: transmitter)
        let issuer = transmitter.baseURL
        let pollEndpoint = issuer.appendingPathComponent("poll")

        transmitter.enqueue(try await makeSET(issuer: issuer, events: [
            SSFEventTypes.streamUpdated: ["status": .string("disabled")]
        ]))

        let poller = await receiver.startPolling(
            endpoint: pollEndpoint,
            configuration: PollDeliveryConfiguration(pollInterval: .milliseconds(100), reactToStreamStatus: false),
            eventHandler: RecordingEventHandler()
        )
        defer { Task { await poller.stop() } }

        // Give the poll loop time to receive and process the event.
        try await Task.sleep(nanoseconds: 500_000_000)
        let running = await poller.running
        let stoppedBy = await poller.stoppedByTransmitterStatus
        #expect(running, "Poller must keep running when reactToStreamStatus is false")
        #expect(stoppedBy == nil)
    }

    // MARK: - Helpers

    /// Poll a condition until it holds or the timeout elapses.
    private func waitFor(timeout: TimeInterval, _ condition: @Sendable () async -> Bool) async throws {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if await condition() { return }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        Issue.record("Condition not met within \(timeout)s")
    }
}
