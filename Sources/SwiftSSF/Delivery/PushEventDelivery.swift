import Foundation
import NIO
import NIOHTTP1
import NIOFoundationCompat
import Synchronization
import Logging

/// Configuration for push-based event delivery server (RFC 8935)
public struct PushDeliveryConfiguration: Sendable {
    /// Port to listen on
    public let port: Int

    /// Host to bind to
    public let host: String

    /// Path for the webhook endpoint
    public let webhookPath: String

    /// Maximum request body size in bytes
    public let maxBodySize: Int

    /// Request timeout
    public let requestTimeout: Duration

    /// Expected Authorization header value. When set, requests whose
    /// Authorization header doesn't match are rejected with 401.
    /// RFC 8935 strongly recommends authenticating transmitters.
    public let expectedAuthHeader: String?

    /// Maximum number of SETs being validated and handled at once.
    ///
    /// Each delivery starts an async task for signature verification and
    /// handler dispatch. Without a ceiling, a flood of concurrent deliveries
    /// spawns unbounded tasks and the memory they retain. Requests over the
    /// limit are refused with 503 so the transmitter retries.
    public let maxConcurrentRequests: Int

    public init(
        port: Int = 8080,
        host: String = "0.0.0.0",
        webhookPath: String = "/ssf/events",
        maxBodySize: Int = 1024 * 1024, // 1MB
        requestTimeout: Duration = .seconds(30),
        expectedAuthHeader: String? = nil,
        maxConcurrentRequests: Int = 64
    ) {
        self.port = port
        self.host = host
        self.webhookPath = webhookPath
        self.maxBodySize = max(1, maxBodySize)
        self.requestTimeout = Duration.validated(requestTimeout, fallback: .seconds(30))
        self.expectedAuthHeader = expectedAuthHeader
        self.maxConcurrentRequests = max(1, maxConcurrentRequests)
    }
}

/// Bounds how many SETs are processed concurrently across all connections.
///
/// Uses the standard library's `Mutex`, which is non-allocating and whose
/// scoped `withLock` makes it impossible to hold the lock across an `await`.
final class InFlightLimiter: Sendable {
    private let inFlight = Mutex(0)
    private let limit: Int

    init(limit: Int) {
        self.limit = limit
    }

    /// Reserve a slot, or return `false` when already at capacity.
    func acquire() -> Bool {
        inFlight.withLock { count in
            guard count < limit else { return false }
            count += 1
            return true
        }
    }

    func release() {
        inFlight.withLock { $0 -= 1 }
    }
}

/// Push-based event delivery server implementing RFC 8935
/// (Push-Based Security Event Token Delivery Using HTTP).
public actor PushEventDelivery {
    private let receiver: SSFReceiver
    private let configuration: PushDeliveryConfiguration
    private let eventHandler: SSFEventHandler
    private let logger = Logger(label: "SwiftSSF.PushEventDelivery")
    private let limiter: InFlightLimiter

    private let eventLoopGroup: EventLoopGroup
    /// Set when this instance created the group and must shut it down
    private let ownedEventLoopGroup: EventLoopGroup?
    private var serverChannel: Channel?

    public init(
        receiver: SSFReceiver,
        configuration: PushDeliveryConfiguration = PushDeliveryConfiguration(),
        eventHandler: SSFEventHandler,
        eventLoopGroup: EventLoopGroup? = nil
    ) {
        self.receiver = receiver
        self.configuration = configuration
        self.eventHandler = eventHandler
        self.limiter = InFlightLimiter(limit: configuration.maxConcurrentRequests)
        if let eventLoopGroup = eventLoopGroup {
            self.eventLoopGroup = eventLoopGroup
            self.ownedEventLoopGroup = nil
        } else {
            let group = MultiThreadedEventLoopGroup(numberOfThreads: System.coreCount)
            self.eventLoopGroup = group
            self.ownedEventLoopGroup = group
        }
    }

    deinit {
        // Backstop only. Callers should use `shutdown()`; an owned group holds
        // one thread per core, and this path cannot report failures.
        ownedEventLoopGroup?.shutdownGracefully { _ in }
    }

    /// Start the push delivery server
    public func start() async throws {
        guard serverChannel == nil else {
            logger.warning("Push delivery server is already running")
            return
        }

        logger.info("Starting push delivery server on \(configuration.host):\(configuration.port)")

        let receiver = self.receiver
        let configuration = self.configuration
        let eventHandler = self.eventHandler
        let limiter = self.limiter

        let bootstrap = ServerBootstrap(group: eventLoopGroup)
            .serverChannelOption(ChannelOptions.backlog, value: 256)
            .serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelInitializer { channel in
                channel.pipeline.configureHTTPServerPipeline().flatMap {
                    channel.pipeline.addHandler(
                        SSFWebhookHandler(
                            receiver: receiver,
                            configuration: configuration,
                            eventHandler: eventHandler,
                            limiter: limiter
                        )
                    )
                }
            }
            .childChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
            .childChannelOption(ChannelOptions.maxMessagesPerRead, value: 1)

        do {
            serverChannel = try await bootstrap.bind(host: configuration.host, port: configuration.port).get()
            logger.info("Push delivery server started successfully")
        } catch {
            logger.error("Failed to start push delivery server: \(error)")
            throw SSFError.serverError("Failed to start server: \(error.localizedDescription)")
        }
    }

    /// Stop accepting connections. The event loop group stays alive so the
    /// server can be started again; use ``shutdown()`` to release it.
    public func stop() async throws {
        guard let channel = serverChannel else {
            logger.warning("Push delivery server is not running")
            return
        }

        logger.info("Stopping push delivery server")

        try await channel.close()
        serverChannel = nil

        logger.info("Push delivery server stopped")
    }

    /// Stop the server and release the event loop group this instance created.
    ///
    /// An injected group belongs to the caller and is left running. After this
    /// returns, the instance cannot be restarted.
    public func shutdown() async throws {
        try? await stop()
        if let group = ownedEventLoopGroup {
            try await group.shutdownGracefully()
        }
    }

    /// Get the server's listening address
    public var localAddress: SocketAddress? {
        return serverChannel?.localAddress
    }

    /// Check if the server is running
    public var isRunning: Bool {
        return serverChannel != nil
    }
}

/// HTTP handler for RFC 8935 SET delivery requests.
///
/// `@unchecked Sendable` is sound here, unlike a general escape hatch: NIO
/// guarantees every handler callback runs on the channel's own event loop, so
/// `state` is confined to a single thread by construction. Nothing outside
/// those callbacks touches it — the async SET processing deliberately captures
/// the `Channel` instead of the handler.
final class SSFWebhookHandler: ChannelInboundHandler, @unchecked Sendable {
    typealias InboundIn = HTTPServerRequestPart
    typealias OutboundOut = HTTPServerResponsePart

    private enum State {
        case idle
        case collecting(ByteBuffer)
        /// A response has already been sent for this request; drain the rest
        case done
    }

    private let receiver: SSFReceiver
    private let configuration: PushDeliveryConfiguration
    private let eventHandler: SSFEventHandler
    private let limiter: InFlightLimiter
    private let logger = Logger(label: "SwiftSSF.WebhookHandler")

    private var state: State = .idle

    init(
        receiver: SSFReceiver,
        configuration: PushDeliveryConfiguration,
        eventHandler: SSFEventHandler,
        limiter: InFlightLimiter
    ) {
        self.receiver = receiver
        self.configuration = configuration
        self.eventHandler = eventHandler
        self.limiter = limiter
    }

    func channelRead(context: ChannelHandlerContext, data: NIOAny) {
        let part = unwrapInboundIn(data)

        switch part {
        case .head(let head):
            handleRequestHead(context: context, head: head)

        case .body(let buffer):
            handleRequestBody(context: context, buffer: buffer)

        case .end:
            handleRequestEnd(context: context)
        }
    }

    private func handleRequestHead(context: ChannelHandlerContext, head: HTTPRequestHead) {
        // Validate request path
        guard head.uri == configuration.webhookPath else {
            reject(context: context, status: .notFound, err: "invalid_request", description: "Unknown path")
            return
        }

        // Validate HTTP method
        guard head.method == .POST else {
            reject(context: context, status: .methodNotAllowed, err: "invalid_request", description: "SET delivery uses POST")
            return
        }

        // Authenticate the transmitter if configured. The comparison is
        // constant-time so the expected header can't be recovered byte by byte
        // from response timing.
        if let expectedAuth = configuration.expectedAuthHeader {
            let presented = head.headers.first(name: "Authorization") ?? ""
            guard constantTimeEquals(presented, expectedAuth) else {
                reject(context: context, status: .unauthorized, err: "authentication_failed",
                       description: "Missing or invalid Authorization header")
                return
            }
        }

        // RFC 8935 §2.1: the SET is the entire request body, delivered with
        // Content-Type application/secevent+jwt
        let contentType = head.headers.first(name: "Content-Type")?.lowercased() ?? ""
        guard contentType.hasPrefix("application/secevent+jwt") else {
            reject(context: context, status: .badRequest, err: "invalid_request",
                   description: "Content-Type must be application/secevent+jwt")
            return
        }

        // Reject an oversized body from its declared length rather than
        // buffering up to the limit first.
        if let declared = head.headers.first(name: "Content-Length").flatMap(Int.init),
           declared > configuration.maxBodySize {
            reject(context: context, status: .payloadTooLarge, err: "invalid_request",
                   description: "Request body too large")
            return
        }

        state = .collecting(context.channel.allocator.buffer(capacity: 0))
    }

    private func handleRequestBody(context: ChannelHandlerContext, buffer: ByteBuffer) {
        guard case .collecting(var body) = state else { return }

        // Check body size limit
        if body.readableBytes + buffer.readableBytes > configuration.maxBodySize {
            reject(context: context, status: .payloadTooLarge, err: "invalid_request",
                   description: "Request body too large")
            return
        }

        var buffer = buffer
        body.writeBuffer(&buffer)
        state = .collecting(body)
    }

    private func handleRequestEnd(context: ChannelHandlerContext) {
        guard case .collecting(let body) = state else {
            // Request was already rejected during head/body handling
            state = .idle
            return
        }
        state = .done

        let token = String(buffer: body).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !token.isEmpty else {
            reject(context: context, status: .badRequest, err: "invalid_request", description: "Empty request body")
            return
        }

        // Refuse rather than queue when saturated: a 503 tells the transmitter
        // to retry, whereas an unbounded task queue would just grow.
        guard limiter.acquire() else {
            logger.warning("Refusing SET delivery: already at maxConcurrentRequests")
            Self.sendResponse(on: context.channel, status: .serviceUnavailable, error: nil, retryAfterSeconds: 5)
            return
        }

        let receiver = self.receiver
        let eventHandler = self.eventHandler
        let limiter = self.limiter
        // Capture the channel, never the context: a ChannelHandlerContext is
        // only valid while the handler is in the pipeline, and this work
        // outlives that if the peer disconnects mid-verification. A Channel
        // stays safe to use (writes to a closed channel simply fail).
        let channel = context.channel

        let promise = context.eventLoop.makePromise(of: SETErrorStatus?.self)

        promise.completeWithTask {
            do {
                try await receiver.processSecurityEventToken(token, handler: eventHandler)
                return nil
            } catch {
                return SETErrorStatus(reporting: error)
            }
        }

        promise.futureResult.whenComplete { result in
            limiter.release()
            switch result {
            case .success(nil):
                Self.sendResponse(on: channel, status: .accepted, error: nil)
            case .success(let error):
                Self.sendResponse(on: channel, status: .badRequest, error: error)
            case .failure:
                Self.sendResponse(on: channel, status: .badRequest,
                                  error: SETErrorStatus(err: "invalid_request", description: "Failed to process SET"))
            }
        }
    }

    private func reject(
        context: ChannelHandlerContext,
        status: HTTPResponseStatus,
        err: String,
        description: String
    ) {
        state = .done
        Self.sendResponse(on: context.channel, status: status,
                          error: SETErrorStatus(err: err, description: description))
    }

    /// Send a 202 (error == nil) or an RFC 8935 JSON error response.
    ///
    /// Writing through the `Channel` rather than a captured context means this
    /// is safe from any thread and after the handler has been removed; NIO
    /// hops to the channel's event loop internally.
    private static func sendResponse(
        on channel: Channel,
        status: HTTPResponseStatus,
        error: SETErrorStatus?,
        retryAfterSeconds: Int? = nil
    ) {
        var headers = HTTPHeaders()
        headers.add(name: "Connection", value: "close")
        if let retryAfterSeconds {
            headers.add(name: "Retry-After", value: String(retryAfterSeconds))
        }

        var body: ByteBuffer?
        if let error, let encoded = try? JSONCoders.encoder.encode(error) {
            headers.add(name: "Content-Type", value: "application/json")
            headers.add(name: "Content-Length", value: String(encoded.count))
            body = channel.allocator.buffer(bytes: encoded)
        } else {
            headers.add(name: "Content-Length", value: "0")
        }

        let responseHead = HTTPResponseHead(version: .http1_1, status: status, headers: headers)
        channel.write(HTTPServerResponsePart.head(responseHead), promise: nil)

        if let body {
            channel.write(HTTPServerResponsePart.body(.byteBuffer(body)), promise: nil)
        }

        channel.writeAndFlush(HTTPServerResponsePart.end(nil)).whenComplete { _ in
            channel.close(promise: nil)
        }
    }

    func errorCaught(context: ChannelHandlerContext, error: Error) {
        logger.error("Webhook handler error: \(error)")
        context.close(promise: nil)
    }
}

// MARK: - Convenience Extensions

extension SSFReceiver {
    /// Start a push delivery server
    public func startPushServer(
        configuration: PushDeliveryConfiguration = PushDeliveryConfiguration(),
        eventHandler: SSFEventHandler,
        eventLoopGroup: EventLoopGroup? = nil
    ) async throws -> PushEventDelivery {
        let pushService = PushEventDelivery(
            receiver: self,
            configuration: configuration,
            eventHandler: eventHandler,
            eventLoopGroup: eventLoopGroup
        )

        try await pushService.start()
        return pushService
    }
}

/// Multi-endpoint push server for handling multiple streams
public actor MultiStreamPushServer {
    private let eventLoopGroup: EventLoopGroup
    /// Set when this instance created the group and must shut it down
    private let ownedEventLoopGroup: EventLoopGroup?
    private var pushServers: [String: PushEventDelivery] = [:]
    private let logger = Logger(label: "SwiftSSF.MultiStreamPushServer")

    public init(eventLoopGroup: EventLoopGroup? = nil) {
        if let eventLoopGroup = eventLoopGroup {
            self.eventLoopGroup = eventLoopGroup
            self.ownedEventLoopGroup = nil
        } else {
            let group = MultiThreadedEventLoopGroup(numberOfThreads: System.coreCount)
            self.eventLoopGroup = group
            self.ownedEventLoopGroup = group
        }
    }

    deinit {
        // Backstop only; prefer `shutdown()`.
        ownedEventLoopGroup?.shutdownGracefully { _ in }
    }

    /// Add a push server for a specific stream
    public func addStream(
        _ streamId: String,
        receiver: SSFReceiver,
        configuration: PushDeliveryConfiguration,
        eventHandler: SSFEventHandler
    ) async throws {
        if pushServers[streamId] != nil {
            logger.warning("Stream \(streamId) already has a push server")
            return
        }

        let pushService = PushEventDelivery(
            receiver: receiver,
            configuration: configuration,
            eventHandler: eventHandler,
            eventLoopGroup: eventLoopGroup
        )

        try await pushService.start()
        pushServers[streamId] = pushService

        logger.info("Added push server for stream \(streamId) on port \(configuration.port)")
    }

    /// Remove a push server for a stream
    public func removeStream(_ streamId: String) async throws {
        guard let pushService = pushServers[streamId] else {
            logger.warning("Stream \(streamId) does not have a push server")
            return
        }

        try await pushService.stop()
        pushServers.removeValue(forKey: streamId)

        logger.info("Removed push server for stream \(streamId)")
    }

    /// Stop all push servers
    public func stopAll() async throws {
        logger.info("Stopping all push servers")

        for (streamId, pushService) in pushServers {
            try await pushService.stop()
            logger.debug("Stopped push server for stream \(streamId)")
        }

        pushServers.removeAll()
    }

    /// Stop every server and release the event loop group this instance
    /// created. An injected group belongs to the caller and is left running.
    public func shutdown() async throws {
        try? await stopAll()
        if let group = ownedEventLoopGroup {
            try await group.shutdownGracefully()
        }
    }

    /// Get status of all push servers
    public func getStatus() async -> [String: Bool] {
        var status: [String: Bool] = [:]

        for (streamId, pushService) in pushServers {
            status[streamId] = await pushService.isRunning
        }

        return status
    }
}
