import Testing
@testable import SwiftSSF
import Foundation
@preconcurrency import Crypto
import AsyncHTTPClient
import NIO
import NIOHTTP1
import Synchronization

/// Records which events/errors reached the handler.
///
/// Scoped locking via the standard library's `Mutex` rather than bare
/// `NSLock`: holding a lock across an `await` is unsound, so Swift 6 makes
/// `lock()`/`unlock()` unavailable in async contexts. This also lets the type
/// be properly `Sendable` instead of `@unchecked`.
final class RecordingEventHandler: SSFEventHandler {
    private struct State {
        var events: [SecurityEventToken] = []
        var errors: [SSFError] = []
        /// Tokens reported alongside errors, to verify that a handler failure
        /// tells the handler which SET failed.
        var errorTokens: [SecurityEventToken?] = []
    }

    private let state = Mutex(State())

    var events: [SecurityEventToken] { state.withLock { $0.events } }
    var errors: [SSFError] { state.withLock { $0.errors } }
    var errorTokens: [SecurityEventToken?] { state.withLock { $0.errorTokens } }

    func handleEvent(_ token: SecurityEventToken) async throws {
        state.withLock { $0.events.append(token) }
    }

    func handleError(_ error: SSFError, token: SecurityEventToken?) async {
        state.withLock {
            $0.errors.append(error)
            $0.errorTokens.append(token)
        }
    }
}

@Suite struct PushDeliveryTests {
    private let transmitterURL = URL(string: "https://transmitter.example.com")!

    /// Start a push server on an ephemeral port; caller must stop it.
    private func startServer(
        handler: RecordingEventHandler,
        expectedAuthHeader: String? = nil
    ) async throws -> (server: PushEventDelivery, port: Int) {
        let receiver = SSFReceiver(configuration: .init(
            transmitterURL: transmitterURL,
            allowUnverifiedTokens: true
        ))
        let server = PushEventDelivery(
            receiver: receiver,
            configuration: PushDeliveryConfiguration(
                port: 0,
                host: "127.0.0.1",
                webhookPath: "/ssf/events",
                expectedAuthHeader: expectedAuthHeader
            ),
            eventHandler: handler
        )
        try await server.start()
        guard let port = await server.localAddress?.port else {
            throw SSFError.serverError("Server has no bound port")
        }
        return (server, port)
    }

    private func makeValidSET() async throws -> String {
        let processor = JWTProcessor()
        let token = try processor.createSecurityEventToken(
            issuer: transmitterURL,
            audience: ["receiver"],
            events: ["https://schemas.openid.net/secevent/ssf/event-type/verification": [:]],
            privateKey: P256.Signing.PrivateKey()
        )
        return token.rawToken
    }

    private struct Response {
        let status: UInt
        let contentType: String?
        let body: String
    }

    private func post(
        port: Int,
        path: String = "/ssf/events",
        contentType: String = "application/secevent+jwt",
        authorization: String? = nil,
        body: String
    ) async throws -> Response {
        let client = HTTPClient(eventLoopGroupProvider: .singleton)
        do {
            var request = HTTPClientRequest(url: "http://127.0.0.1:\(port)\(path)")
            request.method = .POST
            request.headers.add(name: "Content-Type", value: contentType)
            request.headers.add(name: "Accept", value: "application/json")
            if let authorization = authorization {
                request.headers.add(name: "Authorization", value: authorization)
            }
            request.body = .bytes(ByteBuffer(string: body))

            let response = try await client.execute(request, timeout: .seconds(10))
            let bodyBuffer = try await response.body.collect(upTo: 1024 * 1024)
            try await client.shutdown()
            return Response(
                status: response.status.code,
                contentType: response.headers.first(name: "Content-Type"),
                body: String(buffer: bodyBuffer)
            )
        } catch {
            try? await client.shutdown()
            throw error
        }
    }

    // MARK: - Tests

    @Test func validSETReturns202() async throws {
        let handler = RecordingEventHandler()
        let (server, port) = try await startServer(handler: handler)

        let response = try await post(port: port, body: try await makeValidSET())

        #expect(response.status == 202)
        #expect(response.body.isEmpty)
        #expect(handler.events.count == 1)

        try await server.stop()
    }

    @Test func invalidSETReturns400WithErrorBody() async throws {
        let handler = RecordingEventHandler()
        let (server, port) = try await startServer(handler: handler)

        let response = try await post(port: port, body: "not-a-jwt")

        #expect(response.status == 400)
        #expect(response.contentType == "application/json")

        let error = try JSONDecoder().decode(SETErrorStatus.self, from: Data(response.body.utf8))
        #expect(error.err == "invalid_request")
        #expect(handler.events.isEmpty)

        try await server.stop()
    }

    @Test func wrongContentTypeRejected() async throws {
        let handler = RecordingEventHandler()
        let (server, port) = try await startServer(handler: handler)
        let set = try await makeValidSET()

        // The old implementation expected {"SET": ...} JSON; RFC 8935 requires
        // the raw SET body with application/secevent+jwt
        let response = try await post(
            port: port,
            contentType: "application/json",
            body: "{\"SET\": \"\(set)\"}"
        )

        #expect(response.status == 400)
        #expect(handler.events.isEmpty)

        try await server.stop()
    }

    @Test func unauthorizedRequestIsNotProcessed() async throws {
        let handler = RecordingEventHandler()
        let (server, port) = try await startServer(handler: handler, expectedAuthHeader: "Bearer secret")
        let set = try await makeValidSET()

        let response = try await post(port: port, authorization: "Bearer wrong", body: set)

        #expect(response.status == 401)
        let error = try JSONDecoder().decode(SETErrorStatus.self, from: Data(response.body.utf8))
        #expect(error.err == "authentication_failed")

        // Regression: the old handler kept processing the SET after sending 401
        #expect(handler.events.isEmpty)
        #expect(handler.errors.isEmpty)

        try await server.stop()
    }

    @Test func authorizedRequestIsProcessed() async throws {
        let handler = RecordingEventHandler()
        let (server, port) = try await startServer(handler: handler, expectedAuthHeader: "Bearer secret")
        let set = try await makeValidSET()

        let response = try await post(port: port, authorization: "Bearer secret", body: set)

        #expect(response.status == 202)
        #expect(handler.events.count == 1)

        try await server.stop()
    }

    @Test func wrongPathRejected() async throws {
        let handler = RecordingEventHandler()
        let (server, port) = try await startServer(handler: handler)

        let response = try await post(port: port, path: "/other", body: try await makeValidSET())

        #expect(response.status == 404)
        #expect(handler.events.isEmpty)

        try await server.stop()
    }

    @Test func errorCodeMapping() {
        #expect(SETErrorStatus(reporting: SSFError.signatureVerificationFailed).err == "invalid_key")
        #expect(SETErrorStatus(reporting: SSFError.verificationKeyUnavailable("x")).err == "invalid_key")
        #expect(SETErrorStatus(reporting: SSFError.invalidIssuer(expected: "a", actual: "b")).err == "invalid_issuer")
        #expect(SETErrorStatus(reporting: SSFError.invalidAudience(expected: ["a"], actual: nil)).err == "invalid_audience")
        #expect(SETErrorStatus(reporting: SSFError.invalidJWT("x")).err == "invalid_request")
    }
}
