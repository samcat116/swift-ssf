import Testing
@testable import SwiftSSF
import Foundation
@preconcurrency import Crypto

/// Regression coverage for the correctness, performance and safety fixes.
/// Each test pins behaviour that was previously wrong or unbounded.
@Suite struct HardeningTests {

    // MARK: - Base64URL

    /// The decoder is hand-written to avoid four string copies per JWT
    /// segment, so it is checked against Foundation's for a wide range of
    /// lengths and byte patterns.
    @Test func base64URLMatchesFoundationAcrossLengths() throws {
        for length in 0..<200 {
            let original = Data((0..<length).map { UInt8(($0 &* 37 &+ 11) % 256) })

            // Encode with Foundation, decode with ours.
            let foundationEncoded = original.base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")

            let decoded = Data(base64URLEncoded: foundationEncoded)
            #expect(decoded == original, "decode mismatch at length \(length)")

            // And our encoder must round-trip through our decoder.
            #expect(Data(base64URLEncoded: original.base64URLEncodedString()) == original, "round-trip mismatch at length \(length)")
        }
    }

    @Test func base64URLAcceptsPaddingAndStandardAlphabet() {
        // Padded, and using the standard (+/) alphabet, both tolerated.
        #expect(Data(base64URLEncoded: "YQ==") == Data("a".utf8))
        #expect(Data(base64URLEncoded: "YQ") == Data("a".utf8))
        #expect(Data(base64URLEncoded: "") == Data())

        let withPlus = Data([0xFB, 0xFF]).base64EncodedString() // "+/8="
        #expect(Data(base64URLEncoded: withPlus) == Data([0xFB, 0xFF]))
    }

    @Test func base64URLRejectsInvalidInput() {
        // A trailing group of one character encodes no whole byte.
        #expect(Data(base64URLEncoded: "YQAAA") == nil)
        // Characters outside the alphabet.
        #expect(Data(base64URLEncoded: "ab*d") == nil)
        #expect(Data(base64URLEncoded: "ab cd") == nil)
    }

    // MARK: - Interval handling

    /// `Duration` removes NaN and infinity from the public API by construction,
    /// so the only remaining hostile input is a negative interval — which is
    /// substituted rather than trusted.
    @Test func negativeIntervalsAreReplacedWithDefaults() {
        let config = PollDeliveryConfiguration(
            pollInterval: .seconds(-1),
            maxEventsPerPoll: -3,
            longPollTimeout: .seconds(-90)
        )
        #expect(config.pollInterval == .seconds(30))
        #expect(config.longPollTimeout == .seconds(300))
        #expect(config.maxEventsPerPoll == 1)
    }

    /// The `Double` seconds entry point is what backoff and the age
    /// computation still go through, and `Duration.seconds(_:)` traps on NaN
    /// and infinity, so it must map them rather than pass them along.
    @Test func clampedSecondsHandlesHostileDoubles() {
        #expect(Duration.clampedSeconds(.nan) == .zero)
        #expect(Duration.clampedSeconds(-1) == .zero)
        #expect(Duration.clampedSeconds(0) == .zero)
        #expect(Duration.clampedSeconds(1.5) == .seconds(1.5))
        #expect(Duration.clampedSeconds(.infinity) == .effectivelyForever)
        #expect(Duration.clampedSeconds(1e300) == .effectivelyForever)
    }

    /// `TimeAmount` is nanoseconds in an `Int64` and tops out far below
    /// `Duration`'s range, so the conversion must saturate, not overflow.
    @Test func timeAmountConversionSaturates() {
        #expect(Duration.seconds(-5).timeAmount == .zero)
        #expect(Duration.seconds(2).timeAmount == .seconds(2))
        #expect(Duration.milliseconds(300).timeAmount == .milliseconds(300))
        #expect(Duration.effectivelyForever.timeAmount == .nanoseconds(.max))
    }

    /// `pow` overflows to infinity for large attempt counts, which would trap
    /// on the way into `Duration.seconds(_:)`.
    @Test func backoffStaysBoundedForLargeAttemptCounts() {
        let strategy = BackoffStrategy.exponential(base: 2.0, maxDelay: .seconds(300), multiplier: 1.0)
        for attempt in [0, 1, 10, 1_000, 100_000] {
            let delay = strategy.delay(for: attempt)
            #expect(delay <= .seconds(300), "attempt \(attempt) produced \(delay)")
            #expect(delay >= .zero)
        }

        // Linear grows through the same Double path and is capped the same way.
        let linear = BackoffStrategy.linear(increment: .seconds(5), maxDelay: .seconds(60))
        #expect(linear.delay(for: 2) == .seconds(10))
        #expect(linear.delay(for: 1_000_000) == .seconds(60))
    }

    @Test func backoffScalingByJitterFactorStaysBounded() {
        let base = Duration.seconds(10)
        #expect(base.scaled(by: 1.0) == .seconds(10))
        #expect(base.scaled(by: 0.5) == .seconds(5))
        #expect(base.scaled(by: 0) == .zero)
        #expect(base.scaled(by: -1) == .zero)
    }

    @Test func backoffJitterIsBoundedAndDisableable() {
        let spread = PollDeliveryConfiguration(backoffJitter: 0.5)
        #expect(spread.backoffJitter == 0.5)

        // Out-of-range and non-finite jitter is clamped rather than trusted.
        #expect(PollDeliveryConfiguration(backoffJitter: 5).backoffJitter == 1)
        #expect(PollDeliveryConfiguration(backoffJitter: -1).backoffJitter == 0)
        #expect(PollDeliveryConfiguration(backoffJitter: .nan).backoffJitter == 0)
    }

    // MARK: - Constant-time comparison

    @Test func constantTimeEqualsMatchesEquality() {
        #expect(constantTimeEquals("Bearer abc123", "Bearer abc123"))
        #expect(constantTimeEquals("", ""))
        #expect(!(constantTimeEquals("Bearer abc123", "Bearer abc124")))
        #expect(!(constantTimeEquals("Bearer abc123", "Bearer abc1234")))
        #expect(!(constantTimeEquals("", "x")))
        #expect(!(constantTimeEquals("x", "")))
    }

    // MARK: - Replay detection

    // `insert` is `mutating`, and `#expect` evaluates its expression inside a
    // closure that captures the value immutably, so every call is hoisted into
    // a local first.
    @Test func seenTokenCacheRejectsRepeatsAndBoundsMemory() {
        var cache = SeenTokenCache(capacity: 3)

        let firstA = cache.insert("a")
        let repeatedA = cache.insert("a")
        let b = cache.insert("b")
        let c = cache.insert("c")
        #expect(firstA)
        #expect(!repeatedA, "a repeated jti must be rejected")
        #expect(b)
        #expect(c)

        // Inserting a fourth evicts the oldest, so "a" is accepted again while
        // the more recent entries are still remembered.
        let d = cache.insert("d")
        let aAgain = cache.insert("a")
        let cStillRemembered = cache.insert("c")
        #expect(d)
        #expect(aAgain, "the oldest entry should have been evicted")
        #expect(!cStillRemembered, "recent entries must still be remembered")
    }

    @Test func seenTokenCacheWithZeroCapacityAcceptsEverything() {
        var cache = SeenTokenCache(capacity: 0)
        let first = cache.insert("a")
        let second = cache.insert("a")
        #expect(first)
        #expect(second)
    }

    // MARK: - Concurrency limiter

    @Test func inFlightLimiterCaps() {
        let limiter = InFlightLimiter(limit: 2)
        #expect(limiter.acquire())
        #expect(limiter.acquire())
        #expect(!(limiter.acquire()), "third acquisition must be refused")

        limiter.release()
        #expect(limiter.acquire())
    }

    // MARK: - Token freshness and replay, end to end

    private func makeSET(
        issuer: URL,
        iat: Int64,
        jti: String = UUID().uuidString,
        key: P256.Signing.PrivateKey
    ) throws -> String {
        let payload = SecurityEventPayload(
            iss: issuer,
            jti: jti,
            iat: iat,
            aud: ["receiver"],
            events: [CAEPEventTypes.sessionRevoked: [:]]
        )
        let header = JWTHeader(alg: "ES256", typ: "secevent+jwt")

        let encoder = JSONEncoder()
        let headerB64 = try encoder.encode(header).base64URLEncodedString()
        let payloadB64 = try encoder.encode(payload).base64URLEncodedString()
        let signingInput = "\(headerB64).\(payloadB64)"
        let signature = try key.signature(for: Data(signingInput.utf8))
        return "\(signingInput).\(signature.rawRepresentation.base64URLEncodedString())"
    }

    @Test func rejectsTokenOlderThanMaxAge() throws {
        let key = P256.Signing.PrivateKey()
        let issuer = URL(string: "https://tr.example.com")!
        let processor = JWTProcessor()

        let stale = try makeSET(issuer: issuer, iat: Int64(Date().timeIntervalSince1970) - 3600, key: key)

        do {
            _ = try processor.parseSecurityEventToken(stale, maxAge: .seconds(300), key: .es256(key.publicKey))
            Issue.record("expected tokenTooOld")
        } catch SSFError.tokenTooOld {
            // expected
        }

        // Without a configured maxAge the same token is accepted, preserving
        // the behaviour transmitters that backfill events rely on.
        #expect(throws: Never.self) {
            try processor.parseSecurityEventToken(stale, key: .es256(key.publicKey))
        }
    }

    @Test func honoursExpWhenPresent() throws {
        let key = P256.Signing.PrivateKey()
        let issuer = URL(string: "https://tr.example.com")!
        let processor = JWTProcessor()
        let now = Int64(Date().timeIntervalSince1970)

        let payload = SecurityEventPayload(
            iss: issuer, jti: "x", iat: now, aud: ["receiver"],
            events: [CAEPEventTypes.sessionRevoked: [:]],
            exp: now - 3600
        )
        let header = JWTHeader(alg: "ES256", typ: "secevent+jwt")
        let encoder = JSONEncoder()
        let headerB64 = try encoder.encode(header).base64URLEncodedString()
        let payloadB64 = try encoder.encode(payload).base64URLEncodedString()
        let signingInput = "\(headerB64).\(payloadB64)"
        let signature = try key.signature(for: Data(signingInput.utf8))
        let token = "\(signingInput).\(signature.rawRepresentation.base64URLEncodedString())"

        do {
            _ = try processor.parseSecurityEventToken(token, key: .es256(key.publicKey))
            Issue.record("expected tokenExpired")
        } catch SSFError.tokenExpired {
            // expected
        }
    }

    /// A malformed `exp` must not be able to trap the decoder.
    @Test func outOfRangeExpIsIgnoredRatherThanTrapping() throws {
        let json = """
        {"iss":"https://tr.example.com","jti":"a","iat":1700000000,\
        "exp":1e400,"events":{}}
        """
        let payload = try JSONDecoder().decode(SecurityEventPayload.self, from: Data(json.utf8))
        #expect(payload.exp == nil)
    }

    // MARK: - Discovery single-flight

    /// Actor reentrancy means the `await` on the network call is a suspension
    /// point every concurrent caller passes through, so a cold-cache burst
    /// previously issued one discovery request per caller.
    @Test func concurrentCallersShareOneDiscoveryFetch() async throws {
        let transmitter = MockTransmitter()
        try await transmitter.start()
        defer { Task { try? await transmitter.stop() } }

        let receiver = SSFReceiver(configuration: .init(
            transmitterURL: transmitter.baseURL,
            allowUnverifiedTokens: true
        ))

        await withTaskGroup(of: Void.self) { group in
            for _ in 0..<25 {
                group.addTask { _ = try? await receiver.getTransmitterConfiguration() }
            }
        }

        #expect(transmitter.discoveryCount == 1, "25 concurrent callers must share a single discovery fetch")

        // And the result is cached for subsequent callers.
        _ = try await receiver.getTransmitterConfiguration()
        #expect(transmitter.discoveryCount == 1)

        try await receiver.shutdown()
    }

    @Test func fractionalExpIsAccepted() throws {
        let json = """
        {"iss":"https://tr.example.com","jti":"a","iat":1700000000,\
        "exp":1700000123.75,"events":{}}
        """
        let payload = try JSONDecoder().decode(SecurityEventPayload.self, from: Data(json.utf8))
        #expect(payload.exp == 1_700_000_123)
    }
}
