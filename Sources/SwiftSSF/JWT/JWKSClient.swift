import Foundation
import AsyncHTTPClient
@preconcurrency import Crypto
@preconcurrency import _CryptoExtras
import NIOFoundationCompat
import Logging

/// Client for fetching and managing JSON Web Key Sets (JWKS)
public actor JWKSClient {
    private let httpClient: HTTPClient
    private let logger = Logger(label: "SwiftSSF.JWKSClient")
    private let jsonDecoder = JSONDecoder()

    private var keyCache: [String: JWKSet] = [:]

    /// Fetches currently in progress, keyed by JWKS URI.
    ///
    /// Without this, the `await` on the network call is a suspension point that
    /// every concurrent caller passes through, so a burst of SETs arriving on a
    /// cold cache produces one JWKS fetch *per SET*. Sharing the in-flight task
    /// collapses them into one.
    private var inFlightFetches: [String: Task<JWKSet, Error>] = [:]

    /// When each URI was last force-refreshed, to bound refresh amplification.
    private var lastForcedRefresh: [String: Date] = [:]

    private let cacheTimeout: Duration
    private let minimumForcedRefreshInterval: Duration
    /// Timeout for the JWKS fetch itself.
    private let requestTimeout: Duration

    /// - Parameters:
    ///   - cacheTimeout: how long a fetched JWKS stays fresh.
    ///   - minimumForcedRefreshInterval: floor on how often an unknown `kid`
    ///     may trigger a refetch. Without it, a flood of SETs bearing bogus
    ///     key IDs turns this receiver into a JWKS-endpoint amplifier.
    public init(
        httpClient: HTTPClient,
        cacheTimeout: Duration = .seconds(3600),
        minimumForcedRefreshInterval: Duration = .seconds(60),
        requestTimeout: Duration = SSFHTTPClient.defaultTimeout
    ) {
        self.httpClient = httpClient
        self.cacheTimeout = Duration.validated(cacheTimeout, fallback: .seconds(3600))
        self.minimumForcedRefreshInterval = Duration.validated(minimumForcedRefreshInterval, fallback: .seconds(60))
        self.requestTimeout = Duration.validated(requestTimeout, fallback: SSFHTTPClient.defaultTimeout)
    }

    /// Fetch JWKS from a URL
    public func fetchJWKS(from url: URL, forceRefresh: Bool = false) async throws -> JWKSet {
        let cacheKey = url.absoluteString

        if !forceRefresh, let cached = keyCache[cacheKey],
           Date().timeIntervalSince(cached.fetchedAt) < cacheTimeout.totalSeconds {
            logger.debug("Using cached JWKS for \(url)")
            return cached
        }

        // Join an in-flight fetch rather than starting a second one.
        if let existing = inFlightFetches[cacheKey] {
            logger.debug("Joining in-flight JWKS fetch for \(url)")
            return try await existing.value
        }

        let task = Task { try await performFetch(from: url) }
        // Published before the first suspension point, so any caller that
        // arrives while the fetch is running observes it.
        inFlightFetches[cacheKey] = task

        do {
            let jwks = try await task.value
            inFlightFetches[cacheKey] = nil
            keyCache[cacheKey] = jwks
            if forceRefresh {
                lastForcedRefresh[cacheKey] = Date()
            }
            logger.debug("Fetched and cached JWKS with \(jwks.keys.count) keys")
            return jwks
        } catch {
            inFlightFetches[cacheKey] = nil
            if forceRefresh {
                // Record the attempt even on failure, so a failing endpoint
                // can't be hammered once per inbound SET.
                lastForcedRefresh[cacheKey] = Date()
            }
            throw error
        }
    }

    private func performFetch(from url: URL) async throws -> JWKSet {
        logger.info("Fetching JWKS from \(url)")

        var request = HTTPClientRequest(url: url.absoluteString)
        request.headers.add(name: "Accept", value: "application/json")
        let response = try await httpClient.execute(request, timeout: requestTimeout.timeAmount)

        guard response.status == .ok else {
            // Consume the body so the connection can return to the pool.
            _ = try? await response.body.collect(upTo: 1024 * 1024)
            throw SSFError.httpError(statusCode: Int(response.status.code), message: "Failed to fetch JWKS")
        }

        let body = try await response.body.collect(upTo: 1024 * 1024) // 1MB limit
        let jwks = try jsonDecoder.decode(JWKSet.self, from: Data(buffer: body))
        return JWKSet(keys: jwks.keys, fetchedAt: Date())
    }

    /// Resolve the verification key for a SET, refetching the JWKS once if the
    /// key ID is unknown (transmitter key rotation).
    ///
    /// - Parameter algorithm: the token header's `alg`, used to disambiguate
    ///   when a JWKS holds keys for several algorithms.
    public func verificationKey(
        forKeyID keyID: String?,
        algorithm: String? = nil,
        jwksURI: URL
    ) async throws -> JWTVerificationKey {
        let jwks = try await fetchJWKS(from: jwksURI)
        do {
            return try findKey(in: jwks, keyID: keyID, algorithm: algorithm)
        } catch {
            guard forcedRefreshIsAllowed(for: jwksURI) else {
                logger.debug("Suppressing JWKS refresh for \(jwksURI); refreshed too recently")
                throw error
            }
            let fresh = try await fetchJWKS(from: jwksURI, forceRefresh: true)
            return try findKey(in: fresh, keyID: keyID, algorithm: algorithm)
        }
    }

    private func forcedRefreshIsAllowed(for url: URL) -> Bool {
        guard let last = lastForcedRefresh[url.absoluteString] else { return true }
        return Date().timeIntervalSince(last) >= minimumForcedRefreshInterval.totalSeconds
    }

    /// Get a verification key for a specific key ID from an already-fetched JWKS
    public func getPublicKey(jwks: JWKSet, keyId: String) throws -> JWTVerificationKey {
        return try findKey(in: jwks, keyID: keyId, algorithm: nil)
    }

    private func findKey(
        in jwks: JWKSet,
        keyID: String?,
        algorithm: String?
    ) throws -> JWTVerificationKey {
        var signingKeys = jwks.keys.filter { $0.use == nil || $0.use == "sig" }

        // A JWK may pin itself to one algorithm; honour that before anything
        // else so an RSA key can't be selected for an ES256 token.
        if let algorithm {
            let matching = signingKeys.filter { $0.alg == nil || $0.alg == algorithm }
            if !matching.isEmpty {
                signingKeys = matching
            }
        }

        if let keyID = keyID {
            guard let jwk = signingKeys.first(where: { $0.kid == keyID }) else {
                throw SSFError.verificationKeyUnavailable("JWKS contains no signing key with kid \"\(keyID)\"")
            }
            return try jwk.toVerificationKey()
        }

        // No kid in the SET header: only unambiguous if exactly one usable key
        // exists. Stop at the second success rather than converting them all.
        var resolved: JWTVerificationKey?
        var usableCount = 0
        for jwk in signingKeys {
            guard let key = try? jwk.toVerificationKey() else { continue }
            usableCount += 1
            if usableCount > 1 { break }
            resolved = key
        }

        guard usableCount == 1, let resolved else {
            throw SSFError.verificationKeyUnavailable(
                "SET has no kid header and the JWKS has \(usableCount == 0 ? "no" : "multiple") usable signing keys")
        }
        return resolved
    }

    /// Clear the key cache
    public func clearCache() {
        keyCache.removeAll()
        lastForcedRefresh.removeAll()
    }
}

/// JSON Web Key Set
public struct JWKSet: Codable, Sendable {
    public let keys: [JWK]
    public let fetchedAt: Date

    public init(keys: [JWK], fetchedAt: Date = Date()) {
        self.keys = keys
        self.fetchedAt = fetchedAt
    }

    enum CodingKeys: String, CodingKey {
        case keys
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.keys = try container.decode([JWK].self, forKey: .keys)
        self.fetchedAt = Date()
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(keys, forKey: .keys)
    }
}

/// JSON Web Key
public struct JWK: Codable, Sendable {
    /// Key type (e.g., "EC", "RSA")
    public let kty: String

    /// Algorithm (e.g., "ES256")
    public let alg: String?

    /// Key usage (e.g., "sig")
    public let use: String?

    /// Key ID
    public let kid: String?

    /// Curve for EC keys
    public let crv: String?

    /// X coordinate for EC keys (base64url encoded)
    public let x: String?

    /// Y coordinate for EC keys (base64url encoded)
    public let y: String?

    /// RSA modulus (base64url encoded)
    public let n: String?

    /// RSA exponent (base64url encoded)
    public let e: String?

    public init(
        kty: String,
        alg: String? = nil,
        use: String? = nil,
        kid: String? = nil,
        crv: String? = nil,
        x: String? = nil,
        y: String? = nil,
        n: String? = nil,
        e: String? = nil
    ) {
        self.kty = kty
        self.alg = alg
        self.use = use
        self.kid = kid
        self.crv = crv
        self.x = x
        self.y = y
        self.n = n
        self.e = e
    }

    /// Convert JWK to a verification key
    public func toVerificationKey() throws -> JWTVerificationKey {
        switch kty {
        case "EC":
            guard crv == "P-256" else {
                throw SSFError.verificationKeyUnavailable("Unsupported EC curve \(crv ?? "nil"); only P-256 is supported")
            }
            guard let xString = x, let yString = y,
                  let xData = Data(base64URLEncoded: xString),
                  let yData = Data(base64URLEncoded: yString) else {
                throw SSFError.verificationKeyUnavailable("EC JWK is missing x/y coordinates")
            }

            // Create uncompressed point representation (0x04 + x + y)
            var keyData = Data([0x04])
            keyData.append(xData)
            keyData.append(yData)

            return .es256(try P256.Signing.PublicKey(x963Representation: keyData))

        case "RSA":
            guard let nString = n, let eString = e,
                  let nData = Data(base64URLEncoded: nString),
                  let eData = Data(base64URLEncoded: eString) else {
                throw SSFError.verificationKeyUnavailable("RSA JWK is missing n/e parameters")
            }

            return .rs256(try _RSA.Signing.PublicKey(n: nData, e: eData))

        default:
            throw SSFError.verificationKeyUnavailable("Unsupported JWK key type \(kty)")
        }
    }
}
