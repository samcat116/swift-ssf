import Foundation
@preconcurrency import Crypto
@preconcurrency import _CryptoExtras
import Logging

/// A public key that can verify SET signatures
public enum JWTVerificationKey: Sendable {
    /// ECDSA using P-256 and SHA-256 (JWS "ES256")
    case es256(P256.Signing.PublicKey)

    /// RSASSA-PKCS1-v1_5 using SHA-256 (JWS "RS256")
    case rs256(_RSA.Signing.PublicKey)
}

/// How a SET's `aud` claim is checked against the receiver's expected audiences.
public enum AudienceValidation: Sendable {
    /// Accept when the SET's `aud` shares at least one value with the
    /// expected audiences. Suits receivers known by several identifiers.
    /// (Default.)
    case anyOverlap

    /// Require the SET to be addressed to exactly one audience, and that
    /// audience to be one the receiver answers to. Rejects tokens that also
    /// name other receivers.
    case strict
}

/// Parses and validates Security Event Tokens.
///
/// This type holds no mutable state, so it is a `Sendable` value rather than an
/// actor: signature verification is CPU-bound, and isolating it to an actor
/// would serialize every concurrent SET behind a single executor.
public struct JWTProcessor: Sendable {
    private let logger = Logger(label: "SwiftSSF.JWTProcessor")
    private let jsonDecoder: JSONDecoder
    private let jsonEncoder: JSONEncoder

    public init() {
        let decoder = JSONDecoder()
        let encoder = JSONEncoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        encoder.dateEncodingStrategy = .secondsSince1970
        self.jsonDecoder = decoder
        self.jsonEncoder = encoder
    }

    // MARK: - Splitting

    /// The three base64url segments of a JWT, decoded once.
    private struct Segments {
        /// `header.payload`, the exact bytes the signature covers.
        let signingInput: Data
        let headerData: Data
        let payloadData: Data
        let signature: Data
    }

    private func segments(of token: String) throws -> Segments {
        // Locate the two separators directly instead of splitting into an
        // array of Strings; `split` allocates a String per segment and this
        // runs on every inbound SET.
        let utf8 = token.utf8
        guard let firstDot = utf8.firstIndex(of: UInt8(ascii: ".")) else {
            throw SSFError.invalidJWT("JWT must have exactly 3 parts separated by dots")
        }
        let afterFirst = utf8.index(after: firstDot)
        guard let secondDot = utf8[afterFirst...].firstIndex(of: UInt8(ascii: ".")) else {
            throw SSFError.invalidJWT("JWT must have exactly 3 parts separated by dots")
        }
        let afterSecond = utf8.index(after: secondDot)
        guard !utf8[afterSecond...].contains(UInt8(ascii: ".")) else {
            throw SSFError.invalidJWT("JWT must have exactly 3 parts separated by dots")
        }

        guard let headerData = Data(base64URLEncoded: utf8[..<firstDot]) else {
            throw SSFError.invalidJWT("Invalid base64url encoding in header")
        }
        guard let payloadData = Data(base64URLEncoded: utf8[afterFirst..<secondDot]) else {
            throw SSFError.invalidJWT("Invalid base64url encoding in payload")
        }
        guard let signature = Data(base64URLEncoded: utf8[afterSecond...]) else {
            throw SSFError.invalidJWT("Invalid signature encoding")
        }

        return Segments(
            signingInput: Data(utf8[..<secondDot]),
            headerData: headerData,
            payloadData: payloadData,
            signature: signature
        )
    }

    // MARK: - Public parsing

    /// Read a JWT's header without decoding or validating its payload.
    ///
    /// Cheaper than ``parseJWT(_:)`` when only routing information such as
    /// `kid` is needed, which is the common case when resolving a
    /// verification key.
    public func header(of token: String) throws -> JWTHeader {
        try decodeHeader(from: try segments(of: token).headerData)
    }

    /// Parse a JWT string into its components without validation.
    public func parseJWT(_ token: String) throws -> (header: JWTHeader, payload: JSONValue) {
        let parts = try segments(of: token)
        let header = try decodeHeader(from: parts.headerData)

        let payload: JSONValue
        do {
            payload = try jsonDecoder.decode(JSONValue.self, from: parts.payloadData)
        } catch {
            throw SSFError.invalidJWT("Payload is not valid JSON")
        }
        guard case .object = payload else {
            throw SSFError.invalidJWT("Payload is not a valid JSON object")
        }
        return (header: header, payload: payload)
    }

    private func decodeHeader(from data: Data) throws -> JWTHeader {
        do {
            return try jsonDecoder.decode(JWTHeader.self, from: data)
        } catch {
            throw SSFError.invalidJWT("Header is not a valid JWT header")
        }
    }

    /// Parse and validate a Security Event Token.
    ///
    /// Passing `key: nil` explicitly disables signature verification and MUST
    /// only be done for tokens whose authenticity is established elsewhere
    /// (e.g. in tests). There is no default value on purpose.
    ///
    /// - Parameters:
    ///   - maxAge: when set, reject tokens whose `iat` is older than this.
    ///     RFC 8417 SETs carry no `exp`, so this is the only bound on how
    ///     stale a replayed token may be.
    ///   - clockSkewLeeway: tolerance applied to `iat`/`exp` comparisons, to
    ///     absorb clock drift between transmitter and receiver.
    public func parseSecurityEventToken(
        _ token: String,
        expectedIssuer: URL? = nil,
        expectedAudience: [String]? = nil,
        audienceValidation: AudienceValidation = .anyOverlap,
        maxAge: Duration? = nil,
        clockSkewLeeway: Duration = .seconds(60),
        key: JWTVerificationKey?
    ) throws -> SecurityEventToken {
        let parts = try segments(of: token)
        let header = try decodeHeader(from: parts.headerData)

        // RFC 8417 §2.3: reject tokens that don't identify themselves as SETs,
        // so ordinary access/ID tokens can't be replayed into the event pipeline.
        try validateTokenType(header)

        if let key {
            try verifySignature(parts: parts, header: header, key: key)
        } else {
            logger.warning("Signature verification explicitly disabled for this SET")
        }

        // Decode the payload straight from its bytes. Decoding it into a
        // generic JSON tree and re-serializing it first would parse the same
        // payload three times for no benefit.
        let payload: SecurityEventPayload
        do {
            payload = try jsonDecoder.decode(SecurityEventPayload.self, from: parts.payloadData)
        } catch let error as DecodingError {
            throw SSFError.jsonParsingError(error)
        }

        if let expectedIssuer {
            guard Self.issuerMatches(payload.iss, expected: expectedIssuer) else {
                throw SSFError.invalidIssuer(expected: expectedIssuer.absoluteString, actual: payload.iss.absoluteString)
            }
        }

        if let expectedAudience {
            try Self.validateAudience(payload.aud, expected: expectedAudience, mode: audienceValidation)
        }

        let now = Date().timeIntervalSince1970
        let leeway = max(.zero, clockSkewLeeway).totalSeconds

        // RFC 8417 discourages "exp" in SETs, but if a transmitter includes it,
        // honor it rather than accept a token it considers expired.
        if let exp = payload.exp, Double(exp) < now - leeway {
            throw SSFError.tokenExpired
        }

        if let maxAge {
            let age = now - Double(payload.iat)
            if age > maxAge.totalSeconds + leeway {
                throw SSFError.tokenTooOld(age: .clampedSeconds(age), maxAge: maxAge)
            }
        }

        return SecurityEventToken(header: header, payload: payload, rawToken: token)
    }

    /// Validate that the JWT "typ" header marks this token as a SET
    private func validateTokenType(_ header: JWTHeader) throws {
        guard let typ = header.typ else {
            throw SSFError.invalidJWT("Missing typ header; SETs must use typ \"secevent+jwt\"")
        }

        // RFC 8417 registers "application/secevent+jwt"; the "application/"
        // prefix may be omitted, and media types compare case-insensitively.
        let normalized = typ.lowercased()
        guard normalized == "secevent+jwt" || normalized == "application/secevent+jwt" else {
            throw SSFError.invalidJWT("Unexpected typ header \"\(typ)\"; SETs must use typ \"secevent+jwt\"")
        }
    }

    /// Compare a SET's issuer against the expected issuer.
    ///
    /// OIDC-style issuer matching is a verbatim string comparison, but
    /// comparing `URL` values alone means `https://tr.example.com` and
    /// `https://tr.example.com/` — and case differences in scheme/host —
    /// fail even though they identify the same issuer. Try the exact
    /// comparison first, then fall back to a normalized comparison
    /// (lowercase scheme/host, default port stripped, trailing slash removed).
    static func issuerMatches(_ actual: URL, expected: URL) -> Bool {
        if actual.absoluteString == expected.absoluteString {
            return true
        }
        guard let normalizedActual = normalizedIssuer(actual),
              let normalizedExpected = normalizedIssuer(expected) else {
            return false
        }
        return normalizedActual == normalizedExpected
    }

    /// Canonicalize an issuer URL for equivalence comparison. Returns `nil`
    /// if the URL can't be decomposed.
    private static func normalizedIssuer(_ url: URL) -> String? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }

        let scheme = components.scheme?.lowercased() ?? ""
        let host = components.host?.lowercased() ?? ""

        var portPart = ""
        if let port = components.port {
            let isDefaultPort = (scheme == "https" && port == 443) || (scheme == "http" && port == 80)
            if !isDefaultPort {
                portPart = ":\(port)"
            }
        }

        var path = components.path
        while path.count > 1 && path.hasSuffix("/") {
            path.removeLast()
        }
        if path == "/" {
            path = ""
        }

        return "\(scheme)://\(host)\(portPart)\(path)"
    }

    /// Check a SET's `aud` against the configured expectation.
    ///
    /// A SET with no `aud` can't satisfy a configured expectation, so it's
    /// rejected here; a missing `aud` is only accepted when no expectation is
    /// configured (in which case this method isn't called).
    static func validateAudience(_ actual: [String]?, expected: [String], mode: AudienceValidation) throws {
        guard let actual = actual, !actual.isEmpty else {
            throw SSFError.invalidAudience(expected: expected, actual: actual)
        }

        let expectedSet = Set(expected)
        let actualSet = Set(actual)

        switch mode {
        case .anyOverlap:
            guard !expectedSet.isDisjoint(with: actualSet) else {
                throw SSFError.invalidAudience(expected: expected, actual: actual)
            }
        case .strict:
            // Exactly one audience, and it must be one we answer to.
            guard actualSet.count == 1, expectedSet.isSuperset(of: actualSet) else {
                throw SSFError.invalidAudience(expected: expected, actual: actual)
            }
        }
    }

    /// Verify the JWS signature over the token
    private func verifySignature(parts: Segments, header: JWTHeader, key: JWTVerificationKey) throws {
        switch key {
        case .es256(let publicKey):
            guard header.alg == "ES256" else {
                throw SSFError.unsupportedAlgorithm(header.alg)
            }
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: parts.signature)
            guard publicKey.isValidSignature(signature, for: parts.signingInput) else {
                throw SSFError.signatureVerificationFailed
            }

        case .rs256(let publicKey):
            guard header.alg == "RS256" else {
                throw SSFError.unsupportedAlgorithm(header.alg)
            }
            let signature = _RSA.Signing.RSASignature(rawRepresentation: parts.signature)
            guard publicKey.isValidSignature(
                signature,
                for: SHA256.hash(data: parts.signingInput),
                padding: .insecurePKCS1v1_5
            ) else {
                throw SSFError.signatureVerificationFailed
            }
        }
    }

    /// Create a Security Event Token (for testing purposes)
    public func createSecurityEventToken(
        issuer: URL,
        audience: [String],
        events: [String: [String: JSONValue]],
        subject: SubjectIdentifier? = nil,
        privateKey: P256.Signing.PrivateKey
    ) throws -> SecurityEventToken {
        let header = JWTHeader(alg: "ES256", typ: "secevent+jwt")
        let jti = UUID().uuidString
        let iat = Int64(Date().timeIntervalSince1970)

        let payload = SecurityEventPayload(
            iss: issuer,
            jti: jti,
            iat: iat,
            aud: audience,
            sub_id: subject,
            events: events
        )

        let token = try createJWT(header: header, payload: payload, privateKey: privateKey)
        return SecurityEventToken(header: header, payload: payload, rawToken: token)
    }

    /// Create a signed JWT
    private func createJWT(
        header: JWTHeader,
        payload: SecurityEventPayload,
        privateKey: P256.Signing.PrivateKey
    ) throws -> String {
        let headerB64 = try jsonEncoder.encode(header).base64URLEncodedString()
        let payloadB64 = try jsonEncoder.encode(payload).base64URLEncodedString()

        let signingInput = "\(headerB64).\(payloadB64)"
        let signature = try privateKey.signature(for: Data(signingInput.utf8))

        return "\(signingInput).\(signature.rawRepresentation.base64URLEncodedString())"
    }
}

// MARK: - Base64URL

extension Data {
    /// Decode base64url directly from UTF-8 bytes.
    ///
    /// The obvious implementation — three `replacingOccurrences` calls plus
    /// padding concatenation — copies the whole string four times for every
    /// JWT segment. This decodes in a single pass with no intermediate
    /// `String`.
    init?(base64URLEncoded utf8: some Collection<UInt8>) {
        var bytes = [UInt8]()
        bytes.reserveCapacity((utf8.count / 4) * 3 + 2)

        var accumulator: UInt32 = 0
        var bitsCollected = 0

        for byte in utf8 {
            let sextet: UInt32
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"):
                sextet = UInt32(byte - UInt8(ascii: "A"))
            case UInt8(ascii: "a")...UInt8(ascii: "z"):
                sextet = UInt32(byte - UInt8(ascii: "a")) + 26
            case UInt8(ascii: "0")...UInt8(ascii: "9"):
                sextet = UInt32(byte - UInt8(ascii: "0")) + 52
            case UInt8(ascii: "-"), UInt8(ascii: "+"):
                sextet = 62
            case UInt8(ascii: "_"), UInt8(ascii: "/"):
                sextet = 63
            case UInt8(ascii: "="):
                continue
            default:
                return nil
            }

            accumulator = (accumulator << 6) | sextet
            bitsCollected += 6
            if bitsCollected >= 8 {
                bitsCollected -= 8
                bytes.append(UInt8((accumulator >> UInt32(bitsCollected)) & 0xFF))
            }
        }

        // A trailing group of a single base64 character encodes no whole byte
        // and means the input was truncated.
        guard bitsCollected < 6 else { return nil }

        self = Data(bytes)
    }

    /// Initialize from a base64url encoded string
    init?(base64URLEncoded string: String) {
        self.init(base64URLEncoded: Array(string.utf8))
    }

    /// Encode as base64url string
    func base64URLEncodedString() -> String {
        var encoded = base64EncodedString()
        var result = [UInt8]()
        result.reserveCapacity(encoded.utf8.count)
        for byte in encoded.utf8 {
            switch byte {
            case UInt8(ascii: "+"): result.append(UInt8(ascii: "-"))
            case UInt8(ascii: "/"): result.append(UInt8(ascii: "_"))
            case UInt8(ascii: "="): continue
            default: result.append(byte)
            }
        }
        encoded = String(decoding: result, as: UTF8.self)
        return encoded
    }
}
