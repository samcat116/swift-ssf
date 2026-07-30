import Testing
@testable import SwiftSSF
import Foundation
@preconcurrency import Crypto
@preconcurrency import _CryptoExtras

@Suite struct JWTProcessorTests {
    
    @Test func jWTParsingWithoutValidation() async throws {
        let processor = JWTProcessor()
        
        // Create a simple JWT for testing (header.payload.signature)
        let header = """
        {"alg":"ES256","typ":"JWT","kid":"test-key"}
        """
        let payload = """
        {"iss":"https://example.com","jti":"test-123","iat":1234567890,"aud":["test"],"events":{}}
        """
        
        let headerB64 = Data(header.utf8).base64URLEncodedString()
        let payloadB64 = Data(payload.utf8).base64URLEncodedString()
        let signatureB64 = "fake-signature"
        
        let jwt = "\(headerB64).\(payloadB64).\(signatureB64)"
        
        let (parsedHeader, parsedPayload) = try processor.parseJWT(jwt)
        
        #expect(parsedHeader.alg == "ES256")
        #expect(parsedHeader.typ == "JWT")
        #expect(parsedHeader.kid == "test-key")
        
        #expect(parsedPayload["iss"]?.stringValue == "https://example.com")
        #expect(parsedPayload["jti"]?.stringValue == "test-123")
        #expect(parsedPayload["iat"]?.int64Value == 1234567890)
    }
    
    @Test func invalidJWTFormat() async throws {
        let processor = JWTProcessor()
        
        // Test invalid JWT with wrong number of parts
        do {
            _ = try processor.parseJWT("invalid.jwt")
            Issue.record("Should have thrown an error for invalid JWT format")
        } catch SSFError.invalidJWT(let message) {
            #expect(message.contains("exactly 3 parts"))
        }
    }
    
    @Test func createSecurityEventToken() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()
        
        let issuer = URL(string: "https://transmitter.example.com")!
        let audience = ["test-receiver"]
        let events: [String: [String: JSONValue]] = [:]
        
        let token = try processor.createSecurityEventToken(
            issuer: issuer,
            audience: audience,
            events: events,
            privateKey: privateKey
        )
        
        #expect(token.header.alg == "ES256")
        #expect(token.payload.iss == issuer)
        #expect(token.payload.aud == audience)
        // `jti` is non-optional, so the original `XCTAssertNotNil` here was
        // vacuous; assert the generated value is actually populated.
        #expect(!token.payload.jti.isEmpty)
    }
    
    @Test func securityEventTokenValidation() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()
        let publicKey = privateKey.publicKey
        
        let issuer = URL(string: "https://transmitter.example.com")!
        let audience = ["test-receiver"]
        let events: [String: [String: JSONValue]] = [:]
        
        // Create a token
        let token = try processor.createSecurityEventToken(
            issuer: issuer,
            audience: audience,
            events: events,
            privateKey: privateKey
        )
        
        // Validate the token
        let validatedToken = try processor.parseSecurityEventToken(
            token.rawToken,
            expectedIssuer: issuer,
            expectedAudience: audience,
            key: .es256(publicKey)
        )
        
        #expect(validatedToken.payload.iss == issuer)
        #expect(validatedToken.payload.aud == audience)
    }
    
    @Test func signatureVerificationFailure() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()
        let wrongPublicKey = P256.Signing.PrivateKey().publicKey // Different key
        
        let issuer = URL(string: "https://transmitter.example.com")!
        let audience = ["test-receiver"]
        let events: [String: [String: JSONValue]] = [:]
        
        // Create a token with one key
        let token = try processor.createSecurityEventToken(
            issuer: issuer,
            audience: audience,
            events: events,
            privateKey: privateKey
        )
        
        // Try to validate with wrong key
        do {
            _ = try processor.parseSecurityEventToken(
                token.rawToken,
                expectedIssuer: issuer,
                expectedAudience: audience,
                key: .es256(wrongPublicKey)
            )
            Issue.record("Should have thrown signature verification error")
        } catch SSFError.signatureVerificationFailed {
            // Expected error
        }
    }
    
    @Test func issuerValidation() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()
        
        let issuer = URL(string: "https://transmitter.example.com")!
        let wrongIssuer = URL(string: "https://wrong.example.com")!
        let audience = ["test-receiver"]
        let events: [String: [String: JSONValue]] = [:]
        
        // Create a token
        let token = try processor.createSecurityEventToken(
            issuer: issuer,
            audience: audience,
            events: events,
            privateKey: privateKey
        )
        
        // Try to validate with wrong issuer
        do {
            _ = try processor.parseSecurityEventToken(
                token.rawToken,
                expectedIssuer: wrongIssuer,
                expectedAudience: audience,
                key: .es256(privateKey.publicKey)
            )
            Issue.record("Should have thrown invalid issuer error")
        } catch SSFError.invalidIssuer {
            // Expected error
        }
    }
    
    @Test func audienceValidation() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()
        
        let issuer = URL(string: "https://transmitter.example.com")!
        let audience = ["test-receiver"]
        let wrongAudience = ["wrong-receiver"]
        let events: [String: [String: JSONValue]] = [:]
        
        // Create a token
        let token = try processor.createSecurityEventToken(
            issuer: issuer,
            audience: audience,
            events: events,
            privateKey: privateKey
        )
        
        // Try to validate with wrong audience
        do {
            _ = try processor.parseSecurityEventToken(
                token.rawToken,
                expectedIssuer: issuer,
                expectedAudience: wrongAudience,
                key: .es256(privateKey.publicKey)
            )
            Issue.record("Should have thrown invalid audience error")
        } catch SSFError.invalidAudience {
            // Expected error
        }
    }

    // MARK: - SET type header validation

    @Test func rejectsTokenWithoutSETType() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        // An otherwise-valid token whose typ is "JWT" must be rejected:
        // it could be an access/ID token replayed into the event pipeline.
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"JWT"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        do {
            _ = try processor.parseSecurityEventToken(token, key: .es256(privateKey.publicKey))
            Issue.record("Should have rejected typ JWT")
        } catch SSFError.invalidJWT(let message) {
            #expect(message.contains("typ"))
        }
    }

    @Test func acceptsApplicationPrefixedSETType() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"application/secevent+jwt"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(token, key: .es256(privateKey.publicKey))
        #expect(parsed.payload.jti == "j1")
    }

    // MARK: - RS256

    @Test func rS256Verification() async throws {
        let processor = JWTProcessor()
        let privateKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)

        let token = try Self.makeRS256Token(
            payload: #"{"iss":"https://t.example.com","jti":"rs-1","iat":1700000000,"aud":["r1"],"events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(
            token,
            expectedAudience: ["r1"],
            key: .rs256(privateKey.publicKey)
        )
        #expect(parsed.payload.jti == "rs-1")

        // Wrong RSA key must fail
        let otherKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        do {
            _ = try processor.parseSecurityEventToken(token, key: .rs256(otherKey.publicKey))
            Issue.record("Should have failed with wrong RSA key")
        } catch SSFError.signatureVerificationFailed {
            // Expected
        }
    }

    @Test func algorithmKeyMismatchRejected() async throws {
        let processor = JWTProcessor()
        let ecKey = P256.Signing.PrivateKey()

        // ES256-signed token verified against an RSA key must be rejected,
        // not silently accepted (algorithm confusion).
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: ecKey
        )

        let rsaKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        do {
            _ = try processor.parseSecurityEventToken(token, key: .rs256(rsaKey.publicKey))
            Issue.record("Should have rejected alg/key mismatch")
        } catch SSFError.unsupportedAlgorithm(let alg) {
            #expect(alg == "ES256")
        }
    }

    // MARK: - Audience forms

    @Test func audienceAsSingleString() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        // RFC 7519 allows "aud" to be a bare string
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"aud":"receiver-1","events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(
            token,
            expectedAudience: ["receiver-1"],
            key: .es256(privateKey.publicKey)
        )
        #expect(parsed.payload.aud == ["receiver-1"])
    }

    // MARK: - Issuer normalization

    @Test func issuerTrailingSlashAccepted() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        // Token issued as ".../" must match an expectation without the slash.
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://tr.example.com/","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(
            token,
            expectedIssuer: URL(string: "https://tr.example.com")!,
            key: .es256(privateKey.publicKey)
        )
        #expect(parsed.payload.jti == "j1")
    }

    @Test func issuerSchemeAndHostCaseInsensitive() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"HTTPS://TR.EXAMPLE.COM","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(
            token,
            expectedIssuer: URL(string: "https://tr.example.com")!,
            key: .es256(privateKey.publicKey)
        )
        #expect(parsed.payload.jti == "j1")
    }

    @Test func issuerDefaultPortStripped() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://tr.example.com:443/path","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(
            token,
            expectedIssuer: URL(string: "https://tr.example.com/path")!,
            key: .es256(privateKey.publicKey)
        )
        #expect(parsed.payload.jti == "j1")
    }

    @Test func issuerDistinctPathStillRejected() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        // Normalization must not make genuinely different issuers match.
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://tr.example.com/a","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        do {
            _ = try processor.parseSecurityEventToken(
                token,
                expectedIssuer: URL(string: "https://tr.example.com/b")!,
                key: .es256(privateKey.publicKey)
            )
            Issue.record("Should have rejected a different issuer path")
        } catch SSFError.invalidIssuer {
            // Expected
        }
    }

    // MARK: - Strict audience validation

    @Test func strictAudienceRejectsAdditionalReceivers() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        // A SET addressed to us *and* another receiver must fail strict mode.
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"aud":["r1","r2"],"events":{}}"#,
            privateKey: privateKey
        )

        do {
            _ = try processor.parseSecurityEventToken(
                token,
                expectedAudience: ["r1"],
                audienceValidation: .strict,
                key: .es256(privateKey.publicKey)
            )
            Issue.record("Should have rejected multi-audience token in strict mode")
        } catch SSFError.invalidAudience {
            // Expected
        }

        // The same token is fine under the default overlap policy.
        let parsed = try processor.parseSecurityEventToken(
            token,
            expectedAudience: ["r1"],
            audienceValidation: .anyOverlap,
            key: .es256(privateKey.publicKey)
        )
        #expect(parsed.payload.aud == ["r1", "r2"])
    }

    @Test func strictAudienceAcceptsSoleMatch() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"aud":["r1"],"events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(
            token,
            expectedAudience: ["r1", "r2"],
            audienceValidation: .strict,
            key: .es256(privateKey.publicKey)
        )
        #expect(parsed.payload.aud == ["r1"])
    }

    @Test func missingAudienceRejectedWhenExpected() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        // No aud at all cannot satisfy a configured expectation.
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        do {
            _ = try processor.parseSecurityEventToken(
                token,
                expectedAudience: ["r1"],
                key: .es256(privateKey.publicKey)
            )
            Issue.record("Should have rejected missing aud when expectation configured")
        } catch SSFError.invalidAudience {
            // Expected
        }
    }

    @Test func missingAudienceAcceptedWhenNoExpectation() async throws {
        let processor = JWTProcessor()
        let privateKey = P256.Signing.PrivateKey()

        // With no expectation configured, a SET without aud is accepted.
        let token = try Self.makeES256Token(
            header: #"{"alg":"ES256","typ":"secevent+jwt"}"#,
            payload: #"{"iss":"https://t.example.com","jti":"j1","iat":1700000000,"events":{}}"#,
            privateKey: privateKey
        )

        let parsed = try processor.parseSecurityEventToken(
            token,
            key: .es256(privateKey.publicKey)
        )
        #expect(parsed.payload.aud == nil)
    }

    // MARK: - Test helpers

    static func makeES256Token(header: String, payload: String, privateKey: P256.Signing.PrivateKey) throws -> String {
        let signingInput = "\(Data(header.utf8).base64URLEncodedString()).\(Data(payload.utf8).base64URLEncodedString())"
        let signature = try privateKey.signature(for: Data(signingInput.utf8))
        return "\(signingInput).\(signature.rawRepresentation.base64URLEncodedString())"
    }

    static func makeRS256Token(payload: String, privateKey: _RSA.Signing.PrivateKey) throws -> String {
        let header = #"{"alg":"RS256","typ":"secevent+jwt"}"#
        let signingInput = "\(Data(header.utf8).base64URLEncodedString()).\(Data(payload.utf8).base64URLEncodedString())"
        let signature = try privateKey.signature(
            for: SHA256.hash(data: Data(signingInput.utf8)),
            padding: .insecurePKCS1v1_5
        )
        return "\(signingInput).\(signature.rawRepresentation.base64URLEncodedString())"
    }
}

// MARK: - JWK conversion tests

@Suite struct JWKSClientTests {

    @Test func eCJWKConversion() throws {
        let privateKey = P256.Signing.PrivateKey()
        let x963 = privateKey.publicKey.x963Representation
        // x963 = 0x04 || x (32 bytes) || y (32 bytes)
        let x = x963.subdata(in: 1..<33)
        let y = x963.subdata(in: 33..<65)

        let jwk = JWK(
            kty: "EC",
            use: "sig",
            kid: "ec-key",
            crv: "P-256",
            x: x.base64URLEncodedString(),
            y: y.base64URLEncodedString()
        )

        guard case .es256(let key) = try jwk.toVerificationKey() else {
            Issue.record("Expected ES256 key")
            return
        }
        #expect(key.x963Representation == x963)
    }

    @Test func rSAJWKConversion() throws {
        let privateKey = try _RSA.Signing.PrivateKey(keySize: .bits2048)
        let publicKey = privateKey.publicKey

        let primitives = try publicKey.getKeyPrimitives()
        let jwk = JWK(
            kty: "RSA",
            use: "sig",
            kid: "rsa-key",
            n: Data(primitives.modulus).base64URLEncodedString(),
            e: Data(primitives.publicExponent).base64URLEncodedString()
        )

        guard case .rs256 = try jwk.toVerificationKey() else {
            Issue.record("Expected RS256 key")
            return
        }
    }

    @Test func unsupportedKeyTypeThrows() throws {
        let jwk = JWK(kty: "OKP", kid: "ed-key", crv: "Ed25519")
        #expect(throws: (any Error).self) { try jwk.toVerificationKey() }
    }
}

// MARK: - Base64URL Extension Tests

extension Data {
    /// Initialize from base64url encoded string
    init?(base64URLEncoded string: String) {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        
        // Add padding if needed
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        
        self.init(base64Encoded: base64)
    }
    
    /// Encode as base64url string
    func base64URLEncodedString() -> String {
        return base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}