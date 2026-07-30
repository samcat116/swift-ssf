import Testing
@testable import SwiftSSF
import Foundation

@Suite struct SecurityEventTokenTests {

    @Test func securityEventTokenCreation() throws {
        let issuer = URL(string: "https://transmitter.example.com")!
        let events: [String: [String: JSONValue]] = [:]

        let payload = SecurityEventPayload(
            iss: issuer,
            jti: "test-jti-123",
            iat: Int64(Date().timeIntervalSince1970),
            aud: ["test-audience"],
            sub_id: .email("user@example.com"),
            events: events
        )

        let header = JWTHeader(alg: "ES256", typ: "secevent+jwt", kid: "test-key-id")
        let token = SecurityEventToken(
            header: header,
            payload: payload,
            rawToken: "test.jwt.token"
        )

        #expect(token.header.alg == "ES256")
        #expect(token.payload.iss == issuer)
        #expect(token.payload.jti == "test-jti-123")
        #expect(token.rawToken == "test.jwt.token")
    }

    // MARK: - Subject identifiers (RFC 9493)

    @Test func emailSubjectIdentifierRoundTrip() throws {
        let subject = SubjectIdentifier.email("user@example.com")

        let data = try JSONEncoder().encode(subject)
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        #expect(json?["format"] as? String == "email")
        #expect(json?["email"] as? String == "user@example.com")

        let decoded = try JSONDecoder().decode(SubjectIdentifier.self, from: data)
        #expect(decoded.format == "email")
        #expect(decoded.string("email") == "user@example.com")
    }

    @Test func issSubSubjectIdentifier() throws {
        let subject = SubjectIdentifier.issSub(iss: "https://idp.example.com", sub: "user-42")

        let data = try JSONEncoder().encode(subject)
        let decoded = try JSONDecoder().decode(SubjectIdentifier.self, from: data)
        #expect(decoded.format == "iss_sub")
        #expect(decoded.string("iss") == "https://idp.example.com")
        #expect(decoded.string("sub") == "user-42")
    }

    @Test func complexSubjectDecoding() throws {
        // CAEP transmitters commonly identify both the session and the user
        let json = """
        {
            "format": "complex",
            "session": {"format": "opaque", "id": "session-123"},
            "user": {"format": "email", "email": "user@example.com"}
        }
        """

        let subject = try JSONDecoder().decode(SubjectIdentifier.self, from: Data(json.utf8))
        #expect(subject.format == "complex")

        let user = subject.subject("user")
        #expect(user?.format == "email")
        #expect(user?.string("email") == "user@example.com")

        let session = subject.subject("session")
        #expect(session?.format == "opaque")
        #expect(session?.string("id") == "session-123")
    }

    @Test func complexSubjectConstructionRoundTrip() throws {
        let subject = SubjectIdentifier.complex(
            user: .email("user@example.com"),
            session: .opaque(id: "session-123")
        )

        let data = try JSONEncoder().encode(subject)
        let decoded = try JSONDecoder().decode(SubjectIdentifier.self, from: data)

        #expect(decoded.format == "complex")
        #expect(decoded.subject("user")?.string("email") == "user@example.com")
        #expect(decoded.subject("session")?.string("id") == "session-123")
    }

    // MARK: - Typed event access

    @Test func typedEventDecoding() throws {
        let json = """
        {
            "iss": "https://transmitter.example.com",
            "jti": "jti-1",
            "iat": 1700000000,
            "aud": "receiver",
            "sub_id": {"format": "email", "email": "user@example.com"},
            "events": {
                "https://schemas.openid.net/secevent/caep/event-type/credential-change": {
                    "credential_type": "fido2-roaming",
                    "change_type": "create",
                    "fido2_aaguid": "accced6a-63f5-490a-9eea-e59bc1896cfc",
                    "friendly_name": "Jane's USB authenticator",
                    "event_timestamp": 1615304991
                }
            }
        }
        """

        let payload = try JSONDecoder().decode(SecurityEventPayload.self, from: Data(json.utf8))
        #expect(payload.eventTypes == [CAEPEventTypes.credentialChange])

        let event = try payload.event(CAEPEventTypes.credentialChange, as: CredentialChangeEvent.self)
        #expect(event?.credential_type == "fido2-roaming")
        #expect(event?.change_type == "create")
        #expect(event?.event_timestamp == 1615304991)

        // Absent event types return nil rather than throwing
        #expect(try payload.event(CAEPEventTypes.sessionRevoked, as: SessionRevokedEvent.self) == nil)
    }

    @Test func verificationEventDecoding() throws {
        let json = """
        {
            "iss": "https://transmitter.example.com",
            "jti": "jti-2",
            "iat": 1700000000,
            "events": {
                "https://schemas.openid.net/secevent/ssf/event-type/verification": {
                    "state": "correlate-me"
                }
            }
        }
        """

        let payload = try JSONDecoder().decode(SecurityEventPayload.self, from: Data(json.utf8))
        let event = try payload.event(SSFEventTypes.verification, as: VerificationEvent.self)
        #expect(event?.state == "correlate-me")
    }

    // MARK: - JSONValue

    @Test func jSONValueScalarRoundTrip() throws {
        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        for value in [JSONValue.string("test"), .int(42), .bool(true), .double(1.5), .null] {
            let data = try encoder.encode(value)
            #expect(try decoder.decode(JSONValue.self, from: data) == value)
        }
    }

    /// A JSON `null` anywhere in an event payload previously failed the whole
    /// SET, so a conformant transmitter sending `"reason_admin": null` had
    /// every one of its events rejected.
    @Test func jSONValueDecodesNull() throws {
        let json = #"{"reason_admin": null, "credential_type": "password"}"#
        let decoded = try JSONDecoder().decode([String: JSONValue].self, from: Data(json.utf8))

        #expect(decoded["reason_admin"] == .null)
        #expect(decoded["reason_admin"]?.isNull == true)
        #expect(decoded["credential_type"]?.stringValue == "password")
    }

    @Test func jSONValueDecodesNestedNull() throws {
        let json = #"{"outer": {"inner": [1, null, "x"]}}"#
        let decoded = try JSONDecoder().decode(JSONValue.self, from: Data(json.utf8))

        #expect(decoded["outer"]?["inner"]?[1] == .null)
        #expect(decoded["outer"]?["inner"]?[2]?.stringValue == "x")
    }

    /// 64-bit values must survive; these previously threw at encode time
    /// because the encoder only handled a fixed handful of types.
    @Test func jSONValueEncodesWideIntegersAndCollections() throws {
        let value = JSONValue.object([
            "event_timestamp": .int(1_700_000_000),
            "big": .int(Int64.max),
            "tags": .array([.string("a"), .string("b")]),
        ])

        let data = try JSONEncoder().encode(value)
        let round = try JSONDecoder().decode(JSONValue.self, from: data)

        #expect(round["big"]?.int64Value == Int64.max)
        #expect(round["event_timestamp"]?.int64Value == 1_700_000_000)
        #expect(round["tags"]?.arrayValue?.count == 2)
        #expect(round == value)
    }

    /// Subject identifiers are decoded and re-encoded when sent to the
    /// add/remove-subject endpoints, so their members must survive intact.
    @Test func subjectIdentifierRoundTripPreservesMembers() throws {
        let json = #"{"format":"complex","user":{"format":"email","email":"u@example.com"},"seq":7}"#
        let subject = try JSONDecoder().decode(SubjectIdentifier.self, from: Data(json.utf8))

        #expect(subject.subject("user")?.string("email") == "u@example.com")
        #expect(subject.members["seq"]?.int64Value == 7)

        let reencoded = try JSONEncoder().encode(subject)
        let round = try JSONDecoder().decode(SubjectIdentifier.self, from: reencoded)
        #expect(round.format == "complex")
        #expect(round.members["seq"]?.int64Value == 7)
        #expect(round.subject("user")?.string("email") == "u@example.com")
    }

    @Test func jSONValueRejectsMalformedJSON() {
        #expect(throws: (any Error).self) {
            try JSONDecoder().decode(JSONValue.self, from: Data("{".utf8))
        }
    }
}
