import Testing
@testable import SwiftSSF
import Foundation

@Suite struct StreamTests {

    // MARK: - Stream Configuration (SSF 1.0 §8.1.1)

    @Test func streamConfigurationDecodingSpecExample() throws {
        // Mirrors the shape of the spec's stream configuration example
        let json = """
        {
            "stream_id": "f67e39a0a4d34d56b3aa1bc4cff0069f",
            "iss": "https://tr.example.com",
            "aud": ["https://rp.example.com"],
            "events_supported": [
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
            ],
            "events_requested": [
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
            ],
            "events_delivered": [
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
            ],
            "delivery": {
                "method": "urn:ietf:rfc:8936",
                "endpoint_url": "https://tr.example.com/poll/f67e39a0"
            },
            "min_verification_interval": 60,
            "inactivity_timeout": 86400
        }
        """

        let stream = try JSONDecoder().decode(StreamConfiguration.self, from: Data(json.utf8))

        #expect(stream.stream_id == "f67e39a0a4d34d56b3aa1bc4cff0069f")
        #expect(stream.iss == URL(string: "https://tr.example.com"))
        #expect(stream.aud == ["https://rp.example.com"])
        #expect(stream.events_delivered?.count == 1)
        #expect(stream.delivery?.method == .poll)
        #expect(stream.delivery?.endpoint_url == URL(string: "https://tr.example.com/poll/f67e39a0"))
        #expect(stream.min_verification_interval == 60)
        #expect(stream.inactivity_timeout == 86400)
    }

    @Test func streamConfigurationDecodesStringAudience() throws {
        // The spec allows "aud" to be a single string
        let json = """
        {
            "stream_id": "s1",
            "iss": "https://tr.example.com",
            "aud": "https://rp.example.com"
        }
        """

        let stream = try JSONDecoder().decode(StreamConfiguration.self, from: Data(json.utf8))
        #expect(stream.aud == ["https://rp.example.com"])
    }

    @Test func deliveryMethodSerialization() throws {
        #expect(DeliveryMethod.push.rawValue == "urn:ietf:rfc:8935")
        #expect(DeliveryMethod.poll.rawValue == "urn:ietf:rfc:8936")

        let encoder = JSONEncoder()
        let decoder = JSONDecoder()

        for method in DeliveryMethod.allCases {
            let decoded = try decoder.decode(DeliveryMethod.self, from: try encoder.encode(method))
            #expect(decoded == method)
        }
    }

    // MARK: - Stream Status (SSF 1.0 §8.1.2)

    @Test func streamStatusValues() throws {
        // The spec defines exactly these three states (no "configuring")
        #expect(Set(StreamStatus.allCases.map(\.rawValue)) == Set(["enabled", "paused", "disabled"]))
    }

    @Test func streamStatusResponseCoding() throws {
        let json = """
        {"stream_id": "s1", "status": "paused", "reason": "Investigating anomalous activity"}
        """
        let status = try JSONDecoder().decode(StreamStatusResponse.self, from: Data(json.utf8))
        #expect(status.stream_id == "s1")
        #expect(status.status == .paused)
        #expect(status.reason == "Investigating anomalous activity")
    }

    // MARK: - Requests

    @Test func createStreamRequestOmitsTransmitterSuppliedFields() throws {
        // Receivers only send events_requested, delivery, and description;
        // aud/iss/stream_id are transmitter-supplied
        let request = CreateStreamRequest(
            events_requested: ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"],
            delivery: DeliveryConfiguration(method: .poll),
            description: "Poll stream"
        )

        let encoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any]
        #expect(encoded?["aud"] == nil)
        #expect(encoded?["stream_id"] == nil)
        #expect(encoded?["events_requested"] != nil)

        // Poll delivery requests must not invent an endpoint_url; the
        // transmitter supplies it in the response
        let delivery = encoded?["delivery"] as? [String: Any]
        #expect(delivery?["method"] as? String == "urn:ietf:rfc:8936")
        #expect(delivery?["endpoint_url"] == nil)
    }

    @Test func updateStreamRequestCarriesStreamID() throws {
        let request = UpdateStreamRequest(
            stream_id: "s1",
            events_requested: ["https://schemas.openid.net/secevent/caep/event-type/credential-change"]
        )

        let encoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any]
        #expect(encoded?["stream_id"] as? String == "s1")
    }

    @Test func subjectRequestsCarryStreamIDAndVerified() throws {
        let subject = SubjectIdentifier.email("user@example.com")

        let add = AddSubjectRequest(stream_id: "s1", subject: subject, verified: true)
        let addEncoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(add)) as? [String: Any]
        #expect(addEncoded?["stream_id"] as? String == "s1")
        #expect(addEncoded?["verified"] as? Bool == true)

        let remove = RemoveSubjectRequest(stream_id: "s1", subject: subject)
        let removeEncoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(remove)) as? [String: Any]
        #expect(removeEncoded?["stream_id"] as? String == "s1")
    }

    @Test func verificationRequestCoding() throws {
        let request = VerificationRequest(stream_id: "s1", state: "correlate-me")
        let encoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any]
        #expect(encoded?["stream_id"] as? String == "s1")
        #expect(encoded?["state"] as? String == "correlate-me")
    }

    // MARK: - Poll wire format (RFC 8936)

    @Test func pollResponseDecoding() throws {
        // "sets" is an object keyed by jti; the flag is camelCase moreAvailable
        let json = """
        {
            "sets": {
                "jti-1": "eyJhbGciOi...",
                "jti-2": "eyJhbGciOi..."
            },
            "moreAvailable": true
        }
        """

        let response = try JSONDecoder().decode(PollResponse.self, from: Data(json.utf8))
        #expect(response.sets.count == 2)
        #expect(response.sets["jti-1"] != nil)
        #expect(response.moreAvailable == true)
    }

    @Test func pollRequestEncoding() throws {
        let request = PollRequest(
            maxEvents: 10,
            returnImmediately: true,
            ack: ["jti-1"],
            setErrs: ["jti-2": SETErrorStatus(err: "invalid_key", description: "bad signature")]
        )

        let encoded = try JSONSerialization.jsonObject(with: JSONEncoder().encode(request)) as? [String: Any]
        #expect(encoded?["maxEvents"] as? Int == 10)
        #expect(encoded?["returnImmediately"] as? Bool == true)
        #expect(encoded?["ack"] as? [String] == ["jti-1"])

        let errs = encoded?["setErrs"] as? [String: Any]
        let err = errs?["jti-2"] as? [String: Any]
        #expect(err?["err"] as? String == "invalid_key")
    }

    // MARK: - Discovery (SSF 1.0 §7.1.1)

    @Test func wellKnownURLForRootIssuer() throws {
        let url = try SSFHTTPClient.wellKnownConfigurationURL(for: URL(string: "https://tr.example.com")!)
        #expect(url.absoluteString == "https://tr.example.com/.well-known/ssf-configuration")
    }

    @Test func wellKnownURLInsertsBetweenHostAndPath() throws {
        // Per spec, the well-known path goes between host and path components
        let url = try SSFHTTPClient.wellKnownConfigurationURL(for: URL(string: "https://tr.example.com/tenant/a")!)
        #expect(url.absoluteString == "https://tr.example.com/.well-known/ssf-configuration/tenant/a")
    }

    @Test func transmitterConfigurationDecoding() throws {
        let json = """
        {
            "issuer": "https://tr.example.com",
            "spec_version": "1_0",
            "jwks_uri": "https://tr.example.com/jwks.json",
            "delivery_methods_supported": ["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"],
            "configuration_endpoint": "https://tr.example.com/ssf/mgmt/stream",
            "status_endpoint": "https://tr.example.com/ssf/mgmt/status",
            "add_subject_endpoint": "https://tr.example.com/ssf/mgmt/subject:add",
            "remove_subject_endpoint": "https://tr.example.com/ssf/mgmt/subject:remove",
            "verification_endpoint": "https://tr.example.com/ssf/mgmt/verification",
            "critical_subject_members": ["user"],
            "authorization_schemes": [{"spec_urn": "urn:ietf:rfc:6749"}],
            "default_subjects": "ALL"
        }
        """

        let config = try JSONDecoder().decode(TransmitterConfiguration.self, from: Data(json.utf8))
        #expect(config.spec_version == "1_0")
        #expect(config.default_subjects == "ALL")
        #expect(config.critical_subject_members == ["user"])
        #expect(config.authorization_schemes?.first?.spec_urn == "urn:ietf:rfc:6749")
    }
}
