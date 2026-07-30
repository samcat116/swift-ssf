import Testing
import Foundation
@testable import SwiftSSF

@Suite struct SwiftSSFTests {
    
    @Test func frameworkConstants() throws {
        #expect(swiftSSFVersion == "1.0.0")
        #expect(supportedSSFVersion == "1_0")

        // Event type URIs include the /event-type/ path segment
        #expect(supportedEventTypes.contains("https://schemas.openid.net/secevent/caep/event-type/session-revoked"))
        #expect(supportedEventTypes.contains("https://schemas.openid.net/secevent/risc/event-type/account-disabled"))
        #expect(supportedEventTypes.contains("https://schemas.openid.net/secevent/ssf/event-type/verification"))

        #expect(supportedDeliveryMethods.contains("urn:ietf:rfc:8935"))
        #expect(supportedDeliveryMethods.contains("urn:ietf:rfc:8936"))
    }
    
    @Test func sSFReceiverConfiguration() throws {
        let transmitterURL = URL(string: "https://transmitter.example.com")!
        
        let config = SSFReceiverConfiguration(
            transmitterURL: transmitterURL,
            authToken: "test-token",
            expectedAudience: ["test-receiver"],
            allowUnverifiedTokens: false
        )
        
        #expect(config.transmitterURL == transmitterURL)
        #expect(config.authToken == "test-token")
        #expect(config.expectedAudience == ["test-receiver"])
        #expect(config.expectedIssuer == transmitterURL)
        #expect(!(config.allowUnverifiedTokens))
    }
    
    @Test func sSFReceiverConfigurationWithTokenProvider() throws {
        let transmitterURL = URL(string: "https://transmitter.example.com")!
        let provider = StaticTokenProvider(token: "oauth-token", schemeURN: "urn:ietf:rfc:6749")

        let config = SSFReceiverConfiguration(
            transmitterURL: transmitterURL,
            tokenProvider: provider
        )

        #expect(config.authToken == nil)
        #expect(config.tokenProvider != nil)
        #expect(config.tokenProvider?.schemeURN == "urn:ietf:rfc:6749")
    }

    @Test func staticTokenProvider() async throws {
        let provider = StaticTokenProvider(token: "static-token")
        let token = try await provider.accessToken()
        #expect(token == "static-token")
        #expect(provider.schemeURN == nil)
    }

    @Test func staticTokenProviderWithScheme() async throws {
        let provider = StaticTokenProvider(token: "static-token", schemeURN: "urn:ietf:rfc:6749")
        let token = try await provider.accessToken()
        #expect(token == "static-token")
        #expect(provider.schemeURN == "urn:ietf:rfc:6749")
    }

    @Test func customTokenProvider() async throws {
        struct CountingProvider: SSFTokenProvider {
            let counter: Counter
            var schemeURN: String? { "urn:ietf:rfc:6749" }
            func accessToken() async throws -> String {
                "token-\(await counter.next())"
            }
        }

        actor Counter {
            private var value = 0
            func next() -> Int { value += 1; return value }
        }

        let provider = CountingProvider(counter: Counter())
        let first = try await provider.accessToken()
        let second = try await provider.accessToken()
        #expect(first == "token-1")
        #expect(second == "token-2")
        #expect(provider.schemeURN == "urn:ietf:rfc:6749")
    }

    @Test func sSFErrorTypes() throws {
        let networkError = SSFError.networkError(URLError(.notConnectedToInternet))
        let httpError = SSFError.httpError(statusCode: 404, message: "Not Found")
        let authError = SSFError.authenticationFailed("Invalid token")
        
        #expect(networkError.errorDescription != nil)
        #expect(httpError.errorDescription != nil)
        #expect(authError.errorDescription != nil)
        
        #expect(httpError.errorDescription!.contains("404"))
        #expect(authError.errorDescription!.contains("Invalid token"))
    }
    
    @Test func sSFErrorCodes() throws {
        let errorCodes = SSFErrorCode.allCases
        
        #expect(errorCodes.contains(.invalidRequest))
        #expect(errorCodes.contains(.unauthorized))
        #expect(errorCodes.contains(.streamNotFound))
        #expect(errorCodes.contains(.verificationFailed))
        
        #expect(SSFErrorCode.invalidRequest.rawValue == "invalid_request")
        #expect(SSFErrorCode.streamNotFound.rawValue == "stream_not_found")
    }
    
    @Test func logginEventHandler() async throws {
        let handler = LoggingEventHandler()
        
        // Create a test security event token
        let issuer = URL(string: "https://test.example.com")!
        let payload = SecurityEventPayload(
            iss: issuer,
            jti: "test-jti",
            iat: Int64(Date().timeIntervalSince1970),
            aud: ["test-audience"],
            sub_id: .email("test@example.com"),
            events: [:]
        )
        
        let header = JWTHeader(alg: "ES256", typ: "JWT")
        let token = SecurityEventToken(
            header: header,
            payload: payload,
            rawToken: "test.jwt.token"
        )
        
        // Test that handler doesn't throw
        try await handler.handleEvent(token)
        
        // Test error handling
        let error = SSFError.signatureVerificationFailed
        await handler.handleError(error, token: token)
    }
}
