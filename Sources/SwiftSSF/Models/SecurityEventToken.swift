import Foundation

/// Security Event Token (SET) - A JWT that contains security event information
public struct SecurityEventToken: Codable, Sendable {
    /// JWT header
    public let header: JWTHeader
    
    /// JWT payload containing the security event
    public let payload: SecurityEventPayload
    
    /// Raw JWT token string
    public let rawToken: String
    
    public init(header: JWTHeader, payload: SecurityEventPayload, rawToken: String) {
        self.header = header
        self.payload = payload
        self.rawToken = rawToken
    }
}

/// JWT Header for Security Event Tokens
public struct JWTHeader: Codable, Sendable {
    /// Algorithm used for signing
    public let alg: String

    /// Token type ("secevent+jwt" for SETs, per RFC 8417)
    public let typ: String?

    /// Key ID used for signing
    public let kid: String?

    public init(alg: String, typ: String? = "secevent+jwt", kid: String? = nil) {
        self.alg = alg
        self.typ = typ
        self.kid = kid
    }
}

/// Security Event Token payload
public struct SecurityEventPayload: Codable, Sendable {
    /// Issuer - who created this token
    public let iss: URL
    
    /// JWT ID - unique identifier for this token
    public let jti: String
    
    /// Issued at timestamp
    public let iat: Int64
    
    /// Audience - who this token is intended for
    public let aud: [String]?
    
    /// Subject identifier
    public let sub_id: SubjectIdentifier?
    
    /// The security events contained in this token
    public let events: [String: [String: JSONValue]]

    /// Time when the event occurred
    public let toe: Int64?
    
    /// Transaction identifier
    public let txn: String?

    /// Expiry, in seconds since the epoch.
    ///
    /// RFC 8417 discourages `exp` in SETs, but transmitters that do send one
    /// mean it, so it is surfaced here and honored during validation.
    public let exp: Int64?

    public init(
        iss: URL,
        jti: String,
        iat: Int64,
        aud: [String]? = nil,
        sub_id: SubjectIdentifier? = nil,
        events: [String: [String: JSONValue]],
        toe: Int64? = nil,
        txn: String? = nil,
        exp: Int64? = nil
    ) {
        self.iss = iss
        self.jti = jti
        self.iat = iat
        self.aud = aud
        self.sub_id = sub_id
        self.events = events
        self.toe = toe
        self.txn = txn
        self.exp = exp
    }

    private enum CodingKeys: String, CodingKey {
        case iss, jti, iat, aud, sub_id, events, toe, txn, exp
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.iss = try container.decode(URL.self, forKey: .iss)
        self.jti = try container.decode(String.self, forKey: .jti)
        self.iat = try container.decode(Int64.self, forKey: .iat)

        // RFC 7519 allows "aud" to be a single string or an array of strings
        if let singleAudience = try? container.decode(String.self, forKey: .aud) {
            self.aud = [singleAudience]
        } else {
            self.aud = try container.decodeIfPresent([String].self, forKey: .aud)
        }

        self.sub_id = try container.decodeIfPresent(SubjectIdentifier.self, forKey: .sub_id)
        self.events = try container.decode([String: [String: JSONValue]].self, forKey: .events)
        self.toe = try container.decodeIfPresent(Int64.self, forKey: .toe)
        self.txn = try container.decodeIfPresent(String.self, forKey: .txn)
        self.exp = Self.decodeSeconds(from: container, forKey: .exp)
    }

    /// Read a NumericDate claim.
    ///
    /// RFC 7519 allows these to be non-integral, and a hostile token can carry
    /// a value no integer type can hold, so the fractional and out-of-range
    /// cases are handled rather than force-converted — `Int64(someDouble)`
    /// traps on both.
    private static func decodeSeconds(
        from container: KeyedDecodingContainer<CodingKeys>,
        forKey key: CodingKeys
    ) -> Int64? {
        if let seconds = try? container.decodeIfPresent(Int64.self, forKey: key) {
            return seconds
        }
        // `try?` flattens the optional returned by decodeIfPresent, so an
        // absent key and a malformed value both land here as nil.
        guard let seconds = try? container.decodeIfPresent(Double.self, forKey: key),
              seconds.isFinite else {
            return nil
        }
        return Int64(exactly: seconds.rounded(.down))
    }
}

/// A Subject Identifier (RFC 9493), including SSF complex subjects.
///
/// Every subject is a JSON object with a "format" member; the remaining
/// members depend on the format. SSF's "complex" format nests further
/// subject identifiers under member names like "user" and "session".
public struct SubjectIdentifier: Codable, Sendable {
    /// The subject identifier format ("email", "iss_sub", "complex", ...)
    public let format: String

    /// All members other than "format"
    public let members: [String: JSONValue]

    public init(format: String, members: [String: JSONValue] = [:]) {
        self.format = format
        self.members = members
    }

    /// A string-valued member, e.g. `subject.string("email")`
    public func string(_ member: String) -> String? {
        members[member]?.stringValue
    }

    /// A nested subject identifier member of a complex subject,
    /// e.g. `subject.subject("user")`
    public func subject(_ member: String) -> SubjectIdentifier? {
        guard let object = members[member]?.objectValue,
              let format = object["format"]?.stringValue else {
            return nil
        }
        var nested = object
        nested.removeValue(forKey: "format")
        return SubjectIdentifier(format: format, members: nested)
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: AnyCodingKey.self)
        self.format = try container.decode(String.self, forKey: AnyCodingKey("format"))

        var members: [String: JSONValue] = [:]
        for key in container.allKeys where key.stringValue != "format" {
            members[key.stringValue] = try container.decode(JSONValue.self, forKey: key)
        }
        self.members = members
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: AnyCodingKey.self)
        try container.encode(format, forKey: AnyCodingKey("format"))

        for (key, value) in members {
            try container.encode(value, forKey: AnyCodingKey(key))
        }
    }
}

// MARK: - RFC 9493 format constructors

extension SubjectIdentifier {
    public static func account(uri: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "account", members: ["uri": .string(uri)])
    }

    public static func email(_ email: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "email", members: ["email": .string(email)])
    }

    public static func phoneNumber(_ phoneNumber: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "phone_number", members: ["phone_number": .string(phoneNumber)])
    }

    public static func issSub(iss: String, sub: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "iss_sub", members: ["iss": .string(iss), "sub": .string(sub)])
    }

    public static func opaque(id: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "opaque", members: ["id": .string(id)])
    }

    public static func uri(_ uri: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "uri", members: ["uri": .string(uri)])
    }

    public static func did(url: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "did", members: ["url": .string(url)])
    }

    public static func jwtID(iss: String, jti: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "jwt_id", members: ["iss": .string(iss), "jti": .string(jti)])
    }

    public static func samlAssertionID(issuer: String, assertionID: String) -> SubjectIdentifier {
        SubjectIdentifier(format: "saml_assertion_id", members: [
            "issuer": .string(issuer),
            "assertion_id": .string(assertionID),
        ])
    }

    public static func aliases(_ identifiers: [SubjectIdentifier]) -> SubjectIdentifier {
        SubjectIdentifier(format: "aliases", members: [
            "identifiers": .array(identifiers.map { .object($0.asJSONObject()) })
        ])
    }

    /// SSF complex subject: each member is itself a subject identifier
    public static func complex(
        user: SubjectIdentifier? = nil,
        device: SubjectIdentifier? = nil,
        session: SubjectIdentifier? = nil,
        application: SubjectIdentifier? = nil,
        tenant: SubjectIdentifier? = nil,
        orgUnit: SubjectIdentifier? = nil,
        group: SubjectIdentifier? = nil
    ) -> SubjectIdentifier {
        var members: [String: JSONValue] = [:]
        if let user = user { members["user"] = .object(user.asJSONObject()) }
        if let device = device { members["device"] = .object(device.asJSONObject()) }
        if let session = session { members["session"] = .object(session.asJSONObject()) }
        if let application = application { members["application"] = .object(application.asJSONObject()) }
        if let tenant = tenant { members["tenant"] = .object(tenant.asJSONObject()) }
        if let orgUnit = orgUnit { members["org_unit"] = .object(orgUnit.asJSONObject()) }
        if let group = group { members["group"] = .object(group.asJSONObject()) }
        return SubjectIdentifier(format: "complex", members: members)
    }

    private func asJSONObject() -> [String: JSONValue] {
        var object = members
        object["format"] = .string(format)
        return object
    }
}

/// A coding key that can be created from any string
public struct AnyCodingKey: CodingKey, Sendable {
    public let stringValue: String
    public let intValue: Int?

    /// Non-failable form, for the common case of a key known at the call site.
    public init(_ stringValue: String) {
        self.stringValue = stringValue
        self.intValue = nil
    }

    public init?(stringValue: String) {
        self.init(stringValue)
    }

    public init?(intValue: Int) {
        self.stringValue = String(intValue)
        self.intValue = intValue
    }
}