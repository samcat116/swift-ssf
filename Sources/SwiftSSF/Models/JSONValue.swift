import Foundation

/// A JSON value, modelled exactly as RFC 8259 defines it.
///
/// SET payloads carry arbitrary transmitter-defined data, so the library needs
/// a type that can hold any JSON. Unlike a type-erased `Any` box, every case
/// here is statically known and `Sendable`, so values cross actor boundaries
/// without an `@unchecked` escape hatch, and encoding can never fail at
/// runtime because of an unrepresentable payload.
///
/// ## Numbers
///
/// JSON has a single number type: `1` and `1.0` denote the same value. Integral
/// numbers decode to ``int`` (as `Int64`, so 64-bit identifiers and timestamps
/// survive on 32-bit platforms) and non-integral ones to ``double``. A number
/// written as `1.0` therefore re-encodes as `1`; the two are equivalent JSON.
public enum JSONValue: Codable, Sendable, Hashable {
    case null
    case bool(Bool)
    case int(Int64)
    case double(Double)
    case string(String)
    case array([JSONValue])
    case object([String: JSONValue])

    // MARK: - Decoding

    public init(from decoder: Decoder) throws {
        let single = try? decoder.singleValueContainer()

        if let single, single.decodeNil() {
            self = .null
            return
        }

        // Structured values are decoded through their real containers rather
        // than a `try?` chain, so a malformed nested value reports its own
        // error and coding path instead of being masked as "not JSON".
        if let keyed = try? decoder.container(keyedBy: AnyCodingKey.self) {
            var object: [String: JSONValue] = [:]
            object.reserveCapacity(keyed.allKeys.count)
            for key in keyed.allKeys {
                object[key.stringValue] = try keyed.decode(JSONValue.self, forKey: key)
            }
            self = .object(object)
            return
        }

        if var unkeyed = try? decoder.unkeyedContainer() {
            var array: [JSONValue] = []
            if let count = unkeyed.count {
                array.reserveCapacity(count)
            }
            while !unkeyed.isAtEnd {
                array.append(try unkeyed.decode(JSONValue.self))
            }
            self = .array(array)
            return
        }

        guard let single else {
            throw DecodingError.dataCorrupted(.init(
                codingPath: decoder.codingPath,
                debugDescription: "Value is not representable as JSON"
            ))
        }

        // Bool before the numeric cases: JSON `true` is not a number, and
        // JSONDecoder correctly refuses to read a number as Bool, so this
        // ordering can't misclassify `1` as `true`.
        if let bool = try? single.decode(Bool.self) {
            self = .bool(bool)
        } else if let int = try? single.decode(Int64.self) {
            self = .int(int)
        } else if let double = try? single.decode(Double.self) {
            self = .double(double)
        } else if let string = try? single.decode(String.self) {
            self = .string(string)
        } else {
            throw DecodingError.dataCorrupted(.init(
                codingPath: decoder.codingPath,
                debugDescription: "Value is not representable as JSON"
            ))
        }
    }

    // MARK: - Encoding

    public func encode(to encoder: Encoder) throws {
        switch self {
        case .null:
            var container = encoder.singleValueContainer()
            try container.encodeNil()
        case .bool(let bool):
            var container = encoder.singleValueContainer()
            try container.encode(bool)
        case .int(let int):
            var container = encoder.singleValueContainer()
            try container.encode(int)
        case .double(let double):
            var container = encoder.singleValueContainer()
            try container.encode(double)
        case .string(let string):
            var container = encoder.singleValueContainer()
            try container.encode(string)
        case .array(let array):
            var container = encoder.unkeyedContainer()
            for element in array {
                try container.encode(element)
            }
        case .object(let object):
            var container = encoder.container(keyedBy: AnyCodingKey.self)
            for (key, value) in object {
                try container.encode(value, forKey: AnyCodingKey(key))
            }
        }
    }
}

// MARK: - Typed accessors

extension JSONValue {
    public var isNull: Bool {
        if case .null = self { return true }
        return false
    }

    public var boolValue: Bool? {
        if case .bool(let bool) = self { return bool }
        return nil
    }

    /// The value as an `Int64`, for integral numbers.
    public var int64Value: Int64? {
        if case .int(let int) = self { return int }
        return nil
    }

    /// The value as an `Int`, when it fits without truncation.
    public var intValue: Int? {
        guard case .int(let int) = self else { return nil }
        return Int(exactly: int)
    }

    /// The value as a `Double`. Integral numbers convert, so a JSON `1` read
    /// through this accessor yields `1.0`.
    public var doubleValue: Double? {
        switch self {
        case .double(let double): return double
        case .int(let int): return Double(int)
        default: return nil
        }
    }

    public var stringValue: String? {
        if case .string(let string) = self { return string }
        return nil
    }

    public var arrayValue: [JSONValue]? {
        if case .array(let array) = self { return array }
        return nil
    }

    public var objectValue: [String: JSONValue]? {
        if case .object(let object) = self { return object }
        return nil
    }

    /// Member lookup for object values; `nil` for every other case.
    public subscript(member: String) -> JSONValue? {
        guard case .object(let object) = self else { return nil }
        return object[member]
    }

    /// Element lookup for array values; `nil` for every other case or an
    /// out-of-bounds index.
    public subscript(index: Int) -> JSONValue? {
        guard case .array(let array) = self, array.indices.contains(index) else { return nil }
        return array[index]
    }
}

// MARK: - Literal conveniences

extension JSONValue: ExpressibleByNilLiteral {
    public init(nilLiteral: ()) { self = .null }
}

extension JSONValue: ExpressibleByBooleanLiteral {
    public init(booleanLiteral value: Bool) { self = .bool(value) }
}

extension JSONValue: ExpressibleByIntegerLiteral {
    public init(integerLiteral value: Int64) { self = .int(value) }
}

extension JSONValue: ExpressibleByFloatLiteral {
    public init(floatLiteral value: Double) { self = .double(value) }
}

extension JSONValue: ExpressibleByStringLiteral {
    public init(stringLiteral value: String) { self = .string(value) }
}

extension JSONValue: ExpressibleByArrayLiteral {
    public init(arrayLiteral elements: JSONValue...) { self = .array(elements) }
}

extension JSONValue: ExpressibleByDictionaryLiteral {
    public init(dictionaryLiteral elements: (String, JSONValue)...) {
        self = .object(Dictionary(elements, uniquingKeysWith: { _, last in last }))
    }
}

// MARK: - Bridging to concrete Codable types

extension JSONValue {
    /// Decode this value into a concrete `Decodable` type.
    ///
    /// Used to project a transmitter-defined event payload onto one of the
    /// library's typed event structs.
    public func decode<T: Decodable>(as type: T.Type) throws -> T {
        let data = try JSONCoders.encoder.encode(self)
        return try JSONCoders.decoder.decode(T.self, from: data)
    }

    /// Build a `JSONValue` from any `Encodable` value by round-tripping it
    /// through JSON. Throws if the value does not encode to legal JSON.
    public init<T: Encodable>(encoding value: T) throws {
        let data = try JSONCoders.encoder.encode(value)
        self = try JSONCoders.decoder.decode(JSONValue.self, from: data)
    }
}

/// Shared coders.
///
/// `JSONEncoder`/`JSONDecoder` are `Sendable` and safe to share for
/// encode/decode as long as their configuration is never mutated after
/// construction, which it isn't here. Sharing avoids re-creating a coder on
/// every event projection — construction dominates the cost of small payloads.
enum JSONCoders {
    static let encoder = JSONEncoder()
    static let decoder = JSONDecoder()
}
