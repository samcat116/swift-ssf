import Foundation
import NIOCore

extension Duration {
    /// ~31,700 years: indistinguishable from "never", and far inside the range
    /// `Duration` represents exactly.
    public static let effectivelyForever = Duration.seconds(1_000_000_000_000 as Int64)

    /// Seconds beyond which an interval is treated as `effectivelyForever`.
    private static let foreverThresholdSeconds: Double = 1e12

    /// Build a `Duration` from a possibly-hostile number of seconds.
    ///
    /// `Duration` is exact and can be neither NaN nor infinite, which is the
    /// main reason the public API speaks `Duration` rather than `TimeInterval`.
    /// This entry point exists for the remaining places where a `Double` is
    /// unavoidable (exponential backoff, JSON claims): `Duration.seconds(_:)`
    /// converts through `_Int128` and *traps* on NaN and infinity, so those are
    /// mapped explicitly rather than passed through.
    public static func clampedSeconds(_ seconds: Double) -> Duration {
        guard !seconds.isNaN, seconds > 0 else { return .zero }
        guard seconds.isFinite else { return .effectivelyForever }
        return .seconds(Swift.min(seconds, foreverThresholdSeconds))
    }

    /// This duration as a number of seconds, for arithmetic against epoch
    /// timestamps and for proportional scaling.
    public var totalSeconds: Double {
        let (seconds, attoseconds) = components
        return Double(seconds) + Double(attoseconds) / 1e18
    }

    /// Substitute `fallback` for a negative interval, which is meaningless as
    /// a delay or a limit. Unlike the `TimeInterval` version this needs no
    /// NaN or infinity handling — `Duration` cannot represent either.
    static func validated(_ value: Duration, fallback: Duration) -> Duration {
        value >= .zero ? value : fallback
    }

    /// Scale by a factor, for backoff jitter. `Duration` has no multiplication
    /// by `Double`, so this round-trips through seconds and re-clamps.
    func scaled(by factor: Double) -> Duration {
        .clampedSeconds(totalSeconds * factor)
    }

    /// NIO's APIs still take `TimeAmount`, so this conversion remains.
    ///
    /// `TimeAmount` is nanoseconds in an `Int64` and therefore tops out around
    /// 292 years — far short of `Duration`'s range — so this saturates instead
    /// of overflowing.
    var timeAmount: TimeAmount {
        let (seconds, attoseconds) = components
        guard seconds >= 0 else { return .zero }
        let maximumWholeSeconds = Int64.max / 1_000_000_000
        guard seconds < maximumWholeSeconds else { return .nanoseconds(.max) }
        return .nanoseconds(seconds * 1_000_000_000 + attoseconds / 1_000_000_000)
    }
}

/// Compare two secrets without leaking their contents through timing.
///
/// `String ==` short-circuits at the first differing byte, which lets an
/// attacker recover a bearer token a byte at a time.
func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
    let lhsBytes = Array(lhs.utf8)
    let rhsBytes = Array(rhs.utf8)

    // Fold the length into the result instead of returning early on a
    // mismatch, so length is the only thing a timing observer learns.
    var difference: UInt8 = lhsBytes.count == rhsBytes.count ? 0 : 1
    let count = min(lhsBytes.count, rhsBytes.count)
    for index in 0..<count {
        difference |= lhsBytes[index] ^ rhsBytes[index]
    }
    return difference == 0
}
