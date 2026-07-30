import Foundation
import NIOCore
import Logging

/// Configuration for poll-based event delivery (RFC 8936)
public struct PollDeliveryConfiguration: Sendable {
    /// Interval between immediate polls. Skipped while the transmitter reports
    /// more events available, and skipped entirely while long polling
    /// (`returnImmediately == false`), where the transmitter itself paces
    /// delivery by holding the connection open.
    public let pollInterval: Duration

    /// Maximum number of events to fetch per poll
    public let maxEventsPerPoll: Int

    /// Whether the transmitter should respond immediately even when no
    /// events are available. `false` enables long polling (the RFC 8936
    /// default); the poll loop then uses `longPollTimeout` for the HTTP
    /// request and treats a timeout as an empty poll rather than an error.
    public let returnImmediately: Bool

    /// HTTP request timeout used for long-poll requests
    /// (`returnImmediately == false`). It should comfortably exceed the
    /// transmitter's hold time so the client doesn't abort a connection the
    /// transmitter is legitimately holding open. Ignored for immediate polls.
    public let longPollTimeout: Duration

    /// Maximum number of poll errors before stopping
    public let maxConsecutiveErrors: Int

    /// Backoff strategy for errors
    public let errorBackoffStrategy: BackoffStrategy

    /// Whether to continue polling after errors
    public let continueOnError: Bool

    /// React to `stream-updated` events for this stream: pause polling while the
    /// transmitter reports the stream `paused` or `disabled`, and resume when it
    /// goes back to `enabled`. Avoids hammering a dead stream. Defaults to
    /// `true`.
    public let reactToStreamStatus: Bool

    /// Random proportion by which each backoff delay is varied, in `0...1`.
    ///
    /// Without jitter, every poller that fails against the same transmitter
    /// retries in lockstep and the recovering transmitter is hit by a
    /// synchronized thundering herd. `0` disables it.
    public let backoffJitter: Double

    /// A negative interval is meaningless as a delay, so it is replaced with
    /// the default rather than trusted. `Duration` rules out the NaN and
    /// infinity cases entirely.
    public init(
        pollInterval: Duration = .seconds(30),
        maxEventsPerPoll: Int = 100,
        returnImmediately: Bool = true,
        longPollTimeout: Duration = .seconds(300),
        maxConsecutiveErrors: Int = 5,
        errorBackoffStrategy: BackoffStrategy = .exponential(base: 2.0, maxDelay: .seconds(300), multiplier: 1.0),
        continueOnError: Bool = true,
        reactToStreamStatus: Bool = true,
        backoffJitter: Double = 0.2
    ) {
        self.pollInterval = Duration.validated(pollInterval, fallback: .seconds(30))
        self.maxEventsPerPoll = max(1, maxEventsPerPoll)
        self.returnImmediately = returnImmediately
        self.longPollTimeout = Duration.validated(longPollTimeout, fallback: .seconds(300))
        self.maxConsecutiveErrors = max(1, maxConsecutiveErrors)
        self.errorBackoffStrategy = errorBackoffStrategy
        self.continueOnError = continueOnError
        self.reactToStreamStatus = reactToStreamStatus
        self.backoffJitter = backoffJitter.isFinite ? min(max(backoffJitter, 0), 1) : 0
    }
}

/// Backoff strategies for error handling
public enum BackoffStrategy: Sendable {
    /// No backoff - retry immediately
    case none

    /// Fixed delay between retries
    case fixed(delay: Duration)

    /// Exponential backoff
    case exponential(base: Double, maxDelay: Duration, multiplier: Double)

    /// Linear backoff
    case linear(increment: Duration, maxDelay: Duration)

    /// Calculate delay for given attempt number.
    ///
    /// The exponential and linear cases compute in `Double` because that is
    /// where `pow` lives, and `pow` overflows to infinity for large attempt
    /// counts — `clampedSeconds` maps that to a bounded duration instead of
    /// letting it reach `Duration.seconds(_:)`, which would trap.
    func delay(for attempt: Int) -> Duration {
        switch self {
        case .none:
            return .zero
        case .fixed(let delay):
            return max(.zero, delay)
        case .exponential(let base, let maxDelay, let multiplier):
            let seconds = multiplier * pow(base, Double(attempt))
            return min(.clampedSeconds(seconds), max(.zero, maxDelay))
        case .linear(let increment, let maxDelay):
            let seconds = increment.totalSeconds * Double(attempt)
            return min(.clampedSeconds(seconds), max(.zero, maxDelay))
        }
    }
}

/// Poll-based event delivery service
public actor PollEventDelivery {
    private let receiver: SSFReceiver
    private let endpoint: URL
    /// The stream this delivery polls, when known. Used to match `stream-updated`
    /// events to this stream so a shared poll endpoint can't let another stream's
    /// status stop this poller. `nil` falls back to endpoint-only matching.
    private let streamID: String?
    private let configuration: PollDeliveryConfiguration
    private let eventHandler: SSFEventHandler
    private let logger = Logger(label: "SwiftSSF.PollEventDelivery")

    private var isRunning = false
    private var pollTask: Task<Void, Never>?
    private var statusObserverTask: Task<Void, Never>?
    private var consecutiveErrors = 0

    /// The transmitter-reported status that stopped this delivery, or nil while
    /// it is running or after a manual `stop()`. Published only after the poll
    /// cycle carrying the status SET has acked it.
    private var stoppedStatus: StreamStatus?

    /// A paused/disabled status the observer has seen but that the poll loop has
    /// not yet acted on. The loop consumes it after finishing (and acking) the
    /// current `pollEvents` cycle, so the stopped state isn't published — and a
    /// restart isn't invited — until the status SET is acknowledged.
    private var pendingStopStatus: StreamStatus?

    /// Identifies the currently-active poll loop / observer. Each `start()`
    /// begins a new generation, and any stop (manual or status-triggered)
    /// advances it. A loop only keeps running while its captured generation is
    /// still current, so a stopped loop won't survive a quick `start()` that
    /// happens before it observes the stop.
    private var generation = 0

    /// - Parameters:
    ///   - endpoint: the stream's poll delivery endpoint
    ///     (`delivery.endpoint_url` from the stream configuration)
    ///   - streamID: the stream's id, when known. Supplying it makes status
    ///     reactions require the `stream-updated` SET to name this stream, so a
    ///     poller can't be stopped by another stream that shares the endpoint.
    public init(
        receiver: SSFReceiver,
        endpoint: URL,
        streamID: String? = nil,
        configuration: PollDeliveryConfiguration = PollDeliveryConfiguration(),
        eventHandler: SSFEventHandler
    ) {
        self.receiver = receiver
        self.endpoint = endpoint
        self.streamID = streamID
        self.configuration = configuration
        self.eventHandler = eventHandler
    }

    /// Start polling for events
    public func start() async {
        guard !isRunning else {
            logger.warning("Poll delivery is already running")
            return
        }

        isRunning = true
        stoppedStatus = nil
        consecutiveErrors = 0
        generation += 1
        let generation = self.generation

        logger.info("Starting poll-based event delivery from \(endpoint)")

        // Subscribe to lifecycle events before starting the poll loop so the
        // observer can't miss a status change the very first poll delivers.
        if configuration.reactToStreamStatus {
            let events = await receiver.lifecycleEvents()
            statusObserverTask = Task {
                await observeStreamStatus(events, generation: generation)
            }
        }

        pollTask = Task {
            await runPollingLoop(generation: generation)
        }
    }

    /// Stop polling for events
    public func stop() async {
        guard isRunning else {
            logger.warning("Poll delivery is not running")
            return
        }

        logger.info("Stopping poll-based event delivery from \(endpoint)")
        stoppedStatus = nil
        teardown()
    }

    /// Cancel the poll loop and status observer. Advances the generation so any
    /// task that outlives the cancel exits, and leaves `stoppedStatus` intact so
    /// callers can tell an auto-stop from a manual one.
    private func teardown() {
        isRunning = false
        pendingStopStatus = nil
        generation += 1
        pollTask?.cancel()
        pollTask = nil
        statusObserverTask?.cancel()
        statusObserverTask = nil
    }

    /// If the observer flagged a paused/disabled status, publish the stopped
    /// state now — after the current poll's ack — and report that the loop
    /// should exit. Runs synchronously with the loop's `break`, so `running`
    /// and `stoppedByTransmitterStatus` only change once the loop has left and
    /// the status SET is acknowledged. Also tears down the observer, since it no
    /// longer returns on its own.
    private func consumeStatusStop() -> Bool {
        guard let status = pendingStopStatus else { return false }
        stoppedStatus = status
        pendingStopStatus = nil
        isRunning = false
        statusObserverTask?.cancel()
        statusObserverTask = nil
        return true
    }

    /// Check if polling is currently running
    public var running: Bool {
        return isRunning
    }

    /// The transmitter-reported status (`paused`/`disabled`) that caused this
    /// delivery to stop itself, or nil while running or after a manual `stop()`.
    /// Poll delivery can't observe a later re-enable once it has stopped, so an
    /// application that wants to resume should re-check the stream status and
    /// call `start()` again.
    public var stoppedByTransmitterStatus: StreamStatus? {
        return stoppedStatus
    }

    /// Get current consecutive error count
    public var errorCount: Int {
        return consecutiveErrors
    }

    // MARK: - Private Methods

    /// Spread a backoff delay by the configured jitter fraction.
    private func jittered(_ delay: Duration) -> Duration {
        let jitter = configuration.backoffJitter
        guard jitter > 0, delay > .zero else { return delay }
        return delay.scaled(by: Double.random(in: (1 - jitter)...(1 + jitter)))
    }

    private func runPollingLoop(generation: Int) async {
        let isLongPolling = !configuration.returnImmediately
        let requestTimeout: Duration = isLongPolling
            ? configuration.longPollTimeout
            : SSFHTTPClient.defaultTimeout

        while self.generation == generation && !Task.isCancelled {
            do {
                let result = try await receiver.pollEvents(
                    endpoint: endpoint,
                    maxEvents: configuration.maxEventsPerPoll,
                    returnImmediately: configuration.returnImmediately,
                    timeout: requestTimeout,
                    handler: eventHandler
                )

                // Reset error count on successful poll
                if consecutiveErrors > 0 {
                    logger.info("Polling recovered after \(consecutiveErrors) consecutive errors")
                    consecutiveErrors = 0
                }

                if result.processed > 0 || result.failed > 0 {
                    logger.debug("Poll cycle processed \(result.processed) events, \(result.failed) failures")
                }

                // A restart or manual stop superseded us while this poll ran.
                if self.generation != generation { break }

                // Drain everything the transmitter has queued before acting on a
                // status change: a paused/disabled and a follow-up enabled can be
                // split across responses by `maxEventsPerPoll`, and the enabled
                // must be able to clear the pending stop before we honor it.
                if result.moreAvailable {
                    continue
                }

                // Nothing more is queued. The status SET (if any) has now been
                // handled and acked by `pollEvents`, so it's safe to publish the
                // stopped state and exit — no restart raced against an unacked SET.
                if consumeStatusStop() { break }

                // When long polling, the transmitter paces us by holding the
                // connection open, so poll again immediately without sleeping.
                if isLongPolling {
                    continue
                }

                // Wait for next poll interval
                try await Task.sleep(for: configuration.pollInterval)

            } catch is CancellationError {
                break
            } catch {
                // A manual stop() cancels the in-flight poll; the HTTP client
                // surfaces that as a wrapped error. Treat only genuine
                // cancellation as a clean exit. A status-triggered stop advances
                // the generation without cancelling, so a real ack failure there
                // must still be reported, not swallowed.
                if Task.isCancelled {
                    break
                }

                // A long-poll request that times out means the transmitter held
                // the connection open and no events arrived. That is a normal
                // empty poll, not an error, so don't count it toward backoff.
                if isLongPolling, let ssfError = error as? SSFError, case .connectionTimeout = ssfError {
                    if consecutiveErrors > 0 {
                        logger.info("Long polling recovered after \(consecutiveErrors) consecutive errors")
                        consecutiveErrors = 0
                    }
                    logger.debug("Long-poll request timed out with no events; re-polling")
                    continue
                }

                // This poll (or its ack) failed, so any status flagged during it
                // may ride on an unacknowledged SET. Drop the flag rather than
                // stop on it: a retry redelivers the status SET, re-flags it, and
                // only stops once a poll acks it successfully.
                pendingStopStatus = nil

                consecutiveErrors += 1
                let ssfError = error as? SSFError ?? SSFError.unknown(error)

                logger.error("Poll error (\(consecutiveErrors)/\(configuration.maxConsecutiveErrors)): \(ssfError.localizedDescription)")

                // Notify error handler
                await eventHandler.handleError(ssfError, token: nil)

                // Check if we should stop due to too many errors
                if consecutiveErrors >= configuration.maxConsecutiveErrors {
                    if configuration.continueOnError {
                        logger.warning("Maximum consecutive errors reached, but continuing due to configuration")
                        consecutiveErrors = 0  // Reset to avoid infinite error state
                    } else {
                        logger.error("Maximum consecutive errors reached, stopping poll delivery")
                        await stop()
                        break
                    }
                }

                // Apply backoff strategy, spread by jitter so concurrent
                // pollers don't retry against a recovering transmitter in
                // lockstep.
                let backoffDelay = jittered(configuration.errorBackoffStrategy.delay(for: consecutiveErrors))
                if backoffDelay > .zero {
                    logger.debug("Applying backoff delay of \(backoffDelay)")
                    try? await Task.sleep(for: backoffDelay)
                }
            }
        }

        logger.info("Poll delivery loop ended for \(endpoint)")
    }

    /// Watch the receiver's lifecycle events and stop polling when the
    /// transmitter reports this stream `paused` or `disabled`, so we don't keep
    /// hitting a stream that won't deliver events.
    private func observeStreamStatus(_ events: AsyncStream<StreamLifecycleEvent>, generation: Int) async {
        for await event in events {
            // Stop observing once a newer generation has taken over (or we were
            // cancelled), so a stale observer never stops a fresh poll loop.
            if Task.isCancelled || self.generation != generation { break }

            // Only react to status changes delivered on our own poll endpoint.
            guard event.pollEndpoint == endpoint,
                  case .statusChanged(let updated) = event.payload else {
                continue
            }

            // If we know our stream id, require the SET to name exactly it. A
            // `stream-updated` SET must carry the stream's opaque `sub_id`, so a
            // mismatch — or a missing/invalid one — means the event isn't for us
            // (e.g. another stream sharing this endpoint) and must not stop us.
            if let streamID, event.streamID != streamID {
                continue
            }

            switch updated.status {
            case .paused, .disabled:
                let detail = updated.reason.map { " (\($0))" } ?? ""
                logger.info("Transmitter reported stream \(updated.status.rawValue)\(detail); will stop polling \(endpoint) once the current cycle acks")
                // Only flag the status. The poll loop publishes the stopped
                // state after it finishes handling and acking the current
                // cycle, so `running`/`stoppedByTransmitterStatus` don't flip —
                // and a restart isn't invited — until the status SET has been
                // acknowledged. Don't cancel the in-flight poll: that would
                // abort the ack and let the transmitter redeliver it. Keep
                // observing: a later `enabled` in the same batch (SETs arrive
                // unordered) must be able to clear this before the loop acts.
                pendingStopStatus = updated.status
            case .enabled:
                // Clears a pending stop flagged earlier in this batch, so a
                // paused→enabled flap delivered together doesn't stop the loop.
                pendingStopStatus = nil
            }
        }
    }
}

/// Convenience extensions for common polling scenarios
extension SSFReceiver {
    /// Start a polling service for a stream's poll delivery endpoint.
    ///
    /// Pass `streamID` when the endpoint may be shared across streams, so status
    /// reactions only fire for `stream-updated` SETs naming this stream.
    public func startPolling(
        endpoint: URL,
        streamID: String? = nil,
        configuration: PollDeliveryConfiguration = PollDeliveryConfiguration(),
        eventHandler: SSFEventHandler
    ) async -> PollEventDelivery {
        let pollService = PollEventDelivery(
            receiver: self,
            endpoint: endpoint,
            streamID: streamID,
            configuration: configuration,
            eventHandler: eventHandler
        )

        await pollService.start()
        return pollService
    }

    /// Start a polling service for a stream, using its configured poll endpoint
    public func startPolling(
        stream: StreamConfiguration,
        configuration: PollDeliveryConfiguration = PollDeliveryConfiguration(),
        eventHandler: SSFEventHandler
    ) async throws -> PollEventDelivery {
        guard let delivery = stream.delivery, delivery.method == .poll,
              let endpoint = delivery.endpoint_url else {
            throw SSFError.invalidStreamConfiguration("Stream \(stream.stream_id) has no poll delivery endpoint")
        }

        return await startPolling(
            endpoint: endpoint,
            streamID: stream.stream_id,
            configuration: configuration,
            eventHandler: eventHandler
        )
    }
}

/// Multi-stream poll manager
public actor MultiStreamPollManager {
    private var pollServices: [String: PollEventDelivery] = [:]
    private let logger = Logger(label: "SwiftSSF.MultiStreamPollManager")

    public init() {}

    /// Add a stream to be polled
    public func addStream(
        _ streamId: String,
        endpoint: URL,
        receiver: SSFReceiver,
        configuration: PollDeliveryConfiguration = PollDeliveryConfiguration(),
        eventHandler: SSFEventHandler
    ) async {
        if pollServices[streamId] != nil {
            logger.warning("Stream \(streamId) is already being polled")
            return
        }

        let pollService = PollEventDelivery(
            receiver: receiver,
            endpoint: endpoint,
            streamID: streamId,
            configuration: configuration,
            eventHandler: eventHandler
        )

        pollServices[streamId] = pollService
        await pollService.start()

        logger.info("Added stream \(streamId) to poll manager")
    }

    /// Remove a stream from polling
    public func removeStream(_ streamId: String) async {
        guard let pollService = pollServices[streamId] else {
            logger.warning("Stream \(streamId) is not being polled")
            return
        }

        await pollService.stop()
        pollServices.removeValue(forKey: streamId)

        logger.info("Removed stream \(streamId) from poll manager")
    }

    /// Stop all polling services
    public func stopAll() async {
        logger.info("Stopping all poll services")

        for (streamId, pollService) in pollServices {
            await pollService.stop()
            logger.debug("Stopped polling for stream \(streamId)")
        }

        pollServices.removeAll()
    }

    /// Get status of all polling services
    public func getStatus() async -> [String: Bool] {
        var status: [String: Bool] = [:]

        for (streamId, pollService) in pollServices {
            status[streamId] = await pollService.running
        }

        return status
    }

    /// Get error counts for all services
    public func getErrorCounts() async -> [String: Int] {
        var errorCounts: [String: Int] = [:]

        for (streamId, pollService) in pollServices {
            errorCounts[streamId] = await pollService.errorCount
        }

        return errorCounts
    }
}
