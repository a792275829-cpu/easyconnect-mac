/// Consecutive failures remain bounded even when a tunnel briefly becomes ready.
struct ConnectionRecovery {
    struct Decision {
        let attempt: Int
        let delay: Double
    }
    static func next(previous: Int, connectedSeconds: Double,
                     enabled: Bool = true, wasStopped: Bool = false,
                     exitCode: Int = 1, hadSession: Bool = true,
                     jitter: Double = Double.random(in: 0...0.5)) -> Decision? {
        // A reconnect that fails during login still belongs to the original
        // recovery episode; do not stop recovery merely because auth is down.
        guard enabled, !wasStopped, exitCode != 0, hadSession || previous > 0 else { return nil }
        let failures = connectedSeconds >= 60 ? 0 : max(0, previous)
        guard failures < 3 else { return nil }
        return Decision(attempt: failures + 1, delay: [2.0, 5.0, 10.0][failures] + min(0.5, max(0, jitter)))
    }
}

/// Keeps a retry pending while offline or while the initial path is unknown.
struct RecoveryNetworkGate {
    var available: Bool? = nil
    var pending: ConnectionRecovery.Decision?
    mutating func cancel() { pending = nil }
    mutating func takeReady() -> ConnectionRecovery.Decision? {
        guard available == true, let next = pending else { return nil }
        pending = nil
        return next
    }
    static func previousAfterExit(attempt: Int, lostNetwork: Bool) -> Int {
        max(0, attempt - (lostNetwork ? 1 : 0))
    }
}
