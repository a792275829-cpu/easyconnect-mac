@main struct RecoveryTests {
    static func main() {
        for (previous, delay) in [(0, 1.0), (1, 2.0), (2, 4.0)] {
            let result = ConnectionRecovery.next(previous: previous, connectedSeconds: 1)!
            assert(result.attempt == previous + 1 && result.delay == delay)
        }
        assert(ConnectionRecovery.next(previous: 3, connectedSeconds: 0) == nil)
        assert(ConnectionRecovery.next(previous: 3, connectedSeconds: 59) == nil)
        let reset = ConnectionRecovery.next(previous: 3, connectedSeconds: 60)!
        assert(reset.attempt == 1 && reset.delay == 1)
        assert(ConnectionRecovery.next(previous: 0, connectedSeconds: 0, hadSession: false) == nil)
        assert(ConnectionRecovery.next(previous: 1, connectedSeconds: 0, hadSession: false)?.attempt == 2)
        assert(ConnectionRecovery.next(previous: 2, connectedSeconds: 0, enabled: false) == nil)
        assert(ConnectionRecovery.next(previous: 2, connectedSeconds: 0, wasStopped: true) == nil)
        assert(ConnectionRecovery.next(previous: 2, connectedSeconds: 0, exitCode: 0) == nil)
        var gate = RecoveryNetworkGate()
        gate.pending = ConnectionRecovery.next(previous: 0, connectedSeconds: 0)
        assert(gate.takeReady() == nil) // initial network state unknown
        gate.available = false
        for _ in 0..<100 { assert(gate.takeReady() == nil && gate.pending?.attempt == 1) }
        gate.available = true
        assert(gate.takeReady()?.attempt == 1 && gate.takeReady() == nil)
        gate.pending = ConnectionRecovery.next(previous: 1, connectedSeconds: 0)
        gate.available = false // network lost during backoff
        assert(gate.takeReady() == nil)
        gate.available = true
        assert(gate.takeReady()?.attempt == 2)
        gate.pending = ConnectionRecovery.next(previous: 0, connectedSeconds: 0)
        gate.cancel() // manual stop / auto reconnect disabled while waiting
        assert(gate.takeReady() == nil)
        assert(RecoveryNetworkGate.previousAfterExit(attempt: 1, lostNetwork: true) == 0)
        assert(RecoveryNetworkGate.previousAfterExit(attempt: 3, lostNetwork: true) == 2)
        assert(RecoveryNetworkGate.previousAfterExit(attempt: 3, lostNetwork: false) == 3)
        print("PASS: bounded reconnects, 1/2/4s backoff, reset only after 60s")
    }
}
