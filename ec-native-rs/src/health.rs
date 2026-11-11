//! Strict startup validation, receive-activity based runtime recovery.
//! Runtime policy is based on the official TCP receive/send thread evidence;
//! wall-clock idle time is an explicit approximation of its select counters.
use std::time::Duration;
pub const PROBE_INTERVAL: Duration = Duration::from_secs(31);
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(8);
const RECEIVE_IDLE: Duration = Duration::from_secs(61);
const QUEUE_TIMEOUT: Duration = Duration::from_secs(30);
const LOOP_STALE: Duration = Duration::from_secs(15);
#[derive(Debug, PartialEq, Eq)]
pub enum Action { Wait, Probe, Recover, ReplyExpired, QueueExpired, LoopStale }
pub struct Health {
    last_loop: Duration,
    last_probe: Duration,
    last_receive: Duration,
    queued: Option<Duration>,
    pending: Option<Duration>,
    confirmed: bool,
}
impl Health {
    pub fn new(now: Duration) -> Self {
        Self { last_loop: now, last_probe: now, last_receive: now, queued: None, pending: None, confirmed: false }
    }
    pub fn received(&mut self, now: Duration) { self.last_receive = now; }
    pub fn queued(&mut self, now: Duration) { self.queued.get_or_insert(now); }
    pub fn sent(&mut self, now: Duration) {
        self.last_probe = now;
        self.pending.get_or_insert(now);
        self.queued = None;
    }
    pub fn acknowledge(&mut self) -> bool {
        if self.pending.take().is_some() {
            self.confirmed = true; self.queued = None;
            return true;
        }
        false
    }
    pub fn awaiting_reply(&self) -> bool { self.pending.is_some() }
    pub fn confirmed(&self) -> bool { self.confirmed }
    pub fn tick(&mut self, now: Duration) -> Action {
        let stalled = now.saturating_sub(self.last_loop) >= LOOP_STALE;
        self.last_loop = now;
        if stalled { return Action::LoopStale; }
        if !self.confirmed && self.pending.is_some_and(|sent| now.saturating_sub(sent) >= REPLY_TIMEOUT) {
            return Action::ReplyExpired;
        }
        if self.confirmed && now.saturating_sub(self.last_receive) >= RECEIVE_IDLE { return Action::Recover; }
        if let Some(queued) = self.queued {
            if now.saturating_sub(queued) >= QUEUE_TIMEOUT { return Action::QueueExpired; }
        } else if self.confirmed && now.saturating_sub(self.last_probe) >= PROBE_INTERVAL {
            return Action::Probe;
        }
        Action::Wait
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn s(n: u64) -> Duration { Duration::from_secs(n) }
    fn connected() -> Health { let mut h = Health::new(s(0)); h.sent(s(0)); h.acknowledge(); h }
    #[test]
    fn initial_validation_stays_strict() {
        let mut h = Health::new(s(0)); h.sent(s(0)); h.received(s(7));
        assert_eq!(h.tick(s(7)), Action::Wait); assert_eq!(h.tick(s(8)), Action::ReplyExpired);
    }
    #[test]
    fn active_receive_prevents_false_disconnect_without_echo() {
        let mut h = connected();
        for n in 1..=180 {
            h.received(s(n));
            let action = h.tick(s(n));
            if n % 31 == 0 { assert_eq!(action, Action::Probe); h.sent(s(n)); }
            else { assert_eq!(action, Action::Wait); }
        }
    }
    #[test]
    fn receive_idle_requests_recovery_even_if_control_is_alive() {
        let mut h = connected();
        for n in 1..=61 {
            let action = h.tick(s(n));
            if n == 31 { assert_eq!(action, Action::Probe); h.sent(s(n)); }
            else if n == 61 { assert_eq!(action, Action::Recover); }
            else { assert_eq!(action, Action::Wait); }
        }
    }
    #[test]
    fn queue_wait_has_independent_bound() {
        let mut h = connected(); h.queued(s(1));
        for n in 1..31 { h.received(s(n)); assert_eq!(h.tick(s(n)), Action::Wait); }
        h.received(s(31)); assert_eq!(h.tick(s(31)), Action::QueueExpired);
    }
    #[test]
    fn wake_after_sleep_requires_revalidation() {
        assert_eq!(connected().tick(s(600)), Action::LoopStale);
    }
    #[test]
    fn queued_or_unsolicited_reply_cannot_confirm_readiness() {
        let mut h = Health::new(s(0)); h.acknowledge(); assert!(!h.confirmed());
        h.queued(s(1)); h.acknowledge(); assert!(!h.confirmed());
    }
}
