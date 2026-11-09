//! Data-plane liveness, using a monotonic clock that includes system sleep.
use std::time::Duration;

pub const PROBE_INTERVAL: Duration = Duration::from_secs(5);
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(8);
const LOOP_STALE: Duration = Duration::from_secs(15);

#[derive(Debug, PartialEq, Eq)]
pub enum Action { Wait, Probe, ReplyExpired, LoopStale }

pub struct Health {
    last_loop: Duration,
    last_probe: Duration,
    pending: Option<Duration>,
    confirmed: bool,
}

impl Health {
    pub fn new(now: Duration) -> Self {
        Self { last_loop: now, last_probe: now, pending: None, confirmed: false }
    }

    pub fn sent(&mut self, now: Duration) {
        self.last_probe = now;
        // Sending again must never extend an outstanding reply's deadline.
        self.pending.get_or_insert(now);
    }

    pub fn acknowledge(&mut self) {
        if self.pending.take().is_some() { self.confirmed = true; }
    }

    pub fn confirmed(&self) -> bool { self.confirmed }

    pub fn tick(&mut self, now: Duration) -> Action {
        let stalled = now.saturating_sub(self.last_loop) >= LOOP_STALE;
        self.last_loop = now;
        if stalled { return Action::LoopStale; }
        if self.pending.is_some_and(|sent| now.saturating_sub(sent) >= REPLY_TIMEOUT) {
            return Action::ReplyExpired;
        }
        if self.pending.is_none() && now.saturating_sub(self.last_probe) >= PROBE_INTERVAL {
            return Action::Probe;
        }
        Action::Wait
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn s(n: u64) -> Duration { Duration::from_secs(n) }
    #[test]
    fn blackhole_is_bounded_without_waiting_for_a_socket_write_failure() {
        let mut h = Health::new(s(0));
        h.sent(s(0));
        assert_eq!(h.tick(s(7)), Action::Wait);
        assert_eq!(h.tick(s(8)), Action::ReplyExpired);
        assert!(!h.confirmed());
    }
    #[test]
    fn acknowledgement_opens_readiness_and_allows_the_next_probe() {
        let mut h = Health::new(s(0));
        h.sent(s(0)); h.acknowledge();
        assert!(h.confirmed());
        assert_eq!(h.tick(s(4)), Action::Wait);
        assert_eq!(h.tick(s(5)), Action::Probe);
        h.sent(s(5));
        assert_eq!(h.tick(s(12)), Action::Wait);
        h.acknowledge();
        assert_eq!(h.tick(s(13)), Action::Probe);
    }
    #[test]
    fn repeated_send_cannot_hide_an_unanswered_probe() {
        let mut h = Health::new(s(0));
        h.sent(s(0)); h.sent(s(7));
        assert_eq!(h.tick(s(8)), Action::ReplyExpired);
    }
    #[test]
    fn wake_after_sleep_requires_revalidation_even_with_no_pending_probe() {
        let mut h = Health::new(s(0)); h.sent(s(0)); h.acknowledge();
        assert_eq!(h.tick(s(600)), Action::LoopStale);
    }
    #[test]
    fn unsolicited_reply_does_not_mark_a_new_tunnel_ready() {
        let mut h = Health::new(s(0)); h.acknowledge();
        assert!(!h.confirmed());
    }
}
