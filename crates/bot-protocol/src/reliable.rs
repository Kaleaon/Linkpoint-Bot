//! Reliable-delivery bookkeeping as pure logic: no sockets, no clock.
//! The caller supplies monotonic millisecond timestamps, which keeps every
//! transition unit-testable and lets the session layer own the timers.
//!
//! Outbound: each reliable packet gets a sequence number and is held until
//! acknowledged; packets older than the retransmit timeout are reported due
//! for resending (with the resent flag set by the caller).
//!
//! Inbound: sequence numbers of reliable packets are remembered in a
//! bounded window so duplicates can be suppressed while still being
//! re-acknowledged, which is what stops the peer retransmitting.

use std::collections::{BTreeMap, HashSet, VecDeque};

/// One unacknowledged outbound packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unacked {
    /// Wire bytes as first sent (caller sets the resent flag on resend).
    pub payload: Vec<u8>,
    /// Millisecond timestamp of the most recent send.
    pub last_sent_ms: u64,
    /// How many times this packet has been retransmitted.
    pub retries: u32,
}

/// Outbound reliable sequencing and retransmit scheduling.
#[derive(Debug)]
pub struct Outbound {
    next_sequence: u32,
    unacked: BTreeMap<u32, Unacked>,
}

impl Default for Outbound {
    fn default() -> Self {
        Outbound::new()
    }
}

impl Outbound {
    /// Sequence numbers start at 1; 0 is never assigned.
    pub fn new() -> Outbound {
        Outbound {
            next_sequence: 1,
            unacked: BTreeMap::new(),
        }
    }

    /// Allocate the next sequence number without tracking a payload
    /// (for unreliable packets, which still consume sequence numbers).
    pub fn allocate_sequence(&mut self) -> u32 {
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.wrapping_add(1).max(1);
        sequence
    }

    /// Track a reliable packet under a previously allocated sequence.
    pub fn track(&mut self, sequence: u32, payload: Vec<u8>, now_ms: u64) {
        self.unacked.insert(
            sequence,
            Unacked {
                payload,
                last_sent_ms: now_ms,
                retries: 0,
            },
        );
    }

    /// Record an acknowledgement. Returns true if it matched a held packet.
    pub fn acknowledge(&mut self, sequence: u32) -> bool {
        self.unacked.remove(&sequence).is_some()
    }

    /// Number of reliable packets still awaiting acknowledgement.
    pub fn unacked_count(&self) -> usize {
        self.unacked.len()
    }

    /// Oldest unacknowledged sequence, or the last allocated sequence when
    /// nothing is outstanding. This is the value StartPingCheck carries.
    pub fn oldest_unacked(&self) -> u32 {
        self.unacked
            .keys()
            .next()
            .copied()
            .unwrap_or_else(|| self.next_sequence.wrapping_sub(1))
    }

    /// Sequences due for retransmission at `now_ms` given `timeout_ms`.
    /// Due packets have their send time and retry count updated in place,
    /// so calling again immediately returns nothing new.
    pub fn due_retransmits(&mut self, now_ms: u64, timeout_ms: u64) -> Vec<u32> {
        let mut due = Vec::new();
        for (sequence, packet) in self.unacked.iter_mut() {
            if now_ms.saturating_sub(packet.last_sent_ms) >= timeout_ms {
                packet.last_sent_ms = now_ms;
                packet.retries = packet.retries.saturating_add(1);
                due.push(*sequence);
            }
        }
        due
    }

    /// The held payload for a sequence, for retransmission.
    pub fn payload(&self, sequence: u32) -> Option<&[u8]> {
        self.unacked.get(&sequence).map(|p| p.payload.as_slice())
    }

    /// Retry count for a held sequence.
    pub fn retries(&self, sequence: u32) -> Option<u32> {
        self.unacked.get(&sequence).map(|p| p.retries)
    }
}

/// Inbound duplicate suppression and ACK queueing.
#[derive(Debug)]
pub struct Inbound {
    seen: HashSet<u32>,
    order: VecDeque<u32>,
    window: usize,
    pending_acks: Vec<u32>,
}

impl Inbound {
    /// Remember the most recent `window` reliable sequence numbers.
    pub fn new(window: usize) -> Inbound {
        Inbound {
            seen: HashSet::new(),
            order: VecDeque::new(),
            window: window.max(1),
            pending_acks: Vec::new(),
        }
    }

    /// Record an inbound packet. Returns true if it is new and should be
    /// processed, false if it is a duplicate to suppress. Reliable packets
    /// are queued for acknowledgement either way.
    pub fn record(&mut self, sequence: u32, reliable: bool) -> bool {
        if reliable && !self.pending_acks.contains(&sequence) {
            self.pending_acks.push(sequence);
        }
        if self.seen.contains(&sequence) {
            return false;
        }
        self.seen.insert(sequence);
        self.order.push_back(sequence);
        while self.order.len() > self.window {
            if let Some(old) = self.order.pop_front() {
                self.seen.remove(&old);
            }
        }
        true
    }

    /// Take the queued acknowledgement sequence numbers, clearing the queue.
    pub fn drain_acks(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.pending_acks)
    }

    /// True if there are acknowledgements waiting to be sent.
    pub fn has_pending_acks(&self) -> bool {
        !self.pending_acks.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequences_start_at_one_and_skip_zero_on_wrap() {
        let mut out = Outbound::new();
        assert_eq!(out.allocate_sequence(), 1);
        assert_eq!(out.allocate_sequence(), 2);
        out.next_sequence = u32::MAX;
        assert_eq!(out.allocate_sequence(), u32::MAX);
        assert_eq!(out.allocate_sequence(), 1);
    }

    #[test]
    fn ack_removes_and_oldest_tracks() {
        let mut out = Outbound::new();
        for _ in 0..3 {
            let seq = out.allocate_sequence();
            out.track(seq, vec![seq as u8], 0);
        }
        assert_eq!(out.oldest_unacked(), 1);
        assert!(out.acknowledge(1));
        assert!(!out.acknowledge(1));
        assert_eq!(out.oldest_unacked(), 2);
        assert_eq!(out.unacked_count(), 2);
        assert!(out.acknowledge(2));
        assert!(out.acknowledge(3));
        // Nothing outstanding: last allocated sequence.
        assert_eq!(out.oldest_unacked(), 3);
    }

    #[test]
    fn retransmit_due_after_timeout_and_resets_timer() {
        let mut out = Outbound::new();
        let seq = out.allocate_sequence();
        out.track(seq, vec![1, 2, 3], 1_000);
        assert!(out.due_retransmits(1_500, 1_000).is_empty());
        assert_eq!(out.due_retransmits(2_000, 1_000), vec![seq]);
        assert_eq!(out.retries(seq), Some(1));
        assert_eq!(out.payload(seq), Some(&[1, 2, 3][..]));
        // Timer restarted at the retransmit, so not immediately due again.
        assert!(out.due_retransmits(2_500, 1_000).is_empty());
        assert_eq!(out.due_retransmits(3_000, 1_000), vec![seq]);
        assert_eq!(out.retries(seq), Some(2));
    }

    #[test]
    fn inbound_suppresses_duplicates_but_reacks() {
        let mut inbound = Inbound::new(4);
        assert!(inbound.record(10, true));
        assert!(!inbound.record(10, true));
        assert!(inbound.record(11, false));
        assert_eq!(inbound.drain_acks(), vec![10]);
        assert!(!inbound.has_pending_acks());
        // A later duplicate is queued for ACK again.
        assert!(!inbound.record(10, true));
        assert_eq!(inbound.drain_acks(), vec![10]);
    }

    #[test]
    fn inbound_window_evicts_oldest() {
        let mut inbound = Inbound::new(2);
        assert!(inbound.record(1, false));
        assert!(inbound.record(2, false));
        assert!(inbound.record(3, false));
        // 1 fell out of the window, so it reads as new again.
        assert!(inbound.record(1, false));
        assert!(!inbound.record(3, false));
    }
}
