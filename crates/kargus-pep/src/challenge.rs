//! # Target Challenge Nonce Store & Lifecycle Manager (R-06, VULN-19, INV-AUTH-11)
//!
//! Enforces bounded memory allocation, rate-limiting, and active TTL pruning
//! on target challenge nonces to prevent resource exhaustion attacks.

use kargus_common::clock::TargetChallenge;
use std::collections::HashMap;
use std::io;

pub const DEFAULT_MAX_CHALLENGES: usize = 1024;
pub const DEFAULT_MAX_CHALLENGES_PER_CLIENT: usize = 64;
pub const DEFAULT_CHALLENGE_TTL_MS: u32 = 2000;

#[derive(Debug, Clone)]
pub struct TrackedChallenge {
    pub challenge: TargetChallenge,
    pub client_uid: u32,
}

#[derive(Debug, Default)]
pub struct PendingChallenges {
    challenges: HashMap<[u8; 16], TrackedChallenge>,
    max_capacity: usize,
    max_per_client: usize,
    #[allow(dead_code)]
    default_ttl_ms: u32,
}

pub type ChallengeStore = PendingChallenges;

impl PendingChallenges {
    pub fn new(max_capacity: usize) -> Self {
        Self {
            challenges: HashMap::new(),
            max_capacity: if max_capacity == 0 {
                DEFAULT_MAX_CHALLENGES
            } else {
                max_capacity
            },
            max_per_client: DEFAULT_MAX_CHALLENGES_PER_CLIENT,
            default_ttl_ms: DEFAULT_CHALLENGE_TTL_MS,
        }
    }

    pub fn with_limits(max_capacity: usize, max_per_client: usize, default_ttl_ms: u32) -> Self {
        Self {
            challenges: HashMap::new(),
            max_capacity: if max_capacity == 0 {
                DEFAULT_MAX_CHALLENGES
            } else {
                max_capacity
            },
            max_per_client: if max_per_client == 0 {
                DEFAULT_MAX_CHALLENGES_PER_CLIENT
            } else {
                max_per_client
            },
            default_ttl_ms: if default_ttl_ms == 0 {
                DEFAULT_CHALLENGE_TTL_MS
            } else {
                default_ttl_ms
            },
        }
    }

    /// Prunes expired challenges from the store based on target CLOCK_BOOTTIME.
    /// Returns the number of pruned stale entries.
    pub fn prune_stale(&mut self, current_boottime_ns: u64) -> usize {
        let before = self.challenges.len();
        self.challenges
            .retain(|_, tc| tc.challenge.is_fresh(current_boottime_ns));
        before - self.challenges.len()
    }

    /// Inserts a challenge into the bounded store with automatic stale pruning and LRU eviction.
    pub fn insert(&mut self, nonce: [u8; 16], challenge: TargetChallenge) {
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(challenge.issued_boottime_ns);
        self.prune_stale(now_boot);

        // Global capacity ceiling enforcement (LRU eviction if at max capacity)
        if self.challenges.len() >= self.max_capacity {
            if let Some((&oldest_nonce, _)) = self
                .challenges
                .iter()
                .min_by_key(|(_, tc)| tc.challenge.issued_boottime_ns)
            {
                self.challenges.remove(&oldest_nonce);
            }
        }

        self.challenges.insert(
            nonce,
            TrackedChallenge {
                challenge,
                client_uid: 0,
            },
        );
    }

    /// Inserts a challenge bound to a client UID with per-client rate limit and LRU eviction.
    pub fn insert_with_client(
        &mut self,
        nonce: [u8; 16],
        challenge: TargetChallenge,
        client_uid: u32,
    ) -> io::Result<()> {
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(challenge.issued_boottime_ns);
        self.prune_stale(now_boot);

        let client_active_count = self
            .challenges
            .values()
            .filter(|tc| tc.client_uid == client_uid)
            .count();
        if client_active_count >= self.max_per_client {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "Challenge issuance rate limit exceeded for client UID {} (max active: {})",
                    client_uid, self.max_per_client
                ),
            ));
        }

        if self.challenges.len() >= self.max_capacity {
            if let Some((&oldest_nonce, _)) = self
                .challenges
                .iter()
                .min_by_key(|(_, tc)| tc.challenge.issued_boottime_ns)
            {
                self.challenges.remove(&oldest_nonce);
            }
        }

        self.challenges.insert(
            nonce,
            TrackedChallenge {
                challenge,
                client_uid,
            },
        );
        Ok(())
    }

    /// Removes and returns the challenge corresponding to nonce if present.
    pub fn remove(&mut self, nonce: &[u8; 16]) -> Option<TargetChallenge> {
        self.challenges.remove(nonce).map(|tc| tc.challenge)
    }

    /// Consumes and validates a challenge nonce if it exists and is still fresh.
    pub fn take(&mut self, nonce: &[u8; 16], current_boottime_ns: u64) -> Option<TargetChallenge> {
        self.prune_stale(current_boottime_ns);
        let tc = self.challenges.remove(nonce)?;
        if tc.challenge.is_fresh(current_boottime_ns) {
            Some(tc.challenge)
        } else {
            None
        }
    }

    /// Retains challenges satisfying predicate.
    pub fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&[u8; 16], &mut TargetChallenge) -> bool,
    {
        self.challenges.retain(|k, tc| f(k, &mut tc.challenge));
    }

    /// Returns the number of currently tracked challenges.
    pub fn len(&self) -> usize {
        self.challenges.len()
    }

    /// Returns true if the store has zero tracked challenges.
    pub fn is_empty(&self) -> bool {
        self.challenges.is_empty()
    }

    /// Clears all challenges.
    pub fn clear(&mut self) {
        self.challenges.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pending_challenges_insert_and_remove() {
        let mut store = PendingChallenges::new(10);
        let t0 = 1_000_000_000;
        let nonce = [1u8; 16];
        let challenge = TargetChallenge::new(nonce, t0, 2000);
        store.insert(nonce, challenge);
        assert_eq!(store.len(), 1);

        let removed = store.remove(&nonce);
        assert!(removed.is_some());
        assert_eq!(removed.unwrap().nonce, nonce);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn test_pending_challenges_prune_stale() {
        let mut store = PendingChallenges::new(10);
        let t0 = 1_000_000_000;
        let nonce = [2u8; 16];
        let challenge = TargetChallenge::new(nonce, t0, 2000);
        store.insert(nonce, challenge);

        // Advance 2.5 seconds later
        let t_expired = t0 + 2_500_000_000;
        let pruned = store.prune_stale(t_expired);
        assert_eq!(pruned, 1);
        assert_eq!(store.len(), 0);
    }

    #[test]
    fn test_pending_challenges_capacity_cap_and_lru() {
        let mut store = PendingChallenges::new(3);
        let now = kargus_common::try_boottime_now_ns().unwrap_or(10_000_000_000);
        let t0 = now.saturating_sub(10_000_000);

        let n1 = [1u8; 16];
        let n2 = [2u8; 16];
        let n3 = [3u8; 16];
        let n4 = [4u8; 16];

        store.insert(n1, TargetChallenge::new(n1, t0, 60_000));
        store.insert(n2, TargetChallenge::new(n2, t0 + 10_000, 60_000));
        store.insert(n3, TargetChallenge::new(n3, t0 + 20_000, 60_000));
        assert_eq!(store.len(), 3);

        // 4th insertion evicts oldest n1
        store.insert(n4, TargetChallenge::new(n4, t0 + 30_000, 60_000));
        assert_eq!(store.len(), 3);
        assert!(store.remove(&n1).is_none());
        assert!(store.remove(&n2).is_some());
        assert!(store.remove(&n3).is_some());
        assert!(store.remove(&n4).is_some());
    }
}
