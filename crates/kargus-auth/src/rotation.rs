//! # rotation.rs
//! Zero-Downtime Cryptographic Key Ring Rotation Manager and Epoch Fencing.
//! Conforms to ADR-0004, ADR-0005, ADR-0016, ADR-0020, and Day 24 Invariants (INV-KEY-01..INV-KEY-07).
//!
//! NOTE: The current implementation uses bare Ed25519 keys with custom lifecycle management (ADR-0005).
//! This is an MVP-grade design providing microsecond-latency token verification. Full SPIFFE X509-SVID
//! certificate chain validation and automated CA enrollment are deferred to ENG-12 (see `svid.rs`).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyState {
    Staged,
    Active,
    Retiring,
    Revoked,
}

#[derive(Clone)]
pub struct ManagedKey {
    pub key_id: String,
    pub signing_key: Arc<SigningKey>,
    pub verifying_key: VerifyingKey,
    pub state: KeyState,
    pub created_at_unix: u64,
    pub activated_at_unix: u64,
    pub retired_at_unix: u64,
    pub revoked_at_unix: u64,
}

impl Drop for ManagedKey {
    fn drop(&mut self) {
        // ed25519_dalek SigningKey implements ZeroizeOnDrop internally, ensuring
        // sensitive key material in RAM is sanitized upon destruction (ADR-0016).
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyEntry {
    pub key_id: String,
    pub verifying_key_bytes: [u8; 32],
    pub state: KeyState,
    pub activated_at_unix: u64,
    pub retired_at_unix: u64,
    pub grace_period_sec: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotatablePublicKeyRing {
    pub keys: HashMap<String, PublicKeyEntry>,
    pub revoked_key_ids: HashMap<String, u64>,
    pub current_epoch: u32,
}

impl RotatablePublicKeyRing {
    pub fn new(current_epoch: u32) -> Self {
        Self {
            keys: HashMap::new(),
            revoked_key_ids: HashMap::new(),
            current_epoch,
        }
    }

    /// Sovereign Signature Verification against Key Ring (Phi_admit Step 1)
    pub fn verify_signature(
        &self,
        key_id: &str,
        canonical_payload: &[u8],
        signature_bytes: &[u8; 64],
        now_sec: u64,
    ) -> Result<(), &'static str> {
        // 1. Check revocation list first (O(1))
        // TODO(ENG-12): Implement X.509 CRL / OCSP-stapled revocation checks when SVIDs are integrated.
        if self.revoked_key_ids.contains_key(key_id) {
            return Err("KEY_REVOKED");
        }

        // 2. Lookup key in ring
        // TODO(ENG-12): Replace flat key lookup with SPIFFE Trust Domain bundle path resolution.
        let entry = self.keys.get(key_id).ok_or("KEY_ID_UNKNOWN")?;

        // 3. State validation
        // TODO(ENG-12): Validate X.509 NotBefore / NotAfter ASN.1 validity intervals and SAN SpiffeId.
        match entry.state {
            KeyState::Active => {
                if now_sec < entry.activated_at_unix {
                    return Err("KEY_NOT_YET_ACTIVE");
                }
            }
            KeyState::Retiring => {
                if now_sec >= entry.retired_at_unix.saturating_add(entry.grace_period_sec) {
                    return Err("KEY_REVOKED_OR_EXPIRED");
                }
            }
            KeyState::Staged => return Err("KEY_NOT_YET_ACTIVE"),
            KeyState::Revoked => return Err("KEY_REVOKED"),
        }

        // 4. Cryptographic Ed25519 verification
        // TODO(ENG-12): Verify intermediate CA signatures up to the SPIFFE trust root.
        let vk = VerifyingKey::from_bytes(&entry.verifying_key_bytes)
            .map_err(|_| "KEY_BYTES_MALFORMED")?;
        let sig = Signature::from_bytes(signature_bytes);
        vk.verify(canonical_payload, &sig)
            .map_err(|_| "SIGNATURE_INVALID")?;

        Ok(())
    }
}

pub struct KeyRotationManager {
    authority_id: String,
    active_key: Arc<ManagedKey>,
    staged_key: Option<Arc<ManagedKey>>,
    retiring_keys: Vec<Arc<ManagedKey>>,
    revoked_keys: HashMap<String, u64>,
    grace_period: Duration,
    epoch_counter: u32,
}

fn compute_key_id(vk: &VerifyingKey) -> String {
    let hash = blake3::hash(vk.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &hash.as_bytes()[0..8] {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

fn secure_random_seed() -> Result<[u8; 32], getrandom::Error> {
    let mut buf = [0u8; 32];
    if let Err(error) = getrandom::getrandom(&mut buf) {
        buf.zeroize();
        return Err(error);
    }
    Ok(buf)
}

impl KeyRotationManager {
    /// Creates a rotation manager only when the operating system CSPRNG is
    /// available. There is deliberately no timestamp-derived seed fallback.
    pub fn try_new(authority_id: String, grace_period_sec: u64) -> Result<Self, getrandom::Error> {
        let mut seed = secure_random_seed()?;
        let manager = Self::from_seed(authority_id, &seed, grace_period_sec);
        seed.zeroize();
        Ok(manager)
    }

    pub fn new(authority_id: String, grace_period_sec: u64) -> Self {
        Self::try_new(authority_id, grace_period_sec)
            .expect("operating-system CSPRNG unavailable; refusing weak authority key")
    }

    pub fn from_seed(authority_id: String, initial_seed: &[u8; 32], grace_period_sec: u64) -> Self {
        let signing_key = SigningKey::from_bytes(initial_seed);
        let verifying_key = signing_key.verifying_key();
        let key_id = compute_key_id(&verifying_key);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let initial_key = Arc::new(ManagedKey {
            key_id,
            signing_key: Arc::new(signing_key),
            verifying_key,
            state: KeyState::Active,
            created_at_unix: now,
            activated_at_unix: now,
            retired_at_unix: 0,
            revoked_at_unix: 0,
        });

        Self {
            authority_id,
            active_key: initial_key,
            staged_key: None,
            retiring_keys: Vec::new(),
            revoked_keys: HashMap::new(),
            grace_period: Duration::from_secs(grace_period_sec),
            epoch_counter: 1,
        }
    }

    pub fn authority_id(&self) -> &str {
        &self.authority_id
    }

    pub fn current_epoch(&self) -> u32 {
        self.epoch_counter
    }

    pub fn active_key(&self) -> Arc<ManagedKey> {
        Arc::clone(&self.active_key)
    }

    pub fn staged_key(&self) -> Option<Arc<ManagedKey>> {
        self.staged_key.as_ref().map(Arc::clone)
    }

    pub fn retiring_keys(&self) -> &[Arc<ManagedKey>] {
        &self.retiring_keys
    }

    /// Stage a new keypair without activating it
    pub fn stage_new_key(&mut self) -> String {
        self.try_stage_new_key()
            .expect("operating-system CSPRNG unavailable; refusing weak staged key")
    }

    /// Fallible variant for daemon callers that must handle entropy failure
    /// without panicking or introducing a deterministic fallback.
    pub fn try_stage_new_key(&mut self) -> Result<String, getrandom::Error> {
        let mut seed = secure_random_seed()?;
        let key_id = self.stage_key_from_seed(&seed);
        seed.zeroize();
        Ok(key_id)
    }

    pub fn stage_key_from_seed(&mut self, seed: &[u8; 32]) -> String {
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        let key_id = compute_key_id(&verifying_key);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let staged = Arc::new(ManagedKey {
            key_id: key_id.clone(),
            signing_key: Arc::new(signing_key),
            verifying_key,
            state: KeyState::Staged,
            created_at_unix: now,
            activated_at_unix: 0,
            retired_at_unix: 0,
            revoked_at_unix: 0,
        });

        self.staged_key = Some(staged);
        key_id
    }

    /// Rotate active key: moves staged key to active, moves active to retiring (Theorem 24.1)
    pub fn rotate_active_key(&mut self) -> Result<(String, String), &'static str> {
        let staged = self.staged_key.take().ok_or("NO_STAGED_KEY_AVAILABLE")?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        // 1. Demote old active key to retiring
        let mut old_active = (*self.active_key).clone();
        old_active.state = KeyState::Retiring;
        old_active.retired_at_unix = now;
        self.retiring_keys.push(Arc::new(old_active));

        // 2. Promote staged key to active
        let mut new_active = (*staged).clone();
        new_active.state = KeyState::Active;
        new_active.activated_at_unix = now;
        let new_active_arc = Arc::new(new_active);
        let new_id = new_active_arc.key_id.clone();
        let old_id = self.active_key.key_id.clone();

        self.active_key = new_active_arc;
        self.epoch_counter += 1;

        Ok((old_id, new_id))
    }

    /// Prune retiring keys whose grace period has expired
    pub fn prune_expired_keys(&mut self, now_sec: u64) -> usize {
        let grace_secs = self.grace_period.as_secs();
        let initial_len = self.retiring_keys.len();
        self.retiring_keys
            .retain(|key| now_sec < key.retired_at_unix.saturating_add(grace_secs));
        initial_len - self.retiring_keys.len()
    }

    /// Explicitly revoke a key ID immediately
    pub fn revoke_key(&mut self, key_id: &str, now_sec: u64) -> bool {
        self.revoked_keys.insert(key_id.to_string(), now_sec);
        let mut found = false;

        // If in retiring list, remove
        let before_len = self.retiring_keys.len();
        self.retiring_keys.retain(|k| k.key_id != key_id);
        if self.retiring_keys.len() < before_len {
            found = true;
        }

        // If staged, remove
        if let Some(ref staged) = self.staged_key {
            if staged.key_id == key_id {
                self.staged_key = None;
                found = true;
            }
        }

        // If active, promote staged if available
        if self.active_key.key_id == key_id {
            found = true;
            if let Some(staged) = self.staged_key.take() {
                let mut new_active = (*staged).clone();
                new_active.state = KeyState::Active;
                new_active.activated_at_unix = now_sec;
                self.active_key = Arc::new(new_active);
                self.epoch_counter += 1;
            }
        }

        found
    }

    /// Export public key ring for Target PEP admission gates
    pub fn export_public_key_ring(&self) -> RotatablePublicKeyRing {
        let mut ring = RotatablePublicKeyRing::new(self.epoch_counter);

        // Active key
        ring.keys.insert(
            self.active_key.key_id.clone(),
            PublicKeyEntry {
                key_id: self.active_key.key_id.clone(),
                verifying_key_bytes: self.active_key.verifying_key.to_bytes(),
                state: KeyState::Active,
                activated_at_unix: self.active_key.activated_at_unix,
                retired_at_unix: 0,
                grace_period_sec: self.grace_period.as_secs(),
            },
        );

        // Retiring keys
        for ret in &self.retiring_keys {
            ring.keys.insert(
                ret.key_id.clone(),
                PublicKeyEntry {
                    key_id: ret.key_id.clone(),
                    verifying_key_bytes: ret.verifying_key.to_bytes(),
                    state: KeyState::Retiring,
                    activated_at_unix: ret.activated_at_unix,
                    retired_at_unix: ret.retired_at_unix,
                    grace_period_sec: self.grace_period.as_secs(),
                },
            );
        }

        // Revoked key records
        ring.revoked_key_ids = self.revoked_keys.clone();
        ring
    }

    /// Sign payload using active key, returning Key ID and 64-byte Ed25519 signature
    pub fn sign_payload(&self, canonical_payload: &[u8]) -> (String, [u8; 64]) {
        let signature = self.active_key.signing_key.sign(canonical_payload);
        (self.active_key.key_id.clone(), signature.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initial_key_state() {
        let seed = [0x11u8; 32];
        let mgr = KeyRotationManager::from_seed("auth-node-1".into(), &seed, 60);
        assert_eq!(mgr.current_epoch(), 1);
        assert_eq!(mgr.active_key().state, KeyState::Active);
        assert!(mgr.staged_key().is_none());
        assert!(mgr.retiring_keys().is_empty());

        let ring = mgr.export_public_key_ring();
        assert_eq!(ring.keys.len(), 1);
        assert_eq!(ring.current_epoch, 1);
    }

    #[test]
    fn test_stage_and_rotate_lifecycle() {
        let seed1 = [0x11u8; 32];
        let seed2 = [0x22u8; 32];
        let mut mgr = KeyRotationManager::from_seed("auth-node-1".into(), &seed1, 60);
        let id1 = mgr.active_key().key_id.clone();

        // Staging
        let id2 = mgr.stage_key_from_seed(&seed2);
        assert_eq!(mgr.staged_key().unwrap().key_id, id2);
        assert_eq!(mgr.staged_key().unwrap().state, KeyState::Staged);

        // Rotation
        let (old_id, new_id) = mgr.rotate_active_key().unwrap();
        assert_eq!(old_id, id1);
        assert_eq!(new_id, id2);
        assert_eq!(mgr.current_epoch(), 2);
        assert_eq!(mgr.active_key().key_id, id2);
        assert_eq!(mgr.active_key().state, KeyState::Active);
        assert_eq!(mgr.retiring_keys().len(), 1);
        assert_eq!(mgr.retiring_keys()[0].key_id, id1);
        assert_eq!(mgr.retiring_keys()[0].state, KeyState::Retiring);
    }

    #[test]
    fn test_dual_key_verification_within_grace() {
        let seed1 = [0x11u8; 32];
        let seed2 = [0x22u8; 32];
        let mut mgr = KeyRotationManager::from_seed("auth-node-1".into(), &seed1, 60);

        let payload = b"CANONICAL_ACTION_PROPOSAL_PAYLOAD_TEST";
        let (key_id_1, sig1) = mgr.sign_payload(payload);

        // Rotate key
        mgr.stage_key_from_seed(&seed2);
        mgr.rotate_active_key().unwrap();

        let (key_id_2, sig2) = mgr.sign_payload(payload);

        let ring = mgr.export_public_key_ring();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Both active and retiring signatures verify within grace period
        assert!(ring
            .verify_signature(&key_id_1, payload, &sig1, now)
            .is_ok());
        assert!(ring
            .verify_signature(&key_id_2, payload, &sig2, now)
            .is_ok());

        // Retiring key fails after grace period expires
        let future_time = now + 61;
        assert_eq!(
            ring.verify_signature(&key_id_1, payload, &sig1, future_time),
            Err("KEY_REVOKED_OR_EXPIRED")
        );
        // Active key still valid in the future
        assert!(ring
            .verify_signature(&key_id_2, payload, &sig2, future_time)
            .is_ok());
    }

    #[test]
    fn test_revocation_immediate_veto() {
        let seed1 = [0x33u8; 32];
        let mut mgr = KeyRotationManager::from_seed("auth-node-1".into(), &seed1, 60);
        let id1 = mgr.active_key().key_id.clone();

        let payload = b"PAYLOAD";
        let (_, sig) = mgr.sign_payload(payload);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        mgr.revoke_key(&id1, now);

        let ring = mgr.export_public_key_ring();
        assert_eq!(
            ring.verify_signature(&id1, payload, &sig, now),
            Err("KEY_REVOKED")
        );
    }
}
