# Solution Document: Secure Key Management & Fail-Closed BPF Invariant

**Problem Statement:**  
In [`crates/kargus-obs/src/main.rs`](file:///Users/arpit/projects/k-mesh/crates/kargus-obs/src/main.rs), two critical security gaps were identified:
1. **Hardcoded Ed25519 Signing Seed:** The node key is hardcoded to `[0x42u8; 32]`. Any attacker who inspects the source or binary can forge DSSE evidence envelopes.
2. **Silent Mock Fallback Violating Fail-Closed Invariant:** When `BpfObserver::load_and_attach()` fails, the daemon prints a warning and silently falls back to `BpfObserver::new_mock()`. If run without privileges or if the probe fails to attach, the system reports mock canary events instead of failing closed.

---

## 1. Deep Research & Threat Mechanics

### 1.1 Cryptographic Key Quarantine & Provenance (ADR-0005, ADR-0016)
The K-ARGUS trust model dictates:
$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} }$$
Observation records are cryptographically bound via in-toto DSSE envelopes using Ed25519 signatures and BLAKE3 digests. 
- Hardcoding `[0x42u8; 32]` breaks non-repudiation and cryptographic provenance: any adversary on the local machine or remote network can generate identical signatures, allowing malicious telemetry injection.
- **Production Standard:** In production deployments, private keys must be loaded from a designated filesystem path (`--key-file <PATH>` or `/etc/kargus/keys/node_private.key`) with strict POSIX permissions (`0400` owned by the daemon user).
- **Development/Test Standard:** For deterministic automated testing, `--key-seed <HEX>` or `--mock` explicitly controls the test key. If no key file exists and the daemon is launched without `--mock`, an ephemeral, cryptographically secure 32-byte Ed25519 private key is generated dynamically from the OS CSPRNG.

### 1.2 Fail-Closed Under Uncertainty (Core Doctrine §0.2)
Prime Directive §0.2 mandates:
> *"In the presence of partitions, message drops, timeout expirations, corrupted events, or Byzantine adversarial interference, the system defaults to conservative confinement or `SAFE_HOLD` ($E_0$). Uncertainty never expands high-impact authority."*

Silently falling back to mock mode when the in-kernel probe fails to load violates this invariant. An unmonitored host masquerading as monitored creates a dangerous operational blind spot.
- **Fix:** If `--mock` is not explicitly passed on the CLI, any failure in probe loading or attachment must immediately terminate the process with exit code `1`.

---

## 2. Technical Solution Specification

### 2.1 DaemonConfig Key Loading Options
Add `--key-file <PATH>` argument parsing to `DaemonConfig`:
```rust
struct DaemonConfig {
    ...
    key_file: Option<String>,
}
```

### 2.2 Key Resolution Hierarchy
1. If `--key-file <PATH>` is provided: read exactly 32 bytes from the file (or parse 64 hex characters).
2. If `KARGUS_NODE_KEY_FILE` environment variable is set: load from that path.
3. If `--mock` is set: use deterministic development seed `[0x42u8; 32]` to ensure reproducible synthetic tests.
4. Otherwise (production native mode without explicit key file): generate a cryptographically random 32-byte seed using `rand::rngs::OsRng` or `ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)`, logging the unique public `key_id`.

### 2.3 Strict Fail-Closed Probe Attachment
Update match in `main()`:
```rust
match BpfObserver::load_and_attach(&config.bpf_obj_path) {
    Ok(obs) => {
        eprintln!("  Mode: NATIVE KERNEL BPF (Attached successfully)");
        obs
    }
    Err(e) => {
        eprintln!("[FATAL] Failed to load/attach BPF probe: {}", e);
        eprintln!("Failing closed (ADR-0016). Pass --mock explicitly for synthetic testing.");
        std::process::exit(1);
    }
}
```

---

## 3. Implementation Plan & Verification Target
1. Modify [`crates/kargus-obs/src/main.rs`](file:///Users/arpit/projects/k-mesh/crates/kargus-obs/src/main.rs) with secure key resolution and fail-closed termination.
2. Verify native execution in `kargus-vm` via `make vm-oracle`.
3. Verify unprivileged native execution fails closed with exit code 1.
4. Run `cargo test -p kargus-obs` to confirm all 35 tests pass.
