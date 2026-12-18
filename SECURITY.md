# Security Policy

K-ARGUS is a Linux eBPF LSM security mesh and capability-bounded policy enforcement system. We welcome coordinated vulnerability reports and prioritize security fixes across all four trust zones.

---

## Supported Versions

| Version | Status | Security Fixes |
| :--- | :--- | :---: |
| `0.1.x` (`main`) | Active | ✅ |

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue, pull request, or discussion for security vulnerabilities.**

Submit private vulnerability reports via **GitHub Security Advisories**:

- **Private Advisory Form:** https://github.com/malikarpit/k-argus/security/advisories/new

### What to Include
1. Affected trust zone / component (e.g., `kernel/bpf`, `kargus-obs`, `services/kargus-assess`, `kargus-auth`, `kargus-pep`, `kargus-mesh`, or `Display_unit`).
2. Description of the vulnerability and security impact.
3. Minimal reproduction steps, malformed input vector, or proof-of-concept.
4. Suggested mitigation or patch (optional).

### Response Timeline
- **Acknowledgment:** Within **48 hours**.
- **Initial Triage:** Within **5 business days**.
- **Coordinated Disclosure:** We validate fixes, publish a patched release, and credit reporters in the advisory unless anonymity is requested.

---

## Security Scope & Threat Boundaries

### In Scope
- **Authority & Admission Bypasses:** Any path allowing Zone 2 proposals ($O_4$) to actuate without a valid Zone 3A capability token ($O_5$) or bypassing Zone 3E $\Phi_{\text{admit}}$ lease/nonce/blast-radius checks.
- **Cryptographic & Transport Flaws:** Ed25519 DSSE signature forgery, BLAKE3 digest tampering, replay-window bypass, or SPIFFE X.509 SAN validation bypass in `kargus-mesh` / `kargus-crypto`.
- **Memory & Parser Safety:** Out-of-bounds reads/writes, integer overflows, or DoS in C++20 `services/kargus-assess` or `kernel/bpf/` structs, or unsafe deserialization across UDS/wire boundaries.
- **Console & Export Integrity:** XSS, path traversal, CSV formula injection, or tampered packet rendering in `Display_unit/`.

### Out of Scope
- Compromised host kernels (root/ring-0 attacker already owning the target host before K-ARGUS initialization).
- Physical hardware attacks or vulnerabilities in unpatched third-party host kernels.

---

## Automated Security Controls
- Strict `cargo clippy --workspace --all-targets -- -D warnings` enforcement.
- Dedicated adversarial, chaos, fault-injection, and replay-rollback test suites across Rust and C++20 (`crates/*/tests/`, `services/kargus-assess/tests/`, `testbed/`).
- Continuous secret-quarantine and zero-telemetry scanning (`tools/test_secret_scan.py` and `.github/workflows/security.yml`).
