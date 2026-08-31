# Security Policy — K-ARGUS

## Classification & Confidentiality
Project K-ARGUS contains proprietary security architectures, mathematical proofs, and adversarial tradecraft. All vulnerability reports and security communications are treated with strict confidentiality.

---

## Zero Telemetry & Air-Gapped Integrity Policy
- **Zero Remote Beacons:** K-ARGUS never contacts third-party analytics endpoints (Google Analytics, Mixpanel, Sentry, Segment, etc.). Any pull request introducing such dependencies will be rejected immediately.
- **Air-Gapped Operation:** All build, test, and execution harnesses must be capable of running entirely offline in an air-gapped environment.
- **Strict Secrets Quarantine:** Credentials, private keys, bearer capability tokens, and nonces must never be committed to source control or logged to stdout/stderr in unredacted form.

---

## Reporting a Vulnerability
To report a security vulnerability or trust-boundary violation:
1. Do not open a public GitHub issue.
2. Submit a cryptographically signed report to the project security lead.
3. Include reproduction steps, affected commit SHA, trust zone impact (Zones 0–3), and observed vs expected oracle behavior.
