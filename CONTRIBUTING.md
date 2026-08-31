# Contributing to K-ARGUS

**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Operating Contract:** All contributors and automated agents must adhere to [`AGENTS.md`](AGENTS.md) and [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md).

---

## 1. Prime Directives

1. **Absolute Confidentiality:** Zero external telemetry SDKs, analytics beacons, or remote trackers. Never commit private keys, credentials, or session nonces.
2. **Invariants Preservation:** Every PR must preserve all 1,055 formal mathematical and empirical invariants without regression.
3. **Repeated Verification:** Before opening a PR or submitting work, you must run:
   ```bash
   make verify
   make test
   ```
   Both checks must exit with code 0.

---

## 2. Batch Execution Workflow

All engineering modifications belong to an explicit batch defined in `specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`:
1. Identify your batch ID (`ENG-xx-Bnn`).
2. Implement your changes within the assigned crate and trust zone.
3. Add positive and negative unit/integration tests covering test layers L0–L9.
4. Verify that latency budgets ($L_{E2E} \le 10\text{ ms}$) and memory ceilings ($\le 32\text{ MB}$) are respected.
5. Generate your completion report according to the format in `AGENTS.md` Section 9.
