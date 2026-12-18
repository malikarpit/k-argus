## Description
Briefly summarize what changed and why.

## Related Issues
Closes #(issue number)

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Security / cryptographic hardening
- [ ] Documentation / specification update
- [ ] CI / build / testbed update

## Verification Checklist
- [ ] Rust checks pass (`cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`)
- [ ] C++20 tests pass (`ctest --test-dir services/kargus-assess/build --output-on-failure`)
- [ ] Zone 0 BPF struct alignment passes (`make test-bpf-layout`)
- [ ] `Display_unit` tests and `SHA256SUMS.txt` pass
- [ ] Canonical verifier passes (`python3 tools/verify_project.py`)
- [ ] Four-zone privilege separation and fail-closed admission invariants preserved
- [ ] Zero telemetry beacons, secrets, or hardcoded local paths introduced
- [ ] Contribution complies with [Apache License 2.0](LICENSE) and [Code of Conduct](CODE_OF_CONDUCT.md)
