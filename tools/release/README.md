# Offline release signing and F01 retirement

F01 covers ENG-16-B02 key lifecycle and the signing portion of ENG-16-B04.
The former source-derived identity is compromised and permanently retired.
Its full SHA-256 fingerprint of the **raw 32-byte public key** is:

```text
090b4150bd0f4d279376c468004cdb240fb18465436f813af5dcf908134ffbd4
```

`dist/provenance-attestation.json` and `dist/release.pub` are preserved historical
evidence under that identity. They cannot establish release authorship. Their
pre-change hashes and validation results are recorded in
[the F01 report](../../docs/project-state/f01-release-signing-remediation.md).
Removing the source constant does not erase its recoverability from Git history.

## Provision and enroll before production signing

An operator must generate a fresh dedicated Ed25519 release identity in a trusted,
offline signing environment using an approved cryptographic provisioning tool.
Provisioning is external to these generators: they never create or discover a
private key. Export **exactly 32 raw seed bytes** to a regular file owned by the
signing account with mode `0400` or `0600` and one hard link. PEM, hexadecimal,
DER, and 64-byte keypair representations are unsupported. Every path component
must be free of symlinks and `..`; use the canonical absolute path (on macOS,
temporary directories commonly have a `/private/var/…` canonical path).

Use a key separate from evidence, authority, presenter, and development/test
identities. Establish the SHA-256 fingerprint of its raw public key through an
independent trusted channel, and record who approved the identity, which release
role it owns, and the enrollment time. A transition statement authenticated only
by the compromised identity cannot authenticate its replacement. Neither a
nearby `release.pub` nor an arbitrary caller-selected fingerprint creates trust.
The tooling cannot prove that an externally supplied key has not been reused for
another role; the enrollment record must establish that separation.

Remove the retired public key from every external trust configuration, consumer,
CI signing job, offline verifier image, and distribution channel. Preserve a
public inventory of those changes and independently test rejection. Do not send
private keys to chat, commit them, put them in arguments/environment variables,
or include them in build caches, workspace snapshots, logs, or uploaded bundles.
The helper disables core dumps and uses zeroizing key custody. This does not
protect against a compromised host, privileged debugger, swap, or VM snapshot.

Production signing stays disabled until the trusted environment, dedicated key,
independent fingerprint, and external trust-retirement records exist. The code
tests use disposable random identities and do not enroll production trust.

## Build, sign, and inspect

Reuse the locked workspace dependencies; no network service is required:

```sh
cargo build --offline --locked -p kargus-release-sign
cargo test --offline --locked -p kargus-release-sign
cargo clippy --offline --locked -p kargus-release-sign --all-targets -- -D warnings
python3 -m unittest discover -s tools/release -p 'test_*.py' -v
```

Once the operator has provisioned and independently enrolled the identity, pass
only its key **path** and public fingerprint. Replace the example paths and
fingerprint; do not run this against the preserved historical output directory:

```sh
python3 tools/release/generate_sbom.py \
  --workspace /absolute/path/to/k-mesh \
  --dist /absolute/path/to/new-output-directory \
  --signer-bin /absolute/path/to/k-mesh/target/debug/kargus-release-sign \
  --signing-key-file /canonical/private/path/to/release-seed \
  --expected-signer-sha256 FULL_LOWERCASE_SHA256_OF_TRUSTED_RAW_PUBLIC_KEY
```

All three signing options are required; there is no PATH lookup or fallback
identity. Inventory-only use needs no key:

```sh
python3 tools/release/generate_sbom.py --workspace . \
  --dist /absolute/path/to/new-inventory-directory --sbom-only
```

Existing inventory or signed output files cause refusal, including dangling
symlinks. Inventory-only runs refuse a directory with old signed outputs. On
failure, the command exits nonzero without a signing-success message. Configuration,
key custody, fingerprint, revocation, helper response, and signature checks occur
before destination mutation. Private sibling staging is removed on ordinary
exits. Complete files are published using no-overwrite links, with the attestation
last. Each file publication is atomic; **the bundle is not a multi-file
transaction**. An I/O error or interruption may leave an incomplete bundle.
Preserve it for diagnosis and retry in a new directory after correcting the
cause; do not treat partial output as a release or restore the retired key.

Python independently reconstructs PAE and verifies the helper's signature before
publishing. The compatible DSSE payload is base64; `release.pub` remains lowercase
raw Ed25519 public-key hex. The short envelope key ID is only a locator. Trust and
revocation use the full SHA-256 fingerprint.

## Helper protocol and revocation

`kargus-release-sign` accepts exactly these options, each once:

```text
--signing-key-file ABSOLUTE_PATH
--expected-signer-sha256 FULL_LOWERCASE_HEX
--revocation-policy ABSOLUTE_PATH
```

Standard input contains one public statement of 1 byte through 4 MiB. The helper
constructs DSSE PAE for the fixed type `application/vnd.in-toto+json` and emits
one JSON object with exactly `public_key` (64 hex characters) and `signature`
(128 hex characters). Errors contain fixed public codes. The parent limits
stdout and stderr to 1024 bytes each and enforces a 10-second deadline, including
blocked input/output or a helper that never exits. It never prints helper stderr.

The shared public policy [revoked_signers.json](revoked_signers.json) has version
1 and a `revoked_signer_sha256` array. Both implementations reject missing,
malformed, oversized, duplicate, or weakened policies. The retired fingerprint
is a pinned minimum and cannot be removed by supplying another policy; no
compromised-key override exists. Additional compromised identities may be added
through reviewed policy changes. Restart signing/verification processes with the
reviewed policy when a new retirement is enacted.

## Proof boundaries and remaining release work

A valid signature establishes possession of a selected signing key and integrity
of the signed bytes. It does not establish artifact correctness, truthful build
metadata, SLSA compliance, or release readiness. F02–F05 remain separate: this
change deliberately preserves existing statement construction and the verifier's
broader artifact/trust behavior. In particular, subject fallback values and
builder claims must not be accepted as qualified build evidence merely because
they are now signed with an explicitly provisioned key.

The package oracle rejects the historical compromised attestation before its
signing gate can pass, including under optimized Python. Positive fixtures use
disposable random keys in isolated directories and are component evidence only.
This remediation does not close ENG-16 overall or change `NO_GO` release gates.
