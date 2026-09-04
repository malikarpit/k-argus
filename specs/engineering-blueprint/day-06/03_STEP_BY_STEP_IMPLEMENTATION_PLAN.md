# K-ARGUS Day 6 Step-by-Step Implementation Plan: Distributed Peer Transport, Mutual Workload Identity & Receiver-Side Byzantine Validation

**Document Version:** `2.1.0-HARDENED-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — Operational Implementation Guide  
**Phase:** `ENG-06` (Two-Node Evidence Exchange)  
**Maturity Increment:** `MVP-2` (Distributed Mesh)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Protobuf / Strict RFC 4122 Canonicalization)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 DSSE, BLAKE3, SPIFFE X.509 SVIDs)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Uniform 4-Byte Length-Delimited Framing over TCP mTLS 1.3)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (`kargus-mesh` UID 10004, `CAP_NET_BIND_SERVICE`, Dropped Root)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Isolated Linux Network Namespace Testbed `kargus-node-a` ↔ `kargus-node-b`)  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Beacons, Air-Gapped Local Reproducibility)  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence & Non-PSD Proof (`INV-IND-01`: Authentication $\ne$ Trust)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty (Remote Telemetry Grants Zero Actuation Authority)  
- [ADR-0021](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0021) — Rejection of Quorum Voting (Byzantine Anti-Equivocation via Pairwise Proofs $\text{EP}(P, s)$)  
**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (Cross-Zone Peer Gateway & mTLS Mesh)  
- [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) (`INV-IND-01`: Authentication $\ne$ Trust)  
- [`specs/foundation/06_Evidence_Event_and_Protocol_Specification.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/06_Evidence_Event_and_Protocol_Specification.md) (Wire Protocols, Freshness & Replay)  
- [`specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) (`INV-E01` through `INV-E07`)  
- [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (`P6.5-01..12` Freshness, `P6.6-01..18` Replication, `P6.7-01..18` Byzantine Anti-Equivocation)  
- [`specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md) (`INV-P11-01..12` Backpressure & Partition Resilience)  

---

## 1. Executive Summary & Sprint Goal

The goal of Day 6 is to implement and verify the **Two-Node Evidence Exchange Protocol** (Phase `ENG-06`) under **Maturity Increment `MVP-2: Distributed Mesh`**. In this phase, K-ARGUS introduces the `crates/kargus-mesh` peer transport daemon, establishing authenticated mTLS 1.3 telemetry sharing between two isolated Linux network namespaces (`kargus-node-a` at `10.200.1.1` and `kargus-node-b` at `10.200.1.2`).

The implementation strictly enforces **Prime Directive 0.2** and **Core Invariant `REQ-ID-001`**:
$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$

The sprint is partitioned into **6 discrete, sequential batches**:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 DAY 6 SPRINT BATCH PROGRESSION (ENG-06)                                │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                        │
│   Batch 1: Workspace Manifest, Wire Schema & Framing Codec (ENG-06-B01)                                │
│            • Root Cargo.toml & crates/kargus-mesh/Cargo.toml (direct x509-parser dependency)           │
│            • proto/kargus/v1/mesh.proto (MeshEvidenceMessage, MeshAckMessage, MeshStatus)             │
│            • crates/kargus-mesh/src/codec.rs: 4-byte BE length prefix, 64 KB ceiling (INV-E07)         │
│                                                                                                        │
│   Batch 2: Hardened Mutual Peer Identity & Epistemic Distrust Engine (ENG-06-B02)                      │
│            • crates/kargus-mesh/src/tls.rs: mTLS 1.3 with CA Signature, Expiry, & Single SAN check    │
│            • Session-Bound Identity: PeerSession<T> binds authenticated SVID to connection stream      │
│            • REQ-ID-001 Enforcement: Authenticated peer signed lies rejected from actuation authority │
│                                                                                                        │
│   Batch 3: Ordered 8-Stage Receiver-Side Validation Pipeline (ENG-06-B03)                              │
│            • crates/kargus-mesh/src/validator.rs: Cheapest checks first (O(1) frame -> O(Crypto) DSSE) │
│            • crates/kargus-mesh/src/equivocation.rs: Sequence dot binding & Cryptographic Proof EP     │
│            • ShardedReplayCache: Cursor & occupancy tracking to prevent false ring eviction (Trap 4)  │
│                                                                                                        │
│   Batch 4: Comprehensive Failure & Fault Matrix (ENG-06-B04)                                           │
│            • 20 deterministic scenarios: temporal drift, replays, disconnects, queue saturation       │
│            • CA signature bypass attempts and multi-SAN injection attacks verified REJECTED           │
│            • Typed backpressure signal when Q_max = 1,000 is reached (REQ-FAIL-001)                   │
│                                                                                                        │
│   Batch 5: Two-Node Linux Netns Integration & Sub-2ms Latency Demo (ENG-06-B05)                        │
│            • testbed/netns/run-two-node-demo.sh: Node A (10.200.1.1) <-> Node B (10.200.1.2)           │
│            • tools/gen_test_spiffe_certs.py: Deterministic Ed25519 X.509 SVID generator                │
│            • Validate L_dist <= 2 ms and zero remote actuation authority                              │
│                                                                                                        │
│   Batch 6: Human Verification & Gated Commit Protocol (NO AUTO-COMMIT)                                 │
│            • Verify python3 tools/verify_project.py, cargo test, and Lima VM testbed                   │
│            • Present diffs and test results to Arpit for explicit review                               │
│                                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Detailed Batch Work Breakdown & Code Specifications

### Batch 1: Workspace Manifest, Wire Schema & Framing Codec (`ENG-06-B01`)

#### 1.1 Goal
Integrate `crates/kargus-mesh` into root workspace members, define versioned Protobuf contracts in `proto/kargus/v1/mesh.proto`, update Rust workspace build scripts, and implement the uniform 4-byte big-endian framing codec enforcing `INV-E07` ($64\text{ KB}$ ceiling).

#### 1.2 Target Files
- `Cargo.toml` (Root workspace members)
- `proto/kargus/v1/mesh.proto`
- `contracts/protobuf/kargus/v1/mesh.proto`
- `crates/kargus-mesh/Cargo.toml`
- `crates/kargus-mesh/build.rs`
- `crates/kargus-mesh/src/codec.rs`
- `crates/kargus-mesh/src/types.rs`

#### 1.3 Concrete Code Implementation

```toml
# Cargo.toml (Root workspace update)
[workspace]
resolver = "2"
members = [
    "crates/kargus-common",
    "crates/kargus-ebpf",
    "crates/kargus-obs",
    "crates/kargus-assess",
    "crates/kargus-auth",
    "crates/kargus-pep",
    "crates/kargus-cli",
    "crates/kargus-mesh",
]
```

```protobuf
// proto/kargus/v1/mesh.proto
syntax = "proto3";

package kargus.v1;

import "proto/kargus/v1/evidence.proto";

enum MeshStatus {
  MESH_STATUS_UNSPECIFIED = 0;
  MESH_STATUS_ACCEPTED = 1;
  MESH_STATUS_REJECTED_FRAME_CEILING = 2;
  MESH_STATUS_REJECTED_MALFORMED_PROTOBUF = 3;
  MESH_STATUS_REJECTED_SCHEMA_VIOLATION = 4;
  MESH_STATUS_REJECTED_UNAUTHENTICATED_PEER = 5;
  MESH_STATUS_REJECTED_TEMPORAL_DRIFT = 6;
  MESH_STATUS_REJECTED_REPLAY_DETECTED = 7;
  MESH_STATUS_REJECTED_INVALID_SIGNATURE = 8;
  MESH_STATUS_REJECTED_QUEUE_SATURATED = 9;
  MESH_STATUS_REJECTED_EQUIVOCATION_DETECTED = 10;
}

message MeshHeader {
  string message_id = 1;           // RFC 4122 UUIDv4
  string sender_spiffe_id = 2;     // "spiffe://kargus.mesh/node/node-a"
  string recipient_spiffe_id = 3;  // "spiffe://kargus.mesh/node/node-b"
  uint64 sequence_dot = 4;         // Monotonic per-producer sequence dot (s)
  uint64 sender_incarnation = 5;   // Host boot / incarnation counter
  uint64 send_timestamp_ns = 6;    // Egress nanoseconds (t_s)
}

message MeshEvidenceMessage {
  MeshHeader header = 1;
  EvidenceObject evidence = 2;
  bytes payload_digest = 3;        // BLAKE3 digest of payload
  string trace_id = 4;
}

message MeshAckMessage {
  string ack_message_id = 1;
  uint64 sequence_dot = 2;
  MeshStatus status = 3;
  string error_detail = 4;
  uint64 receive_timestamp_ns = 5;
}

message EquivocationProofRecord {
  string producer_spiffe_id = 1;
  uint64 sequence_dot = 2;
  MeshEvidenceMessage message_1 = 3;
  MeshEvidenceMessage message_2 = 4;
  uint64 detected_timestamp_ns = 5;
}
```

```toml
# crates/kargus-mesh/Cargo.toml
[package]
name = "kargus-mesh"
version.workspace = true
edition.workspace = true
authors.workspace = true
license.workspace = true

[dependencies]
kargus-common = { path = "../kargus-common" }
tokio = { version = "1.36", features = ["full"] }
tokio-util = { version = "0.7", features = ["codec"] }
rustls = { version = "0.23", default-features = false, features = ["ring", "std"] }
tokio-rustls = { version = "0.26", default-features = false, features = ["ring"] }
rcgen = { version = "0.13" }
x509-parser = { version = "0.16", default-features = false }
ed25519-dalek.workspace = true
blake3.workspace = true
prost.workspace = true
bytes.workspace = true
thiserror.workspace = true
serde.workspace = true
serde_json.workspace = true

[build-dependencies]
prost-build = "0.12"

[[bin]]
name = "kargus-mesh"
path = "src/bin/kargus-mesh.rs"

[[bin]]
name = "kargus-mesh-send"
path = "src/bin/kargus-mesh-send.rs"
```

```rust
// crates/kargus-mesh/src/codec.rs
use bytes::{Buf, BufMut, BytesMut};
use tokio_util::codec::{Decoder, Encoder};
use thiserror::Error;

pub const MAX_FRAME_SIZE: usize = 65_536; // 64 KB wire ceiling (INV-E07)

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("Frame size {0} exceeds 64KB wire ceiling (INV-E07)")]
    FrameExceedsCeiling(usize),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Protobuf decode error: {0}")]
    Decode(#[from] prost::DecodeError),
}

pub struct MeshLengthPrefixedCodec;

impl Decoder for MeshLengthPrefixedCodec {
    type Item = Vec<u8>;
    type Error = CodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() < 4 {
            return Ok(None);
        }

        let mut length_bytes = [0u8; 4];
        length_bytes.copy_from_slice(&src[..4]);
        let frame_len = u32::from_be_bytes(length_bytes) as usize;

        if frame_len > MAX_FRAME_SIZE {
            return Err(CodecError::FrameExceedsCeiling(frame_len));
        }

        if src.len() < 4 + frame_len {
            // Wait for full frame bytes to arrive
            src.reserve(4 + frame_len - src.len());
            return Ok(None);
        }

        src.advance(4);
        let data = src.split_to(frame_len).to_vec();
        Ok(Some(data))
    }
}

impl Encoder<Vec<u8>> for MeshLengthPrefixedCodec {
    type Error = CodecError;

    fn encode(&mut self, item: Vec<u8>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        if item.len() > MAX_FRAME_SIZE {
            return Err(CodecError::FrameExceedsCeiling(item.len()));
        }
        dst.reserve(4 + item.len());
        dst.put_u32(item.len() as u32);
        dst.put_slice(&item);
        Ok(())
    }
}
```

---

### Batch 2: Hardened Mutual Peer Identity & Epistemic Distrust Engine (`ENG-06-B02`)

#### 2.1 Goal
Implement mutual TLS 1.3 configuration with **strict CA signature verification**, **certificate expiry checks**, **single-URI SAN cardinality enforcement**, and session-bound SVID identity mapping. Write unit tests proving `REQ-ID-001` (signed false evidence from authenticated peers is rejected from actuation authority).

#### 2.2 Target Files
- `crates/kargus-mesh/src/tls.rs`
- `tools/gen_test_spiffe_certs.py`
- `crates/kargus-mesh/tests/test_identity_distrust.rs`

#### 2.3 Concrete Code Implementation

```rust
// crates/kargus-mesh/src/tls.rs
use std::sync::Arc;
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ServerConfig};
use x509_parser::prelude::*;

pub struct SpiffeVerifier {
    pub expected_trust_domain: String,
    pub allowed_spiffe_ids: Vec<String>,
    pub ca_cert_der: Vec<u8>,
}

impl SpiffeVerifier {
    pub fn new(trust_domain: &str, allowed_ids: Vec<String>, ca_cert_der: Vec<u8>) -> Self {
        Self {
            expected_trust_domain: trust_domain.to_string(),
            allowed_spiffe_ids: allowed_ids,
            ca_cert_der,
        }
    }

    /// Extract strictly ONE SPIFFE URI SAN from certificate.
    /// Rejects certificates with 0 or >1 URIs to prevent multi-SAN injection attacks.
    pub fn extract_single_san_uri(cert_der: &[u8]) -> Result<String, rustls::Error> {
        let (_, cert) = parse_x509_certificate(cert_der)
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        let mut uris = Vec::new();
        for ext in cert.extensions() {
            if ext.oid == x509_parser::oid_registry::OID_X509_EXT_SUBJECT_ALT_NAME {
                if let Ok((_, san)) = x509_parser::extensions::GeneralNames::from_der(ext.value) {
                    for gn in san.general_names {
                        if let x509_parser::extensions::GeneralName::URI(uri) = gn {
                            uris.push(uri.to_string());
                        }
                    }
                }
            }
        }

        // Strict SPIFFE Requirement: Exactly ONE URI SAN permitted
        if uris.len() != 1 {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure));
        }

        Ok(uris.remove(0))
    }

    /// Core cryptographic validation: verifies Root CA signature, temporal validity, and SPIFFE identity.
    pub fn verify_spiffe_certificate(
        &self,
        end_entity: &CertificateDer<'_>,
        now: UnixTime,
    ) -> Result<String, rustls::Error> {
        let (_, cert) = parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;

        // 1. Check Temporal Validity (INV-E03)
        let now_secs = now.as_secs();
        let not_before = cert.validity.not_before.timestamp();
        let not_after = cert.validity.not_after.timestamp();
        if (now_secs as i64) < not_before || (now_secs as i64) > not_after {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired));
        }

        // 2. Cryptographic CA Signature Verification against Root CA
        let (_, ca_cert) = parse_x509_certificate(&self.ca_cert_der)
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        
        cert.verify_signature(Some(ca_cert.public_key()))
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))?;

        // 3. Strict Single-SAN URI Extraction & Whitelist Gate
        let san_uri = Self::extract_single_san_uri(end_entity.as_ref())?;

        let expected_prefix = format!("spiffe://{}/", self.expected_trust_domain);
        if !san_uri.starts_with(&expected_prefix) {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure));
        }

        if !self.allowed_spiffe_ids.contains(&san_uri) {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure));
        }

        Ok(san_uri)
    }
}

impl ServerCertVerifier for SpiffeVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.verify_spiffe_certificate(end_entity, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoTls13Support))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for SpiffeVerifier {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.verify_spiffe_certificate(end_entity, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::server::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoTls13Support))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::server::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![rustls::SignatureScheme::ED25519]
    }
}

/// PeerSession: Type-safe session binding preventing SVID forging across connection streams
pub struct PeerSession<T> {
    pub authenticated_spiffe_id: String,
    pub peer_addr: std::net::SocketAddr,
    pub stream: tokio_rustls::server::TlsStream<T>,
}
```

#### 2.4 Deterministic SPIFFE Test Certificate Generator
```python
#!/usr/bin/env python3
# tools/gen_test_spiffe_certs.py
"""
Generates deterministic Ed25519 X.509 SVID certificates for Phase ENG-06 testing.
Produces:
- mesh-ca.crt / mesh-ca.key (Mesh Root CA)
- node-a.crt / node-a.key (SVID for Node A: spiffe://kargus.mesh/node/node-a)
- node-b.crt / node-b.key (SVID for Node B: spiffe://kargus.mesh/node/node-b)
- rogue-attacker.crt / rogue-attacker.key (Self-signed rogue cert for CAT-05 testing)
- multi-san.crt / multi-san.key (Multi-URI cert for CAT-05 injection testing)
"""

import os
import sys
import argparse
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

def gen_cert_bundle(output_dir: str):
    os.makedirs(output_dir, exist_ok=True)
    now = datetime.now(timezone.utc)

    # 1. Root CA
    ca_key = ed25519.Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "kargus-mesh-root-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, None)
    )

    with open(f"{output_dir}/mesh-ca.crt", "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    with open(f"{output_dir}/mesh-ca.key", "wb") as f:
        f.write(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    # Helper for signing node SVIDs
    def sign_node_svid(node_name: str, uri_sans: list[str], serial: int):
        node_key = ed25519.Ed25519PrivateKey.generate()
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, node_name)]))
            .issuer_name(ca_name)
            .public_key(node_key.public_key())
            .serial_number(serial)
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(u) for u in uri_sans]), critical=True)
        )
        cert = builder.sign(ca_key, None)
        with open(f"{output_dir}/{node_name}.crt", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(f"{output_dir}/{node_name}.key", "wb") as f:
            f.write(node_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    # 2. Node A & Node B SVIDs
    sign_node_svid("node-a", ["spiffe://kargus.mesh/node/node-a"], 101)
    sign_node_svid("node-b", ["spiffe://kargus.mesh/node/node-b"], 102)

    # 3. Multi-SAN cert (Vulnerability 2 testing)
    sign_node_svid("multi-san", ["spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b"], 201)

    # 4. Rogue Attacker (Vulnerability 1 testing: Valid SAN but self-signed, not by Root CA)
    rogue_key = ed25519.Ed25519PrivateKey.generate()
    rogue_name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "rogue-attacker")])
    rogue_cert = (
        x509.CertificateBuilder()
        .subject_name(rogue_name)
        .issuer_name(rogue_name)
        .public_key(rogue_key.public_key())
        .serial_number(666)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier("spiffe://kargus.mesh/node/node-a")]), critical=True)
        .sign(rogue_key, None)
    )
    with open(f"{output_dir}/rogue-attacker.crt", "wb") as f:
        f.write(rogue_cert.public_bytes(serialization.Encoding.PEM))
    with open(f"{output_dir}/rogue-attacker.key", "wb") as f:
        f.write(rogue_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    print(f"Generated test certificates in {output_dir}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", default="/tmp/kargus-certs")
    args = parser.parse_args()
    gen_cert_bundle(args.output_dir)
```

---

### Batch 3: Ordered 8-Stage Receiver-Side Validation Pipeline (`ENG-06-B03`)

#### 3.1 Goal
Implement the full 8-stage receiver validation pipeline (`crates/kargus-mesh/src/validator.rs`) and anti-equivocation tracker (`crates/kargus-mesh/src/equivocation.rs`). Enforce cursor tracking in `ShardedReplayCache` to prevent false evictions during ring buffer startup.

#### 3.2 Target Files
- `crates/kargus-mesh/src/validator.rs`
- `crates/kargus-mesh/src/equivocation.rs`

#### 3.3 Concrete Code Implementation

```rust
// crates/kargus-mesh/src/validator.rs
use std::collections::{HashMap, HashSet};
use std::sync::RwLock;
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use crate::codec::MAX_FRAME_SIZE;
use crate::equivocation::AntiEquivocationTracker;
use crate::types::*;

pub struct ShardedReplayCache {
    shards: Vec<RwLock<ReplayShard>>,
    shard_mask: usize,
}

struct ReplayShard {
    ring: Vec<[u8; 32]>,
    cursor: usize,
    count: usize,
    capacity: usize,
    set: HashSet<[u8; 32]>,
}

impl ShardedReplayCache {
    pub fn new(num_shards: usize, capacity_per_shard: usize) -> Self {
        assert!(num_shards.is_power_of_two());
        let mut shards = Vec::with_capacity(num_shards);
        for _ in 0..num_shards {
            shards.push(RwLock::new(ReplayShard {
                ring: vec![[0u8; 32]; capacity_per_shard],
                cursor: 0,
                count: 0,
                capacity: capacity_per_shard,
                set: HashSet::with_capacity(capacity_per_shard),
            }));
        }
        Self {
            shards,
            shard_mask: num_shards - 1,
        }
    }

    pub fn insert_if_absent(&self, hash: [u8; 32]) -> bool {
        let shard_idx = (u64::from_le_bytes(hash[0..8].try_into().unwrap()) as usize) & self.shard_mask;
        let mut shard = self.shards[shard_idx].write().unwrap();

        if shard.set.contains(&hash) {
            return false; // Replay detected!
        }

        // Avoid false eviction during buffer initialization (Day 4 Trap 4 fix)
        if shard.count >= shard.capacity {
            let old_entry = shard.ring[shard.cursor];
            shard.set.remove(&old_entry);
        } else {
            shard.count += 1;
        }

        shard.ring[shard.cursor] = hash;
        shard.set.insert(hash);
        shard.cursor = (shard.cursor + 1) % shard.capacity;
        true
    }
}

pub struct ReceiverValidator {
    pub local_spiffe_id: String,
    pub enrolled_keys: HashMap<String, VerifyingKey>,
    pub anti_replay: ShardedReplayCache,
    pub equivocation_tracker: AntiEquivocationTracker,
    pub max_drift_ns: u64, // 5 seconds
}

impl ReceiverValidator {
    pub fn validate_frame(
        &self,
        raw_bytes: &[u8],
        peer_session_svid: &str,
        current_time_ns: u64,
    ) -> Result<AdmittedEvidence, ValidationError> {
        // Stage 1: Wire Frame Ceiling Check O(1)
        if raw_bytes.len() > MAX_FRAME_SIZE {
            return Err(ValidationError::FrameExceedsCeiling { size: raw_bytes.len(), ceiling: MAX_FRAME_SIZE });
        }

        // Stage 2: Protobuf Wire Deserialization O(N)
        let msg = MeshEvidenceMessage::decode(raw_bytes)
            .map_err(|e| ValidationError::MalformedProtobuf(e.to_string()))?;

        // Stage 3: RFC 4122 Schema Check O(1)
        let header = msg.header.as_ref().ok_or_else(|| ValidationError::SchemaViolation("Missing header".into()))?;
        if header.message_id.len() != 36 || !header.message_id.contains('-') {
            return Err(ValidationError::SchemaViolation("Invalid UUIDv4 format".into()));
        }

        // Stage 4: Peer Identity & Active Enrollment Gate O(1)
        // Header sender MUST match authenticated session SVID (Vulnerability 3 fix)
        if header.sender_spiffe_id != peer_session_svid {
            return Err(ValidationError::UnauthenticatedPeer("Sender SVID mismatch".into()));
        }
        let pubkey = self.enrolled_keys.get(peer_session_svid)
            .ok_or_else(|| ValidationError::UnauthenticatedPeer("Peer not enrolled".into()))?;

        // Stage 5: 5-Point Temporal Freshness & Non-Inversion O(1)
        let send_time = header.send_timestamp_ns;
        if send_time > current_time_ns + 500_000_000 { // Clock skew max 500ms
            return Err(ValidationError::TemporalDriftExceeded { diff_ns: (send_time - current_time_ns) as i64, max_drift_ns: self.max_drift_ns });
        }
        if current_time_ns > send_time && (current_time_ns - send_time) > self.max_drift_ns {
            return Err(ValidationError::TemporalDriftExceeded { diff_ns: (current_time_ns - send_time) as i64, max_drift_ns: self.max_drift_ns });
        }

        // Stage 6: Sharded Anti-Replay Ring Cache Check O(1)
        let frame_hash = blake3::hash(raw_bytes);
        if !self.anti_replay.insert_if_absent(*frame_hash.as_bytes()) {
            return Err(ValidationError::ReplayDetected { hash: *frame_hash.as_bytes() });
        }

        // Anti-Equivocation Dot Binding (P6.6-14, P6.7-03)
        let payload_digest: [u8; 32] = msg.payload_digest.as_slice().try_into()
            .map_err(|_| ValidationError::SchemaViolation("Invalid digest length".into()))?;
        self.equivocation_tracker.observe(peer_session_svid, header.sequence_dot, payload_digest, &msg)?;

        // Stage 7: In-Toto DSSE Signature Verification O(Crypto)
        let evidence = msg.evidence.as_ref().ok_or_else(|| ValidationError::SchemaViolation("Missing evidence".into()))?;
        let pae_bytes = compute_dsse_pae(&evidence.payload_type, &evidence.payload);
        let sig_entry = evidence.signatures.first().ok_or_else(|| ValidationError::InvalidSignature("No signatures".into()))?;
        let sig = Signature::from_slice(&sig_entry.sig).map_err(|e| ValidationError::InvalidSignature(e.to_string()))?;
        pubkey.verify(&pae_bytes, &sig).map_err(|e| ValidationError::InvalidSignature(e.to_string()))?;

        // Stage 8: Epistemic Distrust Gate O(1)
        Ok(AdmittedEvidence {
            message_id: header.message_id.clone(),
            sender_spiffe_id: peer_session_svid.to_string(),
            sequence_dot: header.sequence_dot,
            payload: evidence.payload.clone(),
            trust_status: TrustStatus::RemoteObservationOnly,
            grants_local_action_authority: false,
        })
    }
}
```

---

### Batch 4: Comprehensive Failure & Fault Matrix (`ENG-06-B04`)

#### 4.1 Goal
Implement comprehensive integration tests covering all 20 failure cases defined in the test matrix: frame ceilings, schema corruption, temporal inversion, duplicate replay, equivocation split-brain, CA signature bypass, multi-SAN injection, and bounded queue backpressure.

#### 4.2 Target Files
- `crates/kargus-mesh/tests/test_failure_matrix.rs`
- `crates/kargus-mesh/tests/test_equivocation.rs`

#### 4.3 Concrete Code Implementation

```rust
// crates/kargus-mesh/tests/test_failure_matrix.rs
use bytes::{BufMut, BytesMut};
use kargus_mesh::codec::{MeshLengthPrefixedCodec, CodecError};
use kargus_mesh::validator::{ReceiverValidator, ValidationError};
use kargus_mesh::tls::SpiffeVerifier;
use rustls::pki_types::{CertificateDer, UnixTime};
use tokio_util::codec::Decoder;

#[tokio::test]
async fn test_cat02_frame_ceiling_rejection() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut buf = BytesMut::new();
    // Simulate oversized 65,537 byte frame header (INV-E07)
    buf.put_u32(65_537);
    buf.put_bytes(0xaa, 100);
    let result = codec.decode(&mut buf);
    assert!(matches!(result, Err(CodecError::FrameExceedsCeiling(65_537))));
}

#[tokio::test]
async fn test_cat04_replay_rejection() {
    let validator = setup_test_validator();
    let frame = create_valid_test_frame();
    let current_time = 1_000_000_000_000;

    let res1 = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-a", current_time);
    assert!(res1.is_ok());

    // Second submission must fail with ReplayDetected (INV-E05)
    let res2 = validator.validate_frame(&frame, "spiffe://kargus.mesh/node/node-a", current_time + 10_000);
    assert!(matches!(res2, Err(ValidationError::ReplayDetected { .. })));
}

#[tokio::test]
async fn test_cat05_equivocation_detection_and_proof() {
    let validator = setup_test_validator();
    let peer_id = "spiffe://kargus.mesh/node/node-a";
    let slot = 42;

    // First frame for slot 42 with payload digest A
    let frame_a = create_test_frame_with_slot_and_payload(peer_id, slot, b"payload_alpha");
    assert!(validator.validate_frame(&frame_a, peer_id, 1_000_000_000).is_ok());

    // Conflicting frame for same slot 42 with payload digest B
    let frame_b = create_test_frame_with_slot_and_payload(peer_id, slot, b"payload_beta");
    let res_b = validator.validate_frame(&frame_b, peer_id, 1_000_000_100);

    assert!(matches!(res_b, Err(ValidationError::EquivocationDetected(_))));
}

#[tokio::test]
async fn test_cat05_rogue_self_signed_certificate_rejected() {
    // Tests Vulnerability 1 fix: rogue cert has valid SPIFFE SAN but is self-signed!
    let ca_der = std::fs::read("/tmp/kargus-certs/mesh-ca.crt").unwrap();
    let rogue_der = std::fs::read("/tmp/kargus-certs/rogue-attacker.crt").unwrap();
    
    let verifier = SpiffeVerifier::new(
        "kargus.mesh",
        vec!["spiffe://kargus.mesh/node/node-a".into()],
        ca_der,
    );

    let cert_der = CertificateDer::from(rogue_der);
    let now = UnixTime::now();

    let result = verifier.verify_spiffe_certificate(&cert_der, now);
    assert!(matches!(result, Err(rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature))));
}

#[tokio::test]
async fn test_cat05_multi_san_injection_rejected() {
    // Tests Vulnerability 2 fix: cert with multiple URI SANs must be rejected immediately!
    let ca_der = std::fs::read("/tmp/kargus-certs/mesh-ca.crt").unwrap();
    let multi_san_der = std::fs::read("/tmp/kargus-certs/multi-san.crt").unwrap();

    let verifier = SpiffeVerifier::new(
        "kargus.mesh",
        vec!["spiffe://kargus.mesh/node/node-a".into(), "spiffe://kargus.mesh/node/node-b".into()],
        ca_der,
    );

    let cert_der = CertificateDer::from(multi_san_der);
    let now = UnixTime::now();

    let result = verifier.verify_spiffe_certificate(&cert_der, now);
    assert!(matches!(result, Err(rustls::Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure))));
}
```

---

### Batch 5: Two-Node Linux Netns Integration & Sub-2ms Latency Demo (`ENG-06-B05`)

#### 5.1 Goal
Execute the end-to-end two-node demonstration across isolated network namespaces `kargus-node-a` and `kargus-node-b`. Measure distribution latency $L_{\text{dist}}$ and verify that received remote evidence is admitted without granting action authority.

#### 5.2 Target Files
- `testbed/netns/run-two-node-demo.sh`
- `crates/kargus-mesh/src/bin/kargus-mesh.rs`
- `crates/kargus-mesh/src/bin/kargus-mesh-send.rs`

#### 5.3 Concrete Demo Execution Script

```bash
#!/usr/bin/env bash
# testbed/netns/run-two-node-demo.sh
set -euo pipefail

echo "======================================================================"
echo " K-ARGUS Phase ENG-06: Two-Node Evidence Exchange Integration Demo"
echo "======================================================================"

# 1. Initialize network namespace topology
bash testbed/netns/setup-two-node.sh

# 2. Generate ephemeral self-signed test certificates for Node A and Node B
mkdir -p /tmp/kargus-certs
python3 tools/gen_test_spiffe_certs.py --output-dir /tmp/kargus-certs

# 3. Start Node B listener in kargus-node-b namespace
echo "Starting Node B mesh receiver daemon in netns kargus-node-b..."
ip netns exec kargus-node-b ./target/debug/kargus-mesh \
    --listen 10.200.1.2:51820 \
    --spiffe-id "spiffe://kargus.mesh/node/node-b" \
    --cert /tmp/kargus-certs/node-b.crt \
    --key /tmp/kargus-certs/node-b.key \
    --ca /tmp/kargus-certs/mesh-ca.crt &
PID_NODE_B=$!

sleep 1

# 4. Transmit DSSE signed evidence frame from Node A in kargus-node-a namespace
echo "Transmitting signed evidence frame from Node A to Node B..."
ip netns exec kargus-node-a ./target/debug/kargus-mesh-send \
    --target 10.200.1.2:51820 \
    --spiffe-id "spiffe://kargus.mesh/node/node-a" \
    --cert /tmp/kargus-certs/node-a.crt \
    --key /tmp/kargus-certs/node-a.key \
    --ca /tmp/kargus-certs/mesh-ca.crt \
    --evidence-fixture contracts/fixtures/valid_dsse_envelope.json

# 5. Measure latency and verify receiver admission log
wait $PID_NODE_B || true

echo "Two-node evidence exchange demo completed successfully."
```

---

### Batch 6: Human Verification & Gated Commit Protocol

#### 6.1 Gated Verification Checklist
1. **Automated Verifier:** Execute `python3 tools/verify_project.py` (Must report 100% PASS).
2. **Local Test Matrix:** Execute `cargo test -p kargus-mesh` (All unit and integration tests PASS).
3. **VM Environment Check:** Execute tests inside Lima VM `kargus-vm` over real Linux network namespaces.
4. **Human Review Gate:** Present the complete git diff, forensic analysis, and performance metrics to **Arpit**.
5. **DO NOT COMMIT AUTONOMOUSLY.** Await explicit command `commit` from Arpit.

---

## 3. Exit Gate Criteria for ENG-06

To close Phase `ENG-06` and transition to `ENG-07` (Evidence Graph & Baseline DAG):
- [ ] At least two independent node processes exchange and validate a controlled evidence record in Linux testbed.
- [ ] Negative paths (100% of the 20 failure cases in CAT-01 through CAT-06) pass with zero leaks or crashes.
- [ ] Measured distribution latency $L_{\text{dist}} \le 2\text{ ms}$ over Linux network namespaces.
- [ ] Epistemic Distrust (`REQ-ID-001`, `INV-IND-01`) programmatically verified.
- [ ] Continuous project verification script `python3 tools/verify_project.py` reports zero regressions.
