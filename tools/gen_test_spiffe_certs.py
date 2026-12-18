#!/usr/bin/env python3
"""
tools/gen_test_spiffe_certs.py
Generates deterministic Ed25519 X.509 SVID certificates for Phase ENG-06 testing.
Produces:
- mesh-ca.crt / mesh-ca.der / mesh-ca.key (Mesh Root CA)
- node-a.crt / node-a.der / node-a.key (SVID for Node A: spiffe://kargus.mesh/node/node-a)
- node-b.crt / node-b.der / node-b.key (SVID for Node B: spiffe://kargus.mesh/node/node-b)
- rogue-attacker.crt / rogue-attacker.der / rogue-attacker.key (Self-signed rogue cert)
- multi-san.crt / multi-san.der / multi-san.key (Multi-URI cert for injection testing)
"""

import os
import sys

# Auto-fallback: If running under an interpreter without cryptography, re-exec with an interpreter that has it.
try:
    import cryptography
except ImportError:
    if not os.environ.get("_KARGUS_CERT_REEXEC_GUARD"):
        cur_real = os.path.realpath(sys.executable)
        seen = {cur_real}
        candidates = [
            "/opt/homebrew/bin/python3.14",
            "/opt/homebrew/bin/python3.13",
            "/opt/homebrew/bin/python3.12",
            "/opt/homebrew/bin/python3.11",
            "/opt/homebrew/bin/python3",
            "/usr/local/bin/python3",
            "/usr/bin/python3",
        ]
        for candidate in candidates:
            if not os.path.exists(candidate):
                continue
            cand_real = os.path.realpath(candidate)
            if cand_real in seen:
                continue
            seen.add(cand_real)
            # Only re-exec into a candidate that can actually import cryptography.
            import subprocess
            probe = subprocess.run(
                [candidate, "-c", "import cryptography"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if probe.returncode == 0:
                env = os.environ.copy()
                env["_KARGUS_CERT_REEXEC_GUARD"] = "1"
                os.execve(candidate, [candidate] + sys.argv, env)
    sys.stderr.write("Error: Python cryptography module not found and no alternative python3 with cryptography available.\n")
    sys.exit(1)

import argparse
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

def _gen_cert_bundle_impl(output_dir: str, node_count: int = 0):
    # Claim a new private directory atomically. Existing paths (including
    # symlinks) are never authorization to overwrite another fixture's keys.
    os.mkdir(output_dir, mode=0o700)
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
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .sign(ca_key, None)
    )

    with open(f"{output_dir}/mesh-ca.crt", "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    with open(f"{output_dir}/mesh-ca.der", "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.DER))
    with open(f"{output_dir}/mesh-ca.key", "wb") as f:
        f.write(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    os.chmod(f"{output_dir}/mesh-ca.key", 0o600)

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
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(u) for u in uri_sans]), critical=True)
        )
        cert = builder.sign(ca_key, None)
        with open(f"{output_dir}/{node_name}.crt", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(f"{output_dir}/{node_name}.der", "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.DER))
        with open(f"{output_dir}/{node_name}.key", "wb") as f:
            f.write(node_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(f"{output_dir}/{node_name}.key", 0o600)
        with open(f"{output_dir}/{node_name}.pub", "wb") as f:
            f.write(node_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        raw_key_path = f"{output_dir}/{node_name}.raw.key"
        with open(raw_key_path, "wb") as f:
            f.write(node_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
        os.chmod(raw_key_path, 0o600)

    # 2. Node A & Node B SVIDs (legacy two-node support)
    sign_node_svid("node-a", ["spiffe://kargus.mesh/node/node-a"], 101)
    sign_node_svid("node-b", ["spiffe://kargus.mesh/node/node-b"], 102)

    # 3. Multi-SAN cert (Vulnerability 2 testing: multiple URIs in SAN)
    sign_node_svid("multi-san", ["spiffe://kargus.mesh/node/node-a", "spiffe://kargus.mesh/node/node-b"], 201)

    # 4. Rogue Attacker (Vulnerability 1 testing: Valid SAN but self-signed)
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
    with open(f"{output_dir}/rogue-attacker.der", "wb") as f:
        f.write(rogue_cert.public_bytes(serialization.Encoding.DER))
    with open(f"{output_dir}/rogue-attacker.key", "wb") as f:
        f.write(rogue_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with open(f"{output_dir}/rogue-attacker.pub", "wb") as f:
        f.write(rogue_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    raw_rogue_key_path = f"{output_dir}/rogue-attacker.raw.key"
    with open(raw_rogue_key_path, "wb") as f:
        f.write(rogue_key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()))
    os.chmod(raw_rogue_key_path, 0o600)
    os.chmod(f"{output_dir}/rogue-attacker.key", 0o600)

    # 5. Numbered node SVIDs (for N-node mesh testing, e.g. --node-count 10)
    if node_count and node_count > 0:
        for i in range(1, node_count + 1):
            name = f"node-{i}"
            uri = f"spiffe://kargus.mesh/node/{name}"
            sign_node_svid(name, [uri], 300 + i)
        print(f"Generated {node_count} numbered node certificates in {output_dir}")

    print(f"Generated test certificates in {output_dir}")

def gen_cert_bundle(output_dir: str, node_count: int = 0):
    """Wrapper that creates the output directory and generates certificates.
    
    Args:
        output_dir: Path to create and populate with certificates.
        node_count: If > 0, also generate node-1..node-N numbered SVIDs.
    """
    _gen_cert_bundle_impl(output_dir, node_count)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--node-count", type=int, default=0,
                        help="Generate numbered node SVIDs (node-1..node-N) for N-node mesh testing")
    args = parser.parse_args()
    gen_cert_bundle(args.output_dir, args.node_count)
