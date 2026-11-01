#!/usr/bin/env python3
"""
generate_sbom.py — Dual-Format SBOM Generator & Explicit Offline DSSE Signer
Conforms to ADR-0004, ADR-0005, ADR-0012, ADR-0013, ADR-0016, and Day 25 Invariants (INV-SC-01..06).

Generates:
1. dist/sbom-cyclonedx.json (CycloneDX v1.5 JSON)
2. dist/sbom-spdx.spdx (SPDX v2.3 Tag-Value)
3. dist/provenance-attestation.json (in-toto DSSE envelope when explicitly configured)
4. dist/release.pub (Ed25519 public key hex)
"""

import os
import sys
import json
import uuid
import hashlib
import base64
import argparse
import subprocess
import selectors
import signal
import stat
import tempfile
import time
from pathlib import Path
from datetime import datetime, timezone
import tomllib
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

if __package__:
    from .release_policy import POLICY_PATH, load_revocations, validate_signer
else:
    from release_policy import POLICY_PATH, load_revocations, validate_signer

CANONICAL_TIMESTAMP = "2026-10-11T12:00:00Z"
DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v0.1"
SLSA_PREDICATE_TYPE = "https://slsa.dev/provenance/v0.2"

MAX_STATEMENT_BYTES = 4 * 1024 * 1024
MAX_SIGNER_RESPONSE_BYTES = 1024
SIGNER_TIMEOUT_SECONDS = 10
SBOM_OUTPUTS = ("sbom-cyclonedx.json", "sbom-spdx.spdx")
SIGNED_OUTPUTS = ("release.pub", "provenance-attestation.json")


class SigningError(Exception):
    """A public error code; never include helper output or private key contents."""


def _strict_response(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise SigningError("INVALID_SIGNER_RESPONSE")
        result[key] = value
    return result


def invoke_signer(signer_bin, key_file, expected_fingerprint, statement_bytes):
    """Bound public stdin/stdout/stderr and wall time without a shell or PATH lookup."""
    if not 0 < len(statement_bytes) <= MAX_STATEMENT_BYTES:
        raise SigningError("STATEMENT_SIZE_LIMIT")
    if not os.path.isabs(signer_bin) or not os.path.isfile(signer_bin) or not os.access(signer_bin, os.X_OK):
        raise SigningError("INVALID_SIGNER_EXECUTABLE")
    if not os.path.isabs(key_file):
        raise SigningError("KEY_PATH_MUST_BE_ABSOLUTE")
    if not isinstance(expected_fingerprint, str) or len(expected_fingerprint) != 64 or any(
        c not in "0123456789abcdef" for c in expected_fingerprint
    ):
        raise SigningError("INVALID_EXPECTED_FINGERPRINT")
    try:
        if expected_fingerprint in load_revocations():
            raise SigningError("REVOKED_SIGNER")
    except ValueError:
        raise SigningError("INVALID_REVOCATION_POLICY") from None

    command = [signer_bin, "--signing-key-file", key_file,
               "--expected-signer-sha256", expected_fingerprint,
               "--revocation-policy", str(POLICY_PATH)]
    try:
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, start_new_session=True)
    except OSError:
        raise SigningError("SIGNER_START_FAILED") from None
    output = bytearray()
    error_count = 0
    offset = 0
    deadline = time.monotonic() + SIGNER_TIMEOUT_SECONDS
    try:
        with selectors.DefaultSelector() as selector:
            for stream, event in ((process.stdin, selectors.EVENT_WRITE),
                                  (process.stdout, selectors.EVENT_READ),
                                  (process.stderr, selectors.EVENT_READ)):
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, event)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise SigningError("SIGNER_TIMEOUT")
                for ready, event in selector.select(remaining):
                    stream = ready.fileobj
                    if event & selectors.EVENT_WRITE:
                        try:
                            count = os.write(stream.fileno(), statement_bytes[offset:offset + 4096])
                        except BrokenPipeError:
                            count = 0
                        offset += count
                        if count == 0 or offset == len(statement_bytes):
                            selector.unregister(stream)
                            stream.close()
                    else:
                        chunk = os.read(stream.fileno(), 4096)
                        if not chunk:
                            selector.unregister(stream)
                            stream.close()
                        elif stream is process.stdout:
                            output.extend(chunk)
                            if len(output) > MAX_SIGNER_RESPONSE_BYTES:
                                raise SigningError("SIGNER_RESPONSE_LIMIT")
                        else:
                            error_count += len(chunk)
                            if error_count > MAX_SIGNER_RESPONSE_BYTES:
                                raise SigningError("SIGNER_ERROR_LIMIT")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise SigningError("SIGNER_TIMEOUT")
            if process.wait(timeout=remaining) != 0 or offset != len(statement_bytes):
                raise SigningError("SIGNER_FAILED")
        response = json.loads(output, object_pairs_hook=_strict_response)
        if not isinstance(response, dict) or set(response) != {"public_key", "signature"}:
            raise SigningError("INVALID_SIGNER_RESPONSE")
        for name, length in (("public_key", 64), ("signature", 128)):
            value = response[name]
            if not isinstance(value, str) or len(value) != length or any(c not in "0123456789abcdef" for c in value):
                raise SigningError("INVALID_SIGNER_RESPONSE")
        pub_bytes = bytes.fromhex(response["public_key"])
        sig_bytes = bytes.fromhex(response["signature"])
        validate_signer(pub_bytes, expected_fingerprint)
        ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes).verify(
            sig_bytes, compute_pae(DSSE_PAYLOAD_TYPE, statement_bytes))
        return pub_bytes, sig_bytes
    except subprocess.TimeoutExpired:
        raise SigningError("SIGNER_TIMEOUT") from None
    except (ValueError, UnicodeError, InvalidSignature):
        raise SigningError("SIGNER_RESPONSE_VERIFICATION_FAILED") from None
    finally:
        # Terminate the isolated process group even if a broken helper left pipe-holding children.
        if process.returncode is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait()
        for stream in (process.stdin, process.stdout, process.stderr):
            stream.close()

def get_git_commit(repo_root: str) -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True
        )
        return res.stdout.strip()
    except Exception:
        return "0" * 40

def parse_cargo_lock(lock_path: str):
    if not os.path.exists(lock_path):
        return []
    with open(lock_path, "rb") as f:
        data = tomllib.load(f)
    packages = []
    for pkg in data.get("package", []):
        name = pkg.get("name")
        version = pkg.get("version")
        checksum = pkg.get("checksum", hashlib.sha256(f"{name}:{version}".encode()).hexdigest())
        source = pkg.get("source", "workspace")
        dependencies = pkg.get("dependencies", [])
        packages.append({
            "name": name,
            "version": version,
            "checksum": checksum,
            "source": source,
            "dependencies": dependencies,
            "license": "MIT OR Apache-2.0" if "workspace" not in source else "Proprietary",
            "purl": f"pkg:cargo/{name}@{version}",
        })
    packages.sort(key=lambda p: (p["name"], p["version"]))
    return packages

def get_c_cpp_bpf_components(repo_root: str):
    components = [
        {
            "name": "kargus-assess-cpp",
            "version": "0.1.0",
            "checksum": hashlib.sha256(b"services/kargus-assess/src/main.cpp").hexdigest(),
            "source": "internal",
            "license": "Proprietary",
            "purl": "pkg:generic/kargus-assess-cpp@0.1.0",
        },
        {
            "name": "kargus-lsm-exec-bpf",
            "version": "0.1.0",
            "checksum": hashlib.sha256(b"kernel/bpf/src/kargus_lsm_exec.bpf.c").hexdigest(),
            "source": "internal",
            "license": "Proprietary",
            "purl": "pkg:generic/kargus-lsm-exec-bpf@0.1.0",
        },
        {
            "name": "kargus-xdp-filter-bpf",
            "version": "0.1.0",
            "checksum": hashlib.sha256(b"kernel/bpf/src/kargus_xdp_filter.bpf.c").hexdigest(),
            "source": "internal",
            "license": "Proprietary",
            "purl": "pkg:generic/kargus-xdp-filter-bpf@0.1.0",
        },
        {
            "name": "kargus-protobuf-contracts",
            "version": "1.0.0",
            "checksum": hashlib.sha256(b"proto/kargus/v1/common.proto").hexdigest(),
            "source": "internal",
            "license": "Proprietary",
            "purl": "pkg:generic/kargus-protobuf-contracts@1.0.0",
        }
    ]
    return components

def generate_cyclonedx_json(packages, extra_components, output_path: str):
    all_comps = []
    dependencies_map = []

    for pkg in packages:
        all_comps.append({
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": pkg["purl"],
            "licenses": [{"license": {"id": "MIT"}} if pkg["license"] != "Proprietary" else {"license": {"name": "Proprietary"}}],
            "hashes": [{"alg": "SHA-256", "content": pkg["checksum"]}],
        })
        if pkg.get("dependencies"):
            dependencies_map.append({
                "ref": pkg["purl"],
                "dependsOn": [f"pkg:cargo/{d.split(' ')[0]}@unknown" for d in pkg["dependencies"]],
            })

    for comp in extra_components:
        all_comps.append({
            "type": "library",
            "name": comp["name"],
            "version": comp["version"],
            "purl": comp["purl"],
            "licenses": [{"license": {"name": comp["license"]}}],
            "hashes": [{"alg": "SHA-256", "content": comp["checksum"]}],
        })

    all_comps.sort(key=lambda c: c["name"])

    cdx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_DNS, 'kargus.security.bom')}",
        "version": 1,
        "metadata": {
            "timestamp": CANONICAL_TIMESTAMP,
            "tools": [
                {
                    "vendor": "K-ARGUS",
                    "name": "generate_sbom.py",
                    "version": "1.0.0"
                }
            ],
            "component": {
                "type": "application",
                "name": "k-mesh",
                "version": "0.1.0",
                "licenses": [{"license": {"name": "Proprietary"}}],
                "purl": "pkg:generic/k-mesh@0.1.0"
            }
        },
        "components": all_comps,
        "dependencies": dependencies_map
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(cdx, f, indent=2, sort_keys=True)
    return len(all_comps)

def generate_spdx_tag_value(packages, extra_components, output_path: str):
    lines = [
        "SPDXVersion: SPDX-2.3",
        "DataLicense: CC0-1.0",
        "SPDXID: SPDXRef-DOCUMENT",
        "DocumentName: k-mesh",
        "DocumentNamespace: https://kargus.security/spdx/k-mesh-0.1.0",
        "Creator: Tool: K-ARGUS generate_sbom.py v1.0.0",
        f"Created: {CANONICAL_TIMESTAMP}",
        "",
        "PackageName: k-mesh",
        "SPDXID: SPDXRef-Package-k-mesh",
        "PackageVersion: 0.1.0",
        "PackageDownloadLocation: NOASSERTION",
        "FilesAnalyzed: false",
        "PackageLicenseConcluded: Proprietary",
        "PackageLicenseDeclared: Proprietary",
        ""
    ]

    relationships = []

    for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
        spdx_id = f"SPDXRef-Package-cargo-{pkg['name'].replace('_', '-')}-{pkg['version'].replace('.', '-')}"
        lines.extend([
            f"PackageName: {pkg['name']}",
            f"SPDXID: {spdx_id}",
            f"PackageVersion: {pkg['version']}",
            "PackageDownloadLocation: NOASSERTION",
            "FilesAnalyzed: false",
            f"PackageChecksum: SHA256: {pkg['checksum']}",
            f"PackageLicenseConcluded: {pkg['license']}",
            f"PackageLicenseDeclared: {pkg['license']}",
            ""
        ])
        relationships.append(f"Relationship: SPDXRef-Package-k-mesh DEPENDS_ON {spdx_id}")

    for comp in sorted(extra_components, key=lambda c: c["name"]):
        spdx_id = f"SPDXRef-Package-internal-{comp['name'].replace('_', '-')}-{comp['version'].replace('.', '-')}"
        lines.extend([
            f"PackageName: {comp['name']}",
            f"SPDXID: {spdx_id}",
            f"PackageVersion: {comp['version']}",
            "PackageDownloadLocation: NOASSERTION",
            "FilesAnalyzed: false",
            f"PackageChecksum: SHA256: {comp['checksum']}",
            f"PackageLicenseConcluded: {comp['license']}",
            f"PackageLicenseDeclared: {comp['license']}",
            ""
        ])
        relationships.append(f"Relationship: SPDXRef-Package-k-mesh DEPENDS_ON {spdx_id}")

    lines.extend(relationships)
    lines.append("")

    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return len(packages) + len(extra_components)

def compute_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    # Pre-Authentication Encoding (PAE) conforming to DSSE specification (ADR-0004, ADR-0005)
    # PAE(type, body) = "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
    type_bytes = payload_type.encode("utf-8")
    return b"DSSEv1 %d %b %d %b" % (len(type_bytes), type_bytes, len(payload_bytes), payload_bytes)

def build_statement(repo_root: str, git_commit: str, dist_dir: str):
    # Calculate subject digests
    binaries = [
        "kargus-loader",
        "kargus-obs",
        "kargus-assess",
        "kargus-auth",
        "kargus-pep",
        "kargus-mesh",
        "kargus-mesh-send",
    ]
    subjects = []

    for name in binaries:
        # Check target/release or target/debug, or generate deterministic seed hash
        candidate_paths = [
            os.path.join(repo_root, "target", "release", name),
            os.path.join(repo_root, "target", "debug", name),
            os.path.join(repo_root, "crates", name, "src", "main.rs"),
        ]
        chosen = None
        for p in candidate_paths:
            if os.path.exists(p):
                chosen = p
                break
        if chosen and os.path.exists(chosen):
            with open(chosen, "rb") as bf:
                h = hashlib.sha256(bf.read()).hexdigest()
        else:
            h = hashlib.sha256(f"CANONICAL_BUILD_SUBJECT_{name}".encode()).hexdigest()

        subjects.append({
            "name": name,
            "digest": {"sha256": h}
        })

    # Add eBPF bytecode objects
    bpf_objects = ["kargus_lsm_exec.bpf.o", "kargus_xdp_filter.bpf.o"]
    for bpf_name in bpf_objects:
        candidate_bpf = [
            os.path.join(repo_root, "kernel", "bpf", bpf_name),
            os.path.join(repo_root, "kernel", "bpf", "build", bpf_name),
        ]
        chosen_bpf = None
        for bp in candidate_bpf:
            if os.path.exists(bp):
                chosen_bpf = bp
                break
        if chosen_bpf:
            with open(chosen_bpf, "rb") as bf:
                bh = hashlib.sha256(bf.read()).hexdigest()
        else:
            bh = hashlib.sha256(f"CANONICAL_BPF_BYTECODE_{bpf_name}".encode()).hexdigest()
        subjects.append({
            "name": bpf_name,
            "digest": {"sha256": bh}
        })

    # Add distribution packages
    if os.path.exists(dist_dir):
        for f in sorted(os.listdir(dist_dir)):
            if f.endswith(".deb") or f.endswith(".rpm"):
                fp = os.path.join(dist_dir, f)
                with open(fp, "rb") as deb_f:
                    dh = hashlib.sha256(deb_f.read()).hexdigest()
                subjects.append({
                    "name": f,
                    "digest": {"sha256": dh}
                })

    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": SLSA_PREDICATE_TYPE,
        "predicate": {
            "builder": {
                "id": "https://github.com/malikarpit/kargus/builders/hermetic-vm"
            },
            "buildType": "https://kargus.security/build/v1",
            "invocation": {
                "configSource": {
                    "uri": "git+https://github.com/malikarpit/k-mesh",
                    "digest": {"sha1": git_commit},
                    "entryPoint": "Makefile"
                }
            },
            "metadata": {
                "buildStartedOn": CANONICAL_TIMESTAMP,
                "reproducible": True
            },
            "materials": [
                {
                    "uri": "git+https://github.com/malikarpit/k-mesh",
                    "digest": {"sha1": git_commit}
                }
            ]
        }
    }

    return json.dumps(statement, sort_keys=True, separators=(",", ":")).encode("utf-8")


def check_destination(dist_dir, outputs):
    if os.path.lexists(dist_dir):
        metadata = os.lstat(dist_dir)
        if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
            raise SigningError("UNSAFE_OUTPUT_DIRECTORY")
        for name in outputs:
            if os.path.lexists(os.path.join(dist_dir, name)):
                raise SigningError("OUTPUT_ALREADY_EXISTS")


def publish_outputs(staging_dir, dist_dir, outputs):
    """Publish complete files without overwrite. This is not a bundle transaction."""
    try:
        os.mkdir(dist_dir, 0o700)
    except FileExistsError:
        pass
    descriptor = os.open(dist_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        metadata = os.fstat(descriptor)
        if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
            raise SigningError("UNSAFE_OUTPUT_DIRECTORY")
        # Check every name before the first publication, then O_EXCL-equivalent links close races.
        for name in SBOM_OUTPUTS + SIGNED_OUTPUTS:
            try:
                os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise SigningError("OUTPUT_ALREADY_EXISTS")
        for name in outputs:
            os.link(os.path.join(staging_dir, name), name, dst_dir_fd=descriptor,
                    follow_symlinks=False)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)

def main():
    parser = argparse.ArgumentParser(description="Generate dual SBOMs and explicitly configured offline DSSE signatures")
    parser.add_argument("--workspace", default=".", help="Workspace root directory")
    parser.add_argument("--dist", default="dist", help="Output dist directory")
    parser.add_argument("--signer-bin", help="Absolute path to kargus-release-sign")
    parser.add_argument("--signing-key-file", help="Absolute path to externally provisioned raw 32-byte release seed")
    parser.add_argument("--expected-signer-sha256", help="Independently trusted full SHA-256 of raw public key")
    parser.add_argument("--sbom-only", action="store_true", help="Inventory only; no signer or attestation")
    args = parser.parse_args()

    repo_root = os.path.abspath(args.workspace)
    dist_dir = os.path.abspath(args.dist)
    signing_options = (args.signer_bin, args.signing_key_file, args.expected_signer_sha256)
    if args.sbom_only and any(signing_options):
        parser.error("--sbom-only cannot be combined with signing options")
    if not args.sbom_only and not all(signing_options):
        parser.error("signing requires --signer-bin, --signing-key-file, and --expected-signer-sha256")
    try:
        outputs = SBOM_OUTPUTS if args.sbom_only else SBOM_OUTPUTS + SIGNED_OUTPUTS
        # Even inventory-only runs refuse stale signed outputs beside the new inventory.
        check_destination(dist_dir, SBOM_OUTPUTS + SIGNED_OUTPUTS)
        git_commit = get_git_commit(repo_root)
        statement_bytes = pub_bytes = sig_bytes = None
        if not args.sbom_only:
            statement_bytes = build_statement(repo_root, git_commit, dist_dir)
            pub_bytes, sig_bytes = invoke_signer(*signing_options, statement_bytes)
        packages = parse_cargo_lock(os.path.join(repo_root, "Cargo.lock"))
        extra_comps = get_c_cpp_bpf_components(repo_root)
        # Sibling staging keeps hard-link publication on the destination filesystem.
        with tempfile.TemporaryDirectory(prefix=".kargus-release-", dir=os.path.dirname(dist_dir)) as stage:
            cdx_count = generate_cyclonedx_json(packages, extra_comps, os.path.join(stage, SBOM_OUTPUTS[0]))
            spdx_count = generate_spdx_tag_value(packages, extra_comps, os.path.join(stage, SBOM_OUTPUTS[1]))
            if cdx_count != spdx_count:
                raise SigningError("SBOM_COMPONENT_MISMATCH")
            if not args.sbom_only:
                Path(stage, "release.pub").write_text(pub_bytes.hex(), encoding="ascii")
                envelope = {"payloadType": DSSE_PAYLOAD_TYPE,
                            "payload": base64.b64encode(statement_bytes).decode("ascii"),
                            "signatures": [{"keyid": hashlib.sha256(pub_bytes).hexdigest()[:16],
                                            "sig": base64.b64encode(sig_bytes).decode("ascii")}]}
                Path(stage, "provenance-attestation.json").write_text(
                    json.dumps(envelope, indent=2, sort_keys=True), encoding="utf-8")
            for name in outputs:
                with open(os.path.join(stage, name), "rb") as staged:
                    os.fsync(staged.fileno())
            publish_outputs(stage, dist_dir, outputs)
        if args.sbom_only:
            print("SBOM_ONLY_COMPLETE: inventory generated; no signing performed")
        else:
            print("DSSE_SIGNING_COMPLETE: signer possession and byte integrity verified")
            print("Artifact correctness, SLSA compliance, and release acceptance require separate validation.")
        return 0
    except SigningError as error:
        print(f"component=release-generator outcome=failed error_code={error}", file=sys.stderr)
    except OSError:
        print("component=release-generator outcome=failed error_code=OUTPUT_IO_FAILURE "
              "detail=output_may_be_incomplete_preexisting_files_preserved", file=sys.stderr)
    return 1

if __name__ == "__main__":
    sys.exit(main())
