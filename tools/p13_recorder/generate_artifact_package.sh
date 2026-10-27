#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
#
# K-ARGUS Turnkey Clean-Room Reproducibility Bundle Packager & Validator.
# Phase ENG-16, Exit Gate 10, ADR-0001, ADR-0012, ADR-0013, ADR-0016.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKSPACE="$(cd "${SCRIPT_DIR}/../.." && pwd)"
DIST_DIR="${WORKSPACE}/dist"
VERSION="v0.4.0"
BUNDLE_NAME="kargus-reproducibility-${VERSION}"
BUNDLE_ARCHIVE="${DIST_DIR}/${BUNDLE_NAME}.tar.gz"

log_info() {
    echo -e "\033[1;34m[*] $1\033[0m"
}

log_pass() {
    echo -e "\033[1;32m[✓] $1\033[0m"
}

log_fail() {
    echo -e "\033[1;31m[✗] $1\033[0m"
}

compute_sha256() {
    local file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}'
    else
        python3 -c "import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], 'rb').read()).hexdigest())" "$file"
    fi
}

validate_bundle() {
    local archive_path="${1:-${BUNDLE_ARCHIVE}}"
    if [[ ! -f "${archive_path}" ]]; then
        log_fail "Bundle archive not found: ${archive_path}"
        exit 1
    fi

    log_info "Validating clean-room reproducibility bundle: ${archive_path}"
    local tmp_dir
    tmp_dir="$(mktemp -d)"

    tar -xzf "${archive_path}" -C "${tmp_dir}"
    local root_dir="${tmp_dir}/${BUNDLE_NAME}"

    if [[ ! -d "${root_dir}" ]]; then
        rm -rf "${tmp_dir}"
        log_fail "Archive root directory missing: ${root_dir}"
        exit 1
    fi

    if [[ ! -f "${root_dir}/MANIFEST.json" ]]; then
        rm -rf "${tmp_dir}"
        log_fail "Archive missing cryptographic MANIFEST.json"
        exit 1
    fi

    log_info "Verifying cryptographic checksums from MANIFEST.json..."

    # Parse and check manifest entries using python
    local val_status=0
    python3 -c '
import json, os, sys, hashlib

root_dir = sys.argv[1]
manifest_file = os.path.join(root_dir, "MANIFEST.json")

with open(manifest_file, "r") as f:
    manifest = json.load(f)

files_map = manifest.get("files", {})
failures = 0
checked = 0

for rel_path, expected_hash in files_map.items():
    if rel_path == "MANIFEST.json":
        continue
    full_path = os.path.join(root_dir, rel_path)
    if not os.path.isfile(full_path):
        print(f"[✗] Missing bundled file: {rel_path}")
        failures += 1
        continue
    
    with open(full_path, "rb") as bf:
        actual_hash = hashlib.sha256(bf.read()).hexdigest()
    
    if actual_hash != expected_hash:
        print(f"[✗] Checksum mismatch for {rel_path}: expected={expected_hash}, actual={actual_hash}")
        failures += 1
    else:
        checked += 1

if failures > 0:
    print(f"Validation failed: {failures} mismatches out of {len(files_map)} files")
    sys.exit(1)
else:
    print(f"[✓] All {checked} bundled files cryptographically verified against manifest")
    sys.exit(0)
' "${root_dir}" || val_status=$?

    rm -rf "${tmp_dir}"

    if [[ ${val_status} -ne 0 ]]; then
        log_fail "Cryptographic manifest validation failed!"
        exit 1
    fi

    log_pass "Clean-room reproducibility bundle validation SUCCESSFUL: ${archive_path}"
}

package_bundle() {
    log_info "Packaging K-ARGUS Clean-Room Reproducibility Bundle (${VERSION})..."
    mkdir -p "${DIST_DIR}"

    local staging_dir
    staging_dir="$(mktemp -d)"
    local target_root="${staging_dir}/${BUNDLE_NAME}"
    mkdir -p "${target_root}"

    # 1. Copy frozen source directories
    log_info "Staging monorepo sources..."
    mkdir -p "${target_root}/src"
    cp -R "${WORKSPACE}/crates" "${target_root}/src/"
    cp -R "${WORKSPACE}/services" "${target_root}/src/"
    cp -R "${WORKSPACE}/kernel" "${target_root}/src/"
    cp -R "${WORKSPACE}/proto" "${target_root}/src/"
    cp -R "${WORKSPACE}/contracts" "${target_root}/src/"

    # Remove temporary build artifacts if any
    rm -rf "${target_root}/src/services/kargus-assess/build"
    rm -rf "${target_root}/src/services/kargus-assess/build-linux"
    rm -rf "${target_root}/src/services/kargus-assess/.cache"

    # 2. Copy configurations and deployment assets
    log_info "Staging system configurations..."
    mkdir -p "${target_root}/config"
    cp -R "${WORKSPACE}/deploy" "${target_root}/config/"

    # 3. Copy tooling and testbed
    log_info "Staging verification oracles and testbeds..."
    mkdir -p "${target_root}/tools"
    cp "${WORKSPACE}/tools/verify_project.py" "${target_root}/tools/"
    if [[ -d "${WORKSPACE}/tools/release" ]]; then
        cp -R "${WORKSPACE}/tools/release" "${target_root}/tools/"
    fi
    if [[ -d "${WORKSPACE}/tools/p13_recorder" ]]; then
        cp -R "${WORKSPACE}/tools/p13_recorder" "${target_root}/tools/"
    fi

    mkdir -p "${target_root}/testbed"
    cp -R "${WORKSPACE}/testbed/scripts" "${target_root}/testbed/"
    if [[ -d "${WORKSPACE}/testbed/netns" ]]; then
        cp -R "${WORKSPACE}/testbed/netns" "${target_root}/testbed/"
    fi
    if [[ -d "${WORKSPACE}/testbed/manifests" ]]; then
        cp -R "${WORKSPACE}/testbed/manifests" "${target_root}/testbed/"
    fi
    if [[ -d "${WORKSPACE}/testbed/configs" ]]; then
        cp -R "${WORKSPACE}/testbed/configs" "${target_root}/testbed/"
    fi
    if [[ -d "${WORKSPACE}/testbed/results/runs" ]]; then
        mkdir -p "${target_root}/testbed/results"
        cp -R "${WORKSPACE}/testbed/results/runs" "${target_root}/testbed/results/"
    fi

    # 4. Copy packaging manifests
    if [[ -d "${WORKSPACE}/package" ]]; then
        mkdir -p "${target_root}/package"
        cp -R "${WORKSPACE}/package/debian" "${target_root}/package/"
        cp -R "${WORKSPACE}/package/rpm" "${target_root}/package/"
        cp "${WORKSPACE}/package/Makefile" "${target_root}/package/"
    fi

    # 5. Copy root project files
    cp "${WORKSPACE}/Cargo.toml" "${target_root}/"
    cp "${WORKSPACE}/rust-toolchain.toml" "${target_root}/"
    cp "${WORKSPACE}/Makefile" "${target_root}/"
    cp "${WORKSPACE}/README.md" "${target_root}/"
    cp "${WORKSPACE}/LICENSE" "${target_root}/" 2>/dev/null || true

    # 6. Copy Release Decision if present
    if [[ -f "${WORKSPACE}/RELEASE_DECISION.json" ]]; then
        cp "${WORKSPACE}/RELEASE_DECISION.json" "${target_root}/"
    fi

    # 7. Generate clean-room reproduction script
    log_info "Generating turnkey run_cleanroom_repro.sh..."
    cat > "${target_root}/run_cleanroom_repro.sh" << 'EOF'
#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Turnkey Clean-Room Reproduction Runner
set -euo pipefail

echo "=== K-ARGUS Clean-Room Independent Reproduction ==="
echo "Host Kernel: $(uname -r)"
echo "Architecture: $(uname -m)"

echo "[*] Step 1: Running Repository Verifier (987 formal invariants)..."
python3 tools/verify_project.py

echo "[*] Step 2: Running Continuous State Drift Suite (100 trials)..."
python3 testbed/scripts/test_continuous_drift.py --trials 100

echo "=========================================================="
echo "✔ Clean-room reproduction completed with 100% pass rate!"
echo "=========================================================="
EOF
    chmod +x "${target_root}/run_cleanroom_repro.sh"

    # 8. Compute MANIFEST.json
    log_info "Computing cryptographic MANIFEST.json..."
    python3 -c '
import json, os, sys, hashlib, subprocess

target_root = sys.argv[1]
version = sys.argv[2]

try:
    commit_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL).decode().strip()
except Exception:
    commit_sha = "RELEASE-CLEAN-TREE"

manifest = {
    "project": "K-ARGUS",
    "version": version,
    "git_commit": commit_sha,
    "hash_algorithm": "SHA-256",
    "files": {}
}

for root, dirs, files in os.walk(target_root):
    for f in sorted(files):
        if f == "MANIFEST.json":
            continue
        full_p = os.path.join(root, f)
        rel_p = os.path.relpath(full_p, target_root)
        with open(full_p, "rb") as bf:
            h = hashlib.sha256(bf.read()).hexdigest()
        manifest["files"][rel_p] = h

with open(os.path.join(target_root, "MANIFEST.json"), "w") as mf:
    json.dump(manifest, mf, indent=2)

file_count = len(manifest["files"])
print(f"[✓] Manifest generated with {file_count} cryptographically hashed assets")
' "${target_root}" "${VERSION}"

    # 9. Create compressed tarball
    log_info "Compressing bundle to ${BUNDLE_ARCHIVE}..."
    tar -czf "${BUNDLE_ARCHIVE}" -C "${staging_dir}" "${BUNDLE_NAME}"
    rm -rf "${staging_dir}"

    local bundle_size
    bundle_size="$(du -h "${BUNDLE_ARCHIVE}" | awk '{print $1}')"
    log_pass "Bundle created: ${BUNDLE_ARCHIVE} (${bundle_size})"
}

main() {
    local mode="package"
    local target_bundle=""

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --package)
                mode="package"
                shift
                ;;
            --validate-bundle)
                mode="validate"
                if [[ $# -gt 1 && ! "$2" =~ ^-- ]]; then
                    target_bundle="$2"
                    shift 2
                else
                    target_bundle="${BUNDLE_ARCHIVE}"
                    shift
                fi
                ;;
            *)
                echo "Unknown option: $1"
                echo "Usage: $0 [--package] [--validate-bundle [archive_path]]"
                exit 1
                ;;
        esac
    done

    if [[ "${mode}" == "package" ]]; then
        package_bundle
        validate_bundle "${BUNDLE_ARCHIVE}"
    elif [[ "${mode}" == "validate" ]]; then
        validate_bundle "${target_bundle}"
    fi
}

main "$@"
