#!/usr/bin/env bash
# testbed/lima/vm-env.sh — Environment configuration for isolated K-ARGUS Linux VM
# Confines all Lima state, disks, sockets, and mounts strictly to the k-mesh workspace.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export LIMA_HOME="${LIMA_HOME:-${REPO_ROOT}/.lima}"
export PATH="/opt/homebrew/bin:$PATH"
export KARGUS_VM_NAME="${KARGUS_VM_NAME:-kargus-vm}"
export KARGUS_VM_CONFIG="${KARGUS_VM_CONFIG:-${REPO_ROOT}/testbed/lima/kargus-vm.yaml}"
export KARGUS_WORKSPACE_MOUNT="${KARGUS_WORKSPACE_MOUNT:-/workspace/k-mesh}"

echo "K-ARGUS Isolated VM Environment Configured:"
echo "  LIMA_HOME:             $LIMA_HOME"
echo "  VM Name:               $KARGUS_VM_NAME"
echo "  Mounted Project Path:  $KARGUS_WORKSPACE_MOUNT (Isolated to ${REPO_ROOT})"
echo "  Host Access Boundary:  Strictly limited to repository folder (Zero host ~ home access)"
