#!/usr/bin/env bash
# testbed/lima/vm-env.sh — Environment configuration for isolated K-ARGUS Linux VM
# Confines all Lima state, disks, sockets, and mounts strictly to the k-mesh workspace.

export LIMA_HOME="/Users/arpit/projects/k-mesh/.lima"
export PATH="/opt/homebrew/bin:$PATH"
export KARGUS_VM_NAME="kargus-vm"
export KARGUS_VM_CONFIG="/Users/arpit/projects/k-mesh/testbed/lima/kargus-vm.yaml"
export KARGUS_WORKSPACE_MOUNT="/workspace/k-mesh"

echo "K-ARGUS Isolated VM Environment Configured:"
echo "  LIMA_HOME:             $LIMA_HOME"
echo "  VM Name:               $KARGUS_VM_NAME"
echo "  Mounted Project Path:  $KARGUS_WORKSPACE_MOUNT (Isolated to /Users/arpit/projects/k-mesh)"
echo "  Host Access Boundary:  Strictly limited to k-mesh folder (Zero host ~ home access)"
