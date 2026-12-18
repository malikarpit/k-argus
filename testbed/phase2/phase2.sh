#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
#
# K-ARGUS Phase II Presenter Fixture Entrypoint
# Section 11.2 of .agents/plans/phase-2-demo.md
#
# Usage:
#   bash testbed/phase2/phase2.sh prepare     - Offline validation of caches and source hashes
#   bash testbed/phase2/phase2.sh preflight   - Inspect topology, prerequisites, and test catalogue
#   bash testbed/phase2/phase2.sh start       - Check local port availability and initialize fixture
#   bash testbed/phase2/phase2.sh showcase    - Return simulated incident and bystander outcomes
#   bash testbed/phase2/phase2.sh export      - Write a fixture manifest
#   bash testbed/phase2/phase2.sh stop        - Reset presenter fixture state
#   bash testbed/phase2/phase2.sh test143     - Exercise fixture cycles and report live gate NOT_RUN

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

export PYTHONPATH="${REPO_ROOT}:${PYTHONPATH:-}"

COMMAND="${1:-help}"

case "${COMMAND}" in
    prepare|preflight|start|showcase|export|stop|test143|catalogue)
        python3 "${REPO_ROOT}/testbed/phase2/guest/d25_presenter_fixture_registry.py" "${COMMAND}"
        ;;
    help|--help|-h)
        echo "K-ARGUS Phase II Presenter Fixtures"
        echo "Usage: bash testbed/phase2/phase2.sh [prepare|preflight|start|showcase|export|stop|test143|catalogue]"
        exit 0
        ;;
    *)
        echo "Error: Unknown command '${COMMAND}'" >&2
        echo "Usage: bash testbed/phase2/phase2.sh [prepare|preflight|start|showcase|export|stop|test143|catalogue]" >&2
        exit 1
        ;;
esac
