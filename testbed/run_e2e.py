#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Forwarding stub for testbed/e2e/run_e2e.py."""
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
E2E_RUNNER = REPO_ROOT / "testbed" / "e2e" / "run_e2e.py"

if __name__ == "__main__":
    os.execv(sys.executable, [sys.executable, str(E2E_RUNNER)] + sys.argv[1:])
