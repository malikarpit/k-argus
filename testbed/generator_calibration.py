#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

import sys
from pathlib import Path

PACER_SCRIPT = Path(__file__).resolve().parent / "pacer" / "generator_calibration.py"
exec(PACER_SCRIPT.read_text(), globals())
