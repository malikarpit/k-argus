// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Linux clock-quality sampling for the mesh freshness contract. Kernel quality
//! is a declared trusted bound, not a measurement of physical UTC accuracy.
//! Non-Linux nominal quality must never silently certify this production path.

// Shared with the original signer; no mesh transport is required.
pub use kargus_protocol::clock_sample::*;
