// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! T04 conservative cross-host freshness arithmetic under explicit trusted clock
//! bounds. This module neither authenticates a binding nor certifies UTC accuracy.
//! The receiving gate must verify the original signature, boot/observation binding
//! and all temporal/schema contracts before using it. V1 clocks are not remapped.
//! A persisted checkpoint must be selected by the durable admission owner; copying
//! or rolling back an old checkpoint is not a supported recovery protocol.

// Shared with the original signer without importing a transport daemon.
pub use kargus_protocol::freshness::*;
