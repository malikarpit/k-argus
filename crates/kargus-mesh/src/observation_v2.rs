// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Canonical, bounded outer codec for proto/kargus/v2/mesh_observation.proto.
//! Decoding borrows exact inner bytes. It is not signature verification, inner
//! observation admission, clock certification or permission to execute an action.
//! The complete mesh frame must still fit MAX_FRAME_SIZE after DSSE/transport.

// Shared with the original signer without importing a transport daemon.
pub use kargus_protocol::observation_v2::*;
