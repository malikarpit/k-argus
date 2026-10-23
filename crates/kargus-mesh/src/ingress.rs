// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # ingress.rs
//! Credential-Checked Local Observer to Mesh Gateway Ingress Listener.
//! Conforms to Phase C06 Batch C06-B02, ADR-0006, and Invariant INV-E07.
//!
//! Provides a bounded Unix Domain Socket ingress for Zone 1 observation evidence,
//! ensuring that mesh peer fanout and remote peer partitions NEVER block local observation.

use crate::codec::MAX_FRAME_SIZE;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

pub const DEFAULT_MAX_INGRESS_QUEUE_CAPACITY: usize = 4096;

#[derive(Debug, Default)]
pub struct LocalObserverIngressMetrics {
    pub frames_received: AtomicU64,
    pub frames_admitted: AtomicU64,
    pub frames_dropped_queue_full: AtomicU64,
    pub connections_accepted: AtomicU64,
    pub connections_rejected_uid: AtomicU64,
}

pub struct LocalObserverIngress {
    socket_path: PathBuf,
    metrics: Arc<LocalObserverIngressMetrics>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
}

impl LocalObserverIngress {
    pub fn metrics(&self) -> Arc<LocalObserverIngressMetrics> {
        Arc::clone(&self.metrics)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Binds the local observer ingress socket, authenticating connecting peers via OS peer credentials.
    pub async fn bind(
        socket_path: impl Into<PathBuf>,
        allowed_observer_uid: Option<u32>,
        queue_capacity: usize,
    ) -> io::Result<(Self, mpsc::Receiver<Vec<u8>>)> {
        let socket_path = socket_path.into();
        let queue_capacity = if queue_capacity > 0 && queue_capacity <= 65536 {
            queue_capacity
        } else {
            DEFAULT_MAX_INGRESS_QUEUE_CAPACITY
        };

        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Test if an existing socket is alive or dead orphan
        if socket_path.exists() {
            let is_orphan = match UnixStream::connect(&socket_path).await {
                Ok(_) => false, // Active listener exists!
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => true,
                Err(_) => false,
            };
            if is_orphan {
                let _ = std::fs::remove_file(&socket_path);
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "Socket address {} is already in use by a live process",
                        socket_path.display()
                    ),
                ));
            }
        }

        let listener = UnixListener::bind(&socket_path)?;
        // Restrict socket permissions to 0660
        let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660));

        let (queue_tx, queue_rx) = mpsc::channel(queue_capacity);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let metrics = Arc::new(LocalObserverIngressMetrics::default());
        let metrics_task = Arc::clone(&metrics);
        let s_path = socket_path.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        match accept_res {
                            Ok((stream, _)) => {
                                metrics_task.connections_accepted.fetch_add(1, Ordering::Relaxed);
                                if let Some(expected_uid) = allowed_observer_uid {
                                    if let Err(e) = kargus_common::verify_socket_peer_credentials(stream.as_raw_fd(), expected_uid) {
                                        metrics_task.connections_rejected_uid.fetch_add(1, Ordering::Relaxed);
                                        eprintln!("[MESH-INGRESS] Rejected unauthorized observer connection: {e}");
                                        continue;
                                    }
                                }

                                let q_tx = queue_tx.clone();
                                let m_conn = Arc::clone(&metrics_task);
                                tokio::spawn(async move {
                                    Self::handle_client(stream, q_tx, m_conn).await;
                                });
                            }
                            Err(e) => {
                                eprintln!("[MESH-INGRESS] Error accepting observer connection: {e}");
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&s_path);
        });

        Ok((
            Self {
                socket_path,
                metrics,
                shutdown_tx: Some(shutdown_tx),
            },
            queue_rx,
        ))
    }

    async fn handle_client(
        mut stream: UnixStream,
        queue_tx: mpsc::Sender<Vec<u8>>,
        metrics: Arc<LocalObserverIngressMetrics>,
    ) {
        let mut len_buf = [0u8; 4];
        loop {
            // Read 4-byte big-endian length prefix
            match stream.read_exact(&mut len_buf).await {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(_) => break,
            }

            let frame_len = u32::from_be_bytes(len_buf) as usize;
            if frame_len == 0 || frame_len > MAX_FRAME_SIZE {
                eprintln!(
                    "[MESH-INGRESS] Oversized or empty frame ({frame_len} bytes) from observer; disconnecting"
                );
                break;
            }

            let mut frame = vec![0u8; frame_len];
            if stream.read_exact(&mut frame).await.is_err() {
                break;
            }

            metrics.frames_received.fetch_add(1, Ordering::Relaxed);

            // Bounded non-blocking try_send into queue
            match queue_tx.try_send(frame) {
                Ok(()) => {
                    metrics.frames_admitted.fetch_add(1, Ordering::Relaxed);
                    // Send 4-byte ACK_OK ([0, 0, 0, 0])
                    let ack = 0u32.to_be_bytes();
                    if stream.write_all(&ack).await.is_err() {
                        break;
                    }
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    metrics
                        .frames_dropped_queue_full
                        .fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "[MESH-INGRESS-SATURATED] Ingress queue saturated; signaling backpressure to local observer"
                    );
                    // Send 4-byte backpressure rejection ACK (status 9 = MESH_STATUS_REJECTED_QUEUE_SATURATED)
                    let nack = 9u32.to_be_bytes();
                    let _ = stream.write_all(&nack).await;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    break;
                }
            }
        }
    }
}

impl Drop for LocalObserverIngress {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}
