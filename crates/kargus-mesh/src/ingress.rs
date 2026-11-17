// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # ingress.rs
//! Credential-Checked Local Observer to Mesh Gateway Ingress Listener.
//! Conforms to Phase C06 Batch C06-B02, ADR-0006, and Invariant INV-E07.
//!
//! Provides a bounded Unix Domain Socket ingress for Zone 1 observation evidence,
//! ensuring that mesh peer fanout and remote peer partitions NEVER block local observation.

use crate::codec::MAX_FRAME_SIZE;
use crate::outbound_work::OutboundWorkOwner;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Semaphore};

pub const DEFAULT_MAX_INGRESS_QUEUE_CAPACITY: usize = 4096;
const MAX_CONNECTIONS: usize = 64;
const FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const ACK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
enum QueueSink {
    Volatile(mpsc::Sender<Vec<u8>>),
    Durable {
        queue: mpsc::Sender<[u8; 32]>,
        owner: Arc<OutboundWorkOwner>,
        uid: u32,
    },
}

fn capacity(value: usize) -> usize {
    if value > 0 && value <= 65536 {
        value
    } else {
        DEFAULT_MAX_INGRESS_QUEUE_CAPACITY
    }
}

#[derive(Debug, Default)]
pub struct LocalObserverIngressMetrics {
    pub frames_received: AtomicU64,
    pub frames_admitted: AtomicU64,
    pub frames_dropped_queue_full: AtomicU64,
    pub connections_accepted: AtomicU64,
    pub connections_rejected_uid: AtomicU64,
    pub frames_refused_storage: AtomicU64,
    pub frames_rejected_validation: AtomicU64,
}

pub struct LocalObserverIngress {
    socket_path: PathBuf,
    bound_dev: u64,
    bound_ino: u64,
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

    /// Volatile compatibility/component API: ACK means queue ownership only.
    /// Production callers must use bind_durable for recoverable custody.
    /// Binds the local observer ingress socket, authenticating connecting peers via OS peer credentials.
    pub async fn bind(
        socket_path: impl Into<PathBuf>,
        allowed_observer_uid: Option<u32>,
        queue_capacity: usize,
    ) -> io::Result<(Self, mpsc::Receiver<Vec<u8>>)> {
        let (queue_tx, queue_rx) = mpsc::channel(capacity(queue_capacity));
        let ingress = Self::bind_inner(
            socket_path.into(),
            allowed_observer_uid,
            QueueSink::Volatile(queue_tx),
        )
        .await?;
        Ok((ingress, queue_rx))
    }

    /// Production custody: queue entries are fixed-size work identity
    /// notifications. The durable owner retains original evidence before ACK;
    /// dropping a notification cannot release its pending obligations.
    pub async fn bind_durable(
        socket_path: impl Into<PathBuf>,
        allowed_observer_uid: u32,
        queue_capacity: usize,
        owner: Arc<OutboundWorkOwner>,
    ) -> io::Result<(Self, mpsc::Receiver<[u8; 32]>)> {
        let (queue, receiver) = mpsc::channel(capacity(queue_capacity));
        let ingress = Self::bind_inner(
            socket_path.into(),
            Some(allowed_observer_uid),
            QueueSink::Durable {
                queue,
                owner,
                uid: allowed_observer_uid,
            },
        )
        .await?;
        Ok((ingress, receiver))
    }

    async fn bind_inner(
        socket_path: PathBuf,
        allowed_observer_uid: Option<u32>,
        queue: QueueSink,
    ) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Test if an existing socket is alive or dead orphan with checked inode/type ownership (D08)
        if let Ok(meta) = std::fs::symlink_metadata(&socket_path) {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "Existing path {} is not a socket; refusing to overwrite or unlink",
                        socket_path.display()
                    ),
                ));
            }
            let my_uid = unsafe { libc::geteuid() };
            if meta.uid() != my_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "Existing socket {} is owned by uid {}, not current process uid {}",
                        socket_path.display(),
                        meta.uid(),
                        my_uid
                    ),
                ));
            }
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
        // Restrict socket permissions to 0660 and propagate error
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))?;

        let bound_meta = std::fs::symlink_metadata(&socket_path)?;
        let bound_dev = bound_meta.dev();
        let bound_ino = bound_meta.ino();

        let connection_budget = Arc::new(Semaphore::new(MAX_CONNECTIONS));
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

                                let Ok(connection)=connection_budget.clone().try_acquire_owned() else {continue;};
                                let q_tx = queue.clone();
                                let m_conn = Arc::clone(&metrics_task);
                                tokio::spawn(async move {
                                    let _connection=connection;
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
            safe_unlink_socket(&s_path, bound_dev, bound_ino);
        });

        Ok(Self {
            socket_path,
            bound_dev,
            bound_ino,
            metrics,
            shutdown_tx: Some(shutdown_tx),
        })
    }

    async fn handle_client(
        mut stream: UnixStream,
        queue: QueueSink,
        metrics: Arc<LocalObserverIngressMetrics>,
    ) {
        let mut len_buf = [0u8; 4];
        loop {
            // Read 4-byte big-endian length prefix
            match tokio::time::timeout(FRAME_TIMEOUT, stream.read_exact(&mut len_buf)).await {
                Ok(Ok(_)) => {}
                Ok(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                _ => break,
            }

            let frame_len = u32::from_be_bytes(len_buf) as usize;
            if frame_len == 0 || frame_len > MAX_FRAME_SIZE {
                eprintln!(
                    "[MESH-INGRESS] Oversized or empty frame ({frame_len} bytes) from observer; disconnecting"
                );
                break;
            }

            let mut frame = vec![0u8; frame_len];
            if !matches!(
                tokio::time::timeout(FRAME_TIMEOUT, stream.read_exact(&mut frame)).await,
                Ok(Ok(_))
            ) {
                break;
            }

            metrics.frames_received.fetch_add(1, Ordering::Relaxed);

            // Reserve bounded notification capacity before durable work. The
            // synchronous commit owns the frame until it finishes even if this
            // socket future is cancelled; it cannot ACK before that result.
            let status = match &queue {
                QueueSink::Volatile(queue_tx) => match queue_tx.try_send(frame) {
                    Ok(()) => 0,
                    Err(mpsc::error::TrySendError::Full(_)) => 9,
                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                },
                QueueSink::Durable { queue, owner, uid } => {
                    let permit = match queue.clone().try_reserve_owned() {
                        Ok(permit) => permit,
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            metrics
                                .frames_dropped_queue_full
                                .fetch_add(1, Ordering::Relaxed);
                            if !matches!(
                                tokio::time::timeout(
                                    ACK_TIMEOUT,
                                    stream.write_all(&9u32.to_be_bytes())
                                )
                                .await,
                                Ok(Ok(_))
                            ) {
                                break;
                            }
                            continue;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => break,
                    };
                    let owner = owner.clone();
                    let uid = *uid;
                    match tokio::task::spawn_blocking(move || {
                        let arrival = kargus_common::try_boottime_now_ns()
                            .map_err(crate::outbound_work::OutboundError::Storage)?;
                        let admission = owner.admit(uid, &frame, arrival)?;
                        permit.send(admission.identity);
                        Ok::<(), crate::outbound_work::OutboundError>(())
                    })
                    .await
                    {
                        Ok(Ok(())) => 0,
                        Ok(Err(error)) => {
                            if matches!(
                                error,
                                crate::outbound_work::OutboundError::Storage(_)
                                    | crate::outbound_work::OutboundError::ResourceLimit
                            ) {
                                metrics
                                    .frames_refused_storage
                                    .fetch_add(1, Ordering::Relaxed);
                            } else {
                                metrics
                                    .frames_rejected_validation
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                            error.local_ack_status()
                        }
                        Err(_) => {
                            metrics
                                .frames_refused_storage
                                .fetch_add(1, Ordering::Relaxed);
                            11
                        }
                    }
                }
            };
            if status == 0 {
                metrics.frames_admitted.fetch_add(1, Ordering::Relaxed);
            } else if status == 9 && matches!(&queue, QueueSink::Volatile(_)) {
                metrics
                    .frames_dropped_queue_full
                    .fetch_add(1, Ordering::Relaxed);
            }
            if !matches!(
                tokio::time::timeout(ACK_TIMEOUT, stream.write_all(&status.to_be_bytes())).await,
                Ok(Ok(_))
            ) {
                break;
            }
        }
    }
}

impl Drop for LocalObserverIngress {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        safe_unlink_socket(&self.socket_path, self.bound_dev, self.bound_ino);
    }
}

fn safe_unlink_socket(path: &Path, expected_dev: u64, expected_ino: u64) {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() && meta.dev() == expected_dev && meta.ino() == expected_ino
        {
            let _ = std::fs::remove_file(path);
        }
    }
}
