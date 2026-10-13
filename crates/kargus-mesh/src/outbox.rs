// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # outbox.rs
//! Durable Bounded Egress Spool for Zone 2 Mesh Delivery.
//! Guarantees that admitted evidence objects are not dropped if Zone 2 UDS egress
//! is temporarily unavailable, closing the ACK vs delivery guarantee gap (R-05).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_OUTBOX_BYTES: usize = 16 * 1024 * 1024; // 16 MB bounded spool

#[derive(Debug)]
pub struct DurableEgressOutbox {
    spool_path: PathBuf,
    max_bytes: usize,
}

impl DurableEgressOutbox {
    pub fn open(spool_path: impl Into<PathBuf>, max_bytes: usize) -> io::Result<Self> {
        let spool_path = spool_path.into();
        if let Some(parent) = spool_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Ensure spool file exists
        let _ = OpenOptions::new()
            .create(true)
            .write(true)
            .append(true)
            .open(&spool_path)?;
        Ok(Self {
            spool_path,
            max_bytes: if max_bytes > 0 { max_bytes } else { DEFAULT_MAX_OUTBOX_BYTES },
        })
    }

    pub fn spool_path(&self) -> &Path {
        &self.spool_path
    }

    pub fn pending_bytes(&self) -> io::Result<u64> {
        if !self.spool_path.exists() {
            return Ok(0);
        }
        let meta = std::fs::metadata(&self.spool_path)?;
        Ok(meta.len())
    }

    pub fn enqueue(&mut self, data: &[u8]) -> io::Result<()> {
        let current_len = self.pending_bytes()?;
        let record_len = 4 + data.len() as u64;
        if current_len + record_len > self.max_bytes as u64 {
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "Durable egress outbox at {} reached maximum capacity ({} bytes)",
                    self.spool_path.display(),
                    self.max_bytes
                ),
            ));
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.spool_path)?;
        let len_prefix = (data.len() as u32).to_be_bytes();
        file.write_all(&len_prefix)?;
        file.write_all(data)?;
        file.flush()?;
        file.sync_data()?;
        Ok(())
    }

    /// Attempts to drain all enqueued records to the target Unix Domain Socket.
    /// Requires end-to-end 4-byte receiver ACK_OK ([0, 0, 0, 0]) before advancing
    /// and truncating durable spool records (R-05).
    /// Returns the number of successfully delivered and acknowledged records.
    pub async fn drain_to_socket(&mut self, socket_path: &str) -> io::Result<usize> {
        let current_len = self.pending_bytes()?;
        if current_len == 0 {
            return Ok(0);
        }

        let mut file = File::open(&self.spool_path)?;
        let mut buffer = Vec::new();
        file.read_to_end(&mut buffer)?;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut offset = 0;
        let mut delivered = 0;
        let mut undelivered_from = None;

        while offset + 4 <= buffer.len() {
            let msg_len = u32::from_be_bytes([
                buffer[offset],
                buffer[offset + 1],
                buffer[offset + 2],
                buffer[offset + 3],
            ]) as usize;
            let record_end = offset + 4 + msg_len;
            if record_end > buffer.len() {
                // Incomplete or corrupt record at end of spool
                break;
            }

            let msg_data = &buffer[offset + 4..record_end];
            let len_prefix = (msg_len as u32).to_be_bytes();

            // Try connecting to socket
            match tokio::net::UnixStream::connect(socket_path).await {
                Ok(mut stream) => {
                    if stream.write_all(&len_prefix).await.is_ok()
                        && stream.write_all(msg_data).await.is_ok()
                    {
                        // Await 4-byte receiver receipt ACK (0x00000000) for delivery confirmation (R-05)
                        let mut ack = [0u8; 4];
                        let ack_res = tokio::time::timeout(
                            tokio::time::Duration::from_millis(1000),
                            stream.read_exact(&mut ack),
                        ).await;
                        if ack_res.is_ok() && u32::from_be_bytes(ack) == 0 {
                            delivered += 1;
                            offset = record_end;
                        } else {
                            undelivered_from = Some(offset);
                            break;
                        }
                    } else {
                        undelivered_from = Some(offset);
                        break;
                    }
                }
                Err(_) => {
                    undelivered_from = Some(offset);
                    break;
                }
            }
        }

        if delivered > 0 {
            if offset >= buffer.len() || undelivered_from.is_none() {
                // All records drained; truncate spool
                let mut truncated = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&self.spool_path)?;
                truncated.flush()?;
                truncated.sync_data()?;
            } else {
                // Partial drain: rewrite remaining bytes
                let remaining = &buffer[offset..];
                let mut temp_file = OpenOptions::new()
                    .write(true)
                    .truncate(true)
                    .open(&self.spool_path)?;
                temp_file.write_all(remaining)?;
                temp_file.flush()?;
                temp_file.sync_data()?;
            }
        }

        Ok(delivered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_outbox_enqueue_and_capacity() {
        let temp_dir = std::env::temp_dir().join(format!("kargus_test_outbox_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let spool_path = temp_dir.join("test_outbox.spool");

        let mut outbox = DurableEgressOutbox::open(&spool_path, 1024).unwrap();
        assert_eq!(outbox.pending_bytes().unwrap(), 0);

        outbox.enqueue(b"payload1").unwrap();
        assert_eq!(outbox.pending_bytes().unwrap(), 4 + 8);

        outbox.enqueue(b"payload2").unwrap();
        assert_eq!(outbox.pending_bytes().unwrap(), (4 + 8) * 2);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_outbox_drain_with_receiver_ack() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let temp_dir = std::env::temp_dir().join(format!("kargus_test_outbox_ack_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp_dir);
        let spool_path = temp_dir.join("test_outbox_ack.spool");
        let sock_path = temp_dir.join("mock_receiver.sock");
        let _ = std::fs::create_dir_all(&temp_dir);

        let mut outbox = DurableEgressOutbox::open(&spool_path, 4096).unwrap();
        outbox.enqueue(b"message_with_ack").unwrap();
        assert!(outbox.pending_bytes().unwrap() > 0);

        // Bind mock receiver socket
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let sock_path_str = sock_path.to_str().unwrap().to_string();

        let receiver_task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut len_buf = [0u8; 4];
            conn.read_exact(&mut len_buf).await.unwrap();
            let msg_len = u32::from_be_bytes(len_buf) as usize;
            let mut payload = vec![0u8; msg_len];
            conn.read_exact(&mut payload).await.unwrap();

            // Send 4-byte ACK_OK (0x00000000)
            conn.write_all(&[0u8; 4]).await.unwrap();
            payload
        });

        let drained = outbox.drain_to_socket(&sock_path_str).await.unwrap();
        assert_eq!(drained, 1);
        assert_eq!(outbox.pending_bytes().unwrap(), 0);

        let received = receiver_task.await.unwrap();
        assert_eq!(received, b"message_with_ack");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
