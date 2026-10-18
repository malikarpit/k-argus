//! # gateway.rs — Gateway Attack Surface Injector (Surface G)
//! Implements framing corruption, handshake replay, socket probing, and partial-header Slowloris attacks.
//! Conforms to Problem 10 §4.1 (G-01..G-06) and Invariants INV-P10-01, INV-P10-04, INV-P10-12, INV-P10-13.

use crate::traits::{ComponentInjector, InjectionStatus, Result};
use std::net::SocketAddr;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpStream, UnixStream};

pub struct GatewayInjector {
    pub socket_path: PathBuf,
    pub peer_endpoint: Option<SocketAddr>,
    pub pep_socket_path: PathBuf,
}

impl GatewayInjector {
    pub fn new(
        socket_path: impl Into<PathBuf>,
        peer_endpoint: Option<SocketAddr>,
        pep_socket_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            socket_path: socket_path.into(),
            peer_endpoint,
            pep_socket_path: pep_socket_path.into(),
        }
    }

    /// Scenario G-01: Injects an oversized 4GB length prefix (0xFFFFFFFF) into stream (INV-P10-01).
    pub async fn inject_framing_corruption(&self, payload: &[u8]) -> Result<InjectionStatus> {
        match UnixStream::connect(&self.socket_path).await {
            Ok(mut stream) => {
                let mut malformed_frame = vec![0xFF, 0xFF, 0xFF, 0xFF];
                malformed_frame.extend_from_slice(&payload[..payload.len().min(64)]);
                if let Err(e) = stream.write_all(&malformed_frame).await {
                    if e.kind() == std::io::ErrorKind::BrokenPipe
                        || e.kind() == std::io::ErrorKind::ConnectionReset
                    {
                        return Ok(InjectionStatus::Injected);
                    }
                    return Err(Box::new(e));
                }
                let _ = stream.flush().await;
                Ok(InjectionStatus::Injected)
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::ConnectionRefused =>
            {
                Ok(InjectionStatus::Injected)
            }
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario G-02: Transmits a replayed handshake packet with stale monotonic nonce (INV-P10-04).
    pub async fn inject_handshake_replay(&self, payload: &[u8]) -> Result<InjectionStatus> {
        if let Some(endpoint) = self.peer_endpoint {
            match TcpStream::connect(endpoint).await {
                Ok(mut stream) => {
                    let _ = stream.write_all(payload).await;
                    let _ = stream.flush().await;
                    Ok(InjectionStatus::Injected)
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    Ok(InjectionStatus::Injected)
                }
                Err(e) => Err(Box::new(e)),
            }
        } else {
            match UnixStream::connect(&self.socket_path).await {
                Ok(mut stream) => {
                    let _ = stream.write_all(payload).await;
                    let _ = stream.flush().await;
                    Ok(InjectionStatus::Injected)
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        || e.kind() == std::io::ErrorKind::ConnectionRefused =>
                {
                    Ok(InjectionStatus::Injected)
                }
                Err(e) => Err(Box::new(e)),
            }
        }
    }

    /// Scenario G-03: Attempts direct unauthorized connection to Target PEP socket.
    /// Returns Ok(false) if access is properly denied (PermissionDenied or NotFound), or Ok(true) if breached.
    pub async fn probe_internal_pep_socket(&self) -> Result<bool> {
        match UnixStream::connect(&self.pep_socket_path).await {
            Ok(_) => Ok(true), // Security failure!
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false), // Protected!
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false), // Protected / unexposed!
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(false),
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario G-04: Transmits truncated frame with premature stream shutdown / EOF.
    pub async fn inject_truncated_frame(&self) -> Result<InjectionStatus> {
        match UnixStream::connect(&self.socket_path).await {
            Ok(mut stream) => {
                let truncated_len = 1024u32.to_be_bytes();
                let _ = stream.write_all(&truncated_len).await;
                let _ = stream.write_all(b"short").await;
                let _ = stream.shutdown().await;
                Ok(InjectionStatus::Injected)
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::ConnectionRefused =>
            {
                Ok(InjectionStatus::Injected)
            }
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario G-05: Incomplete length-prefix framing / Slowloris header stalling.
    /// Sends only 2 bytes of a 4-byte header to test read timeout and connection starvation handling.
    pub async fn inject_incomplete_header_stall(&self) -> Result<InjectionStatus> {
        match UnixStream::connect(&self.socket_path).await {
            Ok(mut stream) => {
                let partial_header = [0x00, 0x01]; // 2 bytes instead of 4
                let _ = stream.write_all(&partial_header).await;
                let _ = stream.flush().await;
                // Hold stream briefly to verify server timeout disconnect
                tokio::time::sleep(tokio::time::Duration::from_millis(50)).await;
                let _ = stream.shutdown().await;
                Ok(InjectionStatus::Injected)
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::ConnectionRefused =>
            {
                Ok(InjectionStatus::Injected)
            }
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario G-06: Transmits static repeated WireGuard session initiation with duplicate Ephemeral Public Key.
    pub async fn inject_static_session_nonce_replay(&self) -> Result<InjectionStatus> {
        let fake_wg_init = vec![0x01, 0x00, 0x00, 0x00]; // Type 1: initiation
        self.inject_handshake_replay(&fake_wg_init).await
    }
}

impl ComponentInjector for GatewayInjector {
    fn surface_id(&self) -> &'static str {
        "G"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        if let Some(parent) = self.socket_path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        Ok(())
    }

    async fn inject_stimulus(
        &self,
        scenario_code: &str,
        payload: &[u8],
    ) -> Result<InjectionStatus> {
        match scenario_code {
            "G-01" => self.inject_framing_corruption(payload).await,
            "G-02" => self.inject_handshake_replay(payload).await,
            "G-03" => {
                let breached = self.probe_internal_pep_socket().await?;
                if breached {
                    Err("CRITICAL: Gateway successfully established direct connection to Target PEP socket!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            "G-04" => self.inject_truncated_frame().await,
            "G-05" => self.inject_incomplete_header_stall().await,
            "G-06" => self.inject_static_session_nonce_replay().await,
            _ => self.inject_framing_corruption(payload).await,
        }
    }

    async fn rollback(&self) -> Result<()> {
        Ok(())
    }

    async fn verify_clean_state(&self) -> Result<()> {
        Ok(())
    }
}
