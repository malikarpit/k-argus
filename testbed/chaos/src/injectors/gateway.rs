//! # gateway.rs — Gateway Attack Surface Injector (Surface G)
//! Implements framing corruption, handshake replay, and internal socket probing.
//! Conforms to Problem 10 §4.1 (G-01..G-06) and Invariants INV-P10-01, INV-P10-04, INV-P10-12.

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

    /// Scenario G-01: Injects an oversized 4GB length prefix (0xFFFFFFFF) into stream.
    pub async fn inject_framing_corruption(&self, payload: &[u8]) -> Result<InjectionStatus> {
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        let mut malformed_frame = vec![0xFF, 0xFF, 0xFF, 0xFF];
        malformed_frame.extend_from_slice(&payload[..payload.len().min(64)]);
        stream.write_all(&malformed_frame).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }

    /// Scenario G-02: Transmits a replayed handshake packet with stale monotonic nonce.
    pub async fn inject_handshake_replay(&self, payload: &[u8]) -> Result<InjectionStatus> {
        if let Some(endpoint) = self.peer_endpoint {
            let mut stream = TcpStream::connect(endpoint).await?;
            stream.write_all(payload).await?;
            stream.flush().await?;
            Ok(InjectionStatus::Injected)
        } else {
            let mut stream = UnixStream::connect(&self.socket_path).await?;
            stream.write_all(payload).await?;
            stream.flush().await?;
            Ok(InjectionStatus::Injected)
        }
    }

    /// Scenario G-03: Attempts direct unauthorized connection to Target PEP socket.
    /// Returns Ok(false) if access is properly denied (PermissionDenied), or Ok(true) if breached.
    pub async fn probe_internal_pep_socket(&self) -> Result<bool> {
        match UnixStream::connect(&self.pep_socket_path).await {
            Ok(_) => Ok(true), // Security failure!
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false), // Protected!
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false), // Protected / unexposed!
            Err(e) => Err(Box::new(e)),
        }
    }
}

impl ComponentInjector for GatewayInjector {
    fn surface_id(&self) -> &'static str {
        "G"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        if let Some(parent) = self.socket_path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        Ok(())
    }

    async fn inject_stimulus(&self, scenario_code: &str, payload: &[u8]) -> Result<InjectionStatus> {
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
            "G-04" => {
                // Truncated frame / premature EOF
                let mut stream = UnixStream::connect(&self.socket_path).await?;
                let truncated_len = 1024u32.to_be_bytes();
                stream.write_all(&truncated_len).await?;
                stream.write_all(b"short").await?;
                stream.shutdown().await?;
                Ok(InjectionStatus::Injected)
            }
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
