use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use std::collections::HashMap;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use std::time::Duration;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;
use crate::codec::MeshLengthPrefixedCodec;
use crate::tls::{parse_certificate, parse_private_key, create_server_config, SpiffeVerifier};
use crate::types::proto::{MeshAckMessage, MeshStatus};
use crate::types::AdmittedEvidence;
use crate::validator::{ReceiverValidator, ValidationError, ValidationOutcome};

pub const DEFAULT_MAX_QUEUE_CAPACITY: usize = 1_000;
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
pub const DEFAULT_MAX_CONNECTIONS_PER_PEER: usize = 8;
const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const ACK_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

pub struct MeshServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    validator: Arc<ReceiverValidator>,
    queue_tx: mpsc::Sender<AdmittedEvidence>,
    connection_budget: Arc<Semaphore>,
    peer_budgets: Arc<Mutex<HashMap<String, usize>>>,
}

impl MeshServer {
    pub async fn bind(
        addr: SocketAddr,
        cert_pem_or_der: &[u8],
        key_pem_or_der: &[u8],
        verifier: Arc<SpiffeVerifier>,
        validator: Arc<ReceiverValidator>,
        max_queue_capacity: usize,
    ) -> Result<(Self, mpsc::Receiver<AdmittedEvidence>), Box<dyn std::error::Error + Send + Sync>> {
        if !(1..=DEFAULT_MAX_QUEUE_CAPACITY).contains(&max_queue_capacity) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("mesh queue capacity must be between 1 and {DEFAULT_MAX_QUEUE_CAPACITY}"),
            )
            .into());
        }

        let cert_der = parse_certificate(cert_pem_or_der)?;
        let key_der = parse_private_key(key_pem_or_der)?;

        let server_config = create_server_config(cert_der, key_der, verifier)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind(addr).await?;

        let (queue_tx, queue_rx) = mpsc::channel(max_queue_capacity);

        Ok((
            Self {
                listener,
                acceptor,
                validator,
                queue_tx,
                connection_budget: Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS)),
                peer_budgets: Arc::new(Mutex::new(HashMap::new())),
            },
            queue_rx,
        ))
    }

    pub async fn run(self, mut shutdown_rx: tokio::sync::watch::Receiver<bool>) {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        eprintln!("[INFO] MeshServer received graceful shutdown signal");
                        break;
                    }
                }
                accept_res = self.listener.accept() => {
                    let (stream, peer_addr) = match accept_res {
                        Ok(conn) => conn,
                        Err(e) => {
                            eprintln!("[WARN] TCP accept error: {}", e);
                            continue;
                        }
                    };

                    let acceptor = self.acceptor.clone();
                    let validator = self.validator.clone();
                    let queue_tx = self.queue_tx.clone();
                    let peer_budgets = Arc::clone(&self.peer_budgets);
                    let permit = match self.connection_budget.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            eprintln!("[WARN] Dropping peer connection from {}: connection limit reached", peer_addr);
                            continue;
                        }
                    };

                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(stream, peer_addr, acceptor, validator, queue_tx, permit, peer_budgets).await {
                            eprintln!("[INFO] Peer connection ({}) closed: {}", peer_addr, e);
                        }
                    });
                }
            }
        }
    }
}

async fn handle_connection(
    tcp_stream: TcpStream,
    _peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    validator: Arc<ReceiverValidator>,
    queue_tx: mpsc::Sender<AdmittedEvidence>,
    _connection_permit: OwnedSemaphorePermit,
    peer_budgets: Arc<Mutex<HashMap<String, usize>>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Do not let unauthenticated slow handshakes hold one of the bounded
    // connection slots indefinitely.
    let tls_stream = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp_stream))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake deadline exceeded"))??;
    let (_, session) = tls_stream.get_ref();

    let client_certs = session.peer_certificates().ok_or("No peer client certificates presented")?;
    let end_entity = client_certs.first().ok_or("Empty peer certificate list")?;
    let client_spiffe_id = SpiffeVerifier::extract_single_san_uri(end_entity.as_ref())
        .map_err(|e| format!("Failed to extract client SPIFFE ID: {}", e))?;
    let _peer_permit = PeerSessionPermit::acquire(
        peer_budgets,
        client_spiffe_id.clone(),
        DEFAULT_MAX_CONNECTIONS_PER_PEER,
    )?;

    let mut framed = Framed::new(tls_stream, MeshLengthPrefixedCodec);

    loop {
        let frame_res = tokio::time::timeout(FRAME_IDLE_TIMEOUT, framed.next())
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "mesh frame idle deadline exceeded"))?;
        let Some(frame_res) = frame_res else {
            break;
        };
        let raw_bytes = frame_res?;
        let current_time_ns = kargus_common::try_monotonic_now_ns()?;

        // Reserve queue capacity before validation can commit replay or
        // equivocation state. Otherwise a full ingress queue would drop an
        // authenticated frame after permanently consuming its replay slot.
        let queue_permit = match queue_tx.try_reserve() {
            Ok(permit) => permit,
            Err(_) => {
                let ack = MeshAckMessage {
                    ack_message_id: String::new(),
                    sequence_dot: 0,
                    status: MeshStatus::RejectedQueueSaturated as i32,
                    error_detail: "Ingress queue full (REQ-FAIL-001 backpressure)".to_string(),
                    receive_timestamp_ns: current_time_ns,
                };
                let mut ack_bytes = Vec::with_capacity(ack.encoded_len());
                ack.encode(&mut ack_bytes)?;
                tokio::time::timeout(ACK_WRITE_TIMEOUT, framed.send(ack_bytes))
                    .await
                    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "mesh ACK write deadline exceeded"))??;
                continue;
            }
        };

        let outcome = validator.validate_frame(&raw_bytes, &client_spiffe_id, current_time_ns);

        let ack = match outcome {
            ValidationOutcome::Admitted(admitted) => {
                let msg_id = admitted.message_id.clone();
                let dot = admitted.sequence_dot;

                queue_permit.send(admitted);
                MeshAckMessage {
                    ack_message_id: msg_id,
                    sequence_dot: dot,
                    status: MeshStatus::Accepted as i32,
                    error_detail: String::new(),
                    receive_timestamp_ns: current_time_ns,
                }
            }
            ValidationOutcome::Rejected { error, authenticated_header } => {
                // A rejected frame did not consume the reserved queue slot.
                drop(queue_permit);
                let (ack_message_id, sequence_dot) = match authenticated_header {
                    Some(hdr) => (hdr.message_id, hdr.sequence_dot),
                    None => (String::new(), 0),
                };

                let status = match error {
                    ValidationError::FrameExceedsCeiling { .. } => MeshStatus::RejectedFrameCeiling,
                    ValidationError::MalformedProtobuf(_) => MeshStatus::RejectedMalformedProtobuf,
                    ValidationError::SchemaViolation(_) => MeshStatus::RejectedSchemaViolation,
                    ValidationError::ForwardJumpExceeded { .. } => MeshStatus::RejectedSchemaViolation,
                    ValidationError::UnauthenticatedPeer(_) => MeshStatus::RejectedUnauthenticatedPeer,
                    ValidationError::TemporalDriftExceeded { .. } => MeshStatus::RejectedTemporalDrift,
                    ValidationError::ReplayDetected { .. } => MeshStatus::RejectedReplayDetected,
                    ValidationError::InvalidSignature(_) => MeshStatus::RejectedInvalidSignature,
                    ValidationError::QueueSaturated { .. } => MeshStatus::RejectedQueueSaturated,
                    ValidationError::EquivocationDetected { .. }
                    | ValidationError::EquivocationEvidenceUnavailable { .. } => {
                        MeshStatus::RejectedEquivocationDetected
                    }
                };
                MeshAckMessage {
                    ack_message_id,
                    sequence_dot,
                    status: status as i32,
                    error_detail: error.to_string(),
                    receive_timestamp_ns: current_time_ns,
                }
            }
        };

        let mut ack_bytes = Vec::new();
        ack.encode(&mut ack_bytes)?;
        tokio::time::timeout(ACK_WRITE_TIMEOUT, framed.send(ack_bytes))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "mesh ACK write deadline exceeded"))??;
    }

    Ok(())
}

struct PeerSessionPermit {
    peer_id: String,
    budgets: Arc<Mutex<HashMap<String, usize>>>,
}

impl PeerSessionPermit {
    fn acquire(
        budgets: Arc<Mutex<HashMap<String, usize>>>,
        peer_id: String,
        limit: usize,
    ) -> Result<Self, std::io::Error> {
        let mut active = budgets.lock().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::Other, "peer connection budget lock poisoned")
        })?;
        let count = active.entry(peer_id.clone()).or_insert(0);
        if *count >= limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "peer connection limit reached",
            ));
        }
        *count += 1;
        Ok(Self { peer_id, budgets: Arc::clone(&budgets) })
    }
}

impl Drop for PeerSessionPermit {
    fn drop(&mut self) {
        let mut active = match self.budgets.lock() {
            Ok(active) => active,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(count) = active.get_mut(&self.peer_id) {
            if *count <= 1 {
                active.remove(&self.peer_id);
            } else {
                *count -= 1;
            }
        }
    }
}
