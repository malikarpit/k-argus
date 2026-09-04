use std::net::SocketAddr;
use std::sync::Arc;
use std::time::SystemTime;
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;
use crate::codec::MeshLengthPrefixedCodec;
use crate::tls::{parse_certificate, parse_private_key, create_server_config, SpiffeVerifier};
use crate::types::proto::{MeshAckMessage, MeshStatus};
use crate::types::AdmittedEvidence;
use crate::validator::{ReceiverValidator, ValidationError, ValidationOutcome};

pub const DEFAULT_MAX_QUEUE_CAPACITY: usize = 1_000;

pub struct MeshServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    validator: Arc<ReceiverValidator>,
    queue_tx: mpsc::Sender<AdmittedEvidence>,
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

                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(stream, peer_addr, acceptor, validator, queue_tx).await {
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
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let tls_stream = acceptor.accept(tcp_stream).await?;
    let (_, session) = tls_stream.get_ref();

    let client_certs = session.peer_certificates().ok_or("No peer client certificates presented")?;
    let end_entity = client_certs.first().ok_or("Empty peer certificate list")?;
    let client_spiffe_id = SpiffeVerifier::extract_single_san_uri(end_entity.as_ref())
        .map_err(|e| format!("Failed to extract client SPIFFE ID: {}", e))?;

    let mut framed = Framed::new(tls_stream, MeshLengthPrefixedCodec);

    while let Some(frame_res) = framed.next().await {
        let raw_bytes = frame_res?;
        let current_time_ns = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        let outcome = validator.validate_frame(&raw_bytes, &client_spiffe_id, current_time_ns);

        let ack = match outcome {
            ValidationOutcome::Admitted(admitted) => {
                let msg_id = admitted.message_id.clone();
                let dot = admitted.sequence_dot;

                // Push to bounded ingress channel (Backpressure check)
                match queue_tx.try_send(admitted) {
                    Ok(()) => MeshAckMessage {
                        ack_message_id: msg_id,
                        sequence_dot: dot,
                        status: MeshStatus::Accepted as i32,
                        error_detail: String::new(),
                        receive_timestamp_ns: current_time_ns,
                    },
                    Err(_) => MeshAckMessage {
                        ack_message_id: msg_id,
                        sequence_dot: dot,
                        status: MeshStatus::RejectedQueueSaturated as i32,
                        error_detail: "Ingress queue full (REQ-FAIL-001 backpressure)".to_string(),
                        receive_timestamp_ns: current_time_ns,
                    },
                }
            }
            ValidationOutcome::Rejected { error, authenticated_header } => {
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
                    ValidationError::EquivocationDetected { .. } => MeshStatus::RejectedEquivocationDetected,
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
        framed.send(ack_bytes).await?;
    }

    Ok(())
}
