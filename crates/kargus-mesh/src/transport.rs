use crate::codec::{MeshLengthPrefixedCodec, MAX_FRAME_SIZE};
use crate::display_receipts::{DisplayReceipts, ReceiptStage};
use crate::inbound_work::InboundWorkOwner;
use crate::tls::{create_server_config, parse_certificate, parse_private_key, SpiffeVerifier};
use crate::types::proto::{MeshAckMessage, MeshStatus};
use crate::types::AdmittedEvidence;
use crate::validator::{AckHeaderMetadata, ReceiverValidator, ValidationError, ValidationOutcome};
use futures_util::{SinkExt, StreamExt};
use prost::Message;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;

pub const DEFAULT_MAX_QUEUE_CAPACITY: usize = 1_000;
/// Bounds admitted evidence retained by the asynchronous ingress queue. The
/// frame-count ceiling alone permits over 60 MiB of payload at MAX_FRAME_SIZE.
pub const DEFAULT_MAX_QUEUE_BYTES: usize = 16 * 1024 * 1024;
const QUEUED_ITEM_METADATA_BUDGET_BYTES: usize = 1024;
const _: () =
    assert!(MAX_FRAME_SIZE + QUEUED_ITEM_METADATA_BUDGET_BYTES <= DEFAULT_MAX_QUEUE_BYTES);
pub const DEFAULT_MAX_CONNECTIONS: usize = 64;
pub const DEFAULT_MAX_CONNECTIONS_PER_PEER: usize = 8;
const FRAME_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const ACK_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

pub struct MeshServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    validator: Arc<ReceiverValidator>,
    queue_tx: mpsc::Sender<QueuedAdmittedEvidence>,
    queue_memory_budget: Arc<Semaphore>,
    connection_budget: Arc<Semaphore>,
    peer_budgets: Arc<Mutex<HashMap<String, usize>>>,
    inbound_owner: Option<Arc<InboundWorkOwner>>,
    display_receipts: Option<Arc<DisplayReceipts>>,
}

/// An admitted frame that retains its weighted queue-memory reservation until
/// the consumer drops the item. Consumers should process `evidence()` by
/// reference and avoid retaining an unaccounted copy beyond this item's life.
pub struct QueuedAdmittedEvidence {
    evidence: AdmittedEvidence,
    relay_hops: u32,
    _memory_permit: OwnedSemaphorePermit,
}

enum ValidationDelivery {
    Admitted {
        message_id: String,
        sequence_dot: u64,
    },
    AlreadyOwned {
        header: AckHeaderMetadata,
        state: crate::admission_work::WorkState,
    },
    Rejected {
        error: ValidationError,
        authenticated_header: Option<AckHeaderMetadata>,
    },
}

impl QueuedAdmittedEvidence {
    pub fn evidence(&self) -> &AdmittedEvidence {
        &self.evidence
    }

    pub fn relay_hops(&self) -> u32 {
        self.relay_hops
    }
}

impl MeshServer {
    pub async fn bind(
        addr: SocketAddr,
        cert_pem_or_der: &[u8],
        key_pem_or_der: &[u8],
        verifier: Arc<SpiffeVerifier>,
        validator: Arc<ReceiverValidator>,
        max_queue_capacity: usize,
    ) -> Result<
        (Self, mpsc::Receiver<QueuedAdmittedEvidence>),
        Box<dyn std::error::Error + Send + Sync>,
    > {
        if !(1..=DEFAULT_MAX_QUEUE_CAPACITY).contains(&max_queue_capacity) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("mesh queue capacity must be between 1 and {DEFAULT_MAX_QUEUE_CAPACITY}"),
            )
            .into());
        }
        if !validator.durable_replay_ready() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "mesh listener requires a healthy durable replay/equivocation store",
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
                queue_memory_budget: Arc::new(Semaphore::new(DEFAULT_MAX_QUEUE_BYTES)),
                connection_budget: Arc::new(Semaphore::new(DEFAULT_MAX_CONNECTIONS)),
                peer_budgets: Arc::new(Mutex::new(HashMap::new())),
                inbound_owner: None,
                display_receipts: None,
            },
            queue_rx,
        ))
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Production daemons install an already recovered owner before `run`.
    /// The constructor without an owner remains a component-test interface.
    pub fn with_inbound_owner(mut self, owner: Arc<InboundWorkOwner>) -> Self {
        self.inbound_owner = Some(owner);
        self
    }

    pub fn with_display_receipts(mut self, receipts: Option<Arc<DisplayReceipts>>) -> Self {
        self.display_receipts = receipts;
        self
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
                    let queue_memory_budget = Arc::clone(&self.queue_memory_budget);
                    let peer_budgets = Arc::clone(&self.peer_budgets);
                    let inbound_owner = self.inbound_owner.clone();
                    let display_receipts = self.display_receipts.clone();
                    let permit = match self.connection_budget.clone().try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            eprintln!("[WARN] Dropping peer connection from {}: connection limit reached", peer_addr);
                            continue;
                        }
                    };

                    tokio::spawn(async move {
                        if let Err(e) = handle_connection(stream, peer_addr, acceptor, validator, queue_tx,
                            ConnectionResources { queue_memory_budget, _connection_permit: permit, peer_budgets, inbound_owner, display_receipts }).await {
                            eprintln!("[INFO] Peer connection ({}) closed: {}", peer_addr, e);
                        }
                    });
                }
            }
        }
    }
}

struct ConnectionResources {
    queue_memory_budget: Arc<Semaphore>,
    _connection_permit: OwnedSemaphorePermit,
    peer_budgets: Arc<Mutex<HashMap<String, usize>>>,
    inbound_owner: Option<Arc<InboundWorkOwner>>,
    display_receipts: Option<Arc<DisplayReceipts>>,
}

async fn handle_connection(
    tcp_stream: TcpStream,
    _peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    validator: Arc<ReceiverValidator>,
    queue_tx: mpsc::Sender<QueuedAdmittedEvidence>,
    resources: ConnectionResources,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let ConnectionResources {
        queue_memory_budget,
        _connection_permit,
        peer_budgets,
        inbound_owner,
        display_receipts,
    } = resources;
    // Do not let unauthenticated slow handshakes hold one of the bounded
    // connection slots indefinitely.
    let tls_stream = tokio::time::timeout(Duration::from_secs(5), acceptor.accept(tcp_stream))
        .await
        .map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TLS handshake deadline exceeded",
            )
        })??;
    let (_, session) = tls_stream.get_ref();

    let client_certs = session
        .peer_certificates()
        .ok_or("No peer client certificates presented")?;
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
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "mesh frame idle deadline exceeded",
                )
            })?;
        let Some(frame_res) = frame_res else {
            break;
        };
        let raw_bytes = frame_res?;
        let current_time_ns = kargus_common::try_monotonic_now_ns()?;

        // Reserve queue capacity before validation can commit replay or
        // equivocation state. Otherwise a full ingress queue would drop an
        // authenticated frame after permanently consuming its replay slot.
        let queue_permit = match queue_tx.clone().try_reserve_owned() {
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
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "mesh ACK write deadline exceeded",
                        )
                    })??;
                continue;
            }
        };

        // Reserve by bytes before validation can commit replay state. This
        // preserves the complete protocol frame size while bounding retained
        // admitted output, including fixed per-item metadata overhead.
        let queue_charge = raw_bytes
            .len()
            .checked_add(QUEUED_ITEM_METADATA_BUDGET_BYTES)
            .and_then(|bytes| u32::try_from(bytes).ok());
        let memory_permit = match queue_charge.and_then(|bytes| {
            Arc::clone(&queue_memory_budget)
                .try_acquire_many_owned(bytes)
                .ok()
        }) {
            Some(permit) => permit,
            None => {
                drop(queue_permit);
                let ack = MeshAckMessage {
                    ack_message_id: String::new(),
                    sequence_dot: 0,
                    status: MeshStatus::RejectedQueueSaturated as i32,
                    error_detail: "Ingress queue byte budget full (bounded-memory backpressure)"
                        .to_string(),
                    receive_timestamp_ns: current_time_ns,
                };
                let mut ack_bytes = Vec::with_capacity(ack.encoded_len());
                ack.encode(&mut ack_bytes)?;
                tokio::time::timeout(ACK_WRITE_TIMEOUT, framed.send(ack_bytes))
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "mesh ACK write deadline exceeded",
                        )
                    })??;
                continue;
            }
        };

        let validator = Arc::clone(&validator);
        let validation_peer = client_spiffe_id.clone();
        let inbound_owner = inbound_owner.clone();
        let display_receipts = display_receipts.clone();
        let delivery = tokio::task::spawn_blocking(move || {
            let mut relay_hops = 0u32;
            match validator.validate_frame_with_retained_commit(
                &raw_bytes,
                &validation_peer,
                current_time_ns,
                |message, observer| {
                    let parsed_hops =
                        crate::validator::parse_relay_hop_count(&message.trace_id).unwrap_or(0);
                    relay_hops = if observer != validation_peer {
                        parsed_hops.max(1)
                    } else {
                        parsed_hops
                    };
                    if let Some(owner) = &inbound_owner {
                        return owner.commit(
                            &validation_peer,
                            current_time_ns,
                            &raw_bytes,
                            message,
                            observer,
                        );
                    }
                    Ok(crate::equivocation::WorkCommitOutcome::Committed)
                },
            ) {
                ValidationOutcome::Admitted(admitted) => {
                    if let Some(receipts) = display_receipts.filter(|_| inbound_owner.is_some()) {
                        receipts.observe(ReceiptStage::MeshCustody, &raw_bytes);
                    }
                    let message_id = admitted.message_id.clone();
                    let sequence_dot = admitted.sequence_dot;
                    // Sending from the blocking task makes validation + durable
                    // replay commit + queue delivery cancellation-safe. If the
                    // async connection task is dropped while sync_data is in
                    // progress, successful admission still reaches the queue.
                    queue_permit.send(QueuedAdmittedEvidence {
                        evidence: admitted,
                        relay_hops,
                        _memory_permit: memory_permit,
                    });
                    ValidationDelivery::Admitted {
                        message_id,
                        sequence_dot,
                    }
                }
                ValidationOutcome::Rejected {
                    mut error,
                    authenticated_header,
                } => {
                    drop(queue_permit);
                    drop(memory_permit);
                    if matches!(error, ValidationError::ReplayDetected { .. }) {
                        if let (Some(owner), Some(header)) = (&inbound_owner, &authenticated_header)
                        {
                            match owner.owned_state(&validation_peer, &raw_bytes) {
                                Ok(Some(state)) => {
                                    return ValidationDelivery::AlreadyOwned {
                                        header: header.clone(),
                                        state,
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => error = ValidationError::ReplayStateUnavailable,
                            }
                        }
                    }
                    ValidationDelivery::Rejected {
                        error,
                        authenticated_header,
                    }
                }
            }
        })
        .await
        .map_err(|error| {
            std::io::Error::other(format!("mesh validation worker failed: {error}"))
        })?;

        let ack = match delivery {
            ValidationDelivery::AlreadyOwned { header, state } => MeshAckMessage {
                ack_message_id: header.message_id,
                sequence_dot: header.sequence_dot,
                status: MeshStatus::Accepted as i32,
                error_detail: format!(
                    "ALREADY_DURABLY_OWNED:{state:?}; historical receipt, no new delivery"
                ),
                receive_timestamp_ns: current_time_ns,
            },
            ValidationDelivery::Admitted {
                message_id,
                sequence_dot,
            } => MeshAckMessage {
                ack_message_id: message_id,
                sequence_dot,
                status: MeshStatus::Accepted as i32,
                error_detail: String::new(),
                receive_timestamp_ns: current_time_ns,
            },
            ValidationDelivery::Rejected {
                error,
                authenticated_header,
            } => {
                let (ack_message_id, sequence_dot) = match authenticated_header {
                    Some(header) => (header.message_id, header.sequence_dot),
                    None => (String::new(), 0),
                };
                let status = match error {
                    ValidationError::FrameExceedsCeiling { .. }
                    | ValidationError::AssessorFrameExceedsCeiling { .. } => {
                        MeshStatus::RejectedFrameCeiling
                    }
                    ValidationError::MalformedProtobuf(_) => MeshStatus::RejectedMalformedProtobuf,
                    ValidationError::SchemaViolation(_) => MeshStatus::RejectedSchemaViolation,
                    ValidationError::ForwardJumpExceeded { .. } => {
                        MeshStatus::RejectedSchemaViolation
                    }
                    ValidationError::UnauthenticatedPeer(_) => {
                        MeshStatus::RejectedUnauthenticatedPeer
                    }
                    ValidationError::TemporalDriftExceeded { .. } => {
                        MeshStatus::RejectedTemporalDrift
                    }
                    ValidationError::ReplayDetected { .. } => MeshStatus::RejectedReplayDetected,
                    ValidationError::ReplayStateUnavailable => {
                        MeshStatus::RejectedReplayStateUnavailable
                    }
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
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "mesh ACK write deadline exceeded",
                )
            })??;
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
        let mut active = budgets
            .lock()
            .map_err(|_| std::io::Error::other("peer connection budget lock poisoned"))?;
        let count = active.entry(peer_id.clone()).or_insert(0);
        if *count >= limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "peer connection limit reached",
            ));
        }
        *count += 1;
        Ok(Self {
            peer_id,
            budgets: Arc::clone(&budgets),
        })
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

#[cfg(test)]
mod resource_lifetime_tests {
    use super::*;
    use std::future::Future;
    use std::task::{Context, Waker};

    #[tokio::test]
    async fn pending_handshake_holds_connection_slot_until_future_is_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, address) = listener.accept().await.unwrap();
        // No identity/frame is sent. An empty resolver creates only a pending
        // negative fixture; it cannot authenticate a peer or admit evidence.
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::server::ResolvesServerCertUsingSni::new()));
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let validator = Arc::new(ReceiverValidator::new(
            "spiffe://fixture.invalid/receiver".into(),
            HashMap::new(),
            5_000_000_000,
        ));
        let (queue, _receiver) = mpsc::channel(1);
        let slots = Arc::new(Semaphore::new(1));
        let permit = slots.clone().try_acquire_owned().unwrap();
        let mut handler = Box::pin(handle_connection(
            stream,
            address,
            acceptor,
            validator,
            queue,
            ConnectionResources {
                queue_memory_budget: Arc::new(Semaphore::new(DEFAULT_MAX_QUEUE_BYTES)),
                inbound_owner: None,
                display_receipts: None,
                _connection_permit: permit,
                peer_budgets: Arc::new(Mutex::new(HashMap::new())),
            },
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(handler.as_mut().poll(&mut context).is_pending());
        assert_eq!(slots.available_permits(), 0);
        drop(handler);
        assert_eq!(slots.available_permits(), 1);
    }
}
