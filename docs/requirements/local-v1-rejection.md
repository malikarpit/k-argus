# Local v1 rejection response

OI-02 component repair; ENG-03/04, REQ-EVID-003 and REQ-PROTO-002. Owner:
Zone 2 `UdsStreamListener`. This does not complete durable local receiving.

The production typed callback supplies an actual `LocalReceipt`. When the
negotiated local protocol is v1, only `Admitted` and `AlreadyCommitted` may
produce the existing four-zero transport ACK. `Rejected`, `Unknown`, and invalid
outcomes produce `00 00 00 01`. That response cannot be mistaken for the old
sender's exact four-zero success pattern. It is not a new authenticated,
work-bound admission/custody receipt.

The existing void callback APIs have no application outcome and retain their
explicit transport-only behavior. A private dispatch parameter distinguishes
those adapters; it is not a deployment option. The adapter does not fabricate a
typed admitted result. Public callback signatures remain unchanged. Version 2
and mesh receipt framing, sizes, bindings and outcome encoding are unchanged.

The current Rust legacy sender already treats nonzero acknowledgments as failed
or uncertain transport, rather than `TransportAcknowledged`. It may retry and
eventually report `Unknown`; this change does not provide a typed terminal
rejection or retained retry ownership. Successful v1 transport ACKs still do not
prove durable custody, graph reconstruction or assessment completion.

Regression evidence includes the real socket listener's typed rejection,
unknown, admitted and already-committed controls plus the unchanged void-callback
transport control. The captured pre-fix test fails on the rejection ACK. An
actual rebuilt assessor process receives independently signed MMAP and EXEC
frames: malformed and unsupported MMAP receive the non-success response, while
the accepted EXEC control keeps the transport ACK. Keys are ephemeral and local.

Still open: OI-02 durable local custody and retry ownership, OI-03 transactional
replay/application/restart, OI-04 complete MMAP state/application, and OI-05
explicit signed clock-domain/boot bindings. No timestamp is globally relabeled,
no freshness window is relaxed, and no source/component result qualifies Linux
or whole-system release gates.
