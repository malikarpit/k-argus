//! SEC-AUDIT-001 REMEDIATION: Canonical V2 framing eliminates identity ambiguity and preimage collisions.
//! Only public pure hash helpers are called. No logger, I/O, signing or effects.
use kargus_pep::audit::{compute_audit_record_hash_v2, AuditError, MAX_AUDIT_STRING_LEN};
use kargus_pep::compute_audit_record_hash;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Fields<'a> {
    audit: &'a str,
    capability: &'a str,
    proposal: &'a str,
    outcome: i32,
    admission: u64,
    latency: u64,
    pep: &'a str,
    previous: [u8; 32],
    confirmation: i32,
    fence: u64,
}
fn fixture<'a>(audit: &'a str, capability: &'a str, proposal: &'a str) -> Fields<'a> {
    Fields {
        audit,
        capability,
        proposal,
        outcome: 1,
        admission: 0x0102030405060708,
        latency: 9,
        pep: "pep-d",
        previous: [0x22; 32],
        confirmation: 2,
        fence: 10,
    }
}
const LEGACY_LITERAL_HEX: &str = "61756469742d616361702d6270726f702d6300000001010203040506070800000000000000097065702d64222222222222222222222222222222222222222222222222222222222222222200000002000000000000000a";
const PROPOSED_LITERAL_HEX: &str = "4b41524755532d41554449542d524556494557000002000a000101000000000000000761756469742d6100020100000000000000056361702d62000301000000000000000670726f702d63000402000000000000000400000001000503000000000000000801020304050607080006030000000000000008000000000000000900070100000000000000057065702d6400080400000000000000202222222222222222222222222222222222222222222222222222222222222222000902000000000000000400000002000a030000000000000008000000000000000a";

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| {
            let digit = |b| match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => panic!("invalid fixed literal"),
            };
            digit(p[0]) * 16 + digit(p[1])
        })
        .collect()
}

fn legacy_preimage(f: &Fields<'_>) -> Vec<u8> {
    [
        f.audit.as_bytes(),
        f.capability.as_bytes(),
        f.proposal.as_bytes(),
        &f.outcome.to_be_bytes(),
        &f.admission.to_be_bytes(),
        &f.latency.to_be_bytes(),
        f.pep.as_bytes(),
        &f.previous,
        &f.confirmation.to_be_bytes(),
        &f.fence.to_be_bytes(),
    ]
    .concat()
}

fn actual_hash(f: &Fields<'_>) -> [u8; 32] {
    compute_audit_record_hash(
        f.audit,
        f.capability,
        f.proposal,
        f.outcome,
        f.admission,
        f.latency,
        f.pep,
        &f.previous,
        f.confirmation,
        f.fence,
    )
}

fn actual_hash_v2(f: &Fields<'_>) -> [u8; 32] {
    compute_audit_record_hash_v2(
        f.audit,
        f.capability,
        f.proposal,
        f.outcome,
        f.admission,
        f.latency,
        f.pep,
        &f.previous,
        f.confirmation,
        f.fence,
    )
    .expect("canonical v2 hash must succeed for valid test fixtures")
}

#[test]
fn sec_audit_001_legacy_identity_ambiguity_remains_open() {
    // Characterizes legacy defect: boundary shifts produce identical preimages
    let tuples = [
        fixture("audit-a", "cap-b", "prop-c"),
        fixture("audit-ac", "ap-b", "prop-c"),
        fixture("audit-a", "cap-bp", "rop-c"),
    ];
    let literal = hex(LEGACY_LITERAL_HEX);
    for f in &tuples {
        assert!(!f.audit.is_empty() && !f.capability.is_empty() && !f.proposal.is_empty());
        // Byte equality precedes hashing; this confirms legacy flaw exists in v1
        assert_eq!(legacy_preimage(f), literal);
    }
    assert_ne!(tuples[0], tuples[1]);
    assert_ne!(tuples[0], tuples[2]);
    for f in &tuples {
        assert_eq!(actual_hash(f), *blake3::hash(&literal).as_bytes());
    }
    println!(
        "SEC-AUDIT-001 legacy flaw confirmed on v1: legacy_preimage={LEGACY_LITERAL_HEX} digest={}",
        blake3::hash(&literal)
    );
}

#[test]
fn sec_audit_001_canonical_v2_framing_closes_preimage_ambiguity() {
    // Under V2 canonical framing with explicit u32 big-endian length prefixes
    // and domain separation (b"KARGUS-AUDIT-V2\0"), previously colliding tuples A, B, and C
    // produce strictly distinct digests, closing SEC-AUDIT-001.
    let tuples = [
        fixture("audit-a", "cap-b", "prop-c"),
        fixture("audit-ac", "ap-b", "prop-c"),
        fixture("audit-a", "cap-bp", "rop-c"),
    ];
    let h0 = actual_hash_v2(&tuples[0]);
    let h1 = actual_hash_v2(&tuples[1]);
    let h2 = actual_hash_v2(&tuples[2]);

    assert_ne!(
        h0, h1,
        "Tuple A and Tuple B must produce distinct V2 digests"
    );
    assert_ne!(
        h0, h2,
        "Tuple A and Tuple C must produce distinct V2 digests"
    );
    assert_ne!(
        h1, h2,
        "Tuple B and Tuple C must produce distinct V2 digests"
    );

    // All V2 digests are also distinct from the legacy collision digest
    let legacy_digest = *blake3::hash(&hex(LEGACY_LITERAL_HEX)).as_bytes();
    assert_ne!(h0, legacy_digest);
    assert_ne!(h1, legacy_digest);
    assert_ne!(h2, legacy_digest);
}

#[test]
fn sec_audit_001_v2_bounds_and_overflow_defense() {
    let mut normal = fixture("audit-a", "cap-b", "prop-c");
    assert_ne!(actual_hash_v2(&normal), [0u8; 32]);

    // Test exact MAX_AUDIT_STRING_LEN (4096 bytes) is accepted
    let max_str = "x".repeat(MAX_AUDIT_STRING_LEN);
    normal.audit = &max_str;
    assert!(compute_audit_record_hash_v2(
        normal.audit,
        normal.capability,
        normal.proposal,
        normal.outcome,
        normal.admission,
        normal.latency,
        normal.pep,
        &normal.previous,
        normal.confirmation,
        normal.fence
    )
    .is_ok());

    // Test exceeding MAX_AUDIT_STRING_LEN (4097 bytes) is rejected with FieldTooLarge
    let too_large = "x".repeat(MAX_AUDIT_STRING_LEN + 1);
    normal.audit = &too_large;
    assert_eq!(
        compute_audit_record_hash_v2(
            normal.audit,
            normal.capability,
            normal.proposal,
            normal.outcome,
            normal.admission,
            normal.latency,
            normal.pep,
            &normal.previous,
            normal.confirmation,
            normal.fence
        ),
        Err(AuditError::FieldTooLarge)
    );

    // Also check capability_id, proposal_id, and pep_id bounds
    normal.audit = "audit-ok";
    normal.capability = &too_large;
    assert_eq!(
        compute_audit_record_hash_v2(
            normal.audit,
            normal.capability,
            normal.proposal,
            normal.outcome,
            normal.admission,
            normal.latency,
            normal.pep,
            &normal.previous,
            normal.confirmation,
            normal.fence
        ),
        Err(AuditError::FieldTooLarge)
    );

    normal.capability = "cap-ok";
    normal.proposal = &too_large;
    assert_eq!(
        compute_audit_record_hash_v2(
            normal.audit,
            normal.capability,
            normal.proposal,
            normal.outcome,
            normal.admission,
            normal.latency,
            normal.pep,
            &normal.previous,
            normal.confirmation,
            normal.fence
        ),
        Err(AuditError::FieldTooLarge)
    );

    normal.proposal = "prop-ok";
    normal.pep = &too_large;
    assert_eq!(
        compute_audit_record_hash_v2(
            normal.audit,
            normal.capability,
            normal.proposal,
            normal.outcome,
            normal.admission,
            normal.latency,
            normal.pep,
            &normal.previous,
            normal.confirmation,
            normal.fence
        ),
        Err(AuditError::FieldTooLarge)
    );
}

#[test]
fn bound_field_changes_are_discriminating_controls() {
    let original = fixture("audit-a", "cap-b", "prop-c");
    let mut controls = vec![original.clone(); 7];
    controls[0].outcome = 2;
    controls[1].admission += 1;
    controls[2].latency += 1;
    controls[3].pep = "pep-e";
    controls[4].previous[0] ^= 1;
    controls[5].confirmation = 3;
    controls[6].fence += 1;
    for changed in controls {
        assert_ne!(legacy_preimage(&original), legacy_preimage(&changed));
        assert_ne!(actual_hash(&original), actual_hash(&changed));
    }
}

#[test]
fn fixed_width_uuid_control_does_not_claim_variable_boundary_reachability() {
    let a = fixture(
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
        "00000000-0000-4000-8000-000000000003",
    );
    let b = fixture(
        "00000000-0000-4000-8000-000000000002",
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000003",
    );
    assert_eq!(
        (a.audit.len(), a.capability.len(), a.proposal.len()),
        (36, 36, 36)
    );
    assert_ne!(legacy_preimage(&a), legacy_preimage(&b));
    assert_ne!(actual_hash(&a), actual_hash(&b));
    // Fixed36-byte identity restrictions, IF enforced upstream, exclude the
    // demonstrated boundary shifts. This helper itself enforces no such policy.
}

const REVIEW_DOMAIN: &[u8] = b"KARGUS-AUDIT-REVIEW\0";
fn proposed_bytes(version: u16, f: &Fields<'_>) -> Result<Vec<u8>, &'static str> {
    if version != 2 {
        return Err("unsupported TEST-ONLY review version");
    }
    let mut out = REVIEW_DOMAIN.to_vec();
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&10u16.to_be_bytes());
    let mut field = |tag: u16, kind: u8, bytes: &[u8]| -> Result<(), &'static str> {
        out.extend_from_slice(&tag.to_be_bytes());
        out.push(kind);
        out.extend_from_slice(
            &u64::try_from(bytes.len())
                .map_err(|_| "unrepresentable length")?
                .to_be_bytes(),
        );
        out.extend_from_slice(bytes);
        Ok(())
    };
    field(1, 1, f.audit.as_bytes())?;
    field(2, 1, f.capability.as_bytes())?;
    field(3, 1, f.proposal.as_bytes())?;
    field(4, 2, &f.outcome.to_be_bytes())?;
    field(5, 3, &f.admission.to_be_bytes())?;
    field(6, 3, &f.latency.to_be_bytes())?;
    field(7, 1, f.pep.as_bytes())?;
    field(8, 4, &f.previous)?;
    field(9, 2, &f.confirmation.to_be_bytes())?;
    field(10, 3, &f.fence.to_be_bytes())?;
    Ok(out)
}

#[test]
fn review_proposal_matches_independent_literal_and_separates_legacy_tuples() {
    let a = fixture("audit-a", "cap-b", "prop-c");
    let b = fixture("audit-ac", "ap-b", "prop-c");
    let c = fixture("audit-a", "cap-bp", "rop-c");
    let encoded = proposed_bytes(2, &a).unwrap();
    assert_eq!(encoded, hex(PROPOSED_LITERAL_HEX));
    for f in [b, c] {
        let other = proposed_bytes(2, &f).unwrap();
        assert_ne!(encoded, other);
        assert_ne!(blake3::hash(&encoded), blake3::hash(&other));
    }
    // Legacy bytes remain exact; the proposal does not reinterpret old hashes.
    assert_eq!(legacy_preimage(&a), hex(LEGACY_LITERAL_HEX));
}

#[test]
fn review_proposal_empty_unicode_and_byte_boundary_vectors_are_distinct() {
    // Representational tests, not production admissibility policy or new size caps.
    let cases = [
        fixture("", "ab", "c"),
        fixture("a", "", "bc"),
        fixture("a", "bc", ""),
        fixture("é", "a", "b"),
        fixture("e\u{301}", "a", "b"),
        fixture("🙂", "a", "b"),
    ];
    let bytes: Vec<_> = cases
        .iter()
        .map(|f| proposed_bytes(2, f).unwrap())
        .collect();
    for (i, a) in bytes.iter().enumerate() {
        for b in bytes.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
    for n in [255usize, 256] {
        let text = "a".repeat(n);
        let f = fixture(&text, "b", "c");
        let encoded = proposed_bytes(2, &f).unwrap();
        let start = REVIEW_DOMAIN.len() + 4;
        assert_eq!(&encoded[start..start + 3], &[0, 1, 1]);
        assert_eq!(&encoded[start + 3..start + 11], &(n as u64).to_be_bytes());
        assert_eq!(&encoded[start + 11..start + 11 + n], text.as_bytes());
    }
}

#[test]
fn review_proposal_order_domain_version_and_tamper_controls() {
    let original = fixture("audit-a", "cap-b", "prop-c");
    let mut reordered = original.clone();
    std::mem::swap(&mut reordered.audit, &mut reordered.capability);
    assert_ne!(proposed_bytes(2, &original), proposed_bytes(2, &reordered));
    for version in [0, 1, 3, u16::MAX] {
        assert_eq!(
            proposed_bytes(version, &original),
            Err("unsupported TEST-ONLY review version")
        );
    }
    let encoded = proposed_bytes(2, &original).unwrap();
    let mut tampered = encoded.clone();
    tampered[0] ^= 1;
    assert_ne!(encoded, tampered);
    assert_ne!(blake3::hash(&encoded), blake3::hash(&tampered));
    // Digest difference is a finite byte-binding control, not an implemented
    // receiver/verifier or domain registry. No production version is selected.
}
