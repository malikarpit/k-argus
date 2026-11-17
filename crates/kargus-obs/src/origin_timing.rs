//! D09/M2 original-observer signing of immutable clock-bound observation bytes.
//! Callers supply already normalized and validated O1/local-v2 bytes and an
//! actual Linux clock sample. This encoder is not receiving admission or proof
//! of clock quality; the production caller must capture it without fallback.
use crate::{EvidenceObject, EvidenceSigner};
use kargus_protocol::{
    freshness::OriginTimingBinding,
    observation_v2::{self, ObservationEncoding, WireError},
};

/// Sign one envelope covering both unchanged inner bytes and the origin timing.
/// Local and mesh output must reuse this exact evidence object, not re-sign it.
pub fn sign_encoded(
    signer: &EvidenceSigner,
    encoding: ObservationEncoding,
    observation: &[u8],
    timing: &OriginTimingBinding,
    buffer: &mut Vec<u8>,
) -> Result<EvidenceObject, WireError> {
    if !matches!(
        encoding,
        ObservationEncoding::V1Proto | ObservationEncoding::LocalV2Proto
    ) {
        return Err(WireError::UnsupportedEncoding);
    }
    observation_v2::encode(encoding, observation, timing, buffer)?;
    // The shared protobuf context decoder borrows exact bytes. This also
    // checks boot, declared domain, process ordering and original expiry before
    // minting an observer signature; encoding alone is not semantic admission.
    observation_v2::decode(observation_v2::PAYLOAD_TYPE, buffer)?.validate_observation()?;
    Ok(EvidenceObject::create_signed(
        signer,
        observation_v2::PAYLOAD_TYPE,
        buffer.clone(),
    ))
}
