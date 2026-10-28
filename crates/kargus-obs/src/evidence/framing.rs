//! crates/kargus-obs/src/evidence/framing.rs
//! Length-delimited streaming framing, bounds enforcement, and peer UID verification (ADR-0006, C03-B04).

use prost::Message;
use std::io::Read;
use std::os::unix::net::UnixStream;

/// Default maximum frame size for streaming IPC over UDS (64 KB per INV-E07).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 65536;

/// Hard upper ceiling for frame sizes to prevent allocation denial-of-service (1 MB).
pub const HARD_MAX_FRAME_CEILING: usize = 1048576;

/// Errors that can occur during streaming frame decoding.
#[derive(Debug, thiserror::Error)]
pub enum DecoderError {
    #[error("I/O error during frame decoding: {0}")]
    Io(#[from] std::io::Error),

    #[error("ERR_FRAMING_EMPTY: Empty frame received (0 bytes payload)")]
    EmptyFrame,

    #[error("ERR_FRAMING_TOO_LARGE: Frame length {0} exceeds ceiling (max {1})")]
    FrameTooLarge(usize, usize),

    #[error("ERR_FRAMING_UNEXPECTED_EOF: Unexpected EOF reading frame data")]
    UnexpectedEof,

    #[error("ERR_FRAMING_PROTO_DECODE: Protobuf decoding failure: {0}")]
    ProtobufDecode(#[from] prost::DecodeError),

    #[error("ERR_FRAMING_JSON_DECODE: JSON decoding failure: {0}")]
    JsonDecode(#[from] serde_json::Error),
}

/// Decoder for reading 4-byte big-endian length-prefixed frames.
pub struct FrameDecoder {
    max_frame_size: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FRAME_SIZE)
    }
}

impl FrameDecoder {
    /// Creates a new FrameDecoder with a specific frame size limit (bounded by HARD_MAX_FRAME_CEILING).
    pub fn new(max_frame_size: usize) -> Self {
        let max_frame_size = max_frame_size.min(HARD_MAX_FRAME_CEILING);
        Self { max_frame_size }
    }

    /// Reads a 4-byte big-endian length-prefixed frame payload from any `Read` stream.
    pub fn read_frame<R: Read>(&self, reader: &mut R) -> Result<Vec<u8>, DecoderError> {
        let mut len_bytes = [0u8; 4];
        reader.read_exact(&mut len_bytes)?;
        let frame_len = u32::from_be_bytes(len_bytes) as usize;

        if frame_len == 0 {
            return Err(DecoderError::EmptyFrame);
        }
        if frame_len > self.max_frame_size {
            return Err(DecoderError::FrameTooLarge(frame_len, self.max_frame_size));
        }

        let mut buf = vec![0u8; frame_len];
        reader.read_exact(&mut buf).map_err(|e| {
            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                DecoderError::UnexpectedEof
            } else {
                DecoderError::Io(e)
            }
        })?;

        Ok(buf)
    }

    /// Reads and decodes an in-toto DSSE EvidenceObject from the reader.
    pub fn read_evidence_object<R: Read>(
        &self,
        reader: &mut R,
    ) -> Result<crate::evidence::EvidenceObject, DecoderError> {
        let evidence_decoder = Self::new(self.max_frame_size.min(DEFAULT_MAX_FRAME_SIZE));
        let payload = evidence_decoder.read_frame(reader)?;
        let evidence = crate::evidence::EvidenceObject::decode(&payload[..])?;
        Ok(evidence)
    }
}

/// Verifies the socket peer UID across UNIX platforms (Linux SO_PEERCRED, BSD/Darwin getpeereid).
#[cfg(target_os = "linux")]
pub fn verify_socket_peer_uid(stream: &UnixStream, expected_uid: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() || credentials.uid != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "observation socket peer UID mismatch: expected {}, got {}",
                expected_uid, credentials.uid
            ),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
pub fn verify_socket_peer_uid(stream: &UnixStream, expected_uid: u32) -> std::io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if euid != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "observation socket peer UID mismatch: expected {}, got {}",
                expected_uid, euid
            ),
        ));
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd"
)))]
pub fn verify_socket_peer_uid(_stream: &UnixStream, _expected_uid: u32) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "secure socket peer UID verification is required",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_read_valid_frame() {
        let decoder = FrameDecoder::default();
        let payload = b"hello frame";
        let mut wire = Vec::new();
        wire.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        wire.extend_from_slice(payload);

        let mut cursor = Cursor::new(wire);
        let read = decoder.read_frame(&mut cursor).expect("valid frame");
        assert_eq!(read, payload);
    }

    #[test]
    fn test_rejects_empty_frame() {
        let decoder = FrameDecoder::default();
        let wire = 0u32.to_be_bytes();
        let mut cursor = Cursor::new(wire);
        let res = decoder.read_frame(&mut cursor);
        assert!(matches!(res, Err(DecoderError::EmptyFrame)));
    }

    #[test]
    fn test_rejects_oversized_frame() {
        let decoder = FrameDecoder::new(1024);
        let mut wire = Vec::new();
        wire.extend_from_slice(&2048u32.to_be_bytes());
        let mut cursor = Cursor::new(wire);
        let res = decoder.read_frame(&mut cursor);
        assert!(matches!(res, Err(DecoderError::FrameTooLarge(2048, 1024))));
    }

    #[test]
    fn test_rejects_partial_frame() {
        let decoder = FrameDecoder::default();
        let mut wire = Vec::new();
        wire.extend_from_slice(&100u32.to_be_bytes());
        wire.extend_from_slice(b"partial only 15"); // only 15 bytes instead of 100
        let mut cursor = Cursor::new(wire);
        let res = decoder.read_frame(&mut cursor);
        assert!(matches!(res, Err(DecoderError::UnexpectedEof)));
    }
}
