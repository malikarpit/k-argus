use bytes::{Buf, BufMut, BytesMut};
use thiserror::Error;
use tokio_util::codec::{Decoder, Encoder};

pub const MAX_FRAME_SIZE: usize = 65_536; // 64 KB wire ceiling (INV-E07)

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CodecError {
    #[error("Frame size {0} exceeds 64KB wire ceiling (INV-E07)")]
    FrameExceedsCeiling(usize),
    #[error("Unexpected empty frame: zero-length frames are prohibited by Peer-Zero policy")]
    UnexpectedEmptyFrame,
    #[error("IO error: {0}")]
    Io(String),
    #[error("Protobuf decode error: {0}")]
    Decode(String),
}

impl From<std::io::Error> for CodecError {
    fn from(err: std::io::Error) -> Self {
        CodecError::Io(err.to_string())
    }
}

#[derive(Default)]
pub struct MeshLengthPrefixedCodec;

impl MeshLengthPrefixedCodec {
    pub fn new() -> Self {
        Self
    }
}

impl Decoder for MeshLengthPrefixedCodec {
    type Item = Vec<u8>;
    type Error = CodecError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        if src.len() < 4 {
            return Ok(None);
        }

        let mut length_bytes = [0u8; 4];
        length_bytes.copy_from_slice(&src[..4]);
        let frame_len = u32::from_be_bytes(length_bytes) as usize;

        if frame_len == 0 {
            return Err(CodecError::UnexpectedEmptyFrame);
        }

        if frame_len > MAX_FRAME_SIZE {
            return Err(CodecError::FrameExceedsCeiling(frame_len));
        }

        if src.len() < 4 + frame_len {
            // Reserve space for remaining frame bytes to arrive
            src.reserve(4 + frame_len - src.len());
            return Ok(None);
        }

        src.advance(4);
        let data = src.split_to(frame_len).to_vec();
        Ok(Some(data))
    }
}

impl Encoder<Vec<u8>> for MeshLengthPrefixedCodec {
    type Error = CodecError;

    fn encode(&mut self, item: Vec<u8>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        if item.is_empty() {
            return Err(CodecError::UnexpectedEmptyFrame);
        }
        if item.len() > MAX_FRAME_SIZE {
            return Err(CodecError::FrameExceedsCeiling(item.len()));
        }
        dst.reserve(4 + item.len());
        dst.put_u32(item.len() as u32);
        dst.put_slice(&item);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_peer_zero_empty_frame_decode_rejected() {
        let mut codec = MeshLengthPrefixedCodec::new();
        let mut buf = BytesMut::from(&[0x00, 0x00, 0x00, 0x00][..]);
        let res = codec.decode(&mut buf);
        assert_eq!(res, Err(CodecError::UnexpectedEmptyFrame));
    }

    #[test]
    fn test_peer_zero_empty_frame_encode_rejected() {
        let mut codec = MeshLengthPrefixedCodec::new();
        let mut dst = BytesMut::new();
        let res = codec.encode(Vec::new(), &mut dst);
        assert_eq!(res, Err(CodecError::UnexpectedEmptyFrame));
        assert!(dst.is_empty());
    }
}
