//! Zerocoding: the protocol's run-length encoding for zero bytes.
//!
//! A run of 1..=255 zero bytes in the packet body is encoded as two bytes:
//! `0x00` followed by the run length. A literal `0x00` byte therefore never
//! appears unescaped in a zerocoded body. See docs/SOURCES.md.

use crate::ProtocolError;

/// Encode `body` with zerocoding.
pub fn zerocode_encode(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    let mut run: u32 = 0;
    for &byte in body {
        if byte == 0 {
            run += 1;
            if run == 255 {
                out.push(0);
                out.push(255);
                run = 0;
            }
        } else {
            if run > 0 {
                out.push(0);
                out.push(run as u8);
                run = 0;
            }
            out.push(byte);
        }
    }
    if run > 0 {
        out.push(0);
        out.push(run as u8);
    }
    out
}

/// Decode a zerocoded body. A trailing `0x00` with no count byte is an error,
/// as is a zero count.
pub fn zerocode_decode(body: &[u8]) -> Result<Vec<u8>, ProtocolError> {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i] == 0 {
            let count = *body.get(i + 1).ok_or(ProtocolError::Truncated)?;
            if count == 0 {
                return Err(ProtocolError::InvalidZerocode);
            }
            out.resize(out.len() + count as usize, 0);
            i += 2;
        } else {
            out.push(body[i]);
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_mixed() {
        let body = [1u8, 0, 0, 0, 2, 0, 3, 0, 0];
        let encoded = zerocode_encode(&body);
        assert_eq!(encoded, vec![1, 0, 3, 2, 0, 1, 3, 0, 2]);
        assert_eq!(zerocode_decode(&encoded).unwrap(), body);
    }

    #[test]
    fn long_run_splits_at_255() {
        let body = vec![0u8; 300];
        let encoded = zerocode_encode(&body);
        assert_eq!(encoded, vec![0, 255, 0, 45]);
        assert_eq!(zerocode_decode(&encoded).unwrap(), body);
    }

    #[test]
    fn no_zeros_is_identity_and_empty_is_empty() {
        assert_eq!(zerocode_encode(&[9, 8, 7]), vec![9, 8, 7]);
        assert_eq!(zerocode_encode(&[]), Vec::<u8>::new());
        assert_eq!(zerocode_decode(&[]).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn malformed_inputs_are_errors() {
        assert_eq!(zerocode_decode(&[1, 0]), Err(ProtocolError::Truncated));
        assert_eq!(
            zerocode_decode(&[0, 0]),
            Err(ProtocolError::InvalidZerocode)
        );
    }
}
