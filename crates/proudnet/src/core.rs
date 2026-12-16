//! Lossless ProudNet core-message and RMI envelopes.

use bytes::{BufMut, Bytes, BytesMut};
use thiserror::Error;

/// One-byte ProudNet core opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CoreOpcode {
    /// RMI envelope (`1`).
    Rmi,
    /// User message (`2`).
    UserMessage,
    /// AES-secured reliable message (`36`).
    EncryptedReliable,
    /// RC4-secured unreliable message (`37`).
    EncryptedUnreliable,
    /// Zlib-compressed message (`38`).
    Compressed,
    /// An opcode not yet modeled by this implementation.
    Unknown(u8),
}

impl CoreOpcode {
    /// Converts a wire byte without discarding unknown opcode values.
    #[must_use]
    pub const fn from_wire(value: u8) -> Self {
        match value {
            1 => Self::Rmi,
            2 => Self::UserMessage,
            36 => Self::EncryptedReliable,
            37 => Self::EncryptedUnreliable,
            38 => Self::Compressed,
            value => Self::Unknown(value),
        }
    }

    /// Returns the exact wire byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Rmi => 1,
            Self::UserMessage => 2,
            Self::EncryptedReliable => 36,
            Self::EncryptedUnreliable => 37,
            Self::Compressed => 38,
            Self::Unknown(value) => value,
        }
    }
}

/// A core message that retains its entire body, including currently unknown fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreMessage {
    /// Decoded opcode, retaining unknown values.
    pub opcode: CoreOpcode,
    /// Every byte after the opcode.
    pub body: Bytes,
}

impl CoreMessage {
    /// Creates an envelope without interpreting its body.
    #[must_use]
    pub const fn new(opcode: CoreOpcode, body: Bytes) -> Self {
        Self { opcode, body }
    }

    /// Decodes one complete frame payload.
    pub fn decode(payload: Bytes) -> Result<Self, CoreDecodeError> {
        let Some(&opcode) = payload.first() else {
            return Err(CoreDecodeError::MissingOpcode);
        };
        Ok(Self {
            opcode: CoreOpcode::from_wire(opcode),
            body: payload.slice(1..),
        })
    }

    /// Encodes the opcode followed by the body verbatim.
    #[must_use]
    pub fn encode(&self) -> Bytes {
        let mut encoded = BytesMut::with_capacity(1 + self.body.len());
        encoded.put_u8(self.opcode.to_wire());
        encoded.extend_from_slice(&self.body);
        encoded.freeze()
    }

    /// Interprets the body as an RMI envelope if the opcode is `Rmi`.
    pub fn decode_rmi(&self) -> Result<RmiMessage, RmiDecodeError> {
        if self.opcode != CoreOpcode::Rmi {
            return Err(RmiDecodeError::WrongCoreOpcode {
                actual: self.opcode,
            });
        }
        RmiMessage::decode(self.body.clone())
    }
}

/// Generic RMI envelope. Parameter bytes remain opaque until a schema owns them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RmiMessage {
    /// Little-endian RMI identifier.
    pub id: u16,
    /// Complete schema-owned parameter area; no trailing data is discarded.
    pub parameters: Bytes,
}

impl RmiMessage {
    /// Creates an RMI envelope with opaque parameter bytes.
    #[must_use]
    pub const fn new(id: u16, parameters: Bytes) -> Self {
        Self { id, parameters }
    }

    /// Decodes the RMI id while retaining all remaining parameter bytes.
    pub fn decode(body: Bytes) -> Result<Self, RmiDecodeError> {
        if body.len() < 2 {
            return Err(RmiDecodeError::MissingId {
                available: body.len(),
            });
        }
        let id = u16::from_le_bytes([body[0], body[1]]);
        Ok(Self {
            id,
            parameters: body.slice(2..),
        })
    }

    /// Encodes the RMI id followed by the opaque parameters verbatim.
    #[must_use]
    pub fn encode_body(&self) -> Bytes {
        let mut body = BytesMut::with_capacity(2 + self.parameters.len());
        body.put_u16_le(self.id);
        body.extend_from_slice(&self.parameters);
        body.freeze()
    }

    /// Wraps this RMI in core opcode `1`.
    #[must_use]
    pub fn into_core(self) -> CoreMessage {
        CoreMessage::new(CoreOpcode::Rmi, self.encode_body())
    }
}

/// Core-envelope decode failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoreDecodeError {
    /// A core message must contain at least its opcode byte.
    #[error("ProudNet core message has no opcode")]
    MissingOpcode,
}

/// RMI-envelope decode failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RmiDecodeError {
    /// RMI decoding was requested for another core opcode.
    #[error("core opcode {actual:?} is not an RMI")]
    WrongCoreOpcode { actual: CoreOpcode },
    /// Fewer than two bytes were available for the little-endian RMI id.
    #[error("RMI body needs a 2-byte id, but only {available} byte(s) are available")]
    MissingId { available: usize },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_and_unknown_opcodes_round_trip_losslessly() {
        for byte in [1, 2, 36, 37, 38, 0, 255] {
            let input = Bytes::from(vec![byte, 0xaa, 0xbb]);
            let message = CoreMessage::decode(input.clone()).unwrap();
            assert_eq!(message.encode(), input);
        }
    }

    #[test]
    fn empty_core_message_is_rejected() {
        assert_eq!(
            CoreMessage::decode(Bytes::new()).unwrap_err(),
            CoreDecodeError::MissingOpcode
        );
    }

    #[test]
    fn rmi_parameters_are_never_silently_discarded() {
        let core = CoreMessage::decode(Bytes::from_static(&[1, 0xe6, 0x05, 9, 8, 7])).unwrap();
        let rmi = core.decode_rmi().unwrap();
        assert_eq!(rmi.id, 1510);
        assert_eq!(rmi.parameters, &[9, 8, 7][..]);
        assert_eq!(rmi.into_core().encode(), &[1, 0xe6, 0x05, 9, 8, 7][..]);
    }

    #[test]
    fn rmi_requires_matching_opcode_and_complete_id() {
        let user = CoreMessage::new(CoreOpcode::UserMessage, Bytes::from_static(&[1, 2]));
        assert!(matches!(
            user.decode_rmi(),
            Err(RmiDecodeError::WrongCoreOpcode { .. })
        ));
        assert_eq!(
            RmiMessage::decode(Bytes::from_static(&[1])).unwrap_err(),
            RmiDecodeError::MissingId { available: 1 }
        );
    }
}
