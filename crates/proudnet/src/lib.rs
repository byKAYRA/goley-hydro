//! Standalone, clean-room ProudNet transport primitives.
//!
//! This crate deliberately stops at transport envelopes. Goley packet schemas
//! belong to `glyproto-schema`, while version-dependent handshake values remain
//! unknown until they are measured from the client.

#![forbid(unsafe_code)]

pub mod compression;
pub mod core;
pub mod crypto;
pub mod frame;
pub mod handshake;
pub mod scalar;

pub use compression::{CompressedPayload, CompressionError, CompressionLimits};
pub use core::{CoreDecodeError, CoreMessage, CoreOpcode, RmiDecodeError, RmiMessage};
pub use crypto::{
    decrypt_aes_ecb, derive_rc4_key_from_aes_group_key, encrypt_aes_ecb, rc4_with_group_key,
    AES_BLOCK_LEN, CryptoError, EncryptionKind, Rc4,
    Reliability, SecurePlaintext, ServerRsaKeys,
};
pub use frame::{Frame, FrameCodec, FrameError, TCP_MAGIC};
pub use handshake::{
    ClientEncryptedSessionKeys, FastKeyLengthField, FastKeyLengthLayout, HandshakeError,
    NOTIFY_CS_ENCRYPTED_SESSION_KEY, NOTIFY_CS_SESSION_KEY_SUCCESS, NOTIFY_SERVER_CONNECTION_HINT,
    NOTIFY_SERVER_CONNECTION_REQUEST_DATA, NOTIFY_SERVER_CONNECT_SUCCESS, ServerConnectionHint,
    ServerConnectionRequestData, ServerConnectSuccess, session_key_success_payload,
};
pub use scalar::{MAX_SCALAR, Scalar, ScalarError};

/// Human-readable responsibility of this crate during the workspace-skeleton milestone.
pub const CRATE_PURPOSE: &str = "standalone ProudNet transport";
