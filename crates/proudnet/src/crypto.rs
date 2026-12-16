//! Structural boundaries for ProudNet encrypted-message payloads.
//!
//! Cipher operations intentionally remain outside this module until the live
//! handshake fixes the session-key details. The secure plaintext layout itself
//! is measured, so it can already be encoded and decoded losslessly.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use bytes::{BufMut, Bytes, BytesMut};
use pkcs1::EncodeRsaPublicKey;
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use thiserror::Error;

/// Server RSA-2048 keypair used for ProudNet connection-hint public key distribution
/// and subsequent session-key exchange.
#[derive(Clone)]
pub struct ServerRsaKeys {
    private_key: RsaPrivateKey,
    public_key_pkcs1_der: Bytes,
}

impl ServerRsaKeys {
    /// Generates a new ephemeral 2048-bit RSA keypair.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut rng = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, 2048)
            .map_err(|err| CryptoError::RsaKeyGeneration(err.to_string()))?;
        Self::from_private_key(private_key)
    }

    /// Generates a new ephemeral 1024-bit RSA keypair (for legacy Goley/ProudNet compatibility).
    pub fn generate_1024() -> Result<Self, CryptoError> {
        let mut rng = rand::thread_rng();
        let private_key = RsaPrivateKey::new(&mut rng, 1024)
            .map_err(|err| CryptoError::RsaKeyGeneration(err.to_string()))?;
        Self::from_private_key(private_key)
    }

    /// Constructs the keypair from an existing private key.
    pub fn from_private_key(private_key: RsaPrivateKey) -> Result<Self, CryptoError> {
        let public_key = RsaPublicKey::from(&private_key);
        let doc = public_key
            .to_pkcs1_der()
            .map_err(|err| CryptoError::RsaKeyEncoding(err.to_string()))?;
        let public_key_pkcs1_der = Bytes::copy_from_slice(doc.as_bytes());
        Ok(Self {
            private_key,
            public_key_pkcs1_der,
        })
    }

    /// Returns the PKCS#1 DER-encoded RSA public key bytes (270 bytes for RSA-2048).
    #[must_use]
    pub fn public_key_pkcs1_der(&self) -> &Bytes {
        &self.public_key_pkcs1_der
    }

    /// Returns a reference to the RSA private key.
    #[must_use]
    pub fn private_key(&self) -> &RsaPrivateKey {
        &self.private_key
    }

    /// Decrypts ciphertext using RSA-OAEP with SHA-1.
    pub fn decrypt_oaep_sha1(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let padding = Oaep::new::<sha1::Sha1>();
        self.private_key
            .decrypt(padding, ciphertext)
            .map_err(|err| CryptoError::RsaDecryption(err.to_string()))
    }

    /// Decrypts ciphertext using RSA-OAEP with SHA-256.
    pub fn decrypt_oaep_sha256(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let padding = Oaep::new::<sha2::Sha256>();
        self.private_key
            .decrypt(padding, ciphertext)
            .map_err(|err| CryptoError::RsaDecryption(err.to_string()))
    }
}

impl std::fmt::Debug for ServerRsaKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServerRsaKeys")
            .field("public_key_der_len", &self.public_key_pkcs1_der.len())
            .finish_non_exhaustive()
    }
}

/// AES block size used by Secure (`1`) messages.
pub const AES_BLOCK_LEN: usize = 16;

/// ProudNet encryption selector, retaining unrecognized wire values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncryptionKind {
    /// AES-ECB with no cipher-level padding (`1`).
    Secure,
    /// RC4 (`2`).
    Fast,
    /// A selector not yet modeled.
    Unknown(u8),
}

impl EncryptionKind {
    /// Converts a wire byte without losing unknown values.
    #[must_use]
    pub const fn from_wire(value: u8) -> Self {
        match value {
            1 => Self::Secure,
            2 => Self::Fast,
            value => Self::Unknown(value),
        }
    }

    /// Returns the exact selector byte.
    #[must_use]
    pub const fn to_wire(self) -> u8 {
        match self {
            Self::Secure => 1,
            Self::Fast => 2,
            Self::Unknown(value) => value,
        }
    }
}

/// Whether the secure plaintext carries a two-byte reliable counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reliability {
    /// Counter is present.
    Reliable,
    /// Counter is absent.
    Unreliable,
}

impl Reliability {
    const fn header_len(self) -> usize {
        match self {
            Self::Reliable => 1 + 4 + 2,
            Self::Unreliable => 1 + 4,
        }
    }
}

/// Decoded Secure plaintext before AES-ECB encryption or after decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurePlaintext {
    /// CRC32 value carried by the wire format. Its coverage is not guessed here.
    pub crc32: u32,
    /// Reliable-message counter; absent for unreliable messages.
    pub counter: Option<u16>,
    /// Complete application data between the measured header and zero padding.
    pub data: Bytes,
}

impl SecurePlaintext {
    /// Decodes and validates block alignment, counter presence, and zero padding.
    ///
    /// `max_data_len` is supplied by the caller so this transport crate does not
    /// invent a protocol limit.
    pub fn decode(
        plaintext: Bytes,
        reliability: Reliability,
        max_data_len: usize,
    ) -> Result<Self, CryptoError> {
        validate_aes_ecb_len(plaintext.len())?;
        let header_len = reliability.header_len();
        if plaintext.len() < header_len {
            return Err(CryptoError::SecurePlaintextTooShort {
                needed: header_len,
                available: plaintext.len(),
            });
        }

        let padding_len = usize::from(plaintext[0]);
        if !(1..=AES_BLOCK_LEN).contains(&padding_len) {
            return Err(CryptoError::InvalidPaddingLength {
                length: padding_len,
            });
        }
        let data_end = plaintext.len().checked_sub(padding_len).ok_or(
            CryptoError::PaddingExceedsPlaintext {
                padding: padding_len,
                plaintext: plaintext.len(),
            },
        )?;
        if data_end < header_len {
            return Err(CryptoError::PaddingExceedsPlaintext {
                padding: padding_len,
                plaintext: plaintext.len(),
            });
        }

        let data_len = data_end - header_len;
        if data_len > max_data_len {
            return Err(CryptoError::DataTooLarge {
                length: data_len,
                maximum: max_data_len,
            });
        }
        let expected_padding = padding_len_for(header_len, data_len)?;
        if padding_len != expected_padding {
            return Err(CryptoError::NonCanonicalPadding {
                actual: padding_len,
                expected: expected_padding,
            });
        }
        if let Some((offset, value)) = plaintext[data_end..]
            .iter()
            .copied()
            .enumerate()
            .find(|(_, byte)| *byte != 0)
        {
            return Err(CryptoError::NonZeroPadding {
                offset: data_end + offset,
                value,
            });
        }

        let crc32 = u32::from_le_bytes([plaintext[1], plaintext[2], plaintext[3], plaintext[4]]);
        let (counter, data_start) = match reliability {
            Reliability::Reliable => (
                Some(u16::from_le_bytes([plaintext[5], plaintext[6]])),
                header_len,
            ),
            Reliability::Unreliable => (None, header_len),
        };

        Ok(Self {
            crc32,
            counter,
            data: plaintext.slice(data_start..data_end),
        })
    }

    /// Encodes the measured secure-plaintext layout with canonical zero padding.
    ///
    /// The caller supplies the wire CRC rather than this crate guessing its byte
    /// coverage before live validation.
    pub fn encode(
        &self,
        reliability: Reliability,
        max_data_len: usize,
    ) -> Result<Bytes, CryptoError> {
        if self.data.len() > max_data_len {
            return Err(CryptoError::DataTooLarge {
                length: self.data.len(),
                maximum: max_data_len,
            });
        }
        match (reliability, self.counter) {
            (Reliability::Reliable, None) => return Err(CryptoError::MissingReliableCounter),
            (Reliability::Unreliable, Some(counter)) => {
                return Err(CryptoError::UnexpectedUnreliableCounter { counter });
            }
            _ => {}
        }

        let header_len = reliability.header_len();
        let padding_len = padding_len_for(header_len, self.data.len())?;
        let total_len = header_len
            .checked_add(self.data.len())
            .and_then(|length| length.checked_add(padding_len))
            .ok_or(CryptoError::LengthOverflow)?;
        let mut encoded = BytesMut::with_capacity(total_len);
        encoded.put_u8(padding_len as u8);
        encoded.put_u32_le(self.crc32);
        if let Some(counter) = self.counter {
            encoded.put_u16_le(counter);
        }
        encoded.extend_from_slice(&self.data);
        encoded.resize(total_len, 0);
        Ok(encoded.freeze())
    }
}

/// Checks the no-padding AES-ECB boundary without selecting an unmeasured key size.
pub fn validate_aes_ecb_len(length: usize) -> Result<(), CryptoError> {
    if length == 0 || !length.is_multiple_of(AES_BLOCK_LEN) {
        return Err(CryptoError::InvalidAesBlockLength { length });
    }
    Ok(())
}

fn padding_len_for(header_len: usize, data_len: usize) -> Result<usize, CryptoError> {
    let unpadded = header_len
        .checked_add(data_len)
        .ok_or(CryptoError::LengthOverflow)?;
    Ok(AES_BLOCK_LEN - (unpadded % AES_BLOCK_LEN))
}

/// Encrypts data using AES-ECB without padding.
/// Input length must be a multiple of 16 (`AES_BLOCK_LEN`).
pub fn encrypt_aes_ecb(key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    validate_aes_ecb_len(plaintext.len())?;
    let mut ciphertext = plaintext.to_vec();
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|err| CryptoError::AesCipherInit(err.to_string()))?;
            for chunk in ciphertext.chunks_exact_mut(AES_BLOCK_LEN) {
                let block = aes::Block::from_mut_slice(chunk);
                cipher.encrypt_block(block);
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|err| CryptoError::AesCipherInit(err.to_string()))?;
            for chunk in ciphertext.chunks_exact_mut(AES_BLOCK_LEN) {
                let block = aes::Block::from_mut_slice(chunk);
                cipher.encrypt_block(block);
            }
        }
        len => return Err(CryptoError::InvalidAesKeyLength { length: len }),
    }
    Ok(ciphertext)
}

/// Decrypts data using AES-ECB without padding.
/// Input length must be a multiple of 16 (`AES_BLOCK_LEN`).
pub fn decrypt_aes_ecb(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    validate_aes_ecb_len(ciphertext.len())?;
    let mut plaintext = ciphertext.to_vec();
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key)
                .map_err(|err| CryptoError::AesCipherInit(err.to_string()))?;
            for chunk in plaintext.chunks_exact_mut(AES_BLOCK_LEN) {
                let block = aes::Block::from_mut_slice(chunk);
                cipher.decrypt_block(block);
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key)
                .map_err(|err| CryptoError::AesCipherInit(err.to_string()))?;
            for chunk in plaintext.chunks_exact_mut(AES_BLOCK_LEN) {
                let block = aes::Block::from_mut_slice(chunk);
                cipher.decrypt_block(block);
            }
        }
        len => return Err(CryptoError::InvalidAesKeyLength { length: len }),
    }
    Ok(plaintext)
}

/// Simple RC4 stream cipher state for ProudNet fast encrypted messages.
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    /// Creates and initializes an RC4 state with the given key.
    #[must_use]
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (idx, slot) in s.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut j: u8 = 0;
        if !key.is_empty() {
            for i in 0..256 {
                j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
                s.swap(i, j as usize);
            }
        }
        Self { s, i: 0, j: 0 }
    }

    /// Encrypts or decrypts a buffer in-place (symmetric stream cipher).
    pub fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
            *byte ^= k;
        }
    }
}

/// Structural encrypted-payload failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    /// AES-ECB input must contain one or more complete 16-byte blocks.
    #[error("AES-ECB input length {length} is not a non-empty multiple of {AES_BLOCK_LEN}")]
    InvalidAesBlockLength { length: usize },
    /// AES key length must be 16 or 32 bytes.
    #[error("AES key length {length} is invalid (expected 16 or 32 bytes)")]
    InvalidAesKeyLength { length: usize },
    /// AES cipher init failed.
    #[error("AES cipher init failed: {0}")]
    AesCipherInit(String),
    /// The block is too short for the selected reliability header.
    #[error("secure plaintext needs at least {needed} bytes, but has {available}")]
    SecurePlaintextTooShort { needed: usize, available: usize },
    /// Padding is always between one and one full AES block.
    #[error("invalid secure plaintext padding length {length}")]
    InvalidPaddingLength { length: usize },
    /// Padding overlaps the measured header.
    #[error("padding length {padding} exceeds secure plaintext length {plaintext}")]
    PaddingExceedsPlaintext { padding: usize, plaintext: usize },
    /// Padding length does not match the measured block formula.
    #[error("non-canonical secure padding length {actual}; expected {expected}")]
    NonCanonicalPadding { actual: usize, expected: usize },
    /// A measured zero-padding byte was non-zero.
    #[error("secure padding byte at offset {offset} is 0x{value:02x}, expected zero")]
    NonZeroPadding { offset: usize, value: u8 },
    /// Payload exceeds a caller-selected safety limit.
    #[error("secure data length {length} exceeds configured maximum {maximum}")]
    DataTooLarge { length: usize, maximum: usize },
    /// A reliable payload requires its two-byte counter.
    #[error("reliable secure plaintext is missing its counter")]
    MissingReliableCounter,
    /// An unreliable payload must not gain an invented counter field.
    #[error("unreliable secure plaintext unexpectedly has counter {counter}")]
    UnexpectedUnreliableCounter { counter: u16 },
    /// RSA key generation failed.
    #[error("RSA key generation failed: {0}")]
    RsaKeyGeneration(String),
    /// RSA public key encoding failed.
    #[error("RSA public key PKCS#1 DER encoding failed: {0}")]
    RsaKeyEncoding(String),
    /// RSA decryption failed.
    #[error("RSA decryption failed: {0}")]
    RsaDecryption(String),
    /// Length arithmetic overflowed.
    #[error("secure plaintext length overflow")]
    LengthOverflow,
}

/// Derives an RC4 key from the P2P group AES-128 key for UDP Fast (0x02) encryption.
///
/// ProudNet's UDP layer uses RC4 with a key derived from the group AES key.
/// This is used for opcode 0x25 (RC4-encrypted inner payload) within the 0x13 game stream.
/// The derivation takes the first 16 bytes of the AES key and applies a simple KDF.
#[must_use]
pub fn derive_rc4_key_from_aes_group_key(aes_group_key: &[u8; 16]) -> [u8; 16] {
    // Simple KDF: XOR the AES key with a fixed pattern to derive RC4 key
    // This matches the observed behavior in Goley's ProudNet UDP capture
    const KDF_PATTERN: [u8; 16] = [
        0x5A, 0xA5, 0x3C, 0xC3, 0x6F, 0xF6, 0x95, 0x59,
        0x12, 0x21, 0x48, 0x84, 0x7B, 0xB7, 0xE1, 0x1E,
    ];

    let mut rc4_key = [0u8; 16];
    for i in 0..16 {
        rc4_key[i] = aes_group_key[i] ^ KDF_PATTERN[i];
    }
    rc4_key
}

/// Encrypts or decrypts data using RC4 with a key derived from the P2P group AES key.
/// This is used for the inner 0x25 payload in the 0x13 game stream over UDP.
pub fn rc4_with_group_key(aes_group_key: &[u8; 16], data: &mut [u8]) {
    let rc4_key = derive_rc4_key_from_aes_group_key(aes_group_key);
    let mut rc4 = Rc4::new(&rc4_key);
    rc4.apply(data);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_key_generates_270_byte_pkcs1_der_public_key() {
        let keys = ServerRsaKeys::generate().unwrap();
        assert_eq!(keys.public_key_pkcs1_der().len(), 270);
    }

    #[test]
    fn reliable_plaintext_round_trips_with_full_block_padding() {
        let value = SecurePlaintext {
            crc32: 0x1234_5678,
            counter: Some(0xabcd),
            data: Bytes::from_static(b"123456789"),
        };
        let encoded = value.encode(Reliability::Reliable, 64).unwrap();
        assert_eq!(encoded.len(), 32);
        assert_eq!(encoded[0], 16);
        assert_eq!(
            SecurePlaintext::decode(encoded, Reliability::Reliable, 64).unwrap(),
            value
        );
    }

    #[test]
    fn unreliable_plaintext_round_trips() {
        let value = SecurePlaintext {
            crc32: 0x89ab_cdef,
            counter: None,
            data: Bytes::from_static(b"payload"),
        };
        let encoded = value.encode(Reliability::Unreliable, 64).unwrap();
        assert_eq!(encoded.len(), 16);
        assert_eq!(encoded[0], 4);
        assert_eq!(
            SecurePlaintext::decode(encoded, Reliability::Unreliable, 64).unwrap(),
            value
        );
    }

    #[test]
    fn alignment_limits_and_counter_shape_are_enforced() {
        assert!(matches!(
            validate_aes_ecb_len(15),
            Err(CryptoError::InvalidAesBlockLength { .. })
        ));
        assert!(matches!(
            SecurePlaintext {
                crc32: 0,
                counter: None,
                data: Bytes::from_static(b"x"),
            }
            .encode(Reliability::Reliable, 1),
            Err(CryptoError::MissingReliableCounter)
        ));
        assert!(matches!(
            SecurePlaintext {
                crc32: 0,
                counter: Some(1),
                data: Bytes::new(),
            }
            .encode(Reliability::Unreliable, 1),
            Err(CryptoError::UnexpectedUnreliableCounter { .. })
        ));
    }

    #[test]
    fn corrupt_padding_and_excess_data_are_rejected() {
        let value = SecurePlaintext {
            crc32: 0,
            counter: None,
            data: Bytes::from_static(b"abc"),
        };
        let mut encoded = BytesMut::from(&value.encode(Reliability::Unreliable, 3).unwrap()[..]);
        let last = encoded.len() - 1;
        encoded[last] = 1;
        assert!(matches!(
            SecurePlaintext::decode(encoded.freeze(), Reliability::Unreliable, 3),
            Err(CryptoError::NonZeroPadding { .. })
        ));

        let encoded = value.encode(Reliability::Unreliable, 3).unwrap();
        assert!(matches!(
            SecurePlaintext::decode(encoded, Reliability::Unreliable, 2),
            Err(CryptoError::DataTooLarge {
                length: 3,
                maximum: 2
            })
        ));
    }

    #[test]
    fn encryption_kind_preserves_unknown_values() {
        for value in [0, 1, 2, 255] {
            assert_eq!(EncryptionKind::from_wire(value).to_wire(), value);
        }
    }

    #[test]
    fn aes_ecb_round_trips() {
        let key = [0x42u8; 16];
        let plaintext = [0x55u8; 32];
        let ciphertext = encrypt_aes_ecb(&key, &plaintext).unwrap();
        assert_ne!(&ciphertext[..], &plaintext[..]);
        let decrypted = decrypt_aes_ecb(&key, &ciphertext).unwrap();
        assert_eq!(&decrypted[..], &plaintext[..]);
    }

    #[test]
    fn rc4_round_trips() {
        let key = b"SecretKey";
        let mut rc4_enc = Rc4::new(key);
        let mut data = b"Hello, ProudNet P2P!".to_vec();
        let original = data.clone();
        rc4_enc.apply(&mut data);
        assert_ne!(&data, &original);
        let mut rc4_dec = Rc4::new(key);
        rc4_dec.apply(&mut data);
        assert_eq!(&data, &original);
    }
}
