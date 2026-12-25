//! Cryptographic primitives and AES-256-GCM record framing for Options+ Flow LAN.
//!
//! Covers:
//! - Device master key derivation from HID++ `0x0003` (`devid`, `serial`) and
//!   `0x0021` (`identifier_hex`)
//! - X25519 ephemeral key agreement and the `thekogans` iterated `SHA-512`
//!   session KDF
//! - Encrypted frame layout (`key_id[32] || frame_length[4] || ciphertext
//!   header || iv[12] || ciphertext || tag[16]`), no AAD, random `1..=100`
//!   padding, session header flags, and per-direction wrapping `u64` sequence
//!   counters

use std::fmt;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use super::fars::{BufferEndianness, FarsError, Writer};

/// Length in bytes of a frame `key_id`.
pub const KEY_ID_LEN: usize = 32;

/// Length in bytes of an AES-256 key.
pub const AES_KEY_LEN: usize = 32;

/// Length in bytes of an AES-256-GCM IV / nonce.
pub const IV_LEN: usize = 12;

/// Length in bytes of an AES-256-GCM authentication tag.
pub const TAG_LEN: usize = 16;

/// Length in bytes of an AES-256-GCM IV / nonce as `u16` for wire headers.
const IV_LEN_U16: u16 = 12;

/// Length in bytes of an AES-256-GCM authentication tag as `u16` for wire headers.
const TAG_LEN_U16: u16 = 16;

/// Length in bytes of a session GUID.
pub const SESSION_GUID_LEN: usize = 16;

/// Length in bytes of the outer frame header (`key_id[32] + frame_length[4]`).
pub const FRAME_HEADER_LEN: usize = KEY_ID_LEN + 4;

/// Length in bytes of the ciphertext header (`iv_len[2] + ct_len[4] + tag_len[2]`).
pub const CIPHERTEXT_HEADER_LEN: usize = 8;

/// Default maximum frame length (64 KiB) for discovery and control traffic.
pub const DEFAULT_MAX_FRAME_LEN: usize = 65_536;

/// Maximum frame length (16 MiB) for sessions carrying clipboard/file transfers
/// (which request up to 8 MiB per `FileDataPacket` plus framing overhead).
pub const MAX_CLIPBOARD_FRAME_LEN: usize = 16 * 1024 * 1024;

/// Minimum random padding length emitted on outbound frames.
pub const MIN_RANDOM_PADDING_LEN: usize = 1;

/// Maximum random padding length emitted on outbound frames.
pub const MAX_RANDOM_PADDING_LEN: usize = 100;

/// Plaintext `flags` bit 0: session header (`session_guid[16] + sequence[8]`) is present.
pub const FRAME_FLAG_SESSION_HEADER: u8 = 0x01;

/// Plaintext `flags` bit 1: payload deflated (never emitted; rejected on receive).
pub const FRAME_FLAG_DEFLATE: u8 = 0x02;

/// Errors returned by Options+ Flow cryptographic and framing operations.
#[derive(Debug, Error)]
pub enum CryptoError {
    /// Failed to serialize a key-derivation or framing structure.
    #[error("FARS encoding failed during cryptographic operation: {0}")]
    Fars(#[from] FarsError),
    /// The HID++ `0x0021` identifier hex string was not 64 lowercase ASCII hex characters.
    #[error("device identifier must be 64 lowercase ASCII hex characters")]
    InvalidIdentifierHex,
    /// CSPRNG failure when generating ephemeral keys, IVs, or padding.
    #[error("system CSPRNG failed")]
    RandomFailure,
    /// X25519 produced the all-zero low-order shared secret (RFC 7748 §6.1).
    #[error("X25519 shared secret is non-contributory (all zero)")]
    NonContributoryKeyExchange,
    /// Unsupported KDF parameters (`key_length` or `count`).
    #[error("unsupported KDF parameters (key_length={key_length}, count={count})")]
    UnsupportedKdfParameters {
        /// Requested output key length in bytes.
        key_length: usize,
        /// Requested iteration count.
        count: usize,
    },
    /// Outbound frame random padding exceeded `u8::MAX` or was empty.
    #[error("invalid random padding length {0}")]
    InvalidPaddingLength(usize),
    /// Frame exceeded the configured maximum `frame_length`.
    #[error("frame length {actual} exceeds configured limit {limit}")]
    FrameTooLarge {
        /// Frame length advertised on the wire.
        actual: usize,
        /// Configured upper bound.
        limit: usize,
    },
    /// Frame buffer was truncated or carried trailing bytes.
    #[error("malformed frame length (expected {expected} bytes, got {actual})")]
    MalformedFrameLength {
        /// Expected byte count.
        expected: usize,
        /// Actual byte count.
        actual: usize,
    },
    /// Frame header carried an unexpected `iv_length` or `tag_length`.
    #[error("invalid ciphertext header (iv_len={iv_len}, tag_len={tag_len})")]
    InvalidCiphertextHeader {
        /// Wire IV length.
        iv_len: u16,
        /// Wire tag length.
        tag_len: u16,
    },
    /// Frame `key_id` did not match the expected key.
    #[error("frame key_id does not match expected key")]
    KeyIdMismatch,
    /// AES-256-GCM encryption or decryption/authentication failed.
    #[error("AES-256-GCM authentication or cipher failure")]
    AeadFailure,
    /// Plaintext `flags` carried the unsupported deflate bit (`bit 1`).
    #[error("deflated frame flag (bit 1) is not supported and is rejected")]
    UnsupportedDeflateFlag,
    /// Plaintext `flags` carried unknown bits (`bits 2..7`).
    #[error("unknown frame flags {0:#04x}")]
    UnknownFrameFlags(u8),
    /// Frame session-header presence did not match what this context required.
    #[error("frame session header presence mismatch (expected {expected}, got {actual})")]
    SessionHeaderMismatch {
        /// Whether a session header was required.
        expected: bool,
        /// Whether the frame carried one.
        actual: bool,
    },
    /// Decrypted plaintext was too short to hold its padding or session header.
    #[error("decrypted frame plaintext truncated")]
    TruncatedPlaintext,
    /// Inbound session frame carried the wrong `session_guid`.
    #[error("session GUID mismatch")]
    SessionGuidMismatch,
    /// Inbound session frame carried an unexpected sequence number.
    #[error("sequence mismatch (expected {expected}, got {actual})")]
    SequenceMismatch {
        /// Next expected sequence number.
        expected: u64,
        /// Sequence number carried by the frame.
        actual: u64,
    },
    /// Underlying async stream I/O error while reading a frame.
    #[error("I/O error reading frame: {0}")]
    Io(#[from] std::io::Error),
}

/// Derives the 32-bit `devid` from HID++ feature `0x0003` (`transport`, `wpid`).
#[must_use]
pub const fn devid_from_hidpp(transport: u16, wpid: u16) -> u32 {
    ((transport as u32) << 16) | (wpid as u32)
}

/// Shared device master key derived from HID++ `0x0003` and `0x0021`.
///
/// The raw 32-byte key is held in [`Zeroizing`] memory and redacted in
/// [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceMasterKey {
    /// Device identity `(transport << 16) | wpid`.
    pub devid: u32,
    /// Device unit ID (`0x0003` `unit_id`).
    pub serial: u32,
    /// 32-byte `key_id` = `SHA-256("Master device key for: {devid}:{serial}.")`.
    pub key_id: [u8; KEY_ID_LEN],
    key: Zeroizing<[u8; AES_KEY_LEN]>,
}

impl DeviceMasterKey {
    /// Returns the raw 32-byte AES-256 master key.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; AES_KEY_LEN] {
        &self.key
    }
}

impl fmt::Debug for DeviceMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceMasterKey")
            .field("devid", &format_args!("{:#010x}", self.devid))
            .field("serial", &format_args!("{:#010x}", self.serial))
            .field("key_id", &hex::encode(self.key_id))
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Derives the Options+ Flow device master key and `key_id` from `devid`,
/// `serial`, and the 64-character lowercase ASCII hex identifier read from
/// HID++ feature `0x0021`.
pub fn derive_master_key(
    devid: u32,
    serial: u32,
    identifier_hex: &str,
) -> Result<DeviceMasterKey, CryptoError> {
    if identifier_hex.len() != 64
        || !identifier_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(CryptoError::InvalidIdentifierHex);
    }

    let key_name = format!("Master device key for: {devid}:{serial}.");
    let key_id: [u8; KEY_ID_LEN] = Sha256::digest(key_name.as_bytes()).into();

    let mut writer = Writer::with_capacity(128);
    writer.write_u32(devid);
    writer.write_u32(serial);
    writer.write_buffer(BufferEndianness::Little, identifier_hex.as_bytes())?;
    writer.write_buffer(BufferEndianness::Little, &[])?;
    let mut preimage = writer.into_bytes();

    let key: [u8; AES_KEY_LEN] = Sha256::digest(&preimage).into();
    preimage.zeroize();

    Ok(DeviceMasterKey {
        devid,
        serial,
        key_id,
        key: Zeroizing::new(key),
    })
}

/// Convenience wrapper around [`derive_master_key`] accepting the raw 32-byte
/// `0x0021` identifier.
pub fn derive_master_key_from_bytes(
    devid: u32,
    serial: u32,
    identifier: &[u8; 32],
) -> Result<DeviceMasterKey, CryptoError> {
    let mut identifier_hex = hex::encode(identifier);
    let result = derive_master_key(devid, serial, &identifier_hex);
    identifier_hex.zeroize();
    result
}

/// An ephemeral X25519 key pair used for one Options+ Flow TCP handshake.
pub struct X25519Keypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl X25519Keypair {
    /// Generates a fresh random X25519 key pair from the system CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut raw = Zeroizing::new([0u8; 32]);
        fill_random(&mut raw[..])?;
        Ok(Self::from_secret_bytes(*raw))
    }

    /// Constructs an X25519 key pair from raw secret scalar bytes.
    #[must_use]
    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }

    /// Returns the raw 32-byte X25519 public key.
    #[must_use]
    pub fn public_key_bytes(&self) -> [u8; 32] {
        *self.public.as_bytes()
    }

    /// Computes the raw 32-byte X25519 shared secret with `peer_public`,
    /// rejecting all-zero low-order outputs per RFC 7748 §6.1.
    pub fn diffie_hellman(
        &self,
        peer_public: &[u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer_public));
        if !shared.was_contributory() {
            return Err(CryptoError::NonContributoryKeyExchange);
        }
        Ok(Zeroizing::new(*shared.as_bytes()))
    }
}

impl fmt::Debug for X25519Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("X25519Keypair")
            .field("public", &hex::encode(self.public.as_bytes()))
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Agreed per-session AES-256-GCM key and its 32-byte `key_id`.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionKey {
    /// 32-byte session `key_id` proposed by the initiator in `DHEParams`.
    pub key_id: [u8; KEY_ID_LEN],
    key: Zeroizing<[u8; AES_KEY_LEN]>,
}

impl SessionKey {
    /// Returns the raw 32-byte AES-256 session key.
    #[must_use]
    pub fn key_bytes(&self) -> &[u8; AES_KEY_LEN] {
        &self.key
    }
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKey")
            .field("key_id", &hex::encode(self.key_id))
            .field("key", &"<redacted>")
            .finish()
    }
}

/// Derives the 32-byte session key using the Options+ Flow iterated `SHA-512`
/// KDF from `secret`, `dhe_salt`, and the full serialized initiator and
/// responder `X25519AsymmetricKey` `FARS` blobs.
pub fn derive_session_key(
    shared_secret: &[u8; 32],
    dhe_salt: &[u8],
    initiator_key_blob: &[u8],
    responder_key_blob: &[u8],
    key_length: usize,
    count: usize,
    key_id: [u8; KEY_ID_LEN],
) -> Result<SessionKey, CryptoError> {
    if key_length != AES_KEY_LEN || count == 0 {
        return Err(CryptoError::UnsupportedKdfParameters { key_length, count });
    }

    let mut salt_writer = Writer::with_capacity(
        8 + dhe_salt.len() + initiator_key_blob.len() + responder_key_blob.len(),
    );
    salt_writer.write_byte_vector(dhe_salt)?;
    salt_writer.write_raw(initiator_key_blob);
    salt_writer.write_raw(responder_key_blob);
    let salt = salt_writer.into_bytes();

    let mut out = Zeroizing::new(Vec::with_capacity(key_length + 64));
    let mut prev = Zeroizing::new(Vec::<u8>::new());
    while out.len() < key_length {
        let mut hasher = Sha512::new();
        hasher.update(&*prev);
        hasher.update(shared_secret);
        hasher.update(&salt);
        let mut block = hasher.finalize().to_vec();
        for _ in 1..count {
            block = Sha512::digest(&block).to_vec();
        }
        out.extend_from_slice(&block);
        prev.zeroize();
        *prev = block;
    }

    let mut key = [0u8; AES_KEY_LEN];
    key.copy_from_slice(&out[..AES_KEY_LEN]);
    Ok(SessionKey {
        key_id,
        key: Zeroizing::new(key),
    })
}

/// Session header carried inside post-`PromoteConnection` encrypted frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionHeader {
    /// 16-byte session GUID assigned by the responder in `ServerHelloPacket`.
    pub session_guid: [u8; SESSION_GUID_LEN],
    /// Monotonic per-direction sequence number (wrapping modulo `2^64`).
    pub sequence: u64,
}

/// Per-direction sequence counter enforcing exact `+1` (wrapping `u64`)
/// progression and matching `session_guid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequenceCounter {
    session_guid: [u8; SESSION_GUID_LEN],
    next_sequence: u64,
}

impl SequenceCounter {
    /// Creates a counter starting at `initial_sequence` for `session_guid`.
    #[must_use]
    pub const fn new(session_guid: [u8; SESSION_GUID_LEN], initial_sequence: u64) -> Self {
        Self {
            session_guid,
            next_sequence: initial_sequence,
        }
    }

    /// Returns the session GUID associated with this counter.
    #[must_use]
    pub const fn session_guid(&self) -> [u8; SESSION_GUID_LEN] {
        self.session_guid
    }

    /// Returns the next expected or outbound sequence number without advancing.
    #[must_use]
    pub const fn next_sequence(&self) -> u64 {
        self.next_sequence
    }

    /// Returns the [`SessionHeader`] for the next outbound frame and advances
    /// the counter by `1` modulo `2^64`.
    pub const fn next_outbound(&mut self) -> SessionHeader {
        let header = SessionHeader {
            session_guid: self.session_guid,
            sequence: self.next_sequence,
        };
        self.next_sequence = self.next_sequence.wrapping_add(1);
        header
    }

    /// Verifies an inbound frame's [`SessionHeader`] against the expected
    /// `session_guid` and exact next sequence number, advancing by `1` modulo
    /// `2^64` on success.
    pub fn verify_inbound(&mut self, header: SessionHeader) -> Result<(), CryptoError> {
        if header.session_guid != self.session_guid {
            return Err(CryptoError::SessionGuidMismatch);
        }
        if header.sequence != self.next_sequence {
            return Err(CryptoError::SequenceMismatch {
                expected: self.next_sequence,
                actual: header.sequence,
            });
        }
        self.next_sequence = self.next_sequence.wrapping_add(1);
        Ok(())
    }
}

/// Decrypted frame payload and optional session header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedFrame {
    /// Present iff the frame carried `FRAME_FLAG_SESSION_HEADER`.
    pub session_header: Option<SessionHeader>,
    /// Decrypted inner `Serializable` payload bytes.
    pub payload: Vec<u8>,
}

/// Fills `dest` with cryptographically secure random bytes.
pub fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    SystemRandom::new()
        .fill(dest)
        .map_err(|_| CryptoError::RandomFailure)
}

/// Generates a uniform random padding length in `1..=100` and fills the padding
/// buffer from the system CSPRNG.
fn random_padding() -> Result<Vec<u8>, CryptoError> {
    let mut len_byte = [0u8; 1];
    // Rejection sample to avoid modulo bias on 1..=100.
    let padding_len = loop {
        fill_random(&mut len_byte)?;
        if len_byte[0] < 200 {
            break usize::from(len_byte[0] % 100) + MIN_RANDOM_PADDING_LEN;
        }
    };
    let mut padding = vec![0u8; padding_len];
    fill_random(&mut padding)?;
    Ok(padding)
}

/// Encrypts `payload` into a complete Options+ Flow wire frame using a fresh
/// random 12-byte IV and fresh random `1..=100`-byte padding.
pub fn encrypt_frame(
    key_id: &[u8; KEY_ID_LEN],
    key: &[u8; AES_KEY_LEN],
    session_header: Option<SessionHeader>,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let mut iv = [0u8; IV_LEN];
    fill_random(&mut iv)?;
    let padding = random_padding()?;
    encrypt_frame_with_iv_and_padding(key_id, key, iv, &padding, session_header, payload)
}

/// Encrypts `payload` with an explicit IV and random padding slice.
///
/// Production callers should use [`encrypt_frame`]. This deterministic helper
/// exists for wire-vector verification and testing.
pub fn encrypt_frame_with_iv_and_padding(
    key_id: &[u8; KEY_ID_LEN],
    key: &[u8; AES_KEY_LEN],
    iv: [u8; IV_LEN],
    random_padding: &[u8],
    session_header: Option<SessionHeader>,
    payload: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let padding_len = u8::try_from(random_padding.len())
        .map_err(|_| CryptoError::InvalidPaddingLength(random_padding.len()))?;
    if random_padding.is_empty() || random_padding.len() > MAX_RANDOM_PADDING_LEN {
        return Err(CryptoError::InvalidPaddingLength(random_padding.len()));
    }

    let session_extra = if session_header.is_some() {
        SESSION_GUID_LEN + 8
    } else {
        0
    };
    let mut plaintext =
        Vec::with_capacity(2 + random_padding.len() + session_extra + payload.len());
    plaintext.push(padding_len);
    plaintext.push(if session_header.is_some() {
        FRAME_FLAG_SESSION_HEADER
    } else {
        0
    });
    plaintext.extend_from_slice(random_padding);
    if let Some(hdr) = session_header {
        plaintext.extend_from_slice(&hdr.session_guid);
        plaintext.extend_from_slice(&hdr.sequence.to_be_bytes());
    }
    plaintext.extend_from_slice(payload);

    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::AeadFailure)?;
    let cipher = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(iv);
    let tag = cipher
        .seal_in_place_separate_tag(nonce, Aad::empty(), &mut plaintext)
        .map_err(|_| CryptoError::AeadFailure)?;

    let ciphertext_len =
        u32::try_from(plaintext.len()).map_err(|_| CryptoError::FrameTooLarge {
            actual: plaintext.len(),
            limit: u32::MAX as usize,
        })?;
    let frame_len = u32::try_from(CIPHERTEXT_HEADER_LEN + IV_LEN + plaintext.len() + TAG_LEN)
        .map_err(|_| CryptoError::FrameTooLarge {
            actual: plaintext.len(),
            limit: u32::MAX as usize,
        })?;

    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + frame_len as usize);
    frame.extend_from_slice(key_id);
    frame.extend_from_slice(&frame_len.to_be_bytes());
    frame.extend_from_slice(&IV_LEN_U16.to_be_bytes());
    frame.extend_from_slice(&ciphertext_len.to_be_bytes());
    frame.extend_from_slice(&TAG_LEN_U16.to_be_bytes());
    frame.extend_from_slice(&iv);
    frame.extend_from_slice(&plaintext);
    frame.extend_from_slice(tag.as_ref());
    Ok(frame)
}

/// Decrypts and validates one complete wire frame against `expected_key_id`,
/// `key`, `max_frame_len`, and `expect_session_header`.
pub fn decrypt_frame(
    expected_key_id: &[u8; KEY_ID_LEN],
    key: &[u8; AES_KEY_LEN],
    frame: &[u8],
    max_frame_len: usize,
    expect_session_header: bool,
) -> Result<DecryptedFrame, CryptoError> {
    if frame.len() < FRAME_HEADER_LEN {
        return Err(CryptoError::MalformedFrameLength {
            expected: FRAME_HEADER_LEN,
            actual: frame.len(),
        });
    }

    let wire_key_id = &frame[..KEY_ID_LEN];
    if !bool::from(wire_key_id.ct_eq(expected_key_id)) {
        return Err(CryptoError::KeyIdMismatch);
    }

    let frame_length = u32::from_be_bytes([frame[32], frame[33], frame[34], frame[35]]) as usize;
    if frame_length > max_frame_len {
        return Err(CryptoError::FrameTooLarge {
            actual: frame_length,
            limit: max_frame_len,
        });
    }

    let expected_total = FRAME_HEADER_LEN.saturating_add(frame_length);
    if frame.len() != expected_total {
        return Err(CryptoError::MalformedFrameLength {
            expected: expected_total,
            actual: frame.len(),
        });
    }

    if frame_length < CIPHERTEXT_HEADER_LEN + IV_LEN + TAG_LEN {
        return Err(CryptoError::MalformedFrameLength {
            expected: FRAME_HEADER_LEN + CIPHERTEXT_HEADER_LEN + IV_LEN + TAG_LEN,
            actual: frame.len(),
        });
    }

    let body = &frame[FRAME_HEADER_LEN..];
    let iv_len = u16::from_be_bytes([body[0], body[1]]);
    let ciphertext_len = u32::from_be_bytes([body[2], body[3], body[4], body[5]]) as usize;
    let tag_len = u16::from_be_bytes([body[6], body[7]]);
    if iv_len != IV_LEN_U16 || tag_len != TAG_LEN_U16 {
        return Err(CryptoError::InvalidCiphertextHeader { iv_len, tag_len });
    }

    let expected_frame_len = CIPHERTEXT_HEADER_LEN
        .saturating_add(IV_LEN)
        .saturating_add(ciphertext_len)
        .saturating_add(TAG_LEN);
    if frame_length != expected_frame_len {
        return Err(CryptoError::MalformedFrameLength {
            expected: FRAME_HEADER_LEN + expected_frame_len,
            actual: frame.len(),
        });
    }

    let iv_start = CIPHERTEXT_HEADER_LEN;
    let ct_start = iv_start + IV_LEN;
    let mut iv = [0u8; IV_LEN];
    iv.copy_from_slice(&body[iv_start..ct_start]);

    let mut in_out = body[ct_start..].to_vec();
    let unbound = UnboundKey::new(&AES_256_GCM, key).map_err(|_| CryptoError::AeadFailure)?;
    let cipher = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(iv);
    let plaintext = cipher
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| CryptoError::AeadFailure)?;

    parse_plaintext(plaintext, expect_session_header)
}

fn parse_plaintext(
    plaintext: &[u8],
    expect_session_header: bool,
) -> Result<DecryptedFrame, CryptoError> {
    if plaintext.len() < 2 {
        return Err(CryptoError::TruncatedPlaintext);
    }

    let random_len = usize::from(plaintext[0]);
    let flags = plaintext[1];
    if flags & FRAME_FLAG_DEFLATE != 0 {
        return Err(CryptoError::UnsupportedDeflateFlag);
    }
    if flags & !(FRAME_FLAG_SESSION_HEADER | FRAME_FLAG_DEFLATE) != 0 {
        return Err(CryptoError::UnknownFrameFlags(flags));
    }

    let has_session_header = flags & FRAME_FLAG_SESSION_HEADER != 0;
    if has_session_header != expect_session_header {
        return Err(CryptoError::SessionHeaderMismatch {
            expected: expect_session_header,
            actual: has_session_header,
        });
    }

    let mut offset = 2 + random_len;
    if plaintext.len() < offset {
        return Err(CryptoError::TruncatedPlaintext);
    }

    let session_header = if has_session_header {
        if plaintext.len() < offset + SESSION_GUID_LEN + 8 {
            return Err(CryptoError::TruncatedPlaintext);
        }
        let mut session_guid = [0u8; SESSION_GUID_LEN];
        session_guid.copy_from_slice(&plaintext[offset..offset + SESSION_GUID_LEN]);
        offset += SESSION_GUID_LEN;
        let sequence = u64::from_be_bytes([
            plaintext[offset],
            plaintext[offset + 1],
            plaintext[offset + 2],
            plaintext[offset + 3],
            plaintext[offset + 4],
            plaintext[offset + 5],
            plaintext[offset + 6],
            plaintext[offset + 7],
        ]);
        offset += 8;
        Some(SessionHeader {
            session_guid,
            sequence,
        })
    } else {
        None
    };

    Ok(DecryptedFrame {
        session_header,
        payload: plaintext[offset..].to_vec(),
    })
}

/// Reads one length-delimited encrypted frame from an async TCP stream,
/// enforcing `max_frame_len` before allocating the frame body buffer.
pub async fn read_encrypted_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_len: usize,
) -> Result<Vec<u8>, CryptoError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let frame_length =
        u32::from_be_bytes([header[32], header[33], header[34], header[35]]) as usize;
    if frame_length > max_frame_len {
        return Err(CryptoError::FrameTooLarge {
            actual: frame_length,
            limit: max_frame_len,
        });
    }
    let mut frame = vec![0u8; FRAME_HEADER_LEN + frame_length];
    frame[..FRAME_HEADER_LEN].copy_from_slice(&header);
    reader.read_exact(&mut frame[FRAME_HEADER_LEN..]).await?;
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::{
        CryptoError, DEFAULT_MAX_FRAME_LEN, FRAME_FLAG_DEFLATE, SequenceCounter, SessionHeader,
        X25519Keypair, decrypt_frame, derive_master_key, derive_session_key, devid_from_hidpp,
        encrypt_frame, encrypt_frame_with_iv_and_padding,
    };

    #[test]
    fn master_key_matches_spec_vector() {
        let devid = devid_from_hidpp(0x0002, 0x1234);
        assert_eq!(devid, 135_732);
        let mk = derive_master_key(
            devid,
            0xDEAD_BEEF,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap();
        assert_eq!(
            hex::encode(mk.key_id),
            "4056912cd3911486235c1816468fb59f47ba87c36b0e2096d7a9b85bde9cad36"
        );
        assert_eq!(
            hex::encode(mk.key_bytes()),
            "03378377bafc61c02baf51c12e6fb54c32e877ae3afc5a843cb2a94913a4a2c9"
        );
        // Debug must redact the raw key bytes.
        let debug = format!("{mk:?}");
        assert!(!debug.contains("03378377"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn frames_match_spec_vectors() {
        let mk = derive_master_key(
            0x0002_1234,
            0xDEAD_BEEF,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap();
        let payload = hex::decode("4641525315546573745061636b6574000107010203").unwrap();
        let iv: [u8; 12] = hex::decode("000102030405060708090a0b")
            .unwrap()
            .try_into()
            .unwrap();

        let no_session = encrypt_frame_with_iv_and_padding(
            &mk.key_id,
            mk.key_bytes(),
            iv,
            &[0xaa],
            None,
            &payload,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&no_session),
            "4056912cd3911486235c1816468fb59f47ba87c36b0e2096d7a9b85bde9cad36\
             0000003c000c000000180010000102030405060708090a0b\
             8979e5c94e5d2cecacf61ff8f87ba730629d167870614feb\
             ede73078b845564543578bb547e38541"
        );
        let dec_no_session = decrypt_frame(
            &mk.key_id,
            mk.key_bytes(),
            &no_session,
            DEFAULT_MAX_FRAME_LEN,
            false,
        )
        .unwrap();
        assert_eq!(dec_no_session.session_header, None);
        assert_eq!(dec_no_session.payload, payload);

        let session_hdr = SessionHeader {
            session_guid: [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                0x1e, 0x1f,
            ],
            sequence: 7,
        };
        let with_session = encrypt_frame_with_iv_and_padding(
            &mk.key_id,
            mk.key_bytes(),
            iv,
            &[0xaa, 0xbb],
            Some(session_hdr),
            &payload,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&with_session),
            "4056912cd3911486235c1816468fb59f47ba87c36b0e2096d7a9b85bde9cad36\
             00000055000c000000310010000102030405060708090a0b\
             8a78e5341f1e6deaec867a9bb003de401bf4086677604de8f5e43f39240d2924\
             e408f5282fa6c21d943e1df1fc6634d967a1d61a6de0da099ea7819d217cb9783f"
        );
        let dec_session = decrypt_frame(
            &mk.key_id,
            mk.key_bytes(),
            &with_session,
            DEFAULT_MAX_FRAME_LEN,
            true,
        )
        .unwrap();
        assert_eq!(dec_session.session_header, Some(session_hdr));
        assert_eq!(dec_session.payload, payload);
    }

    #[test]
    fn session_kdf_matches_spec_vector() {
        let initiator = X25519Keypair::from_secret_bytes([0x11; 32]);
        let responder = X25519Keypair::from_secret_bytes([0x22; 32]);

        assert_eq!(
            hex::encode(initiator.public_key_bytes()),
            "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
        );
        assert_eq!(
            hex::encode(responder.public_key_bytes()),
            "0faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"
        );

        let shared_i = initiator
            .diffie_hellman(&responder.public_key_bytes())
            .unwrap();
        let shared_r = responder
            .diffie_hellman(&initiator.public_key_bytes())
            .unwrap();
        assert_eq!(*shared_i, *shared_r);
        assert_eq!(
            hex::encode(*shared_i),
            "9e004098efc091d4ec2663b4e9f5cfd4d7064571690b4bea97ab146ab9f35056"
        );

        let init_blob = hex::decode(
            "46415253275832353531394173796d6d65747269634b6579000187\
             a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0\
             0101007b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13",
        )
        .unwrap();
        let resp_blob = hex::decode(
            "46415253275832353531394173796d6d65747269634b6579000187\
             b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0\
             0101000faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20",
        )
        .unwrap();

        let session_key =
            derive_session_key(&shared_i, &[], &init_blob, &resp_blob, 32, 1, [0xe1; 32]).unwrap();
        assert_eq!(
            hex::encode(session_key.key_bytes()),
            "99c476f51ce823355c4deeb46e85f644f7a0286f2a7b4f1fb3c60b5929ce1831"
        );
    }

    #[test]
    fn sequence_counter_wraps_u64_and_rejects_replays_or_gaps() {
        let guid = [0x42; 16];
        let mut tx = SequenceCounter::new(guid, u64::MAX);
        let mut rx = SequenceCounter::new(guid, u64::MAX);

        let first = tx.next_outbound();
        assert_eq!(first.sequence, u64::MAX);
        let second = tx.next_outbound();
        assert_eq!(second.sequence, 0);

        rx.verify_inbound(first).unwrap();
        // Replay rejected.
        assert!(matches!(
            rx.verify_inbound(first),
            Err(CryptoError::SequenceMismatch {
                expected: 0,
                actual: u64::MAX
            })
        ));
        // Gap rejected.
        assert!(matches!(
            rx.verify_inbound(SessionHeader {
                session_guid: guid,
                sequence: 1,
            }),
            Err(CryptoError::SequenceMismatch {
                expected: 0,
                actual: 1
            })
        ));
        // Exact wrapped value succeeds.
        rx.verify_inbound(second).unwrap();
    }

    #[test]
    fn decrypt_rejects_deflate_flag_and_oversized_frames() {
        let mk = derive_master_key(
            0x0002_1234,
            0xDEAD_BEEF,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap();

        // Manually build a valid AEAD frame whose plaintext sets bit 1 (deflate).
        let iv = [0x55; 12];
        let mut pt = vec![1, FRAME_FLAG_DEFLATE, 0xaa, 0x01, 0x02];
        let unbound =
            ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, mk.key_bytes()).unwrap();
        let cipher = ring::aead::LessSafeKey::new(unbound);
        let tag = cipher
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(iv),
                ring::aead::Aad::empty(),
                &mut pt,
            )
            .unwrap();
        let frame_len = u32::try_from(8 + 12 + pt.len() + 16).unwrap();
        let mut frame = Vec::new();
        frame.extend_from_slice(&mk.key_id);
        frame.extend_from_slice(&frame_len.to_be_bytes());
        frame.extend_from_slice(&12u16.to_be_bytes());
        frame.extend_from_slice(&u32::try_from(pt.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&16u16.to_be_bytes());
        frame.extend_from_slice(&iv);
        frame.extend_from_slice(&pt);
        frame.extend_from_slice(tag.as_ref());

        assert!(matches!(
            decrypt_frame(
                &mk.key_id,
                mk.key_bytes(),
                &frame,
                DEFAULT_MAX_FRAME_LEN,
                false
            ),
            Err(CryptoError::UnsupportedDeflateFlag)
        ));

        // Frame exceeding max_frame_len is rejected before decryption.
        let large = encrypt_frame(&mk.key_id, mk.key_bytes(), None, &[0u8; 512]).unwrap();
        assert!(matches!(
            decrypt_frame(&mk.key_id, mk.key_bytes(), &large, 256, false),
            Err(CryptoError::FrameTooLarge { .. })
        ));

        // >64 KiB clipboard/file frames succeed under MAX_CLIPBOARD_FRAME_LEN.
        let big_payload = vec![0x77; 128 * 1024];
        let big_frame = encrypt_frame(&mk.key_id, mk.key_bytes(), None, &big_payload).unwrap();
        assert!(matches!(
            decrypt_frame(
                &mk.key_id,
                mk.key_bytes(),
                &big_frame,
                DEFAULT_MAX_FRAME_LEN,
                false
            ),
            Err(CryptoError::FrameTooLarge { .. })
        ));
        let ok = decrypt_frame(
            &mk.key_id,
            mk.key_bytes(),
            &big_frame,
            super::MAX_CLIPBOARD_FRAME_LEN,
            false,
        )
        .unwrap();
        assert_eq!(ok.payload, big_payload);
    }
}
