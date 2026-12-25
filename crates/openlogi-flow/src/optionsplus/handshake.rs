//! TCP `59869` authenticated X25519 handshake packets and state machine for
//! Options+ Flow LAN.
//!
//! Handshake sequence (all three messages carried in device-master-key
//! encrypted frames with no session header):
//!
//! 1. Initiator → Responder: `ClientHelloPacket` v1
//! 2. Responder → Initiator: `ServerHelloPacket` v1 (`responder_seq0` FIRST,
//!    `initiator_seq0` SECOND!)
//! 3. Initiator → Responder: `PromoteConnectionPacket` v1
//!
//! All subsequent frames use the derived X25519 + SHA-512 session key with
//! session headers enabled (`flags = 1`).

use std::time::Duration;

use thiserror::Error;

use super::{
    crypto::{
        AES_KEY_LEN, CryptoError, KEY_ID_LEN, SESSION_GUID_LEN, SequenceCounter, SessionKey,
        X25519Keypair, derive_session_key, fill_random,
    },
    fars::{FarsError, MAX_HOST_ID_LEN, Reader, SerializableEnvelope, Writer},
};

/// Only cipher suite observed on the Options+ Flow LAN wire.
pub const CIPHER_SUITE: &str = "ECDHE_ECDSA_AES-256-GCM_SHA2-512";

/// Only KDF digest name observed in `DHEKeyExchange::DHEParams`.
pub const KDF_DIGEST_NAME: &str = "SHA2-512";

/// Session key length in bytes (`32`).
pub const KDF_KEY_LENGTH: u64 = AES_KEY_LEN as u64;

/// Session KDF iteration count (`1`).
pub const KDF_COUNT: u64 = 1;

/// Sentinel `signature_key_id` indicating an unsigned exchange (`0xFF` × 32).
pub const NO_SIGNATURE_KEY_ID: [u8; 32] = [0xFF; 32];

/// Default handshake timeout (10 seconds).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Wire type name of `ClientHelloPacket`.
pub const TYPE_CLIENT_HELLO: &str = "ClientHelloPacket";
/// Wire version of `ClientHelloPacket`.
pub const VERSION_CLIENT_HELLO: u16 = 1;

/// Wire type name of `ServerHelloPacket`.
pub const TYPE_SERVER_HELLO: &str = "ServerHelloPacket";
/// Wire version of `ServerHelloPacket`.
pub const VERSION_SERVER_HELLO: u16 = 1;

/// Wire type name of `PromoteConnectionPacket`.
pub const TYPE_PROMOTE_CONNECTION: &str = "PromoteConnectionPacket";
/// Wire version of `PromoteConnectionPacket`.
pub const VERSION_PROMOTE_CONNECTION: u16 = 1;

/// Wire type name of `DHEKeyExchange::DHEParams`.
pub const TYPE_DHE_PARAMS: &str = "DHEKeyExchange::DHEParams";
/// Wire version of `DHEKeyExchange::DHEParams`.
pub const VERSION_DHE_PARAMS: u16 = 1;

/// Wire type name of `X25519Params`.
pub const TYPE_X25519_PARAMS: &str = "X25519Params";
/// Wire version of `X25519Params`.
pub const VERSION_X25519_PARAMS: u16 = 1;

/// Wire type name of `X25519AsymmetricKey`.
pub const TYPE_X25519_KEY: &str = "X25519AsymmetricKey";
/// Wire version of `X25519AsymmetricKey`.
pub const VERSION_X25519_KEY: u16 = 1;

/// Errors returned while encoding, decoding, or validating handshake state.
#[derive(Debug, Error)]
pub enum HandshakeError {
    /// FARS wire encoding/decoding error.
    #[error("FARS error during handshake: {0}")]
    Fars(#[from] FarsError),
    /// Cryptographic error during handshake key agreement or KDF.
    #[error("cryptographic error during handshake: {0}")]
    Crypto(#[from] CryptoError),
    /// Empty or overly long `host_id`.
    #[error("invalid handshake host_id length {0}")]
    InvalidHostIdLen(usize),
    /// Peer advertised an unsupported cipher suite.
    #[error("unsupported cipher suite {0:?}")]
    UnsupportedCipherSuite(String),
    /// Peer advertised unsupported KDF parameters.
    #[error("unsupported KDF params (digest={digest:?}, key_length={key_length}, count={count})")]
    UnsupportedKdfParams {
        /// Digest name.
        digest: String,
        /// Key length in bytes.
        key_length: u64,
        /// Iteration count.
        count: u64,
    },
    /// Responder did not echo an initiator parameter required to match.
    #[error("ServerHello failed echo validation on {0}")]
    EchoMismatch(&'static str),
    /// Received an `X25519AsymmetricKey` marked as private (`is_private != 0`).
    #[error("received X25519 key with is_private={0} (expected 0)")]
    UnexpectedPrivateKeyFlag(u8),
    /// `PromoteConnectionPacket.host_id` did not match `ClientHelloPacket.host_id`.
    #[error("PromoteConnection host_id {actual:?} did not match ClientHello {expected:?}")]
    PromoteHostIdMismatch {
        /// Host ID from `ClientHelloPacket`.
        expected: String,
        /// Host ID from `PromoteConnectionPacket`.
        actual: String,
    },
}

/// Nested `Serializable` `"X25519Params"` v1 inside [`DheParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X25519Params {
    /// 32-byte parameter identifier (echoed by responder).
    pub id: [u8; 32],
    /// Optional parameter name (empty on wire).
    pub name: String,
    /// Optional parameter description (empty on wire).
    pub description: String,
}

impl X25519Params {
    /// Encodes this structure as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        let mut body = Writer::with_capacity(40 + self.name.len() + self.description.len());
        body.write_raw(&self.id);
        body.write_string(&self.name)?;
        body.write_string(&self.description)?;
        Ok(
            SerializableEnvelope::new(TYPE_X25519_PARAMS, VERSION_X25519_PARAMS, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes an `"X25519Params"` v1 `Serializable` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HandshakeError> {
        let env = reader.read_envelope()?;
        if env.type_name != TYPE_X25519_PARAMS || env.version != VERSION_X25519_PARAMS {
            return Err(FarsError::UnexpectedType {
                type_name: env.type_name,
                version: env.version,
            }
            .into());
        }
        let mut body = Reader::new(&env.body);
        let id = body.read_fixed::<32>()?;
        let name = body.read_string()?;
        let description = body.read_string()?;
        body.finish()?;
        Ok(Self {
            id,
            name,
            description,
        })
    }
}

/// Nested `Serializable` `"X25519AsymmetricKey"` v1 inside [`DheParams`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X25519AsymmetricKey {
    /// 32-byte key identifier.
    pub id: [u8; 32],
    /// Optional key name (empty on wire).
    pub name: String,
    /// Optional key description (empty on wire).
    pub description: String,
    /// Private-key flag (`0` for public keys on the wire).
    pub is_private: u8,
    /// Raw 32-byte X25519 public key.
    pub public_key: [u8; 32],
}

impl X25519AsymmetricKey {
    /// Constructs a public-key wire record with empty name/description and
    /// `is_private = 0`.
    #[must_use]
    pub const fn new_public(id: [u8; 32], public_key: [u8; 32]) -> Self {
        Self {
            id,
            name: String::new(),
            description: String::new(),
            is_private: 0,
            public_key,
        }
    }

    /// Encodes the complete `"X25519AsymmetricKey"` `Serializable` envelope
    /// (also used verbatim as `*_key_blob` in the session KDF salt).
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        let mut body = Writer::with_capacity(72 + self.name.len() + self.description.len());
        body.write_raw(&self.id);
        body.write_string(&self.name)?;
        body.write_string(&self.description)?;
        body.write_u8(self.is_private);
        body.write_raw(&self.public_key);
        Ok(
            SerializableEnvelope::new(TYPE_X25519_KEY, VERSION_X25519_KEY, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes an `"X25519AsymmetricKey"` v1 `Serializable` from `reader`,
    /// returning both the parsed struct and its exact wire blob bytes for KDF
    /// derivation.
    pub fn decode_from_with_blob(
        reader: &mut Reader<'_>,
    ) -> Result<(Self, Vec<u8>), HandshakeError> {
        let (env, raw) = reader.read_envelope_with_raw()?;
        if env.type_name != TYPE_X25519_KEY || env.version != VERSION_X25519_KEY {
            return Err(FarsError::UnexpectedType {
                type_name: env.type_name,
                version: env.version,
            }
            .into());
        }
        let mut body = Reader::new(&env.body);
        let id = body.read_fixed::<32>()?;
        let name = body.read_string()?;
        let description = body.read_string()?;
        let is_private = body.read_u8()?;
        let public_key = body.read_fixed::<32>()?;
        body.finish()?;
        Ok((
            Self {
                id,
                name,
                description,
                is_private,
                public_key,
            },
            raw.to_vec(),
        ))
    }
}

/// Nested `Serializable` `"DHEKeyExchange::DHEParams"` v1 carried inline in
/// `ClientHelloPacket` and `ServerHelloPacket`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DheParams {
    /// 32-byte exchange identifier (echoed by responder).
    pub id: [u8; 32],
    /// Optional signature bytes (empty on wire; unchecked).
    pub signature: Vec<u8>,
    /// Signature key id (`0xFF` × 32 = unsigned).
    pub signature_key_id: [u8; 32],
    /// Signature digest name (empty on wire).
    pub signature_digest_name: String,
    /// Nested `"X25519Params"` v1.
    pub x25519_params: X25519Params,
    /// KDF salt byte vector (empty on wire).
    pub salt: Vec<u8>,
    /// Derived session key length (`32`).
    pub key_length: u64,
    /// KDF digest name (`"SHA2-512"`).
    pub digest_name: String,
    /// KDF iteration count (`1`).
    pub count: u64,
    /// 32-byte session `key_id` (proposed by initiator, echoed by responder).
    pub key_id: [u8; KEY_ID_LEN],
    /// Optional key name (empty on wire).
    pub key_name: String,
    /// Optional key description (empty on wire).
    pub key_description: String,
    /// Sender's ephemeral `"X25519AsymmetricKey"` v1.
    pub public_key: X25519AsymmetricKey,
    /// Exact wire bytes of `public_key` when decoded (or freshly encoded).
    pub public_key_blob: Vec<u8>,
}

impl DheParams {
    /// Constructs standard unsigned X25519/SHA2-512 `DHEParams`.
    pub fn new_x25519(
        id: [u8; 32],
        x25519_params_id: [u8; 32],
        key_id: [u8; KEY_ID_LEN],
        public_key: X25519AsymmetricKey,
    ) -> Result<Self, HandshakeError> {
        let public_key_blob = public_key.encode()?;
        Ok(Self {
            id,
            signature: Vec::new(),
            signature_key_id: NO_SIGNATURE_KEY_ID,
            signature_digest_name: String::new(),
            x25519_params: X25519Params {
                id: x25519_params_id,
                name: String::new(),
                description: String::new(),
            },
            salt: Vec::new(),
            key_length: KDF_KEY_LENGTH,
            digest_name: KDF_DIGEST_NAME.to_owned(),
            count: KDF_COUNT,
            key_id,
            key_name: String::new(),
            key_description: String::new(),
            public_key,
            public_key_blob,
        })
    }

    /// Encodes this structure as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        let x25519_params_bytes = self.x25519_params.encode()?;
        let pub_key_bytes = self.public_key.encode()?;

        let mut body = Writer::with_capacity(280);
        body.write_raw(&self.id);
        body.write_byte_vector(&self.signature)?;
        body.write_raw(&self.signature_key_id);
        body.write_string(&self.signature_digest_name)?;
        body.write_raw(&x25519_params_bytes);
        body.write_byte_vector(&self.salt)?;
        body.write_size_t(self.key_length)?;
        body.write_string(&self.digest_name)?;
        body.write_size_t(self.count)?;
        body.write_raw(&self.key_id);
        body.write_string(&self.key_name)?;
        body.write_string(&self.key_description)?;
        body.write_raw(&pub_key_bytes);

        Ok(
            SerializableEnvelope::new(TYPE_DHE_PARAMS, VERSION_DHE_PARAMS, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `"DHEKeyExchange::DHEParams"` v1 `Serializable` from `reader`.
    pub fn decode_from(reader: &mut Reader<'_>) -> Result<Self, HandshakeError> {
        let env = reader.read_envelope()?;
        if env.type_name != TYPE_DHE_PARAMS || env.version != VERSION_DHE_PARAMS {
            return Err(FarsError::UnexpectedType {
                type_name: env.type_name,
                version: env.version,
            }
            .into());
        }
        let mut body = Reader::new(&env.body);
        let id = body.read_fixed::<32>()?;
        let signature = body.read_byte_vector()?;
        let signature_key_id = body.read_fixed::<32>()?;
        let signature_digest_name = body.read_string()?;
        let x25519_params = X25519Params::decode_from(&mut body)?;
        let salt = body.read_byte_vector()?;
        let key_length = body.read_size_t()?;
        let digest_name = body.read_string()?;
        let count = body.read_size_t()?;
        let key_id = body.read_fixed::<KEY_ID_LEN>()?;
        let key_name = body.read_string()?;
        let key_description = body.read_string()?;
        let (public_key, public_key_blob) = X25519AsymmetricKey::decode_from_with_blob(&mut body)?;
        body.finish()?;

        Ok(Self {
            id,
            signature,
            signature_key_id,
            signature_digest_name,
            x25519_params,
            salt,
            key_length,
            digest_name,
            count,
            key_id,
            key_name,
            key_description,
            public_key,
            public_key_blob,
        })
    }
}

/// `ClientHelloPacket` v1 (Initiator → Responder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHelloPacket {
    /// Initiator's host identifier.
    pub host_id: String,
    /// Cipher suite string (`"ECDHE_ECDSA_AES-256-GCM_SHA2-512"`).
    pub cipher_suite: String,
    /// Initiator's `DHEKeyExchange::DHEParams`.
    pub dhe_params: DheParams,
}

impl ClientHelloPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        validate_host_id(&self.host_id)?;
        let dhe_bytes = self.dhe_params.encode()?;
        let mut body = Writer::with_capacity(
            16 + self.host_id.len() + self.cipher_suite.len() + dhe_bytes.len(),
        );
        body.write_string(&self.host_id)?;
        body.write_string(&self.cipher_suite)?;
        body.write_raw(&dhe_bytes);
        Ok(
            SerializableEnvelope::new(TYPE_CLIENT_HELLO, VERSION_CLIENT_HELLO, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `ClientHelloPacket` v1 from a complete `FARS` `Serializable`.
    pub fn decode(bytes: &[u8]) -> Result<Self, HandshakeError> {
        let env = SerializableEnvelope::decode_exact(bytes)?;
        if env.type_name != TYPE_CLIENT_HELLO || env.version != VERSION_CLIENT_HELLO {
            return Err(FarsError::UnexpectedType {
                type_name: env.type_name,
                version: env.version,
            }
            .into());
        }
        let mut body = Reader::new(&env.body);
        let host_id = body.read_string()?;
        validate_host_id(&host_id)?;
        let cipher_suite = body.read_string()?;
        let dhe_params = DheParams::decode_from(&mut body)?;
        body.finish()?;
        Ok(Self {
            host_id,
            cipher_suite,
            dhe_params,
        })
    }
}

/// `ServerHelloPacket` v1 (Responder → Initiator).
///
/// Wire order of the two sequence numbers is **strictly**:
/// 1. `responder_seq0` (first sequence number sent by the responder)
/// 2. `initiator_seq0` (first sequence number sent by the initiator)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHelloPacket {
    /// Responder's host identifier.
    pub host_id: String,
    /// 16-byte session GUID echoed in every post-Promote session header.
    pub session_guid: [u8; SESSION_GUID_LEN],
    /// First sequence number for Responder → Initiator session frames.
    pub responder_seq0: u64,
    /// First sequence number for Initiator → Responder session frames.
    pub initiator_seq0: u64,
    /// Echoed cipher suite string.
    pub cipher_suite: String,
    /// Responder's echoed `DHEKeyExchange::DHEParams` with responder's key.
    pub dhe_params: DheParams,
}

impl ServerHelloPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        validate_host_id(&self.host_id)?;
        let dhe_bytes = self.dhe_params.encode()?;
        let mut body = Writer::with_capacity(
            48 + self.host_id.len() + self.cipher_suite.len() + dhe_bytes.len(),
        );
        body.write_string(&self.host_id)?;
        body.write_raw(&self.session_guid);
        body.write_u64(self.responder_seq0);
        body.write_u64(self.initiator_seq0);
        body.write_string(&self.cipher_suite)?;
        body.write_raw(&dhe_bytes);
        Ok(
            SerializableEnvelope::new(TYPE_SERVER_HELLO, VERSION_SERVER_HELLO, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `ServerHelloPacket` v1 from a complete `FARS` `Serializable`.
    pub fn decode(bytes: &[u8]) -> Result<Self, HandshakeError> {
        let env = SerializableEnvelope::decode_exact(bytes)?;
        if env.type_name != TYPE_SERVER_HELLO || env.version != VERSION_SERVER_HELLO {
            return Err(FarsError::UnexpectedType {
                type_name: env.type_name,
                version: env.version,
            }
            .into());
        }
        let mut body = Reader::new(&env.body);
        let host_id = body.read_string()?;
        validate_host_id(&host_id)?;
        let session_guid = body.read_fixed::<SESSION_GUID_LEN>()?;
        let responder_seq0 = body.read_u64()?;
        let initiator_seq0 = body.read_u64()?;
        let cipher_suite = body.read_string()?;
        let dhe_params = DheParams::decode_from(&mut body)?;
        body.finish()?;
        Ok(Self {
            host_id,
            session_guid,
            responder_seq0,
            initiator_seq0,
            cipher_suite,
            dhe_params,
        })
    }
}

/// `PromoteConnectionPacket` v1 (Initiator → Responder).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromoteConnectionPacket {
    /// Initiator's host identifier.
    pub host_id: String,
}

impl PromoteConnectionPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, HandshakeError> {
        validate_host_id(&self.host_id)?;
        let mut body = Writer::with_capacity(8 + self.host_id.len());
        body.write_string(&self.host_id)?;
        Ok(SerializableEnvelope::new(
            TYPE_PROMOTE_CONNECTION,
            VERSION_PROMOTE_CONNECTION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `PromoteConnectionPacket` v1 from a complete `FARS` `Serializable`.
    pub fn decode(bytes: &[u8]) -> Result<Self, HandshakeError> {
        let env = SerializableEnvelope::decode_exact(bytes)?;
        if env.type_name != TYPE_PROMOTE_CONNECTION || env.version != VERSION_PROMOTE_CONNECTION {
            return Err(FarsError::UnexpectedType {
                type_name: env.type_name,
                version: env.version,
            }
            .into());
        }
        let mut body = Reader::new(&env.body);
        let host_id = body.read_string()?;
        validate_host_id(&host_id)?;
        body.finish()?;
        Ok(Self { host_id })
    }
}

/// Cryptographic session state produced by a completed handshake.
#[derive(Debug)]
pub struct EstablishedSession {
    /// Authenticated peer host identifier from the peer's Hello packet.
    pub peer_host_id: String,
    /// Shared per-session AES-256-GCM key and `key_id`.
    pub session_key: SessionKey,
    /// 16-byte session GUID assigned by the responder.
    pub session_guid: [u8; SESSION_GUID_LEN],
    /// Outbound sequence counter for frames we transmit.
    pub outbound_seq: SequenceCounter,
    /// Inbound sequence counter for frames we receive.
    pub inbound_seq: SequenceCounter,
}

/// Initiator-side handshake state machine.
#[derive(Debug)]
pub struct InitiatorHandshake {
    own_host_id: String,
    keypair: X25519Keypair,
    sent_dhe: DheParams,
}

impl InitiatorHandshake {
    /// Starts a fresh initiator handshake with newly generated ephemeral X25519
    /// keys and random `DHEParams`/`X25519Params`/`key_id`/`X25519AsymmetricKey`
    /// identifiers.
    pub fn start(
        own_host_id: impl Into<String>,
    ) -> Result<(Self, ClientHelloPacket), HandshakeError> {
        let own_host_id = own_host_id.into();
        validate_host_id(&own_host_id)?;
        let keypair = X25519Keypair::generate()?;
        let mut dhe_id = [0u8; 32];
        let mut x25519_params_id = [0u8; 32];
        let mut session_key_id = [0u8; KEY_ID_LEN];
        let mut pub_key_id = [0u8; 32];
        fill_random(&mut dhe_id)?;
        fill_random(&mut x25519_params_id)?;
        fill_random(&mut session_key_id)?;
        fill_random(&mut pub_key_id)?;

        Self::start_with_parts(
            own_host_id,
            keypair,
            dhe_id,
            x25519_params_id,
            session_key_id,
            pub_key_id,
        )
    }

    /// Deterministic constructor used by unit tests and vector checks.
    pub fn start_with_parts(
        own_host_id: String,
        keypair: X25519Keypair,
        dhe_id: [u8; 32],
        x25519_params_id: [u8; 32],
        session_key_id: [u8; KEY_ID_LEN],
        pub_key_id: [u8; 32],
    ) -> Result<(Self, ClientHelloPacket), HandshakeError> {
        validate_host_id(&own_host_id)?;
        let pub_key = X25519AsymmetricKey::new_public(pub_key_id, keypair.public_key_bytes());
        let dhe_params = DheParams::new_x25519(dhe_id, x25519_params_id, session_key_id, pub_key)?;
        let hello = ClientHelloPacket {
            host_id: own_host_id.clone(),
            cipher_suite: CIPHER_SUITE.to_owned(),
            dhe_params: dhe_params.clone(),
        };
        Ok((
            Self {
                own_host_id,
                keypair,
                sent_dhe: dhe_params,
            },
            hello,
        ))
    }

    /// Validates `server_hello`, derives the session key, and returns the
    /// `PromoteConnectionPacket` to transmit plus the [`EstablishedSession`].
    pub fn finish(
        self,
        server_hello: &ServerHelloPacket,
    ) -> Result<(PromoteConnectionPacket, EstablishedSession), HandshakeError> {
        validate_host_id(&server_hello.host_id)?;
        if server_hello.cipher_suite != CIPHER_SUITE {
            return Err(HandshakeError::UnsupportedCipherSuite(
                server_hello.cipher_suite.clone(),
            ));
        }

        let resp_dhe = &server_hello.dhe_params;
        if resp_dhe.id != self.sent_dhe.id {
            return Err(HandshakeError::EchoMismatch("DHEParams.id"));
        }
        if resp_dhe.x25519_params.id != self.sent_dhe.x25519_params.id {
            return Err(HandshakeError::EchoMismatch("X25519Params.id"));
        }
        if resp_dhe.salt != self.sent_dhe.salt {
            return Err(HandshakeError::EchoMismatch("DHEParams.salt"));
        }
        if resp_dhe.key_length != self.sent_dhe.key_length {
            return Err(HandshakeError::EchoMismatch("DHEParams.key_length"));
        }
        if resp_dhe.digest_name != self.sent_dhe.digest_name {
            return Err(HandshakeError::EchoMismatch("DHEParams.digest_name"));
        }
        if resp_dhe.count != self.sent_dhe.count {
            return Err(HandshakeError::EchoMismatch("DHEParams.count"));
        }
        if resp_dhe.key_id != self.sent_dhe.key_id {
            return Err(HandshakeError::EchoMismatch("DHEParams.key_id"));
        }
        if resp_dhe.public_key.is_private != 0 {
            return Err(HandshakeError::UnexpectedPrivateKeyFlag(
                resp_dhe.public_key.is_private,
            ));
        }

        let shared_secret = self
            .keypair
            .diffie_hellman(&resp_dhe.public_key.public_key)?;
        let key_length = usize::try_from(self.sent_dhe.key_length)
            .map_err(|_| HandshakeError::EchoMismatch("DHEParams.key_length"))?;
        let count = usize::try_from(self.sent_dhe.count)
            .map_err(|_| HandshakeError::EchoMismatch("DHEParams.count"))?;

        let session_key = derive_session_key(
            &shared_secret,
            &self.sent_dhe.salt,
            &self.sent_dhe.public_key_blob,
            &resp_dhe.public_key_blob,
            key_length,
            count,
            self.sent_dhe.key_id,
        )?;

        let promote = PromoteConnectionPacket {
            host_id: self.own_host_id,
        };
        let session = EstablishedSession {
            peer_host_id: server_hello.host_id.clone(),
            session_key,
            session_guid: server_hello.session_guid,
            outbound_seq: SequenceCounter::new(
                server_hello.session_guid,
                server_hello.initiator_seq0,
            ),
            inbound_seq: SequenceCounter::new(
                server_hello.session_guid,
                server_hello.responder_seq0,
            ),
        };
        Ok((promote, session))
    }
}

/// Responder-side handshake state machine.
#[derive(Debug)]
pub struct ResponderHandshake {
    client_host_id: String,
    established: EstablishedSession,
}

impl ResponderHandshake {
    /// Validates an inbound `ClientHelloPacket`, generates fresh responder
    /// ephemeral key material and sequence numbers, and returns the
    /// `ServerHelloPacket` to send.
    pub fn accept(
        own_host_id: impl Into<String>,
        client_hello: &ClientHelloPacket,
    ) -> Result<(Self, ServerHelloPacket), HandshakeError> {
        let own_host_id = own_host_id.into();
        validate_host_id(&own_host_id)?;
        let keypair = X25519Keypair::generate()?;
        let mut pub_key_id = [0u8; 32];
        let mut session_guid = [0u8; SESSION_GUID_LEN];
        let mut seq_bytes = [0u8; 16];
        fill_random(&mut pub_key_id)?;
        fill_random(&mut session_guid)?;
        fill_random(&mut seq_bytes)?;
        let responder_seq0 = u64::from_be_bytes([
            seq_bytes[0],
            seq_bytes[1],
            seq_bytes[2],
            seq_bytes[3],
            seq_bytes[4],
            seq_bytes[5],
            seq_bytes[6],
            seq_bytes[7],
        ]);
        let initiator_seq0 = u64::from_be_bytes([
            seq_bytes[8],
            seq_bytes[9],
            seq_bytes[10],
            seq_bytes[11],
            seq_bytes[12],
            seq_bytes[13],
            seq_bytes[14],
            seq_bytes[15],
        ]);

        Self::accept_with_parts(
            own_host_id,
            client_hello,
            &keypair,
            pub_key_id,
            session_guid,
            responder_seq0,
            initiator_seq0,
        )
    }

    /// Deterministic responder constructor used by unit tests and vector checks.
    pub fn accept_with_parts(
        own_host_id: String,
        client_hello: &ClientHelloPacket,
        keypair: &X25519Keypair,
        pub_key_id: [u8; 32],
        session_guid: [u8; SESSION_GUID_LEN],
        responder_seq0: u64,
        initiator_seq0: u64,
    ) -> Result<(Self, ServerHelloPacket), HandshakeError> {
        validate_host_id(&own_host_id)?;
        validate_host_id(&client_hello.host_id)?;

        if client_hello.cipher_suite != CIPHER_SUITE {
            return Err(HandshakeError::UnsupportedCipherSuite(
                client_hello.cipher_suite.clone(),
            ));
        }

        let init_dhe = &client_hello.dhe_params;
        if init_dhe.digest_name != KDF_DIGEST_NAME
            || init_dhe.key_length != KDF_KEY_LENGTH
            || init_dhe.count != KDF_COUNT
        {
            return Err(HandshakeError::UnsupportedKdfParams {
                digest: init_dhe.digest_name.clone(),
                key_length: init_dhe.key_length,
                count: init_dhe.count,
            });
        }
        if init_dhe.public_key.is_private != 0 {
            return Err(HandshakeError::UnexpectedPrivateKeyFlag(
                init_dhe.public_key.is_private,
            ));
        }

        let resp_pub = X25519AsymmetricKey::new_public(pub_key_id, keypair.public_key_bytes());
        let resp_pub_blob = resp_pub.encode()?;

        let shared_secret = keypair.diffie_hellman(&init_dhe.public_key.public_key)?;
        let session_key = derive_session_key(
            &shared_secret,
            &init_dhe.salt,
            &init_dhe.public_key_blob,
            &resp_pub_blob,
            AES_KEY_LEN,
            1,
            init_dhe.key_id,
        )?;

        let mut resp_dhe = init_dhe.clone();
        resp_dhe.public_key = resp_pub;
        resp_dhe.public_key_blob = resp_pub_blob;

        let server_hello = ServerHelloPacket {
            host_id: own_host_id,
            session_guid,
            responder_seq0,
            initiator_seq0,
            cipher_suite: client_hello.cipher_suite.clone(),
            dhe_params: resp_dhe,
        };

        let established = EstablishedSession {
            peer_host_id: client_hello.host_id.clone(),
            session_key,
            session_guid,
            outbound_seq: SequenceCounter::new(session_guid, responder_seq0),
            inbound_seq: SequenceCounter::new(session_guid, initiator_seq0),
        };

        Ok((
            Self {
                client_host_id: client_hello.host_id.clone(),
                established,
            },
            server_hello,
        ))
    }

    /// Validates the final `PromoteConnectionPacket` and promotes the session.
    pub fn finish(
        self,
        promote: &PromoteConnectionPacket,
    ) -> Result<EstablishedSession, HandshakeError> {
        if promote.host_id != self.client_host_id {
            return Err(HandshakeError::PromoteHostIdMismatch {
                expected: self.client_host_id,
                actual: promote.host_id.clone(),
            });
        }
        Ok(self.established)
    }
}

fn validate_host_id(host_id: &str) -> Result<(), HandshakeError> {
    if host_id.is_empty() || host_id.len() > MAX_HOST_ID_LEN {
        return Err(HandshakeError::InvalidHostIdLen(host_id.len()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        ClientHelloPacket, EstablishedSession, HandshakeError, InitiatorHandshake,
        PromoteConnectionPacket, ResponderHandshake, ServerHelloPacket,
    };
    use crate::optionsplus::{
        crypto::{
            DEFAULT_MAX_FRAME_LEN, X25519Keypair, decrypt_frame, encrypt_frame_with_iv_and_padding,
        },
        session::HeartbeatPacket,
    };

    fn run_vector_handshake() -> (
        ClientHelloPacket,
        ServerHelloPacket,
        PromoteConnectionPacket,
        EstablishedSession,
        EstablishedSession,
    ) {
        let init_kp = X25519Keypair::from_secret_bytes([0x11; 32]);
        let resp_kp = X25519Keypair::from_secret_bytes([0x22; 32]);

        let (init_state, client_hello) = InitiatorHandshake::start_with_parts(
            "testhost".to_owned(),
            init_kp,
            [0xd1; 32],
            [0xc1; 32],
            [0xe1; 32],
            [0xa0; 32],
        )
        .unwrap();

        let session_guid: [u8; 16] = hex::decode("303132333435363738393a3b3c3d3e3f")
            .unwrap()
            .try_into()
            .unwrap();
        let (resp_state, server_hello) = ResponderHandshake::accept_with_parts(
            "hostA".to_owned(),
            &client_hello,
            &resp_kp,
            [0xb0; 32],
            session_guid,
            0x1122_3344_5566_7788,
            0x8877_6655_4433_2211,
        )
        .unwrap();

        let (promote, init_session) = init_state.finish(&server_hello).unwrap();
        let resp_session = resp_state.finish(&promote).unwrap();
        (
            client_hello,
            server_hello,
            promote,
            init_session,
            resp_session,
        )
    }

    #[test]
    fn client_hello_server_hello_and_promote_match_spec_vectors() {
        let (client_hello, server_hello, promote, init_session, resp_session) =
            run_vector_handshake();

        assert_eq!(
            hex::encode(client_hello.dhe_params.x25519_params.encode().unwrap()),
            "4641525319583235353139506172616d73000145\
             c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c10101"
        );
        assert_eq!(
            hex::encode(&client_hello.dhe_params.public_key_blob),
            "46415253275832353531394173796d6d65747269634b6579000187\
             a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0\
             0101007b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
        );
        assert_eq!(
            hex::encode(client_hello.dhe_params.encode().unwrap()),
            "46415253334448454b657945786368616e67653a3a444845506172616d7300011204\
             d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d101\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01\
             4641525319583235353139506172616d73000145\
             c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c10101\
             014111534841322d35313203\
             e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e10101\
             46415253275832353531394173796d6d65747269634b6579000187\
             a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0\
             0101007b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
        );

        let ch_bytes = client_hello.encode().unwrap();
        assert_eq!(
            hex::encode(&ch_bytes),
            "4641525323436c69656e7448656c6c6f5061636b657400014205\
             1174657374686f7374\
             4145434448455f45434453415f4145532d3235362d47434d5f534841322d353132\
             46415253334448454b657945786368616e67653a3a444845506172616d7300011204\
             d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d101\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01\
             4641525319583235353139506172616d73000145\
             c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c10101\
             014111534841322d35313203\
             e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e10101\
             46415253275832353531394173796d6d65747269634b6579000187\
             a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0\
             0101007b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"
        );
        assert_eq!(ClientHelloPacket::decode(&ch_bytes).unwrap(), client_hello);

        assert_eq!(
            hex::encode(&server_hello.dhe_params.public_key_blob),
            "46415253275832353531394173796d6d65747269634b6579000187\
             b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0\
             0101000faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"
        );
        let sh_bytes = server_hello.encode().unwrap();
        assert_eq!(
            hex::encode(&sh_bytes),
            "464152532353657276657248656c6c6f5061636b65740001b605\
             0b686f737441\
             303132333435363738393a3b3c3d3e3f\
             11223344556677888877665544332211\
             4145434448455f45434453415f4145532d3235362d47434d5f534841322d353132\
             46415253334448454b657945786368616e67653a3a444845506172616d7300011204\
             d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d101\
             ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01\
             4641525319583235353139506172616d73000145\
             c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c10101\
             014111534841322d35313203\
             e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e10101\
             46415253275832353531394173796d6d65747269634b6579000187\
             b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0\
             0101000faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"
        );
        assert_eq!(ServerHelloPacket::decode(&sh_bytes).unwrap(), server_hello);

        let promote_bytes = promote.encode().unwrap();
        assert_eq!(
            hex::encode(&promote_bytes),
            "464152532f50726f6d6f7465436f6e6e656374696f6e5061636b65740001131174657374686f7374"
        );
        assert_eq!(
            PromoteConnectionPacket::decode(&promote_bytes).unwrap(),
            promote
        );
        assert_eq!(init_session.session_key, resp_session.session_key);
        assert_eq!(
            hex::encode(init_session.session_key.key_bytes()),
            "99c476f51ce823355c4deeb46e85f644f7a0286f2a7b4f1fb3c60b5929ce1831"
        );
    }

    #[test]
    fn initiator_session_frames_match_spec_vectors() {
        let (_ch, _sh, _p, mut init_session, mut resp_session) = run_vector_handshake();

        let init_payload = HeartbeatPacket::client("testhost", 0x0000_019A_2B3C_4D5E)
            .encode()
            .unwrap();
        assert_eq!(
            hex::encode(&init_payload),
            "464152531f4865617274626561745061636b65740001331174657374686f73740000019a2b3c4d5e0000000000000000"
        );

        let iv1: [u8; 12] = hex::decode("404142434445464748494a4b")
            .unwrap()
            .try_into()
            .unwrap();
        let f1 = encrypt_frame_with_iv_and_padding(
            &init_session.session_key.key_id,
            init_session.session_key.key_bytes(),
            iv1,
            &[0xaa],
            Some(init_session.outbound_seq.next_outbound()),
            &init_payload,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&f1),
            "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1\
             0000006f000c0000004b0010404142434445464748494a4b\
             8e7e8d16646c8662793dc7fc8ffdd4f793e63d0e97502c5cd47ca8c3242279eb\
             90d3942c8b0d8ab02ef8c9c84ccdf7a577ec067c274e58cff547693043a12d21\
             b117fb45d1dfaa18e43bebba8730032878cde5cb0169a1f26878c7"
        );
        let dec1 = decrypt_frame(
            &resp_session.session_key.key_id,
            resp_session.session_key.key_bytes(),
            &f1,
            DEFAULT_MAX_FRAME_LEN,
            true,
        )
        .unwrap();
        resp_session
            .inbound_seq
            .verify_inbound(dec1.session_header.unwrap())
            .unwrap();
        assert_eq!(dec1.payload, init_payload);

        let iv2: [u8; 12] = hex::decode("606162636465666768696a6b")
            .unwrap()
            .try_into()
            .unwrap();
        let f2 = encrypt_frame_with_iv_and_padding(
            &init_session.session_key.key_id,
            init_session.session_key.key_bytes(),
            iv2,
            &[0xaa],
            Some(init_session.outbound_seq.next_outbound()),
            &init_payload,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&f2),
            "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1\
             0000006f000c0000004b0010606162636465666768696a6b\
             15900a2f0d493e40d39b49b57508a7cb1638bd63efe32249e11c6834e8ea7117\
             8fb94cf6cec292da67d489d587ba643074612b7a23f1df6b19a5e457e050c9f7\
             0e66795d075fc8c05b372ac7f557a9e608b5c4fe51f3ac2c9d3d16"
        );
        let dec2 = decrypt_frame(
            &resp_session.session_key.key_id,
            resp_session.session_key.key_bytes(),
            &f2,
            DEFAULT_MAX_FRAME_LEN,
            true,
        )
        .unwrap();
        resp_session
            .inbound_seq
            .verify_inbound(dec2.session_header.unwrap())
            .unwrap();
    }

    #[test]
    fn responder_session_frame_matches_spec_vector() {
        let (_ch, _sh, _p, mut init_session, mut resp_session) = run_vector_handshake();

        let resp_payload = hex::decode(
            "4641525321476c6f62616c446174615061636b65740001830b686f73744103030249014921\
             44656661756c74416c6c6f6361746f72\
             464152531d5365744f776e65725061636b657400011d0b686f737441010b686f73744101",
        )
        .unwrap();
        let iv_r: [u8; 12] = hex::decode("505152535455565758595a5b")
            .unwrap()
            .try_into()
            .unwrap();
        let fr = encrypt_frame_with_iv_and_padding(
            &resp_session.session_key.key_id,
            resp_session.session_key.key_bytes(),
            iv_r,
            &[0xbb, 0xcc],
            Some(resp_session.outbound_seq.next_outbound()),
            &resp_payload,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&fr),
            "e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1\
             00000099000c000000750010505152535455565758595a5b\
             b0dd66e22c58b47d74bc74cbd3e71367c535fab05fb9493faa6e3fb529738b37\
             f608aba251d53acc2b5c9df1a635ae87c0f4b04f23fc17ea88ae0d85f728887d\
             4f621bf58e4119f5935284dad37876de63e7c42df5a364fa47b08be9e60f7d1c\
             adf4a6b0dcb449e2dfe6db0b89401de28fc5cbdf9467f301e224c309037580ef\
             6ceae7edf3"
        );
        let dec_r = decrypt_frame(
            &init_session.session_key.key_id,
            init_session.session_key.key_bytes(),
            &fr,
            DEFAULT_MAX_FRAME_LEN,
            true,
        )
        .unwrap();
        init_session
            .inbound_seq
            .verify_inbound(dec_r.session_header.unwrap())
            .unwrap();
        assert_eq!(dec_r.payload, resp_payload);
    }

    #[test]
    fn initiator_rejects_mismatched_echo_without_promoting() {
        let (init_state, client_hello) = InitiatorHandshake::start("client").unwrap();
        let (_resp_state, mut server_hello) =
            ResponderHandshake::accept("server", &client_hello).unwrap();
        server_hello.dhe_params.key_id[0] ^= 0xff;
        assert!(matches!(
            init_state.finish(&server_hello),
            Err(HandshakeError::EchoMismatch("DHEParams.key_id"))
        ));
    }
}
