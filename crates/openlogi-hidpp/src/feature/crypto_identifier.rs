//! Implements the read-only surface of the `CryptoIdentifier` / `UniqueRandomId`
//! feature (ID `0x0021`).
//!
//! Devices participating in Logi Options+ Flow store a shared 32-byte random
//! identifier read in two 16-byte halves via function `0` and function `1`.
//! Every host paired to the same physical device reads the same 32 bytes and
//! derives the Flow device master key from them.
//!
//! # Forbidden function 2 (`RegenerateIdentifier`)
//!
//! Function `2` (`RegenerateIdentifier`, function byte high nibble `0x2`)
//! overwrites the device's 32-byte identifier in non-volatile memory and
//! permanently invalidates every existing Options+ Flow pairing for the device
//! with no undo.
//!
//! This module enforces an explicit allow-list containing **only** functions
//! `0` and `1` and intentionally never exposes function `2`.

use std::fmt;

use openlogi_hidpp_derive::Feature;

use crate::{feature::FeatureEndpoint, protocol::v20::Hidpp20Error};

/// The only HID++ `0x0021` functions this crate permits on the wire.
///
/// Function `2` (`RegenerateIdentifier`) is permanently omitted from this enum
/// so it cannot be constructed or transmitted through [`CryptoIdentifierFeature`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AllowedFunction {
    /// Read bytes `0..16` of the 32-byte identifier (function `0`).
    ReadFirstHalf = 0,
    /// Read bytes `16..32` of the 32-byte identifier (function `1`).
    ReadSecondHalf = 1,
}

/// Validates a raw HID++ `0x0021` function index against the read-only
/// allow-list (`0` and `1` only).
///
/// Function `2` (`RegenerateIdentifier`) and every other index are rejected
/// before any report can be constructed.
fn allow_listed_function(function_id: u8) -> Result<AllowedFunction, Hidpp20Error> {
    match function_id {
        0 => Ok(AllowedFunction::ReadFirstHalf),
        1 => Ok(AllowedFunction::ReadSecondHalf),
        _ => Err(Hidpp20Error::UnsupportedResponse),
    }
}

/// A 32-byte device cryptographic identifier read from HID++ feature `0x0021`.
///
/// This value is local secret material used to derive the Options+ Flow device
/// master key. Its [`fmt::Debug`] implementation redacts the raw bytes so it is
/// not accidentally logged.
#[derive(Clone, PartialEq, Eq)]
pub struct CryptoIdentifier([u8; 32]);

impl CryptoIdentifier {
    /// Creates a [`CryptoIdentifier`] from its raw 32-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the 32-byte identifier as 64 lowercase ASCII hexadecimal
    /// characters, matching the format expected by Options+ Flow device master
    /// key derivation.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for CryptoIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CryptoIdentifier(<redacted>)")
    }
}

/// Implements the read-only `CryptoIdentifier` (`0x0021`) feature.
///
/// Only functions `0` ([`Self::read_first_half`]) and `1`
/// ([`Self::read_second_half`]) are exposed. Function `2`
/// (`RegenerateIdentifier`) is intentionally unexposed because invoking it
/// permanently breaks all Options+ Flow pairings for the device.
#[derive(Clone, Feature)]
#[creatable(id = 0x0021, version = 0)]
pub struct CryptoIdentifierFeature {
    /// The endpoint this feature talks to.
    endpoint: FeatureEndpoint,
}

impl CryptoIdentifierFeature {
    /// Reads the first 16 bytes (`0..16`) of the device's cryptographic
    /// identifier (function `0`).
    pub async fn read_first_half(&self) -> Result<[u8; 16], Hidpp20Error> {
        self.read_half(AllowedFunction::ReadFirstHalf).await
    }

    /// Reads the second 16 bytes (`16..32`) of the device's cryptographic
    /// identifier (function `1`).
    pub async fn read_second_half(&self) -> Result<[u8; 16], Hidpp20Error> {
        self.read_half(AllowedFunction::ReadSecondHalf).await
    }

    /// Reads both 16-byte halves (function `0` then function `1`) and returns
    /// the combined 32-byte [`CryptoIdentifier`].
    pub async fn read_identifier(&self) -> Result<CryptoIdentifier, Hidpp20Error> {
        let first = self.read_first_half().await?;
        let second = self.read_second_half().await?;
        let mut bytes = [0u8; 32];
        bytes[..16].copy_from_slice(&first);
        bytes[16..].copy_from_slice(&second);
        Ok(CryptoIdentifier(bytes))
    }

    async fn read_half(&self, function: AllowedFunction) -> Result<[u8; 16], Hidpp20Error> {
        let allowed = allow_listed_function(function as u8)?;
        let msg = self.endpoint.call(allowed as u8, [0; 3]).await?;
        Ok(msg.extend_payload())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{
        AllowedFunction, CryptoIdentifier, CryptoIdentifierFeature, allow_listed_function,
    };
    use crate::{
        channel::mock::{MockRawHidChannel, MockRawHidHandle, channel_with_reader},
        feature::{CreatableFeature, registry},
        nibble::U4,
        protocol::v20::{Hidpp20Error, Message, MessageHeader},
    };

    async fn device() -> (CryptoIdentifierFeature, MockRawHidHandle) {
        let (raw, handle) = MockRawHidChannel::new();
        let channel = Arc::new(channel_with_reader(raw).await);
        (CryptoIdentifierFeature::new(channel, 0x01, 0x06), handle)
    }

    fn long_reply(function: u8, payload: [u8; 16]) -> Message {
        let header = MessageHeader {
            device_index: 0x01,
            feature_index: 0x06,
            function_id: U4::from_lo(function),
            software_id: U4::from_lo(1),
        };
        Message::Long(header, payload)
    }

    #[test]
    fn registry_exposes_version_zero_crypto_identifier_feature() {
        let versions = registry::lookup_version(0x0021, 0).expect("known 0x0021 feature");
        assert_eq!(versions.len(), 1);
        assert_eq!(versions[0].starting_version, 0);
    }

    #[test]
    fn reads_32_byte_identifier_using_functions_zero_and_one() {
        futures::executor::block_on(async {
            let (feature, handle) = device().await;
            let first: [u8; 16] = [
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f,
            ];
            let second: [u8; 16] = [
                0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
                0x1e, 0x1f,
            ];
            handle.queue_response(long_reply(0, first).into());
            handle.queue_response(long_reply(1, second).into());

            let id = feature.read_identifier().await.unwrap();
            assert_eq!(
                id.to_hex(),
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            );
            assert_eq!(&id.as_bytes()[..16], &first);
            assert_eq!(&id.as_bytes()[16..], &second);

            // Verify exact HID++ short requests (only fn 0 and fn 1, never fn 2).
            let reports = handle.written_reports();
            assert_eq!(
                reports,
                [
                    vec![0x10, 0x01, 0x06, 0x01, 0x00, 0x00, 0x00],
                    vec![0x10, 0x01, 0x06, 0x11, 0x00, 0x00, 0x00],
                ]
            );
            for report in &reports {
                assert_ne!(
                    report[3] >> 4,
                    2,
                    "function 2 (RegenerateIdentifier) must never be transmitted"
                );
            }
        });
    }

    #[test]
    fn allow_list_permits_only_functions_zero_and_one_and_rejects_fn2() {
        assert_eq!(
            allow_listed_function(0).unwrap(),
            AllowedFunction::ReadFirstHalf
        );
        assert_eq!(
            allow_listed_function(1).unwrap(),
            AllowedFunction::ReadSecondHalf
        );
        // Function 2 (RegenerateIdentifier) and every other function id MUST be rejected.
        for forbidden in 2..=u8::MAX {
            assert!(
                matches!(
                    allow_listed_function(forbidden),
                    Err(Hidpp20Error::UnsupportedResponse)
                ),
                "function {forbidden} must not be allow-listed"
            );
        }
    }

    #[test]
    fn debug_representation_redacts_secret_identifier_bytes() {
        let id = CryptoIdentifier::from_bytes([0xab; 32]);
        let debug = format!("{id:?}");
        assert_eq!(debug, "CryptoIdentifier(<redacted>)");
        assert!(!debug.contains("abab"));
    }
}
