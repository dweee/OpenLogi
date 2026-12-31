//! Clean-room implementation of the Logi Options+ Flow LAN protocol.
//!
//! This module is completely separate from OpenLogi's native QUIC/mDNS/protobuf
//! Flow protocol (`openlogi.flow.v1`) implemented in the sibling modules of this
//! crate. Options+ Flow LAN uses:
//!
//! - Custom `FARS` binary serialization ([`fars`])
//! - Shared HID++ device master key derivation, X25519 + SHA-512 session KDF,
//!   and AES-256-GCM record framing ([`crypto`])
//! - UDP `59870` / `59871` LAN discovery ([`discovery`])
//! - TCP `59869` authenticated X25519 handshake ([`handshake`])
//! - Post-handshake heartbeat, arrangement sync, and Easy-Switch edge handoff
//!   packets ([`session`])
//! - Clipboard and file transfer packets with zlib compression, 8 MiB chunking,
//!   bounded decompression, and relative path confinement ([`clipboard`])
//! - Async Tokio peer session driver ([`client`])

pub mod client;
pub mod clipboard;
pub mod crypto;
pub mod discovery;
pub mod fars;
pub mod handshake;
pub mod session;
