//! Post-handshake session packets, arrangement (`SettingsPacket`), and pointer
//! handoff (`InitiateFlowPacket` / `SetCurrentHostPacket`) for Options+ Flow LAN.
//!
//! # Wrapper-channel invariant
//!
//! For `DeviceDataPacket`, the wrapper `channel` field is the sender's own
//! Easy-Switch channel and is **load-bearing**: when the current holder
//! receives `SetCurrentHostPacket` inside `DeviceDataPacket`, it switches the
//! device to the **wrapper's** `channel`, not the inner `SetCurrentHostPacket.host`.

use std::time::Duration;

use thiserror::Error;

use super::{
    crypto::{CryptoError, DeviceMasterKey, decrypt_frame, encrypt_frame},
    fars::{BufferEndianness, FarsError, MAX_HOST_ID_LEN, Reader, SerializableEnvelope, Writer},
};

/// Sentinel `host_id` written in `SettingsPacket` slots upon peer removal.
pub const REMOVE_FROM_FLOW_SENTINEL: &str = "--remove-from-flow";

/// Sentinel `keyboard_channel` indicating no linked keyboard channel (`0xFFFFFFFF`).
pub const KEYBOARD_CHANNEL_UNSET: u32 = 0xFFFF_FFFF;

/// Required outbound heartbeat cadence (1 second, independent of inbound traffic).
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

/// Wire type name of `HeartbeatPacket`.
pub const TYPE_HEARTBEAT: &str = "HeartbeatPacket";
/// Wire type name of `DeviceDataPacket`.
pub const TYPE_DEVICE_DATA: &str = "DeviceDataPacket";
/// Wire type name of `GlobalDataPacket`.
pub const TYPE_GLOBAL_DATA: &str = "GlobalDataPacket";
/// Wire type name of `ClientDeviceConnectPacket`.
pub const TYPE_CLIENT_DEVICE_CONNECT: &str = "ClientDeviceConnectPacket";
/// Wire type name of `ServerDeviceConnectPacket`.
pub const TYPE_SERVER_DEVICE_CONNECT: &str = "ServerDeviceConnectPacket";
/// Wire type name of `SettingsPacket`.
pub const TYPE_SETTINGS: &str = "SettingsPacket";
/// Wire type name of `SetOwnerPacket`.
pub const TYPE_SET_OWNER: &str = "SetOwnerPacket";
/// Wire type name of `InitiateFlowPacket`.
pub const TYPE_INITIATE_FLOW: &str = "InitiateFlowPacket";
/// Wire type name of `SetCurrentHostPacket`.
pub const TYPE_SET_CURRENT_HOST: &str = "SetCurrentHostPacket";

/// Wire version shared by all session packets in this module (`1`).
pub const SESSION_PACKET_VERSION: u16 = 1;

/// Errors returned while encoding or decoding Options+ Flow session packets.
#[derive(Debug, Error)]
pub enum SessionError {
    /// FARS encoding or decoding error.
    #[error("FARS error in session packet: {0}")]
    Fars(#[from] FarsError),
    /// Cryptographic error while wrapping/unwrapping a `DeviceDataPacket` inner frame.
    #[error("crypto error in DeviceData inner frame: {0}")]
    Crypto(#[from] CryptoError),
    /// Invalid or forbidden `host_id` (empty, `"--remove-from-flow"`, or >255 bytes).
    #[error("invalid host_id {0:?}")]
    InvalidHostId(String),
    /// `HeartbeatPacket` body matched neither the 16-byte nor `String + 16-byte` form.
    #[error("invalid HeartbeatPacket body")]
    InvalidHeartbeatBody,
    /// Multi-chunk `DeviceDataPacket` or `GlobalDataPacket` is not supported.
    #[error(
        "unsupported multi-chunk packet (chunk_index={chunk_index}, chunk_count={chunk_count})"
    )]
    UnsupportedMultiChunk {
        /// 1-based chunk index.
        chunk_index: u64,
        /// Total chunk count.
        chunk_count: u64,
    },
    /// Unknown edge code in `InitiateFlowPacket`.
    #[error("unknown FlowEdge code {0}")]
    UnknownEdgeCode(u32),
}

/// Validates that `host_id` is legal for a local host (non-empty, within wire
/// bounds, and not the `"--remove-from-flow"` sentinel).
pub fn validate_own_host_id(host_id: &str) -> Result<(), SessionError> {
    if host_id.is_empty() || host_id.len() > MAX_HOST_ID_LEN || host_id == REMOVE_FROM_FLOW_SENTINEL
    {
        return Err(SessionError::InvalidHostId(host_id.to_owned()));
    }
    Ok(())
}

/// Local opt-in policy for clipboard copy/paste and file drag-and-drop.
///
/// Defaults to both disabled (`false`) as required by the security posture.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClipboardPolicy {
    /// Allow clipboard sync (`SettingsPacket` `copy_paste` flag).
    pub copy_paste: bool,
    /// Allow file transfer (`SettingsPacket` `drag_drop` flag).
    pub drag_drop: bool,
}

/// Screen edge code carried by `InitiateFlowPacket` (`u32` big-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum FlowEdge {
    /// Left screen boundary (`0`).
    Left = 0,
    /// Right screen boundary (`1`).
    Right = 1,
    /// Top screen boundary (`2`).
    Top = 2,
    /// Bottom screen boundary (`3`).
    Bottom = 3,
}

impl FlowEdge {
    /// Returns the opposite entry/exit edge (`Left ↔ Right`, `Top ↔ Bottom`).
    #[must_use]
    pub const fn complement(self) -> Self {
        match self {
            Self::Left => Self::Right,
            Self::Right => Self::Left,
            Self::Top => Self::Bottom,
            Self::Bottom => Self::Top,
        }
    }

    /// Encodes this edge as its wire `u32`.
    #[must_use]
    pub const fn to_wire(self) -> u32 {
        self as u32
    }
}

impl TryFrom<u32> for FlowEdge {
    type Error = SessionError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Left),
            1 => Ok(Self::Right),
            2 => Ok(Self::Top),
            3 => Ok(Self::Bottom),
            other => Err(SessionError::UnknownEdgeCode(other)),
        }
    }
}

/// `HeartbeatPacket` v1.
///
/// Decodes tolerantly from either the 16-byte native form (`t0`, `t1`) or the
/// client form (`String host_id`, `t0`, `t1`). Senders use [`Self::client`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeartbeatPacket {
    /// Present in the client form; `None` in the 16-byte native form.
    pub host_id: Option<String>,
    /// Sender timestamp (`ms` since Unix epoch in client form).
    pub t0: u64,
    /// Secondary timestamp/reserved (`0` in client form).
    pub t1: u64,
}

impl HeartbeatPacket {
    /// Constructs a client-form heartbeat (`host_id`, `t0_epoch_ms`, `t1 = 0`).
    #[must_use]
    pub fn client(host_id: impl Into<String>, t0_epoch_ms: u64) -> Self {
        Self {
            host_id: Some(host_id.into()),
            t0: t0_epoch_ms,
            t1: 0,
        }
    }

    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(24 + self.host_id.as_ref().map_or(0, String::len));
        if let Some(host_id) = &self.host_id {
            body.write_string(host_id)?;
        }
        body.write_u64(self.t0);
        body.write_u64(self.t1);
        Ok(
            SerializableEnvelope::new(TYPE_HEARTBEAT, SESSION_PACKET_VERSION, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `HeartbeatPacket` v1 body tolerating both 16-byte and
    /// `String + 16-byte` forms.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        if body.len() == 16 {
            let mut reader = Reader::new(body);
            let t0 = reader.read_u64()?;
            let t1 = reader.read_u64()?;
            reader.finish()?;
            return Ok(Self {
                host_id: None,
                t0,
                t1,
            });
        }
        let mut reader = Reader::new(body);
        let host_id = reader
            .read_string()
            .map_err(|_| SessionError::InvalidHeartbeatBody)?;
        if reader.remaining() != 16 {
            return Err(SessionError::InvalidHeartbeatBody);
        }
        let t0 = reader.read_u64()?;
        let t1 = reader.read_u64()?;
        reader.finish()?;
        Ok(Self {
            host_id: Some(host_id),
            t0,
            t1,
        })
    }
}

/// `DeviceDataPacket` v1: outer wrapper carrying an inner device-master-key
/// encrypted frame inside a `Buffer` (endianness `2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceDataPacket {
    /// Shared input device `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared input device `unit_id`.
    pub serial: u32,
    /// **Load-bearing**: sender's own Easy-Switch channel on the shared device.
    pub channel: u32,
    /// 1-based chunk index (always `1`).
    pub chunk_index: u64,
    /// Total chunk count (always `1`).
    pub chunk_count: u64,
    /// Active payload bytes (`data[read_offset..write_offset]`): one complete
    /// inner encrypted frame under the device master key (no session header).
    pub payload: Vec<u8>,
}

impl DeviceDataPacket {
    /// Wraps an already-encrypted inner device-key frame with `chunk 1/1`.
    #[must_use]
    pub const fn new_single_chunk(
        devid: u32,
        serial: u32,
        own_channel: u32,
        inner_frame: Vec<u8>,
    ) -> Self {
        Self {
            devid,
            serial,
            channel: own_channel,
            chunk_index: 1,
            chunk_count: 1,
            payload: inner_frame,
        }
    }

    /// Encrypts `inner_serializable` under `master_key` (no session header) and
    /// wraps it in a single-chunk `DeviceDataPacket` carrying `own_channel`.
    pub fn wrap_inner(
        master_key: &DeviceMasterKey,
        own_channel: u32,
        inner_serializable: &[u8],
    ) -> Result<Self, SessionError> {
        let inner_frame = encrypt_frame(
            &master_key.key_id,
            master_key.key_bytes(),
            None,
            inner_serializable,
        )?;
        Ok(Self::new_single_chunk(
            master_key.devid,
            master_key.serial,
            own_channel,
            inner_frame,
        ))
    }

    /// Decrypts and decodes the inner `Serializable` envelope under `master_key`,
    /// rejecting multi-chunk packets (`chunk != 1/1`).
    pub fn unwrap_inner(
        &self,
        master_key: &DeviceMasterKey,
        max_frame_len: usize,
    ) -> Result<SerializableEnvelope, SessionError> {
        if self.chunk_index != 1 || self.chunk_count != 1 {
            return Err(SessionError::UnsupportedMultiChunk {
                chunk_index: self.chunk_index,
                chunk_count: self.chunk_count,
            });
        }
        let decrypted = decrypt_frame(
            &master_key.key_id,
            master_key.key_bytes(),
            &self.payload,
            max_frame_len,
            false,
        )?;
        Ok(SerializableEnvelope::decode_exact(&decrypted.payload)?)
    }

    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(48 + self.payload.len());
        body.write_u32(self.devid);
        body.write_u32(self.serial);
        body.write_u32(self.channel);
        body.write_size_t(self.chunk_index)?;
        body.write_size_t(self.chunk_count)?;
        body.write_buffer(BufferEndianness::Big, &self.payload)?;
        Ok(
            SerializableEnvelope::new(TYPE_DEVICE_DATA, SESSION_PACKET_VERSION, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `DeviceDataPacket` v1 body, reading only the Buffer's active
    /// `read_offset..write_offset` slice and discarding slack bytes.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let devid = reader.read_u32()?;
        let serial = reader.read_u32()?;
        let channel = reader.read_u32()?;
        let chunk_index = reader.read_size_t()?;
        let chunk_count = reader.read_size_t()?;
        let buffer = reader.read_buffer()?;
        reader.finish()?;
        Ok(Self {
            devid,
            serial,
            channel,
            chunk_index,
            chunk_count,
            payload: buffer.data,
        })
    }
}

/// `GlobalDataPacket` v1: outer wrapper carrying a **plain** inner
/// `Serializable` (no inner device-key encryption) inside a `Buffer`
/// (endianness `2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlobalDataPacket {
    /// Sender's host identifier.
    pub host_id: String,
    /// 1-based chunk index (always `1`).
    pub chunk_index: u64,
    /// Total chunk count (always `1`).
    pub chunk_count: u64,
    /// Active payload bytes (`data[read_offset..write_offset]`): one plain
    /// `FARS` `Serializable`.
    pub payload: Vec<u8>,
}

impl GlobalDataPacket {
    /// Wraps a plain `FARS` `Serializable` byte slice with `chunk 1/1`.
    #[must_use]
    pub fn wrap_inner(host_id: impl Into<String>, inner_serializable: Vec<u8>) -> Self {
        Self {
            host_id: host_id.into(),
            chunk_index: 1,
            chunk_count: 1,
            payload: inner_serializable,
        }
    }

    /// Parses the inner plain `Serializable` envelope, rejecting multi-chunk
    /// packets (`chunk != 1/1`).
    pub fn unwrap_inner(&self) -> Result<SerializableEnvelope, SessionError> {
        if self.chunk_index != 1 || self.chunk_count != 1 {
            return Err(SessionError::UnsupportedMultiChunk {
                chunk_index: self.chunk_index,
                chunk_count: self.chunk_count,
            });
        }
        Ok(SerializableEnvelope::decode_exact(&self.payload)?)
    }

    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(40 + self.host_id.len() + self.payload.len());
        body.write_string(&self.host_id)?;
        body.write_size_t(self.chunk_index)?;
        body.write_size_t(self.chunk_count)?;
        body.write_buffer(BufferEndianness::Big, &self.payload)?;
        Ok(
            SerializableEnvelope::new(TYPE_GLOBAL_DATA, SESSION_PACKET_VERSION, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `GlobalDataPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let host_id = reader.read_string()?;
        let chunk_index = reader.read_size_t()?;
        let chunk_count = reader.read_size_t()?;
        let buffer = reader.read_buffer()?;
        reader.finish()?;
        Ok(Self {
            host_id,
            chunk_index,
            chunk_count,
            payload: buffer.data,
        })
    }
}

/// `ClientDeviceConnectPacket` v1 (carried inside `DeviceDataPacket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientDeviceConnectPacket {
    /// Shared input device `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared input device `unit_id`.
    pub serial: u32,
    /// Sender's own Easy-Switch channel.
    pub channel: u32,
    /// Sender's host identifier.
    pub host_id: String,
}

impl ClientDeviceConnectPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(16 + self.host_id.len());
        body.write_u32(self.devid);
        body.write_u32(self.serial);
        body.write_u32(self.channel);
        body.write_string(&self.host_id)?;
        Ok(SerializableEnvelope::new(
            TYPE_CLIENT_DEVICE_CONNECT,
            SESSION_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `ClientDeviceConnectPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let devid = reader.read_u32()?;
        let serial = reader.read_u32()?;
        let channel = reader.read_u32()?;
        let host_id = reader.read_string()?;
        reader.finish()?;
        Ok(Self {
            devid,
            serial,
            channel,
            host_id,
        })
    }
}

/// `ServerDeviceConnectPacket` v1 (carried inside `DeviceDataPacket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerDeviceConnectPacket {
    /// Shared input device `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared input device `unit_id`.
    pub serial: u32,
    /// Responder's own Easy-Switch channel.
    pub channel: u32,
    /// Responder's host identifier.
    pub host_id: String,
}

impl ServerDeviceConnectPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(16 + self.host_id.len());
        body.write_u32(self.devid);
        body.write_u32(self.serial);
        body.write_u32(self.channel);
        body.write_string(&self.host_id)?;
        Ok(SerializableEnvelope::new(
            TYPE_SERVER_DEVICE_CONNECT,
            SESSION_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `ServerDeviceConnectPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let devid = reader.read_u32()?;
        let serial = reader.read_u32()?;
        let channel = reader.read_u32()?;
        let host_id = reader.read_string()?;
        reader.finish()?;
        Ok(Self {
            devid,
            serial,
            channel,
            host_id,
        })
    }
}

/// Packed boolean behavior flags carried by [`SettingsPacket`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ArrangementFlags(u8);

impl ArrangementFlags {
    /// Master Flow enable (`on`).
    pub const ON: u8 = 1 << 0;
    /// Crossing requires Ctrl held (`ctrl_key`).
    pub const CTRL_KEY: u8 = 1 << 1;
    /// Clipboard synchronization enabled (`copy_paste`).
    pub const COPY_PASTE: u8 = 1 << 2;
    /// File drag-and-drop enabled (`drag_drop`).
    pub const DRAG_DROP: u8 = 1 << 3;
    /// Hot corners flag (`hot_corners`).
    pub const HOT_CORNERS: u8 = 1 << 4;
    /// Linked keyboard follows the mouse (`keyboard_link`).
    pub const KEYBOARD_LINK: u8 = 1 << 5;

    /// Constructs flags from a raw bitmask of the constants above.
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits & 0x3f)
    }

    /// Returns the raw bitmask.
    #[must_use]
    pub const fn bits(self) -> u8 {
        self.0
    }

    /// Returns whether `flag` is set.
    #[must_use]
    pub const fn contains(self, flag: u8) -> bool {
        (self.0 & flag) == flag
    }

    /// Sets or clears `flag`.
    pub const fn set(&mut self, flag: u8, enabled: bool) {
        if enabled {
            self.0 |= flag;
        } else {
            self.0 &= !flag;
        }
    }

    /// Returns whether Flow is globally enabled (`on`).
    #[must_use]
    pub const fn on(self) -> bool {
        self.contains(Self::ON)
    }

    /// Returns whether edge crossing requires Ctrl held (`ctrl_key`).
    #[must_use]
    pub const fn ctrl_key(self) -> bool {
        self.contains(Self::CTRL_KEY)
    }

    /// Returns whether clipboard copy/paste is enabled (`copy_paste`).
    #[must_use]
    pub const fn copy_paste(self) -> bool {
        self.contains(Self::COPY_PASTE)
    }

    /// Returns whether file drag-and-drop is enabled (`drag_drop`).
    #[must_use]
    pub const fn drag_drop(self) -> bool {
        self.contains(Self::DRAG_DROP)
    }

    /// Returns whether `hot_corners` is enabled.
    #[must_use]
    pub const fn hot_corners(self) -> bool {
        self.contains(Self::HOT_CORNERS)
    }

    /// Returns whether keyboard follow is enabled (`keyboard_link`).
    #[must_use]
    pub const fn keyboard_link(self) -> bool {
        self.contains(Self::KEYBOARD_LINK)
    }
}

/// One of the three fixed host slots inside [`SettingsPacket`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArrangementSlot {
    /// Host's Easy-Switch channel on the shared mouse (`0..=2`).
    pub channel: u32,
    /// Host's Easy-Switch channel on the linked keyboard, or [`KEYBOARD_CHANNEL_UNSET`].
    pub keyboard_channel: u32,
    /// Host identifier, `""` for empty, or [`REMOVE_FROM_FLOW_SENTINEL`] when removed.
    pub host_id: String,
    /// Whether this computer is enabled (`true`) or disabled in the UI (`false`).
    pub enabled: bool,
}

impl ArrangementSlot {
    /// Returns `true` iff this slot names an active host (non-empty and not
    /// `"--remove-from-flow"`).
    #[must_use]
    pub fn is_named(&self) -> bool {
        !self.host_id.is_empty() && self.host_id != REMOVE_FROM_FLOW_SENTINEL
    }

    /// Returns `true` iff this slot carries the `"--remove-from-flow"` sentinel.
    #[must_use]
    pub fn is_removed(&self) -> bool {
        self.host_id == REMOVE_FROM_FLOW_SENTINEL
    }
}

/// Interpreted layout string from [`SettingsPacket::layout`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArrangementLayout<'a> {
    /// `"horizontal"`: slot `0` = leftmost … slot `2` = rightmost.
    Horizontal,
    /// `"vertical"`: slot `0` = top … slot `2` = bottom.
    Vertical,
    /// Diagonal corner layout (`"left-top"`, `"right-top"`, `"left-bottom"`,
    /// `"right-bottom"`): unverified geometry, treated as no crossing.
    Corner(&'a str),
    /// Any other unrecognized layout string: treated as no crossing.
    Unknown(&'a str),
}

/// `SettingsPacket` v1: the shared three-slot Flow arrangement (carried inside
/// `DeviceDataPacket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsPacket {
    /// Shared mouse `(transport << 16) | wpid`.
    pub devid: u32,
    /// Shared mouse `unit_id`.
    pub serial: u32,
    /// Header channel (preserved unchanged when pushing an edit).
    pub channel: u32,
    /// Monotonic revision counter (wrapping modulo `2^32`).
    pub counter: u32,
    /// Layout string (`"horizontal"`, `"vertical"`, corner layout, etc.).
    pub layout: String,
    /// Behavior flags (`on`, `ctrl_key`, `copy_paste`, `drag_drop`, `hot_corners`, `keyboard_link`).
    pub flags: ArrangementFlags,
    /// Linked keyboard `(transport << 16) | wpid`.
    pub keyboard_id: u32,
    /// Linked keyboard `unit_id`.
    pub keyboard_serial: u32,
    /// Exactly three arrangement slots in screen order.
    pub slots: [ArrangementSlot; 3],
}

impl SettingsPacket {
    /// Classifies [`Self::layout`] into a typed [`ArrangementLayout`].
    #[must_use]
    pub fn parsed_layout(&self) -> ArrangementLayout<'_> {
        match self.layout.as_str() {
            "horizontal" => ArrangementLayout::Horizontal,
            "vertical" => ArrangementLayout::Vertical,
            "left-top" | "right-top" | "left-bottom" | "right-bottom" => {
                ArrangementLayout::Corner(self.layout.as_str())
            }
            other => ArrangementLayout::Unknown(other),
        }
    }

    /// Locates the first arrangement index (`0..=2`) carrying `host_id` by
    /// exact byte match, ignoring empty and `"--remove-from-flow"` slots.
    #[must_use]
    pub fn find_host_index(&self, host_id: &str) -> Option<usize> {
        if host_id.is_empty() || host_id == REMOVE_FROM_FLOW_SENTINEL {
            return None;
        }
        self.slots
            .iter()
            .position(|slot| slot.is_named() && slot.host_id == host_id)
    }

    /// Returns `true` if two named slots carry the same `host_id`.
    #[must_use]
    pub fn has_duplicate_host_id(&self) -> bool {
        for i in 0..self.slots.len() {
            if !self.slots[i].is_named() {
                continue;
            }
            for j in (i + 1)..self.slots.len() {
                if self.slots[j].is_named() && self.slots[i].host_id == self.slots[j].host_id {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if two named slots claim the same mouse `channel`.
    #[must_use]
    pub fn has_duplicate_channels(&self) -> bool {
        for i in 0..self.slots.len() {
            if !self.slots[i].is_named() {
                continue;
            }
            for j in (i + 1)..self.slots.len() {
                if self.slots[j].is_named() && self.slots[i].channel == self.slots[j].channel {
                    return true;
                }
            }
        }
        false
    }

    /// Computes our exit [`FlowEdge`] toward `peer_host_id` from this
    /// arrangement, returning `None` for corner/unknown layouts, disabled
    /// peers, or missing hosts.
    #[must_use]
    pub fn edge_to_peer(&self, own_host_id: &str, peer_host_id: &str) -> Option<FlowEdge> {
        if !self.flags.on() || own_host_id == peer_host_id {
            return None;
        }
        let own_idx = self.find_host_index(own_host_id)?;
        let peer_idx = self.find_host_index(peer_host_id)?;
        if !self.slots[own_idx].enabled || !self.slots[peer_idx].enabled {
            return None;
        }
        match self.parsed_layout() {
            ArrangementLayout::Horizontal => {
                if peer_idx > own_idx {
                    Some(FlowEdge::Right)
                } else {
                    Some(FlowEdge::Left)
                }
            }
            ArrangementLayout::Vertical => {
                if peer_idx > own_idx {
                    Some(FlowEdge::Bottom)
                } else {
                    Some(FlowEdge::Top)
                }
            }
            ArrangementLayout::Corner(_) | ArrangementLayout::Unknown(_) => None,
        }
    }

    /// Returns the nearest enabled named peer reachable across `edge` from
    /// `own_host_id`, or `None` if no peer sits on that edge.
    #[must_use]
    pub fn peer_on_edge(&self, own_host_id: &str, edge: FlowEdge) -> Option<&ArrangementSlot> {
        if !self.flags.on() {
            return None;
        }
        let own_idx = self.find_host_index(own_host_id)?;
        if !self.slots[own_idx].enabled {
            return None;
        }
        let step_forward = match (self.parsed_layout(), edge) {
            (ArrangementLayout::Horizontal, FlowEdge::Right)
            | (ArrangementLayout::Vertical, FlowEdge::Bottom) => true,
            (ArrangementLayout::Horizontal, FlowEdge::Left)
            | (ArrangementLayout::Vertical, FlowEdge::Top) => false,
            _ => return None,
        };

        if step_forward {
            ((own_idx + 1)..self.slots.len())
                .map(|idx| &self.slots[idx])
                .find(|slot| slot.is_named() && slot.enabled)
        } else {
            (0..own_idx)
                .rev()
                .map(|idx| &self.slots[idx])
                .find(|slot| slot.is_named() && slot.enabled)
        }
    }

    /// Builds a minimal corrected `SettingsPacket` (incrementing `counter`
    /// modulo `2^32`) if our own slot's `channel`, `keyboard_channel` (when
    /// unset), or `copy_paste`/`drag_drop` policy flags need correction.
    ///
    /// Returns `None` if no edit is required, if `own_host_id` is absent, or
    /// if the arrangement contains duplicate host IDs.
    #[must_use]
    pub fn prepare_correction(
        &self,
        own_host_id: &str,
        own_channel: u32,
        own_keyboard_channel: Option<u32>,
        policy: ClipboardPolicy,
    ) -> Option<Self> {
        if self.has_duplicate_host_id() {
            return None;
        }
        let own_idx = self.find_host_index(own_host_id)?;
        let mut next = self.clone();
        let mut changed = false;

        if next.slots[own_idx].channel != own_channel {
            next.slots[own_idx].channel = own_channel;
            changed = true;
        }
        if let Some(kb_ch) = own_keyboard_channel
            && next.slots[own_idx].keyboard_channel == KEYBOARD_CHANNEL_UNSET
        {
            next.slots[own_idx].keyboard_channel = kb_ch;
            changed = true;
        }
        if !policy.copy_paste && next.flags.copy_paste() {
            next.flags.set(ArrangementFlags::COPY_PASTE, false);
            changed = true;
        }
        if !policy.drag_drop && next.flags.drag_drop() {
            next.flags.set(ArrangementFlags::DRAG_DROP, false);
            changed = true;
        }

        if changed {
            next.counter = next.counter.wrapping_add(1);
            Some(next)
        } else {
            None
        }
    }

    /// Builds the two-host removal form (`"--remove-from-flow"` on all named
    /// slots, clearing `keyboard_channel` and incrementing `counter`).
    #[must_use]
    pub fn prepare_removal(&self) -> Self {
        let mut next = self.clone();
        next.counter = next.counter.wrapping_add(1);
        for slot in &mut next.slots {
            if slot.is_named() {
                REMOVE_FROM_FLOW_SENTINEL.clone_into(&mut slot.host_id);
                slot.keyboard_channel = KEYBOARD_CHANNEL_UNSET;
            }
        }
        next
    }

    /// Encodes just the body bytes of this `SettingsPacket`.
    pub fn encode_body(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(96);
        body.write_u32(self.devid);
        body.write_u32(self.serial);
        body.write_u32(self.channel);
        body.write_u32(self.counter);
        body.write_string(&self.layout)?;
        body.write_bool(self.flags.on());
        body.write_bool(self.flags.ctrl_key());
        body.write_bool(self.flags.copy_paste());
        body.write_bool(self.flags.drag_drop());
        body.write_bool(self.flags.hot_corners());
        body.write_bool(self.flags.keyboard_link());
        body.write_u32(self.keyboard_id);
        body.write_u32(self.keyboard_serial);
        for slot in &self.slots {
            body.write_u32(slot.channel);
            body.write_u32(slot.keyboard_channel);
            body.write_string(&slot.host_id)?;
            body.write_bool(slot.enabled);
        }
        Ok(body.into_bytes())
    }

    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        Ok(
            SerializableEnvelope::new(TYPE_SETTINGS, SESSION_PACKET_VERSION, self.encode_body()?)
                .encode()?,
        )
    }

    /// Decodes a `SettingsPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let devid = reader.read_u32()?;
        let serial = reader.read_u32()?;
        let channel = reader.read_u32()?;
        let counter = reader.read_u32()?;
        let layout = reader.read_string()?;

        let mut flags = ArrangementFlags::default();
        flags.set(ArrangementFlags::ON, reader.read_bool()?);
        flags.set(ArrangementFlags::CTRL_KEY, reader.read_bool()?);
        flags.set(ArrangementFlags::COPY_PASTE, reader.read_bool()?);
        flags.set(ArrangementFlags::DRAG_DROP, reader.read_bool()?);
        flags.set(ArrangementFlags::HOT_CORNERS, reader.read_bool()?);
        flags.set(ArrangementFlags::KEYBOARD_LINK, reader.read_bool()?);

        let keyboard_id = reader.read_u32()?;
        let keyboard_serial = reader.read_u32()?;

        let mut read_slot = || -> Result<ArrangementSlot, SessionError> {
            Ok(ArrangementSlot {
                channel: reader.read_u32()?,
                keyboard_channel: reader.read_u32()?,
                host_id: reader.read_string()?,
                enabled: reader.read_bool()?,
            })
        };
        let slot0 = read_slot()?;
        let slot1 = read_slot()?;
        let slot2 = read_slot()?;
        reader.finish()?;

        Ok(Self {
            devid,
            serial,
            channel,
            counter,
            layout,
            flags,
            keyboard_id,
            keyboard_serial,
            slots: [slot0, slot1, slot2],
        })
    }
}

/// `SetOwnerPacket` v1 (carried plain inside `GlobalDataPacket`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SetOwnerPacket {
    /// First host identifier (observed equal to sender's host id).
    pub host_a: String,
    /// First flag byte (observed `1`).
    pub flag_a: u8,
    /// Second host identifier (observed equal to sender's host id).
    pub host_b: String,
    /// Second flag byte (observed `1`).
    pub flag_b: u8,
}

impl SetOwnerPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(16 + self.host_a.len() + self.host_b.len());
        body.write_string(&self.host_a)?;
        body.write_u8(self.flag_a);
        body.write_string(&self.host_b)?;
        body.write_u8(self.flag_b);
        Ok(
            SerializableEnvelope::new(TYPE_SET_OWNER, SESSION_PACKET_VERSION, body.into_bytes())
                .encode()?,
        )
    }

    /// Decodes a `SetOwnerPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let host_a = reader.read_string()?;
        let flag_a = reader.read_u8()?;
        let host_b = reader.read_string()?;
        let flag_b = reader.read_u8()?;
        reader.finish()?;
        Ok(Self {
            host_a,
            flag_a,
            host_b,
            flag_b,
        })
    }
}

/// `InitiateFlowPacket` v1 (carried inside `DeviceDataPacket`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct InitiateFlowPacket {
    /// Sender's own **exit** edge (receiver enters at [`FlowEdge::complement`]).
    pub edge: FlowEdge,
    /// Normalized crossing position along that edge (`0.0..=1.0`, big-endian IEEE-754 f32).
    pub position: f32,
}

impl InitiateFlowPacket {
    /// Returns the receiver's entry edge (the complement of [`Self::edge`]).
    #[must_use]
    pub const fn entry_edge(self) -> FlowEdge {
        self.edge.complement()
    }

    /// Returns `Some(position.clamp(0.0, 1.0))` if `position` is finite, or
    /// `None` if NaN/infinite (in which case callers skip placement while still
    /// answering with `SetCurrentHostPacket`).
    #[must_use]
    pub fn clamped_position(self) -> Option<f32> {
        self.position
            .is_finite()
            .then(|| self.position.clamp(0.0, 1.0))
    }

    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(8);
        body.write_u32(self.edge.to_wire());
        body.write_f32(self.position);
        Ok(SerializableEnvelope::new(
            TYPE_INITIATE_FLOW,
            SESSION_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes an `InitiateFlowPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let edge = FlowEdge::try_from(reader.read_u32()?)?;
        let position = reader.read_f32()?;
        reader.finish()?;
        Ok(Self { edge, position })
    }
}

/// `SetCurrentHostPacket` v1 (carried inside `DeviceDataPacket`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetCurrentHostPacket {
    /// Informational host channel (senders set this to their own Easy-Switch
    /// channel; receivers MUST use the enclosing [`DeviceDataPacket::channel`]).
    pub host: u32,
}

impl SetCurrentHostPacket {
    /// Encodes this packet as a `FARS` `Serializable` envelope.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut body = Writer::with_capacity(4);
        body.write_u32(self.host);
        Ok(SerializableEnvelope::new(
            TYPE_SET_CURRENT_HOST,
            SESSION_PACKET_VERSION,
            body.into_bytes(),
        )
        .encode()?)
    }

    /// Decodes a `SetCurrentHostPacket` v1 body.
    pub fn decode_body(body: &[u8]) -> Result<Self, SessionError> {
        let mut reader = Reader::new(body);
        let host = reader.read_u32()?;
        reader.finish()?;
        Ok(Self { host })
    }
}

/// Received `SetCurrentHostPacket` paired with its enclosing `DeviceDataPacket`
/// wrapper channel so callers never mistakenly switch to the inner `host` field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InboundSetCurrentHost {
    /// Load-bearing `DeviceDataPacket::channel` from the outer wrapper.
    pub wrapper_channel: u32,
    /// Informational inner `SetCurrentHostPacket::host`.
    pub inner_host: u32,
}

impl InboundSetCurrentHost {
    /// Returns the Easy-Switch channel to pass to HID++ `0x1814` `SetCurrentHost`:
    /// always [`Self::wrapper_channel`], never [`Self::inner_host`].
    #[must_use]
    pub const fn target_channel(self) -> u32 {
        self.wrapper_channel
    }
}

/// Top-level outer session packet decoded from a post-Promote session frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OuterSessionPacket {
    /// `HeartbeatPacket` v1.
    Heartbeat(HeartbeatPacket),
    /// `DeviceDataPacket` v1.
    DeviceData(DeviceDataPacket),
    /// `GlobalDataPacket` v1.
    GlobalData(GlobalDataPacket),
    /// Any unknown outer packet type/version, preserved by `body_length`.
    Unknown(SerializableEnvelope),
}

impl OuterSessionPacket {
    /// Decodes one outer session `Serializable`.
    pub fn decode(bytes: &[u8]) -> Result<Self, SessionError> {
        let env = SerializableEnvelope::decode_exact(bytes)?;
        match (env.type_name.as_str(), env.version) {
            (TYPE_HEARTBEAT, SESSION_PACKET_VERSION) => {
                Ok(Self::Heartbeat(HeartbeatPacket::decode_body(&env.body)?))
            }
            (TYPE_DEVICE_DATA, SESSION_PACKET_VERSION) => {
                Ok(Self::DeviceData(DeviceDataPacket::decode_body(&env.body)?))
            }
            (TYPE_GLOBAL_DATA, SESSION_PACKET_VERSION) => {
                Ok(Self::GlobalData(GlobalDataPacket::decode_body(&env.body)?))
            }
            _ => Ok(Self::Unknown(env)),
        }
    }
}

/// Decoded inner packet unwrapped from a [`DeviceDataPacket`].
#[derive(Clone, Debug, PartialEq)]
pub enum DeviceDataInner {
    /// `ClientDeviceConnectPacket` v1.
    ClientDeviceConnect(ClientDeviceConnectPacket),
    /// `ServerDeviceConnectPacket` v1.
    ServerDeviceConnect(ServerDeviceConnectPacket),
    /// `SettingsPacket` v1.
    Settings(SettingsPacket),
    /// `InitiateFlowPacket` v1.
    InitiateFlow(InitiateFlowPacket),
    /// `SetCurrentHostPacket` v1 paired with the load-bearing wrapper channel.
    SetCurrentHost(InboundSetCurrentHost),
    /// Any unknown inner `DeviceData` packet type/version.
    Unknown(SerializableEnvelope),
}

impl DeviceDataInner {
    /// Dispatches a decrypted inner `DeviceData` envelope using `wrapper_channel`.
    pub fn from_envelope(
        wrapper_channel: u32,
        env: SerializableEnvelope,
    ) -> Result<Self, SessionError> {
        match (env.type_name.as_str(), env.version) {
            (TYPE_CLIENT_DEVICE_CONNECT, SESSION_PACKET_VERSION) => Ok(Self::ClientDeviceConnect(
                ClientDeviceConnectPacket::decode_body(&env.body)?,
            )),
            (TYPE_SERVER_DEVICE_CONNECT, SESSION_PACKET_VERSION) => Ok(Self::ServerDeviceConnect(
                ServerDeviceConnectPacket::decode_body(&env.body)?,
            )),
            (TYPE_SETTINGS, SESSION_PACKET_VERSION) => {
                Ok(Self::Settings(SettingsPacket::decode_body(&env.body)?))
            }
            (TYPE_INITIATE_FLOW, SESSION_PACKET_VERSION) => Ok(Self::InitiateFlow(
                InitiateFlowPacket::decode_body(&env.body)?,
            )),
            (TYPE_SET_CURRENT_HOST, SESSION_PACKET_VERSION) => {
                let inner = SetCurrentHostPacket::decode_body(&env.body)?;
                Ok(Self::SetCurrentHost(InboundSetCurrentHost {
                    wrapper_channel,
                    inner_host: inner.host,
                }))
            }
            _ => Ok(Self::Unknown(env)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ArrangementFlags, ArrangementSlot, ClientDeviceConnectPacket, ClipboardPolicy,
        DeviceDataInner, DeviceDataPacket, FlowEdge, GlobalDataPacket, HeartbeatPacket,
        InboundSetCurrentHost, InitiateFlowPacket, KEYBOARD_CHANNEL_UNSET, OuterSessionPacket,
        REMOVE_FROM_FLOW_SENTINEL, SetCurrentHostPacket, SetOwnerPacket, SettingsPacket,
        validate_own_host_id,
    };
    use crate::optionsplus::crypto::{
        DEFAULT_MAX_FRAME_LEN, derive_master_key, encrypt_frame_with_iv_and_padding,
    };

    fn test_master_key() -> crate::optionsplus::crypto::DeviceMasterKey {
        derive_master_key(
            0x0002_1234,
            0xDEAD_BEEF,
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        )
        .unwrap()
    }

    #[test]
    fn ch5_heartbeat_and_device_data_match_spec_vectors() {
        let hb_client = HeartbeatPacket::client("hostB", 0x0000_019A_2B3C_4D5E);
        let hb_client_bytes = hb_client.encode().unwrap();
        assert_eq!(
            hex::encode(&hb_client_bytes),
            "464152531f4865617274626561745061636b657400012d0b686f7374420000019a2b3c4d5e0000000000000000"
        );
        assert_eq!(
            OuterSessionPacket::decode(&hb_client_bytes).unwrap(),
            OuterSessionPacket::Heartbeat(hb_client)
        );

        let hb_native_bytes = hex::decode(
            "464152531f4865617274626561745061636b65740001210000019a2b3c4d5e0000000000000000",
        )
        .unwrap();
        assert_eq!(
            OuterSessionPacket::decode(&hb_native_bytes).unwrap(),
            OuterSessionPacket::Heartbeat(HeartbeatPacket {
                host_id: None,
                t0: 0x0000_019A_2B3C_4D5E,
                t1: 0,
            })
        );

        let cdc = ClientDeviceConnectPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 0,
            host_id: "hostB".to_owned(),
        };
        let cdc_bytes = cdc.encode().unwrap();
        assert_eq!(
            hex::encode(&cdc_bytes),
            "4641525333436c69656e74446576696365436f6e6e6563745061636b657400012500021234deadbeef000000000b686f737442"
        );

        let mk = test_master_key();
        let iv: [u8; 12] = hex::decode("000102030405060708090a0b")
            .unwrap()
            .try_into()
            .unwrap();
        let inner_frame = encrypt_frame_with_iv_and_padding(
            &mk.key_id,
            mk.key_bytes(),
            iv,
            &[0xaa],
            None,
            &cdc_bytes,
        )
        .unwrap();
        assert_eq!(
            hex::encode(&inner_frame),
            "4056912cd3911486235c1816468fb59f47ba87c36b0e2096d7a9b85bde9cad36\
             0000005a000c000000360010000102030405060708090a0b\
             8979e5c94e5d2ccabbff05e9c66e803e7180751c340f238690874b6e032f1012\
             855c917e5bf4b14a21f6d71efd6135db6f92602358e4565804ca1b23c0c3fdcd\
             00dd3cee01f1"
        );

        let dd = DeviceDataPacket::new_single_chunk(mk.devid, mk.serial, 0, inner_frame);
        let dd_bytes = dd.encode().unwrap();
        assert_eq!(
            hex::encode(&dd_bytes),
            "4641525321446576696365446174615061636b657400018602\
             00021234deadbeef00000000030302fd01fd2144656661756c74416c6c6f6361746f72\
             4056912cd3911486235c1816468fb59f47ba87c36b0e2096d7a9b85bde9cad36\
             0000005a000c000000360010000102030405060708090a0b\
             8979e5c94e5d2ccabbff05e9c66e803e7180751c340f238690874b6e032f1012\
             855c917e5bf4b14a21f6d71efd6135db6f92602358e4565804ca1b23c0c3fdcd\
             00dd3cee01f1"
        );
        let OuterSessionPacket::DeviceData(parsed_device_data) =
            OuterSessionPacket::decode(&dd_bytes).unwrap()
        else {
            panic!("expected DeviceData");
        };
        let unwrapped = parsed_device_data
            .unwrap_inner(&mk, DEFAULT_MAX_FRAME_LEN)
            .unwrap();
        assert_eq!(
            DeviceDataInner::from_envelope(parsed_device_data.channel, unwrapped).unwrap(),
            DeviceDataInner::ClientDeviceConnect(cdc)
        );
    }

    #[test]
    fn ch5_settings_and_global_data_match_spec_vectors() {
        let settings = SettingsPacket {
            devid: 0x0002_1234,
            serial: 0xDEAD_BEEF,
            channel: 1,
            counter: 7,
            layout: "horizontal".to_owned(),
            flags: ArrangementFlags::from_bits(
                ArrangementFlags::ON | ArrangementFlags::KEYBOARD_LINK,
            ),
            keyboard_id: 0x0002_5678,
            keyboard_serial: 0xCAFE_F00D,
            slots: [
                ArrangementSlot {
                    channel: 0,
                    keyboard_channel: KEYBOARD_CHANNEL_UNSET,
                    host_id: "hostB".to_owned(),
                    enabled: true,
                },
                ArrangementSlot {
                    channel: 1,
                    keyboard_channel: 1,
                    host_id: "hostA".to_owned(),
                    enabled: true,
                },
                ArrangementSlot {
                    channel: 2,
                    keyboard_channel: KEYBOARD_CHANNEL_UNSET,
                    host_id: String::new(),
                    enabled: true,
                },
            ],
        };
        let settings_body = settings.encode_body().unwrap();
        assert_eq!(settings_body.len(), 81);
        assert_eq!(
            hex::encode(&settings_body),
            "00021234deadbeef000000010000000715686f72697a6f6e74616c010000000001\
             00025678cafef00d00000000ffffffff0b686f7374420100000001000000010b\
             686f7374410100000002ffffffff0101"
        );
        assert_eq!(
            hex::encode(settings.encode().unwrap()),
            "464152531d53657474696e67735061636b65740001a3\
             00021234deadbeef000000010000000715686f72697a6f6e74616c010000000001\
             00025678cafef00d00000000ffffffff0b686f7374420100000001000000010b\
             686f7374410100000002ffffffff0101"
        );
        assert_eq!(
            SettingsPacket::decode_body(&settings_body).unwrap(),
            settings
        );

        let set_owner = SetOwnerPacket {
            host_a: "hostA".to_owned(),
            flag_a: 1,
            host_b: "hostA".to_owned(),
            flag_b: 1,
        };
        let set_owner_bytes = set_owner.encode().unwrap();
        assert_eq!(
            hex::encode(&set_owner_bytes),
            "464152531d5365744f776e65725061636b657400011d0b686f737441010b686f73744101"
        );
        let gd = GlobalDataPacket::wrap_inner("hostA", set_owner_bytes);
        let gd_bytes = gd.encode().unwrap();
        assert_eq!(
            hex::encode(&gd_bytes),
            "4641525321476c6f62616c446174615061636b65740001830b686f7374410303\
             024901492144656661756c74416c6c6f6361746f72\
             464152531d5365744f776e65725061636b657400011d0b686f737441010b686f73744101"
        );
        let OuterSessionPacket::GlobalData(parsed_global_data) =
            OuterSessionPacket::decode(&gd_bytes).unwrap()
        else {
            panic!("expected GlobalData");
        };
        let inner_env = parsed_global_data.unwrap_inner().unwrap();
        assert_eq!(
            SetOwnerPacket::decode_body(&inner_env.body).unwrap(),
            set_owner
        );
    }

    #[test]
    fn ch6_flow_control_and_ch8_lifecycle_vectors_match() {
        let init_right = InitiateFlowPacket {
            edge: FlowEdge::Right,
            position: 0.25,
        };
        assert_eq!(
            hex::encode(init_right.encode().unwrap()),
            "4641525325496e697469617465466c6f775061636b6574000111000000013e800000"
        );
        assert_eq!(init_right.entry_edge(), FlowEdge::Left);
        assert_eq!(init_right.clamped_position(), Some(0.25));

        let init_left = InitiateFlowPacket {
            edge: FlowEdge::Left,
            position: 0.5,
        };
        assert_eq!(
            hex::encode(init_left.encode().unwrap()),
            "4641525325496e697469617465466c6f775061636b6574000111000000003f000000"
        );

        let sch = SetCurrentHostPacket { host: 0 };
        assert_eq!(
            hex::encode(sch.encode().unwrap()),
            "464152532953657443757272656e74486f73745061636b657400010900000000"
        );
        // Load-bearing wrapper channel overrides inner host field.
        let inbound = InboundSetCurrentHost {
            wrapper_channel: 2,
            inner_host: 0,
        };
        assert_eq!(inbound.target_channel(), 2);

        // ch8_lifecycle: present -> removed
        let present_bytes = hex::decode(
            "00021234deadbeef000000010000000715686f72697a6f6e74616c010000000001\
             00024321cafebabe00000000000000000b686f73744c0100000001000000010b\
             686f7374410100000002ffffffff0101",
        )
        .unwrap();
        let removed_bytes = hex::decode(
            "00021234deadbeef000000010000000815686f72697a6f6e74616c010000000001\
             00024321cafebabe00000000ffffffff252d2d72656d6f76652d66726f6d2d66\
             6c6f770100000001ffffffff252d2d72656d6f76652d66726f6d2d666c6f7701\
             00000002ffffffff0101",
        )
        .unwrap();

        let present = SettingsPacket::decode_body(&present_bytes).unwrap();
        assert_eq!(present.find_host_index("hostL"), Some(0));
        assert_eq!(
            present.edge_to_peer("hostL", "hostA"),
            Some(FlowEdge::Right)
        );
        assert_eq!(present.edge_to_peer("hostA", "hostL"), Some(FlowEdge::Left));
        assert_eq!(
            present
                .peer_on_edge("hostL", FlowEdge::Right)
                .map(|s| s.host_id.as_str()),
            Some("hostA")
        );

        let prepared_removal = present.prepare_removal();
        assert_eq!(prepared_removal.encode_body().unwrap(), removed_bytes);
        let removed = SettingsPacket::decode_body(&removed_bytes).unwrap();
        assert_eq!(removed.find_host_index("hostL"), None);
        assert!(removed.slots[0].is_removed());
        assert!(validate_own_host_id(REMOVE_FROM_FLOW_SENTINEL).is_err());
        assert!(validate_own_host_id("").is_err());
    }

    #[test]
    fn settings_correction_forces_copy_paste_and_drag_drop_off_by_default() {
        let mut settings = SettingsPacket {
            devid: 1,
            serial: 2,
            channel: 1,
            counter: 10,
            layout: "vertical".to_owned(),
            flags: ArrangementFlags::from_bits(
                ArrangementFlags::ON | ArrangementFlags::COPY_PASTE | ArrangementFlags::DRAG_DROP,
            ),
            keyboard_id: 0,
            keyboard_serial: 0,
            slots: [
                ArrangementSlot {
                    channel: 1,
                    keyboard_channel: KEYBOARD_CHANNEL_UNSET,
                    host_id: "me".to_owned(),
                    enabled: true,
                },
                ArrangementSlot {
                    channel: 2,
                    keyboard_channel: 2,
                    host_id: "peer".to_owned(),
                    enabled: true,
                },
                ArrangementSlot {
                    channel: 0,
                    keyboard_channel: KEYBOARD_CHANNEL_UNSET,
                    host_id: String::new(),
                    enabled: true,
                },
            ],
        };

        assert_eq!(settings.edge_to_peer("me", "peer"), Some(FlowEdge::Bottom));
        assert_eq!(settings.edge_to_peer("peer", "me"), Some(FlowEdge::Top));

        // Default policy forces copy_paste=0 and drag_drop=0 and fixes own channel + keyboard_channel.
        let corrected = settings
            .prepare_correction("me", 0, Some(0), ClipboardPolicy::default())
            .unwrap();
        assert_eq!(corrected.counter, 11);
        assert_eq!(corrected.slots[0].channel, 0);
        assert_eq!(corrected.slots[0].keyboard_channel, 0);
        assert!(!corrected.flags.copy_paste());
        assert!(!corrected.flags.drag_drop());
        // Already-corrected arrangement needs no second push.
        assert_eq!(
            corrected.prepare_correction("me", 0, Some(0), ClipboardPolicy::default()),
            None
        );

        // Corner layout produces no crossing.
        settings.layout = "left-top".to_owned();
        assert_eq!(settings.edge_to_peer("me", "peer"), None);
    }
}
