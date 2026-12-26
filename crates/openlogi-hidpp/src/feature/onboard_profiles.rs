//! Implements the `OnboardProfiles` feature (ID `0x8100`).
//!
//! Reverse-engineered (libratbag / PeriHub) and verified on G502 LIGHTSPEED
//! and G604 LIGHTSPEED (receiver and Bluetooth LE).

use std::num::NonZeroU8;

use num_enum::{IntoPrimitive, TryFromPrimitive};
use openlogi_hidpp_derive::Feature;

use crate::{feature::FeatureEndpoint, protocol::v20::Hidpp20Error};

pub mod format3;

const FN_GET_INFO: u8 = 0;
const FN_SET_MODE: u8 = 1;
const FN_GET_MODE: u8 = 2;
const FN_SET_CURRENT_PROFILE: u8 = 3;
const FN_GET_CURRENT_PROFILE: u8 = 4;
const FN_MEMORY_READ: u8 = 5;
const FN_MEMORY_ADDR_WRITE: u8 = 6;
const FN_MEMORY_WRITE: u8 = 7;
const FN_MEMORY_WRITE_END: u8 = 8;
const FN_GET_CURRENT_DPI_INDEX: u8 = 0x0b;
const FN_SET_CURRENT_DPI_INDEX: u8 = 0x0c;

/// User profile directory flash sector.
pub const USER_DIRECTORY_SECTOR: u16 = 0x0000;
/// Read-only factory (ROM) directory flash sector.
pub const ROM_DIRECTORY_SECTOR: u16 = 0x0100;
const READ_CHUNK: u16 = 16;
// UTF-16LE name in profile formats 2–5.
const NAME_OFFSET: u16 = 0xa0;
const NAME_LEN: usize = 48;
// What G HUB writes into an unnamed profile.
const UNNAMED_PLACEHOLDER: &str = "PROFILE_NAME_DEFAULT";

/// Implements the `OnboardProfiles` / `0x8100` feature.
#[derive(Clone, Feature)]
#[creatable(id = 0x8100, version = 0)]
pub struct OnboardProfilesFeature {
    /// The endpoint this feature talks to.
    endpoint: FeatureEndpoint,
}

/// Who owns buttons, DPI levels and report rate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, IntoPrimitive, TryFromPrimitive)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[repr(u8)]
pub enum OnboardMode {
    /// The active profile.
    Onboard = 1,
    /// The host; report rate is only writable here.
    Host = 2,
}

/// The static description `getInfo` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct OnboardProfilesInfo {
    /// Memory model identifier.
    pub memory_model: u8,
    /// Layout version of a stored profile.
    pub profile_format: u8,
    /// Layout version of a stored macro.
    pub macro_format: u8,
    /// Number of user profile slots.
    pub profile_count: u8,
    /// Number of factory profiles.
    pub profile_count_oob: u8,
    /// Number of buttons a profile binds.
    pub button_count: u8,
    /// Number of writable sectors.
    pub sector_count: u8,
    /// Size of one sector in bytes.
    pub sector_size: u16,
    /// Mechanical layout bitfield (byte 9): bits `0..=1` = 2 indicates
    /// G-Shift support; bits `2..=3` = 2 indicates DPI Shift support.
    pub mechanical_layout: u8,
    /// Miscellaneous capability/transport flags (byte 10).
    pub various_info: u8,
}

impl OnboardProfilesInfo {
    /// Whether the device advertises hardware G-Shift support in
    /// [`Self::mechanical_layout`].
    #[must_use]
    pub const fn has_gshift(&self) -> bool {
        (self.mechanical_layout & 0x03) == 2
    }

    /// Whether the device advertises hardware DPI Shift support in
    /// [`Self::mechanical_layout`].
    #[must_use]
    pub const fn has_dpi_shift(&self) -> bool {
        ((self.mechanical_layout >> 2) & 0x03) == 2
    }
}

/// One entry of the profile directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct ProfileEntry {
    /// 1-based index.
    pub index: NonZeroU8,
    /// Flash sector.
    pub sector: u16,
    /// Whether it can be made current.
    pub enabled: bool,
}

impl OnboardProfilesFeature {
    /// Reads the feature's static description.
    pub async fn get_info(&self) -> Result<OnboardProfilesInfo, Hidpp20Error> {
        let payload = self
            .endpoint
            .call(FN_GET_INFO, [0; 3])
            .await?
            .extend_payload();
        Ok(info_from_payload(&payload))
    }

    /// Reads the mode.
    pub async fn get_mode(&self) -> Result<OnboardMode, Hidpp20Error> {
        let payload = self
            .endpoint
            .call(FN_GET_MODE, [0; 3])
            .await?
            .extend_payload();
        OnboardMode::try_from(payload[0]).map_err(|_| Hidpp20Error::UnsupportedResponse)
    }

    /// Sets the mode until the next power cycle.
    pub async fn set_mode(&self, mode: OnboardMode) -> Result<(), Hidpp20Error> {
        self.endpoint
            .call(FN_SET_MODE, [u8::from(mode), 0, 0])
            .await?;
        Ok(())
    }

    /// The active profile's 1-based index, or `None` in host mode.
    pub async fn get_current_profile(&self) -> Result<Option<NonZeroU8>, Hidpp20Error> {
        let payload = self
            .endpoint
            .call(FN_GET_CURRENT_PROFILE, [0; 3])
            .await?
            .extend_payload();
        Ok(NonZeroU8::new(payload[1]))
    }

    /// Makes the enabled profile `index` (1-based) current.
    pub async fn set_current_profile(&self, index: NonZeroU8) -> Result<(), Hidpp20Error> {
        self.endpoint
            .call(FN_SET_CURRENT_PROFILE, [0, index.get(), 0])
            .await?;
        Ok(())
    }

    /// Reads 16 bytes of profile memory.
    pub async fn read_memory(&self, sector: u16, offset: u16) -> Result<[u8; 16], Hidpp20Error> {
        let [sector_hi, sector_lo] = sector.to_be_bytes();
        let [offset_hi, offset_lo] = offset.to_be_bytes();
        let mut args = [0; 16];
        args[..4].copy_from_slice(&[sector_hi, sector_lo, offset_hi, offset_lo]);
        Ok(self
            .endpoint
            .call_long(FN_MEMORY_READ, args)
            .await?
            .extend_payload())
    }

    /// Reads an entire `sector_size`-byte sector in 16-byte chunks.
    ///
    /// Clamps the final read offset to `sector_size - 16` (for example `0xef`
    /// on 255-byte G604 sectors, where `0xf0` fails with `InvalidArgument`)
    /// and discards the overlapping leading bytes.
    pub async fn read_sector(
        &self,
        sector: u16,
        sector_size: u16,
    ) -> Result<Vec<u8>, Hidpp20Error> {
        if sector_size < READ_CHUNK {
            return Err(Hidpp20Error::UnsupportedResponse);
        }
        let target_len = usize::from(sector_size);
        let mut out = Vec::with_capacity(target_len);
        let mut pos: u16 = 0;
        while pos < sector_size {
            let read_offset = if pos.saturating_add(READ_CHUNK) > sector_size {
                sector_size - READ_CHUNK
            } else {
                pos
            };
            let chunk = self.read_memory(sector, read_offset).await?;
            let overlap = usize::from(pos - read_offset);
            out.extend_from_slice(&chunk[overlap..]);
            pos = read_offset + READ_CHUNK;
        }
        Ok(out)
    }

    /// Opens a sequential flash write to `sector` at `offset` for `length`
    /// bytes (function `6`, `memoryAddrWrite`).
    ///
    /// On G604 (`sector_size = 255`), `offset` must be `0` and `length` must be
    /// exactly `255` (`256` is rejected with `InvalidArgument`).
    pub async fn memory_addr_write(
        &self,
        sector: u16,
        offset: u16,
        length: u16,
    ) -> Result<(), Hidpp20Error> {
        let [sector_hi, sector_lo] = sector.to_be_bytes();
        let [offset_hi, offset_lo] = offset.to_be_bytes();
        let [len_hi, len_lo] = length.to_be_bytes();
        let mut args = [0u8; 16];
        args[..6].copy_from_slice(&[sector_hi, sector_lo, offset_hi, offset_lo, len_hi, len_lo]);
        self.endpoint
            .call_long_write_through(FN_MEMORY_ADDR_WRITE, args)
            .await?;
        Ok(())
    }

    /// Appends 16 bytes to the open flash write stream (function `7`,
    /// `memoryWrite`).
    ///
    /// Single-shot and never auto-retried: the firmware advances its write
    /// pointer on every accepted frame, so re-sending after a timeout would
    /// shift the remaining sector data.
    pub async fn memory_write(&self, data: [u8; 16]) -> Result<(), Hidpp20Error> {
        self.endpoint
            .call_long_write_through(FN_MEMORY_WRITE, data)
            .await?;
        Ok(())
    }

    /// Commits the open flash write stream (function `8`, `memoryWriteEnd`).
    ///
    /// Widens automatically to a long report on BLE long-only channels.
    pub async fn memory_write_end(&self) -> Result<(), Hidpp20Error> {
        self.endpoint
            .call_write_through(FN_MEMORY_WRITE_END, [0; 3])
            .await?;
        Ok(())
    }

    /// Reads the active profile's 0-based DPI level index (function `0x0b`).
    pub async fn get_current_dpi_index(&self) -> Result<u8, Hidpp20Error> {
        let payload = self
            .endpoint
            .call(FN_GET_CURRENT_DPI_INDEX, [0; 3])
            .await?
            .extend_payload();
        Ok(payload[0])
    }

    /// Selects the active profile's 0-based DPI level index in RAM (function
    /// `0x0c`).
    pub async fn set_current_dpi_index(&self, index: u8) -> Result<(), Hidpp20Error> {
        self.endpoint
            .call(FN_SET_CURRENT_DPI_INDEX, [index, 0, 0])
            .await?;
        Ok(())
    }

    /// Reads the user directory, or the factory one if blank.
    pub async fn read_directory(
        &self,
        info: &OnboardProfilesInfo,
    ) -> Result<Vec<ProfileEntry>, Hidpp20Error> {
        let user = self
            .read_directory_sector(USER_DIRECTORY_SECTOR, info)
            .await?;
        if !user.is_empty() {
            return Ok(user);
        }
        self.read_directory_sector(ROM_DIRECTORY_SECTOR, info).await
    }

    async fn read_directory_sector(
        &self,
        sector: u16,
        info: &OnboardProfilesInfo,
    ) -> Result<Vec<ProfileEntry>, Hidpp20Error> {
        let slots = usize::from(info.profile_count.max(info.profile_count_oob));
        let mut bytes = Vec::with_capacity(slots * 4 + 16);
        let mut offset = 0;
        while bytes.len() < slots * 4 {
            bytes.extend_from_slice(&self.read_memory(sector, offset).await?);
            offset += READ_CHUNK;
        }
        Ok(directory_from_bytes(&bytes, slots))
    }

    /// The name stored in `sector`, if any.
    pub async fn read_profile_name(
        &self,
        info: &OnboardProfilesInfo,
        sector: u16,
    ) -> Result<Option<String>, Hidpp20Error> {
        if !(2..=5).contains(&info.profile_format) {
            return Ok(None);
        }
        let mut bytes = Vec::with_capacity(NAME_LEN);
        let mut offset = NAME_OFFSET;
        while bytes.len() < NAME_LEN {
            bytes.extend_from_slice(&self.read_memory(sector, offset).await?);
            offset += READ_CHUNK;
        }
        Ok(name_from_bytes(&bytes[..NAME_LEN]))
    }
}

fn info_from_payload(payload: &[u8; 16]) -> OnboardProfilesInfo {
    OnboardProfilesInfo {
        memory_model: payload[0],
        profile_format: payload[1],
        macro_format: payload[2],
        profile_count: payload[3],
        profile_count_oob: payload[4],
        button_count: payload[5],
        sector_count: payload[6],
        sector_size: u16::from_be_bytes([payload[7], payload[8]]),
        mechanical_layout: payload[9],
        various_info: payload[10],
    }
}

// Entries are `sector` (BE), `enabled`, reserved; `0xffff` ends the list.
fn directory_from_bytes(bytes: &[u8], max_entries: usize) -> Vec<ProfileEntry> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .take(max_entries)
        .map_while(|&[sector_hi, sector_lo, enabled, _]| {
            let sector = u16::from_be_bytes([sector_hi, sector_lo]);
            (sector != 0xffff).then_some((sector, enabled))
        })
        .filter_map(|(sector, enabled)| {
            let index = NonZeroU8::new(u8::try_from(sector & 0x00ff).ok()?)?;
            Some(ProfileEntry {
                index,
                sector,
                enabled: enabled != 0,
            })
        })
        .collect()
}

fn name_from_bytes(bytes: &[u8]) -> Option<String> {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&unit| u16::from_le_bytes(unit))
        .take_while(|&unit| unit != 0 && unit != 0xffff)
        .collect();
    let name = String::from_utf16_lossy(&units);
    let name = name.trim();
    (!name.is_empty() && name != UNNAMED_PLACEHOLDER).then(|| name.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_g502_lightspeed_info() {
        let mut payload = [0; 16];
        payload[..11].copy_from_slice(&[1, 3, 1, 5, 1, 0x0b, 0x10, 0x00, 0xff, 0x0a, 0x04]);
        let info = info_from_payload(&payload);
        assert_eq!(info.profile_format, 3);
        assert_eq!(info.profile_count, 5);
        assert_eq!(info.button_count, 11);
        assert_eq!(info.sector_size, 255);
        assert_eq!(info.mechanical_layout, 0x0a);
        assert_eq!(info.various_info, 0x04);
        assert!(info.has_gshift());
        assert!(info.has_dpi_shift());
    }

    #[test]
    fn decodes_directory_until_terminator() {
        let bytes = [
            0x00, 0x01, 0x01, 0xff, 0x00, 0x02, 0x00, 0xff, 0x00, 0x05, 0x01, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x00, 0x03, 0x01, 0xff,
        ];
        let entries = directory_from_bytes(&bytes, 5);
        assert_eq!(
            entries,
            [
                ProfileEntry {
                    index: nz(1),
                    sector: 1,
                    enabled: true
                },
                ProfileEntry {
                    index: nz(2),
                    sector: 2,
                    enabled: false
                },
                ProfileEntry {
                    index: nz(5),
                    sector: 5,
                    enabled: true
                },
            ]
        );
    }

    fn nz(index: u8) -> NonZeroU8 {
        NonZeroU8::new(index).unwrap()
    }

    #[test]
    fn blank_directory_is_empty() {
        assert!(directory_from_bytes(&[0xff; 16], 5).is_empty());
    }

    #[test]
    fn rom_directory_entries_keep_their_low_byte_index() {
        let entries = directory_from_bytes(&[0x01, 0x01, 0x01, 0xff, 0xff, 0xff, 0, 0], 2);
        assert_eq!(entries[0].index, nz(1));
        assert_eq!(entries[0].sector, 0x0101);
    }

    #[test]
    fn decodes_utf16_names_and_drops_the_placeholder() {
        let encode = |s: &str| {
            let mut bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            bytes.resize(NAME_LEN, 0xff);
            bytes
        };
        assert_eq!(name_from_bytes(&encode("Stock")), Some("Stock".into()));
        assert_eq!(name_from_bytes(&encode(UNNAMED_PLACEHOLDER)), None);
        assert_eq!(name_from_bytes(&[0xff; NAME_LEN]), None);
    }

    #[test]
    fn read_sector_255_clamps_final_offset_to_0xef() {
        use std::sync::Arc;

        use crate::{
            channel::mock::{MockRawHidChannel, channel_with_reader},
            feature::CreatableFeature,
            nibble::U4,
            protocol::v20::{Message, MessageHeader},
        };

        let sector_bytes: Vec<u8> = (0u8..255).collect();
        futures::executor::block_on(async {
            let (raw, handle) = MockRawHidChannel::new();
            let channel = Arc::new(channel_with_reader(raw).await);
            let feature = OnboardProfilesFeature::new(channel, 0x01, 0x09);

            // Queue the 16 expected chunk responses (offsets 0x00, 0x10, ..., 0xe0, 0xef).
            let expected_offsets: Vec<u16> = (0..15).map(|i| i * 16).chain([0x00ef]).collect();
            for &offset in &expected_offsets {
                let start = usize::from(offset);
                let mut payload = [0u8; 16];
                payload.copy_from_slice(&sector_bytes[start..start + 16]);
                let header = MessageHeader {
                    device_index: 0x01,
                    feature_index: 0x09,
                    function_id: U4::from_lo(FN_MEMORY_READ),
                    software_id: U4::from_lo(1),
                };
                handle.queue_response(Message::Long(header, payload).into());
            }

            let read = feature
                .read_sector(0x0001, 255)
                .await
                .expect("255-byte sector read succeeds");
            assert_eq!(read, sector_bytes);

            let reports = handle.written_reports();
            assert_eq!(reports.len(), 16);
            let observed_offsets: Vec<u16> = reports
                .iter()
                .map(|req| {
                    assert_eq!(req[0], 0x11);
                    assert_eq!(req[2], 0x09);
                    assert_eq!(req[3] >> 4, FN_MEMORY_READ);
                    assert_eq!(u16::from_be_bytes([req[4], req[5]]), 0x0001);
                    u16::from_be_bytes([req[6], req[7]])
                })
                .collect();
            assert_eq!(observed_offsets, expected_offsets);
            assert!(!observed_offsets.contains(&0x00f0));
        });
    }

    #[test]
    fn write_and_dpi_index_functions_frame_expected_wire_bytes() {
        use std::sync::Arc;

        use crate::{
            channel::mock::{MockRawHidChannel, channel_with_reader},
            feature::CreatableFeature,
            nibble::U4,
            protocol::v20::{Message, MessageHeader},
        };

        let hdr = |func: u8| MessageHeader {
            device_index: 0x01,
            feature_index: 0x09,
            function_id: U4::from_lo(func),
            software_id: U4::from_lo(1),
        };

        futures::executor::block_on(async {
            let (raw, handle) = MockRawHidChannel::new();
            let channel = Arc::new(channel_with_reader(raw).await);
            let feature = OnboardProfilesFeature::new(channel, 0x01, 0x09);

            handle.queue_response(Message::Long(hdr(FN_MEMORY_ADDR_WRITE), [0; 16]).into());
            handle.queue_response(Message::Long(hdr(FN_MEMORY_WRITE), [0; 16]).into());
            handle.queue_response(Message::Short(hdr(FN_MEMORY_WRITE_END), [0; 3]).into());
            handle.queue_response(Message::Short(hdr(FN_GET_CURRENT_DPI_INDEX), [2, 0, 0]).into());
            handle.queue_response(Message::Short(hdr(FN_SET_CURRENT_DPI_INDEX), [0; 3]).into());

            feature
                .memory_addr_write(1, 0, 255)
                .await
                .expect("addr_write ack");
            let chunk = [0xaa; 16];
            feature.memory_write(chunk).await.expect("memory_write ack");
            feature
                .memory_write_end()
                .await
                .expect("memory_write_end ack");
            assert_eq!(
                feature
                    .get_current_dpi_index()
                    .await
                    .expect("get_current_dpi_index"),
                2
            );
            feature
                .set_current_dpi_index(3)
                .await
                .expect("set_current_dpi_index");

            let reports = handle.written_reports();
            assert_eq!(reports.len(), 5);
            assert_eq!(reports[0][3] >> 4, FN_MEMORY_ADDR_WRITE);
            assert_eq!(&reports[0][4..10], &[0x00, 0x01, 0x00, 0x00, 0x00, 0xff]);
            assert_eq!(reports[1][3] >> 4, FN_MEMORY_WRITE);
            assert_eq!(&reports[1][4..20], &chunk);
            assert_eq!(reports[2][3] >> 4, FN_MEMORY_WRITE_END);
            assert_eq!(reports[3][3] >> 4, FN_GET_CURRENT_DPI_INDEX);
            assert_eq!(reports[4][3] >> 4, FN_SET_CURRENT_DPI_INDEX);
            assert_eq!(reports[4][4], 3);
        });
    }
}
