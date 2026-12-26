//! HID++ `0x8100` profile format 3 (255-byte sectors) encoding, decoding, and
//! CRC-16/CCITT sealing.
//!
//! Layout reverse-engineered and verified against real Logitech G604 LIGHTSPEED
//! flash dumps (sectors `0x0000`–`0x0005`, `sector_size = 255`,
//! `profile_format = 3`, `memory_model = 1`). Unknown and LED bytes are
//! preserved verbatim so editing one setting does not clobber unrelated flash
//! fields.

use thiserror::Error;

/// Exact byte length of one format-3 onboard memory sector on G604/G502-class
/// devices.
pub const FORMAT3_SECTOR_SIZE: usize = 255;

/// Byte offset where the big-endian CRC-16/CCITT lives in a 255-byte sector.
pub const FORMAT3_CRC_OFFSET: usize = FORMAT3_SECTOR_SIZE - 2;

/// Number of primary (and G-Shift alternate) button slots in a format-3
/// profile sector.
pub const BUTTON_SLOT_COUNT: usize = 16;

/// Number of DPI preset slots in a format-3 profile sector.
pub const DPI_SLOT_COUNT: usize = 5;

/// Minimum valid DPI value accepted in a format-3 profile sector.
pub const MIN_DPI: u16 = 100;

/// Maximum valid DPI value accepted in a format-3 profile sector.
pub const MAX_DPI: u16 = 25_600;

/// Required DPI step granularity in a format-3 profile sector.
pub const DPI_STEP: u16 = 50;

const HEADER_PRESERVED_OFFSET: usize = 0x0d;
const HEADER_PRESERVED_LEN: usize = 19; // 0x0d..0x20
const PRIMARY_BUTTONS_OFFSET: usize = 0x20;
const GSHIFT_BUTTONS_OFFSET: usize = 0x60;
const NAME_OFFSET: usize = 0xa0;
const NAME_LEN: usize = 48;
const NAME_MAX_CODE_UNITS: usize = NAME_LEN / 2;
const TAIL_PRESERVED_OFFSET: usize = 0xd0;
const TAIL_PRESERVED_LEN: usize = FORMAT3_CRC_OFFSET - TAIL_PRESERVED_OFFSET; // 45 bytes: 0xd0..0xfd

// What G HUB writes into an unnamed profile.
const UNNAMED_PLACEHOLDER: &str = "PROFILE_NAME_DEFAULT";

/// Maximum directory entries that still leave room for the 4-byte terminator
/// before the 2-byte CRC in a 255-byte sector (`(253 / 4) - 1 = 62`).
const MAX_DIRECTORY_ENTRIES: usize = (FORMAT3_CRC_OFFSET / 4) - 1;

/// Known special-function codes for `0x90` button descriptors.
pub mod special_code {
    /// No action (`90 00 ff 00`).
    pub const NO_ACTION: u8 = 0x00;
    /// Tilt wheel left (`90 01 ff 00`).
    pub const TILT_LEFT: u8 = 0x01;
    /// Tilt wheel right (`90 02 ff 00`).
    pub const TILT_RIGHT: u8 = 0x02;
    /// Next / DPI up (`90 03 ff 00`).
    pub const DPI_UP: u8 = 0x03;
    /// Previous / DPI down (`90 04 ff 00`).
    pub const DPI_DOWN: u8 = 0x04;
    /// Cycle DPI (`90 05 ff 00`).
    pub const CYCLE_DPI: u8 = 0x05;
    /// Jump to default DPI (`90 06 ff 00`).
    pub const DEFAULT_DPI: u8 = 0x06;
    /// Hold DPI shift (`90 07 ff 00`).
    pub const DPI_SHIFT: u8 = 0x07;
    /// Next onboard profile (`90 08 ff 00`).
    pub const NEXT_PROFILE: u8 = 0x08;
    /// Previous onboard profile (`90 09 ff 00`).
    pub const PREV_PROFILE: u8 = 0x09;
    /// Cycle onboard profiles (`90 0a ff 00`).
    pub const CYCLE_PROFILE: u8 = 0x0a;
    /// Hold G-Shift layer (`90 0b ff 00`).
    pub const G_SHIFT: u8 = 0x0b;
    /// Show battery indicator (`90 0c ff 00`).
    pub const BATTERY_INDICATOR: u8 = 0x0c;
    /// Enable a specific profile (`90 0d ff <profile>`).
    pub const ENABLE_PROFILE: u8 = 0x0d;
    /// Performance / endurance mode switch (`90 0e ff 00`).
    pub const PERFORMANCE_SWITCH: u8 = 0x0e;
    /// Host / Easy-Switch (`90 0f ff 00`).
    pub const HOST_SWITCH: u8 = 0x0f;
    /// Wheel scroll down (`90 10 ff 00`).
    pub const SCROLL_DOWN: u8 = 0x10;
    /// Wheel scroll up (`90 11 ff 00`).
    pub const SCROLL_UP: u8 = 0x11;
}

/// Errors returned when decoding, validating, or encoding format-3 sectors.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum Format3Error {
    /// The sector slice did not have the exact format-3 size.
    #[error("invalid sector length: expected {expected} bytes, got {actual}")]
    InvalidSectorLength {
        /// Expected byte length.
        expected: usize,
        /// Actual byte length.
        actual: usize,
    },
    /// The sector's trailing CRC-16/CCITT did not match its payload.
    #[error("sector CRC mismatch: expected {expected:#06x}, got {actual:#06x}")]
    CrcMismatch {
        /// CRC computed from the payload.
        expected: u16,
        /// CRC stored in the trailing two bytes.
        actual: u16,
    },
    /// A 4-byte button descriptor used an unrecognised tag.
    #[error("unrecognised button descriptor: {0:02x?}")]
    InvalidButtonDescriptor([u8; 4]),
    /// Report interval must be one of `1`, `2`, `4`, or `8` ms.
    #[error("invalid report interval {0} ms (expected 1, 2, 4, or 8)")]
    InvalidReportInterval(u8),
    /// The profile must have at least one active (non-zero) DPI level and no
    /// non-zero level after a zero sentinel.
    #[error("profile must define 1..=5 contiguous active DPI levels")]
    InvalidDpiLevels,
    /// A DPI level fell outside `100..=25600` or was not a multiple of 50.
    #[error("invalid DPI level {0} (expected 100..=25600 in steps of 50)")]
    InvalidDpiValue(u16),
    /// Default or shift DPI index did not address an active DPI level.
    #[error("{field} {index} is out of range for {active_levels} active DPI level(s)")]
    DpiIndexOutOfRange {
        /// Which index field failed validation.
        field: &'static str,
        /// The invalid 0-based index.
        index: u8,
        /// Number of active DPI levels in the profile.
        active_levels: usize,
    },
    /// Profile name exceeded the 24 UTF-16 code unit slot.
    #[error("profile name requires {units} UTF-16 code units (maximum {max_units})")]
    NameTooLong {
        /// Required UTF-16 code units.
        units: usize,
        /// Maximum supported UTF-16 code units.
        max_units: usize,
    },
    /// Directory had more entries than fit before the terminator and CRC.
    #[error("directory has {count} entries (maximum {max})")]
    TooManyDirectoryEntries {
        /// Entry count supplied.
        count: usize,
        /// Maximum entries allowed in one 255-byte sector.
        max: usize,
    },
    /// A directory sector must list at least one profile.
    #[error("directory sector must contain at least one entry")]
    EmptyDirectory,
}

/// Computes the CRC-16/CCITT checksum used by Logitech `0x8100` sectors
/// (polynomial `0x1021`, initial value `0xffff`, MSB-first, no reflection, no
/// final XOR).
#[must_use]
pub fn crc16_ccitt(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xffff;
    for &byte in bytes {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

/// Verifies a sector's length and trailing big-endian CRC-16/CCITT.
pub fn verify_sector_crc(bytes: &[u8]) -> Result<(), Format3Error> {
    if bytes.len() != FORMAT3_SECTOR_SIZE {
        return Err(Format3Error::InvalidSectorLength {
            expected: FORMAT3_SECTOR_SIZE,
            actual: bytes.len(),
        });
    }
    let expected = crc16_ccitt(&bytes[..FORMAT3_CRC_OFFSET]);
    let actual = u16::from_be_bytes([bytes[FORMAT3_CRC_OFFSET], bytes[FORMAT3_CRC_OFFSET + 1]]);
    if expected != actual {
        return Err(Format3Error::CrcMismatch { expected, actual });
    }
    Ok(())
}

/// Returns `true` when every byte of `bytes` is erased flash (`0xff`).
#[must_use]
pub fn is_blank_sector(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0xff)
}

/// One 4-byte button action descriptor inside a format-3 profile sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ButtonDescriptor {
    /// Standard HID mouse button bitmask (`80 01 hi lo`, bit 0 = left click).
    MouseButton(u16),
    /// USB HID keyboard key on usage page `0x07` (`80 02 modifiers usage`).
    KeyboardKey {
        /// HID modifier bitmask (bit 0 LCtrl, 1 LShift, 2 LAlt, 3 LGui).
        modifiers: u8,
        /// USB HID keyboard usage ID.
        usage: u8,
    },
    /// USB HID consumer-control usage (`80 03 hi lo`).
    ConsumerControl(u16),
    /// Firmware special function (`90 code param1 param2`).
    ///
    /// `param1` and `param2` are preserved because devices differ in padding
    /// (G604 factory writes `0xff, 0x00`; G502 writes `0xff, 0xff`).
    SpecialFunction {
        /// Function code (see [`special_code`]).
        code: u8,
        /// First parameter byte (`0xff` on G604).
        param1: u8,
        /// Second parameter byte (`0x00` on G604, or profile number for
        /// `ENABLE_PROFILE`).
        param2: u8,
    },
    /// Pointer to a macro command stream (`00 sector offset_hi offset_lo`).
    MacroPointer {
        /// Sector containing the macro stream (`6..=15` on G604).
        sector: u8,
        /// Byte offset inside `sector`.
        offset: u16,
    },
    /// Unprogrammed / disabled slot (`ff ff ff ff`).
    Disabled,
}

impl ButtonDescriptor {
    /// Builds a G604-style special function descriptor (`90 <code> ff 00`).
    #[must_use]
    pub const fn g604_special(code: u8) -> Self {
        Self::SpecialFunction {
            code,
            param1: 0xff,
            param2: 0x00,
        }
    }

    /// Decodes a 4-byte descriptor from flash.
    pub fn decode(bytes: [u8; 4]) -> Result<Self, Format3Error> {
        match bytes {
            [0x80, 0x01, hi, lo] => Ok(Self::MouseButton(u16::from_be_bytes([hi, lo]))),
            [0x80, 0x02, modifiers, usage] => Ok(Self::KeyboardKey { modifiers, usage }),
            [0x80, 0x03, hi, lo] => Ok(Self::ConsumerControl(u16::from_be_bytes([hi, lo]))),
            [0x90, code, param1, param2] => Ok(Self::SpecialFunction {
                code,
                param1,
                param2,
            }),
            [0x00, sector, off_hi, off_lo] => Ok(Self::MacroPointer {
                sector,
                offset: u16::from_be_bytes([off_hi, off_lo]),
            }),
            [0xff, 0xff, 0xff, 0xff] => Ok(Self::Disabled),
            other => Err(Format3Error::InvalidButtonDescriptor(other)),
        }
    }

    /// Encodes this descriptor into its 4-byte flash representation.
    #[must_use]
    pub const fn encode(self) -> [u8; 4] {
        match self {
            Self::MouseButton(mask) => {
                let [hi, lo] = mask.to_be_bytes();
                [0x80, 0x01, hi, lo]
            }
            Self::KeyboardKey { modifiers, usage } => [0x80, 0x02, modifiers, usage],
            Self::ConsumerControl(usage) => {
                let [hi, lo] = usage.to_be_bytes();
                [0x80, 0x03, hi, lo]
            }
            Self::SpecialFunction {
                code,
                param1,
                param2,
            } => [0x90, code, param1, param2],
            Self::MacroPointer { sector, offset } => {
                let [hi, lo] = offset.to_be_bytes();
                [0x00, sector, hi, lo]
            }
            Self::Disabled => [0xff, 0xff, 0xff, 0xff],
        }
    }
}

/// One profile slot entry inside directory sector `0x0000` (or ROM `0x0100`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DirectoryEntry {
    /// Flash sector containing the profile (e.g. `1..=5` for user profiles).
    pub sector: u16,
    /// Whether the profile is enabled and selectable.
    pub enabled: bool,
    /// Trailing reserved byte preserved from flash (`0x00` on G604).
    pub reserved: u8,
}

/// Decoded 255-byte profile directory sector (sector `0x0000`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DirectorySector {
    /// Directory entries in flash order.
    pub entries: Vec<DirectoryEntry>,
}

impl DirectorySector {
    /// Decodes and CRC-checks a 255-byte directory sector.
    pub fn decode(bytes: &[u8]) -> Result<Self, Format3Error> {
        verify_sector_crc(bytes)?;
        let mut entries = Vec::new();
        for &[sector_hi, sector_lo, enabled, reserved] in
            bytes[..FORMAT3_CRC_OFFSET].as_chunks::<4>().0
        {
            let sector = u16::from_be_bytes([sector_hi, sector_lo]);
            if sector == 0xffff {
                break;
            }
            entries.push(DirectoryEntry {
                sector,
                enabled: enabled != 0,
                reserved,
            });
        }
        Ok(Self { entries })
    }

    /// Encodes and seals the directory sector with its trailing CRC-16/CCITT.
    pub fn encode(&self) -> Result<[u8; FORMAT3_SECTOR_SIZE], Format3Error> {
        if self.entries.is_empty() {
            return Err(Format3Error::EmptyDirectory);
        }
        if self.entries.len() > MAX_DIRECTORY_ENTRIES {
            return Err(Format3Error::TooManyDirectoryEntries {
                count: self.entries.len(),
                max: MAX_DIRECTORY_ENTRIES,
            });
        }

        let mut buf = [0xffu8; FORMAT3_SECTOR_SIZE];
        for (i, entry) in self.entries.iter().enumerate() {
            let base = i * 4;
            let [hi, lo] = entry.sector.to_be_bytes();
            buf[base] = hi;
            buf[base + 1] = lo;
            buf[base + 2] = u8::from(entry.enabled);
            buf[base + 3] = entry.reserved;
        }
        let term = self.entries.len() * 4;
        buf[term..term + 4].copy_from_slice(&[0xff, 0xff, 0x00, 0x00]);

        let crc = crc16_ccitt(&buf[..FORMAT3_CRC_OFFSET]);
        buf[FORMAT3_CRC_OFFSET..FORMAT3_SECTOR_SIZE].copy_from_slice(&crc.to_be_bytes());
        Ok(buf)
    }
}

/// Typed representation of a 255-byte format-3 onboard profile sector.
///
/// Unparsed header (`0x0d..0x20`) and LED/tail (`0xd0..0xfd`) regions are
/// preserved verbatim on round-trip, as are untouched raw UTF-16LE name bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct OnboardProfileSector {
    /// Polling interval in milliseconds (`1`, `2`, `4`, or `8`).
    pub report_interval_ms: u8,
    /// 0-based index into [`Self::dpi_levels`] used as the default DPI.
    pub default_dpi_index: u8,
    /// 0-based index into [`Self::dpi_levels`] used while DPI Shift is held.
    pub shifted_dpi_index: u8,
    /// Five little-endian DPI presets (`0` marks an unused trailing slot).
    pub dpi_levels: [u16; DPI_SLOT_COUNT],
    /// Raw bytes `0x0d..0x20` (profile RGB color, power mode, angle snapping,
    /// reserved, powersave/poweroff timeouts), preserved verbatim.
    pub preserved_header: [u8; HEADER_PRESERVED_LEN],
    /// Primary 16-slot button table (`0x20..0x60`).
    pub buttons: [ButtonDescriptor; BUTTON_SLOT_COUNT],
    /// G-Shift alternate 16-slot button table (`0x60..0xa0`).
    pub gshift_buttons: [ButtonDescriptor; BUTTON_SLOT_COUNT],
    /// Raw 48-byte UTF-16LE name field (`0xa0..0xd0`), preserved when unchanged.
    #[cfg_attr(feature = "serde", serde(with = "serde_byte_array_48"))]
    name_raw: [u8; NAME_LEN],
    /// Raw bytes `0xd0..0xfd` (primary LED blocks, alternate LED blocks, and
    /// trailing reserved byte `0xfc`), preserved verbatim.
    #[cfg_attr(feature = "serde", serde(with = "serde_byte_array_45"))]
    pub preserved_tail: [u8; TAIL_PRESERVED_LEN],
}

/// Read-only factory profile information, never a verified backup.
#[derive(Debug)]
pub struct FactoryProfileInspection {
    /// Factory fields decoded for display.
    pub profile: OnboardProfileSector,
    /// False when the ROM trailer is 0xffff instead of a matching checksum.
    pub crc_verified: bool,
}

impl OnboardProfileSector {
    /// Constructs a stock Logitech G604 LIGHTSPEED format-3 profile
    /// (1000 Hz, 400/800(default)/1600/3200 DPI, 400 DPI shift, factory button
    /// table, empty G-Shift table, unnamed).
    #[must_use]
    pub fn g604_stock() -> Self {
        let mut preserved_tail = [0x00u8; TAIL_PRESERVED_LEN];
        preserved_tail[TAIL_PRESERVED_LEN - 1] = 0xff; // 0xfc
        Self {
            report_interval_ms: 1,
            default_dpi_index: 1,
            shifted_dpi_index: 0,
            dpi_levels: [400, 800, 1600, 3200, 0],
            preserved_header: [0xff; HEADER_PRESERVED_LEN],
            buttons: [
                ButtonDescriptor::MouseButton(0x0001), // G1 Left
                ButtonDescriptor::MouseButton(0x0002), // G2 Right
                ButtonDescriptor::MouseButton(0x0004), // G3 Middle
                ButtonDescriptor::g604_special(special_code::DPI_SHIFT), // G4
                ButtonDescriptor::MouseButton(0x0008), // G5 Back
                ButtonDescriptor::MouseButton(0x0010), // G6 Forward
                ButtonDescriptor::KeyboardKey {
                    modifiers: 0,
                    usage: 0x20, // G7 = '3'
                },
                ButtonDescriptor::KeyboardKey {
                    modifiers: 0,
                    usage: 0x1f, // G8 = '2'
                },
                ButtonDescriptor::KeyboardKey {
                    modifiers: 0,
                    usage: 0x1e, // G9 = '1'
                },
                ButtonDescriptor::g604_special(special_code::DPI_DOWN), // G10
                ButtonDescriptor::g604_special(special_code::DPI_UP),   // G11
                ButtonDescriptor::g604_special(special_code::TILT_LEFT), // G12
                ButtonDescriptor::g604_special(special_code::TILT_RIGHT), // G13
                ButtonDescriptor::g604_special(special_code::SCROLL_DOWN), // G14
                ButtonDescriptor::g604_special(special_code::SCROLL_UP), // G15
                ButtonDescriptor::g604_special(special_code::NO_ACTION), // G16
            ],
            gshift_buttons: [ButtonDescriptor::Disabled; BUTTON_SLOT_COUNT],
            name_raw: [0xff; NAME_LEN],
            preserved_tail,
        }
    }

    /// Decodes and CRC-checks a 255-byte format-3 profile sector.
    pub fn decode(bytes: &[u8]) -> Result<Self, Format3Error> {
        verify_sector_crc(bytes)?;
        Self::decode_fields(bytes)
    }

    /// Inspect factory ROM only. Some G604 factory images end in 0xffff
    /// instead of a checksum. Never use this for user profiles or backups.
    pub fn inspect_factory(bytes: &[u8]) -> Result<FactoryProfileInspection, Format3Error> {
        let crc_verified = match verify_sector_crc(bytes) {
            Ok(()) => true,
            Err(Format3Error::CrcMismatch { actual: 0xffff, .. }) => false,
            Err(error) => return Err(error),
        };
        let profile = Self::decode_fields(bytes)?;
        profile.validate()?;
        Ok(FactoryProfileInspection {
            profile,
            crc_verified,
        })
    }

    // Both callers have checked the complete sector length.
    fn decode_fields(bytes: &[u8]) -> Result<Self, Format3Error> {
        let report_interval_ms = bytes[0x00];
        let default_dpi_index = bytes[0x01];
        let shifted_dpi_index = bytes[0x02];

        let mut dpi_levels = [0u16; DPI_SLOT_COUNT];
        for (i, slot) in dpi_levels.iter_mut().enumerate() {
            let off = 0x03 + i * 2;
            *slot = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
        }

        let mut preserved_header = [0u8; HEADER_PRESERVED_LEN];
        preserved_header.copy_from_slice(
            &bytes[HEADER_PRESERVED_OFFSET..HEADER_PRESERVED_OFFSET + HEADER_PRESERVED_LEN],
        );

        let buttons = decode_button_table(&bytes[PRIMARY_BUTTONS_OFFSET..GSHIFT_BUTTONS_OFFSET])?;
        let gshift_buttons = decode_button_table(&bytes[GSHIFT_BUTTONS_OFFSET..NAME_OFFSET])?;

        let mut name_raw = [0u8; NAME_LEN];
        name_raw.copy_from_slice(&bytes[NAME_OFFSET..NAME_OFFSET + NAME_LEN]);

        let mut preserved_tail = [0u8; TAIL_PRESERVED_LEN];
        preserved_tail.copy_from_slice(&bytes[TAIL_PRESERVED_OFFSET..FORMAT3_CRC_OFFSET]);

        Ok(Self {
            report_interval_ms,
            default_dpi_index,
            shifted_dpi_index,
            dpi_levels,
            preserved_header,
            buttons,
            gshift_buttons,
            name_raw,
            preserved_tail,
        })
    }

    /// Returns the decoded profile name, or `None` when blank or equal to the
    /// G HUB placeholder (`PROFILE_NAME_DEFAULT`).
    #[must_use]
    pub fn name(&self) -> Option<String> {
        decode_utf16_name(&self.name_raw)
    }

    /// Replaces the profile name (`None` clears the field to `0xff`).
    pub fn set_name(&mut self, name: Option<&str>) -> Result<(), Format3Error> {
        let Some(name) = name.map(str::trim).filter(|s| !s.is_empty()) else {
            self.name_raw = [0xff; NAME_LEN];
            return Ok(());
        };
        let units: Vec<u16> = name.encode_utf16().collect();
        if units.len() > NAME_MAX_CODE_UNITS {
            return Err(Format3Error::NameTooLong {
                units: units.len(),
                max_units: NAME_MAX_CODE_UNITS,
            });
        }
        let mut raw = [0x00u8; NAME_LEN];
        for (i, unit) in units.into_iter().enumerate() {
            let [lo, hi] = unit.to_le_bytes();
            raw[i * 2] = lo;
            raw[i * 2 + 1] = hi;
        }
        self.name_raw = raw;
        Ok(())
    }

    /// Returns the active (non-zero) DPI values in order.
    #[must_use]
    pub fn active_dpi_levels(&self) -> Vec<u16> {
        self.dpi_levels
            .iter()
            .copied()
            .take_while(|&dpi| dpi != 0)
            .collect()
    }

    /// Returns the polling rate in Hz derived from [`Self::report_interval_ms`],
    /// or `None` for an invalid interval.
    #[must_use]
    pub const fn report_rate_hz(&self) -> Option<u16> {
        match self.report_interval_ms {
            1 => Some(1000),
            2 => Some(500),
            4 => Some(250),
            8 => Some(125),
            _ => None,
        }
    }

    /// Validates all profile invariants before sealing to flash.
    pub fn validate(&self) -> Result<(), Format3Error> {
        if !matches!(self.report_interval_ms, 1 | 2 | 4 | 8) {
            return Err(Format3Error::InvalidReportInterval(self.report_interval_ms));
        }

        let mut seen_zero = false;
        let mut active_levels = 0usize;
        for &dpi in &self.dpi_levels {
            if dpi == 0 {
                seen_zero = true;
                continue;
            }
            if seen_zero {
                return Err(Format3Error::InvalidDpiLevels);
            }
            if !(MIN_DPI..=MAX_DPI).contains(&dpi) || dpi % DPI_STEP != 0 {
                return Err(Format3Error::InvalidDpiValue(dpi));
            }
            active_levels += 1;
        }
        if active_levels == 0 {
            return Err(Format3Error::InvalidDpiLevels);
        }
        if usize::from(self.default_dpi_index) >= active_levels {
            return Err(Format3Error::DpiIndexOutOfRange {
                field: "default_dpi_index",
                index: self.default_dpi_index,
                active_levels,
            });
        }
        if usize::from(self.shifted_dpi_index) >= active_levels {
            return Err(Format3Error::DpiIndexOutOfRange {
                field: "shifted_dpi_index",
                index: self.shifted_dpi_index,
                active_levels,
            });
        }
        Ok(())
    }

    /// Validates and encodes this profile into a CRC-sealed 255-byte sector.
    pub fn encode(&self) -> Result<[u8; FORMAT3_SECTOR_SIZE], Format3Error> {
        self.validate()?;

        let mut buf = [0u8; FORMAT3_SECTOR_SIZE];
        buf[0x00] = self.report_interval_ms;
        buf[0x01] = self.default_dpi_index;
        buf[0x02] = self.shifted_dpi_index;

        for (i, &dpi) in self.dpi_levels.iter().enumerate() {
            let off = 0x03 + i * 2;
            buf[off..off + 2].copy_from_slice(&dpi.to_le_bytes());
        }

        buf[HEADER_PRESERVED_OFFSET..HEADER_PRESERVED_OFFSET + HEADER_PRESERVED_LEN]
            .copy_from_slice(&self.preserved_header);

        for (i, &button) in self.buttons.iter().enumerate() {
            let off = PRIMARY_BUTTONS_OFFSET + i * 4;
            buf[off..off + 4].copy_from_slice(&button.encode());
        }

        for (i, &button) in self.gshift_buttons.iter().enumerate() {
            let off = GSHIFT_BUTTONS_OFFSET + i * 4;
            buf[off..off + 4].copy_from_slice(&button.encode());
        }

        buf[NAME_OFFSET..NAME_OFFSET + NAME_LEN].copy_from_slice(&self.name_raw);
        buf[TAIL_PRESERVED_OFFSET..FORMAT3_CRC_OFFSET].copy_from_slice(&self.preserved_tail);

        let crc = crc16_ccitt(&buf[..FORMAT3_CRC_OFFSET]);
        buf[FORMAT3_CRC_OFFSET..FORMAT3_SECTOR_SIZE].copy_from_slice(&crc.to_be_bytes());
        Ok(buf)
    }
}

fn decode_button_table(
    bytes: &[u8],
) -> Result<[ButtonDescriptor; BUTTON_SLOT_COUNT], Format3Error> {
    let mut table = [ButtonDescriptor::Disabled; BUTTON_SLOT_COUNT];
    for (slot, &chunk) in table.iter_mut().zip(bytes.as_chunks::<4>().0) {
        *slot = ButtonDescriptor::decode(chunk)?;
    }
    Ok(table)
}

fn decode_utf16_name(bytes: &[u8]) -> Option<String> {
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

#[cfg(feature = "serde")]
mod serde_byte_array_48 {
    use serde::{Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8; 48], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 48], D::Error> {
        let vec: Vec<u8> = serde::Deserialize::deserialize(d)?;
        vec.try_into()
            .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"48 bytes"))
    }
}

#[cfg(feature = "serde")]
mod serde_byte_array_45 {
    use serde::{Deserializer, Serializer, de};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8; 45], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(bytes)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 45], D::Error> {
        let vec: Vec<u8> = serde::Deserialize::deserialize(d)?;
        vec.try_into()
            .map_err(|v: Vec<u8>| de::Error::invalid_length(v.len(), &"45 bytes"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real hardware G604 directory sector 0 from libratbag #1477 / PeriHub
    /// `sector_0000.bin`: 3 enabled profiles (1–3), 2 disabled (4–5), terminator
    /// `ff ff 00 00`, `0xff` padding, CRC `20 31`.
    #[test]
    fn crc_matches_real_g604_directory_sector_0() {
        let dir = DirectorySector {
            entries: vec![
                DirectoryEntry {
                    sector: 1,
                    enabled: true,
                    reserved: 0x00,
                },
                DirectoryEntry {
                    sector: 2,
                    enabled: true,
                    reserved: 0x00,
                },
                DirectoryEntry {
                    sector: 3,
                    enabled: true,
                    reserved: 0x00,
                },
                DirectoryEntry {
                    sector: 4,
                    enabled: false,
                    reserved: 0x00,
                },
                DirectoryEntry {
                    sector: 5,
                    enabled: false,
                    reserved: 0x00,
                },
            ],
        };
        let encoded = dir.encode().expect("directory encodes");
        assert_eq!(&encoded[253..255], &[0x20, 0x31]);
        assert_eq!(crc16_ccitt(&encoded[..253]), 0x2031);

        let decoded = DirectorySector::decode(&encoded).expect("directory decodes");
        assert_eq!(decoded, dir);
    }

    /// Standard CRC-16/CCITT-FALSE (poly `0x1021`, init `0xffff`) check value.
    #[test]
    fn crc16_ccitt_matches_standard_check_vector() {
        assert_eq!(crc16_ccitt(b"123456789"), 0x29b1);
    }

    /// G604 stock format-3 profile header bytes (`01 01 00 90 01 20 03 40 06
    /// 80 0c 00 00`), 16-slot button table, and CRC seal/verify round-trip.
    #[test]
    fn g604_stock_profile_header_and_round_trip() {
        let profile = OnboardProfileSector::g604_stock();
        let encoded = profile.encode().expect("stock profile encodes");
        assert_eq!(encoded.len(), FORMAT3_SECTOR_SIZE);
        assert_eq!(
            &encoded[..13],
            &[
                0x01, 0x01, 0x00, 0x90, 0x01, 0x20, 0x03, 0x40, 0x06, 0x80, 0x0c, 0x00, 0x00
            ]
        );
        verify_sector_crc(&encoded).expect("CRC matches");

        let decoded = OnboardProfileSector::decode(&encoded).expect("stock profile decodes");
        assert_eq!(decoded, profile);
        assert_eq!(decoded.name(), None);
        assert_eq!(decoded.report_rate_hz(), Some(1000));
        assert_eq!(decoded.active_dpi_levels(), vec![400, 800, 1600, 3200]);
    }

    #[test]
    fn profile_round_trip_preserves_unknown_bytes_and_name() {
        let mut profile = OnboardProfileSector::g604_stock();
        profile.preserved_header[0..3].copy_from_slice(&[0x12, 0x34, 0x56]);
        profile.preserved_tail[0..4].copy_from_slice(&[0x01, 0xaa, 0xbb, 0xcc]);
        profile.set_name(Some("Firefox")).expect("name fits");
        profile.buttons[3] = ButtonDescriptor::g604_special(special_code::G_SHIFT);
        profile.gshift_buttons[6] = ButtonDescriptor::ConsumerControl(0x00cd);
        profile.gshift_buttons[7] = ButtonDescriptor::MacroPointer {
            sector: 6,
            offset: 0x0022,
        };

        let bytes = profile.encode().expect("profile encodes");
        let decoded = OnboardProfileSector::decode(&bytes).expect("profile decodes");
        assert_eq!(decoded, profile);
        assert_eq!(decoded.name().as_deref(), Some("Firefox"));
        assert_eq!(decoded.encode().expect("re-encodes identically"), bytes);
    }

    #[test]
    fn button_descriptor_round_trips_every_variant() {
        let cases = [
            (
                ButtonDescriptor::MouseButton(0x0008),
                [0x80, 0x01, 0x00, 0x08],
            ),
            (
                ButtonDescriptor::KeyboardKey {
                    modifiers: 0x03,
                    usage: 0x1e,
                },
                [0x80, 0x02, 0x03, 0x1e],
            ),
            (
                ButtonDescriptor::ConsumerControl(0x00cd),
                [0x80, 0x03, 0x00, 0xcd],
            ),
            (
                ButtonDescriptor::SpecialFunction {
                    code: special_code::G_SHIFT,
                    param1: 0xff,
                    param2: 0x00,
                },
                [0x90, 0x0b, 0xff, 0x00],
            ),
            (
                ButtonDescriptor::MacroPointer {
                    sector: 6,
                    offset: 0x0022,
                },
                [0x00, 0x06, 0x00, 0x22],
            ),
            (ButtonDescriptor::Disabled, [0xff, 0xff, 0xff, 0xff]),
        ];
        for (descriptor, wire) in cases {
            assert_eq!(descriptor.encode(), wire);
            assert_eq!(ButtonDescriptor::decode(wire), Ok(descriptor));
        }
        assert_eq!(
            ButtonDescriptor::decode([0x42, 0x00, 0x00, 0x00]),
            Err(Format3Error::InvalidButtonDescriptor([
                0x42, 0x00, 0x00, 0x00
            ]))
        );
    }

    #[test]
    fn rejects_corrupt_crc_and_invalid_profile_parameters() {
        let mut bytes = OnboardProfileSector::g604_stock()
            .encode()
            .expect("stock profile encodes");
        bytes[10] ^= 0x01;
        assert!(matches!(
            OnboardProfileSector::decode(&bytes),
            Err(Format3Error::CrcMismatch { .. })
        ));

        let mut bad_rate = OnboardProfileSector::g604_stock();
        bad_rate.report_interval_ms = 3;
        assert_eq!(
            bad_rate.encode(),
            Err(Format3Error::InvalidReportInterval(3))
        );

        let mut bad_dpi = OnboardProfileSector::g604_stock();
        bad_dpi.dpi_levels[0] = 425;
        assert_eq!(bad_dpi.encode(), Err(Format3Error::InvalidDpiValue(425)));

        let mut bad_idx = OnboardProfileSector::g604_stock();
        bad_idx.default_dpi_index = 4;
        assert!(matches!(
            bad_idx.encode(),
            Err(Format3Error::DpiIndexOutOfRange {
                field: "default_dpi_index",
                ..
            })
        ));

        let mut gapped = OnboardProfileSector::g604_stock();
        gapped.dpi_levels = [400, 0, 1600, 0, 0];
        assert_eq!(gapped.encode(), Err(Format3Error::InvalidDpiLevels));

        let mut too_long = OnboardProfileSector::g604_stock();
        assert!(matches!(
            too_long.set_name(Some("1234567890123456789012345")),
            Err(Format3Error::NameTooLong {
                units: 25,
                max_units: 24
            })
        ));
    }
}
