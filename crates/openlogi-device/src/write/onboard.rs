//! G-series `0x8100` onboard memory reads and verified format-3 profile writes.
//!
//! Format-3 flash writes follow a strict safety sequence:
//! 1. Preflight hardware metadata (`memory_model = 1`, `profile_format = 3`,
//!    `sector_size = 255`), reject factory sectors (`0x0100+`), refuse writes
//!    when battery is discharging below [`MIN_BATTERY_FOR_RADIO_SAVE`] (15%),
//!    and refuse directory sector 0 writes over Bluetooth LE (long-only) links.
//! 2. Back up every affected sector before mutating flash.
//! 3. Validate and CRC-16/CCITT-seal the sector bytes.
//! 4. Write profile sector first, directory sector 0 last (commit point).
//! 5. Issue `fn7` chunks single-shot (never auto-retried), then read back the
//!    full sector byte-for-byte; on any failure or mismatch, automatically roll
//!    back all touched sectors from backup and verify the restored bytes.
//! 6. If the updated profile is currently active in onboard mode, reload it and
//!    restore the active DPI level index.

use std::num::NonZeroU8;
use std::sync::Arc;

use hidpp::{
    channel::HidppChannel,
    device::Device,
    feature::{
        battery_status::{BatteryStatusFeature, LegacyBatteryStatus},
        onboard_profiles::{
            self, OnboardProfilesFeature, ROM_DIRECTORY_SECTOR, USER_DIRECTORY_SECTOR,
            format3::{
                DirectorySector, FORMAT3_CRC_OFFSET, FORMAT3_SECTOR_SIZE, verify_sector_crc,
            },
        },
        unified_battery::{BatteryStatus as UnifiedBatteryStatus, UnifiedBatteryFeature},
    },
};
use openlogi_core::hid::{OnboardMode, OnboardProfile, OnboardState, ProfileIndex};
use thiserror::Error;
use tracing::{debug, warn};

pub use hidpp::feature::onboard_profiles::OnboardProfilesInfo;
pub use hidpp::feature::onboard_profiles::format3::{
    ButtonDescriptor, FactoryProfileInspection, Format3Error, OnboardProfileSector, crc16_ccitt,
    special_code,
};

use crate::SharedChannel;
use crate::backend::HidBackend;
use crate::channel::route::DeviceRoute;

use super::{HidppOperation, WriteError, classify_hidpp_error, open_feature, with_route};

/// Minimum battery percentage required to commit onboard flash over radio when
/// the mouse is discharging.
pub const MIN_BATTERY_FOR_RADIO_SAVE: u8 = 15;

const WRITE_CHUNK_LEN: usize = 16;

/// Why reading or writing a format-3 onboard profile failed.
#[derive(Debug, Error)]
pub enum OnboardProfileWriteError {
    /// Device onboard memory does not match the verified format-3 contract
    /// (`memory_model = 1`, `profile_format = 3`, `sector_size = 255`).
    #[error(
        "unsupported onboard memory layout (memory_model={memory_model}, \
         profile_format={profile_format}, sector_size={sector_size}); \
         expected memory_model=1, profile_format=3, sector_size=255"
    )]
    UnsupportedHardware {
        /// Memory model reported by `0x8100 getInfo`.
        memory_model: u8,
        /// Profile format version reported by `0x8100 getInfo`.
        profile_format: u8,
        /// Sector size in bytes reported by `0x8100 getInfo`.
        sector_size: u16,
    },
    /// Attempted to write a read-only factory/ROM sector (`0x0100+`).
    #[error("refusing to write read-only factory sector {sector:#06x}")]
    ReadOnlyFactorySector {
        /// Rejected sector address.
        sector: u16,
    },
    /// The requested sector is outside the device's reported factory bank.
    #[error("factory profile sector {0:#06x} is not advertised")]
    UnknownFactorySector(u16),
    /// A factory image without a checksum differed between the two reads.
    #[error("factory profile sector {0:#06x} changed between reads")]
    InconsistentFactorySector(u16),
    /// Target profile sector is outside the device's writable user profile range.
    #[error("invalid profile sector {sector:#06x} (writable sectors: 1..{sector_count})")]
    InvalidProfileSector {
        /// Rejected sector address.
        sector: u16,
        /// Device sector count reported by `getInfo`.
        sector_count: u8,
    },
    /// Discharging battery is below [`MIN_BATTERY_FOR_RADIO_SAVE`].
    #[error(
        "battery too low for onboard flash write ({percentage}% < {minimum}% while discharging)"
    )]
    LowBattery {
        /// Current reported battery percentage.
        percentage: u8,
        /// Required minimum percentage.
        minimum: u8,
    },
    /// Battery status is missing, invalid, or indicates a hardware fault.
    #[error("cannot verify a healthy battery for onboard flash write")]
    UnsafeBattery,
    /// The directory cannot be safely edited or does not list the requested sector.
    #[error("invalid onboard directory or unlisted profile sector")]
    InvalidDirectory,
    /// A directory edit would leave no profiles enabled.
    #[error("cannot disable the last enabled onboard profile")]
    LastEnabledProfile,
    /// Updating directory sector 0 is refused over Bluetooth LE links.
    #[error("refusing to write directory sector 0 over Bluetooth LE")]
    BleDirectoryWriteUnsupported,
    /// Sector encoding, decoding, validation, or CRC verification failed.
    #[error(transparent)]
    Format(#[from] Format3Error),
    /// Full read-back after writing `sector` did not match the sealed bytes.
    #[error(
        "onboard sector {sector:#06x} read-back verification failed \
         (rollback succeeded: {rolled_back})"
    )]
    VerificationMismatch {
        /// Sector whose read-back differed.
        sector: u16,
        /// Whether automatic rollback restored and verified all touched sectors.
        rolled_back: bool,
    },
    /// A HID++ write failed while programming `sector`.
    #[error(
        "onboard sector {sector:#06x} write failed (rollback succeeded: {rolled_back}): {source}"
    )]
    WriteFailed {
        /// Sector being written when the failure occurred.
        sector: u16,
        /// Whether automatic rollback restored and verified all touched sectors.
        rolled_back: bool,
        /// Underlying HID++ error.
        #[source]
        source: WriteError,
    },
    /// Preflight, backup, or channel error before flash mutation began.
    #[error(transparent)]
    Write(#[from] WriteError),
}

/// Optional controls for [`write_onboard_profile_verified`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OnboardProfileWriteOptions {
    /// Optionally set this profile's enabled flag in directory sector 0.
    ///
    /// Refused over Bluetooth LE links where directory sector 0 writes are
    /// guarded off.
    pub set_enabled: Option<bool>,
}

/// Summary returned after a verified onboard profile write commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnboardProfileWriteOutcome {
    /// Profile sector written and verified byte-for-byte.
    pub sector: u16,
    /// Trailing CRC-16/CCITT of the written profile sector.
    pub crc: u16,
    /// Whether directory sector 0 was also updated and verified.
    pub directory_updated: bool,
    /// Whether the active profile was reloaded so changes take effect immediately.
    pub reloaded: bool,
}

/// Read the onboard memory of the device on `route`.
pub async fn get_onboard(
    backend: &dyn HidBackend,
    route: &DeviceRoute,
) -> Result<OnboardState, WriteError> {
    let index = route.device_index();
    with_route(backend, route, move |channel| async move {
        get_onboard_on_channel(&channel, index).await
    })
    .await
}

/// Read the onboard memory on an open [`SharedChannel`].
pub async fn get_onboard_on(shared: &SharedChannel) -> Result<OnboardState, WriteError> {
    get_onboard_on_channel(shared.channel(), shared.device_index()).await
}

/// Inspect a factory profile for display only. User sectors always go
/// through the strict CRC checks in [`read_onboard_profile`].
pub async fn inspect_factory_profile(
    backend: &dyn HidBackend,
    route: &DeviceRoute,
    sector: u16,
) -> Result<FactoryProfileInspection, OnboardProfileWriteError> {
    let index = route.device_index();
    with_route(backend, route, move |channel| async move {
        Ok(inspect_factory_on_channel(&channel, index, sector).await)
    })
    .await?
}

async fn inspect_factory_on_channel(
    channel: &Arc<HidppChannel>,
    index: u8,
    sector: u16,
) -> Result<FactoryProfileInspection, OnboardProfileWriteError> {
    let mut device = Device::new(Arc::clone(channel), index)
        .await
        .map_err(|_| WriteError::DeviceUnreachable { index })?;
    let onboard = open_feature::<OnboardProfilesFeature>(&mut device).await?;
    let err = |e| classify_hidpp_error(e, HidppOperation::ReadOnboard, 0x8100);
    let info = onboard.get_info().await.map_err(err)?;
    ensure_format3_hardware(&info)?;
    let last = ROM_DIRECTORY_SECTOR + u16::from(info.profile_count_oob);
    if sector <= ROM_DIRECTORY_SECTOR || sector > last {
        return Err(OnboardProfileWriteError::UnknownFactorySector(sector));
    }
    let bytes = onboard
        .read_sector(sector, info.sector_size)
        .await
        .map_err(err)?;
    let inspection = OnboardProfileSector::inspect_factory(&bytes)?;
    if !inspection.crc_verified
        && onboard
            .read_sector(sector, info.sector_size)
            .await
            .map_err(err)?
            != bytes
    {
        return Err(OnboardProfileWriteError::InconsistentFactorySector(sector));
    }
    Ok(inspection)
}

/// Read and decode one format-3 onboard profile `sector` on `route`.
pub async fn read_onboard_profile(
    backend: &dyn HidBackend,
    route: &DeviceRoute,
    sector: u16,
) -> Result<OnboardProfileSector, OnboardProfileWriteError> {
    let index = route.device_index();
    with_route(backend, route, move |channel| async move {
        Ok(read_onboard_profile_on_channel(&channel, index, sector).await)
    })
    .await?
}

/// Read and decode one format-3 onboard profile `sector` on an open
/// [`SharedChannel`].
pub async fn read_onboard_profile_on(
    shared: &SharedChannel,
    sector: u16,
) -> Result<OnboardProfileSector, OnboardProfileWriteError> {
    read_onboard_profile_on_channel(shared.channel(), shared.device_index(), sector).await
}

/// Safely write, verify, and (if active) reload a format-3 onboard profile on
/// `route`, rolling back automatically on any write or verification failure.
pub async fn write_onboard_profile_verified(
    backend: &dyn HidBackend,
    route: &DeviceRoute,
    sector: u16,
    profile: &OnboardProfileSector,
    options: OnboardProfileWriteOptions,
) -> Result<OnboardProfileWriteOutcome, OnboardProfileWriteError> {
    let index = route.device_index();
    let profile = profile.clone();
    with_route(backend, route, move |channel| async move {
        Ok(
            write_onboard_profile_verified_on_channel(&channel, index, sector, &profile, options)
                .await,
        )
    })
    .await?
}

/// Safely write, verify, and (if active) reload a format-3 onboard profile on
/// an open [`SharedChannel`].
pub async fn write_onboard_profile_verified_on(
    shared: &SharedChannel,
    sector: u16,
    profile: &OnboardProfileSector,
    options: OnboardProfileWriteOptions,
) -> Result<OnboardProfileWriteOutcome, OnboardProfileWriteError> {
    write_onboard_profile_verified_on_channel(
        shared.channel(),
        shared.device_index(),
        sector,
        profile,
        options,
    )
    .await
}

async fn get_onboard_on_channel(
    channel: &Arc<HidppChannel>,
    index: u8,
) -> Result<OnboardState, WriteError> {
    let mut device = Device::new(Arc::clone(channel), index)
        .await
        .map_err(|_| WriteError::DeviceUnreachable { index })?;
    let onboard = open_feature::<OnboardProfilesFeature>(&mut device).await?;
    let err = |e| classify_hidpp_error(e, HidppOperation::ReadOnboard, 0x8100);
    let info = onboard.get_info().await.map_err(err)?;
    let mode = match onboard.get_mode().await.map_err(err)? {
        onboard_profiles::OnboardMode::Onboard => OnboardMode::Onboard,
        onboard_profiles::OnboardMode::Host => OnboardMode::Host,
    };
    let active_profile = onboard
        .get_current_profile()
        .await
        .map_err(err)?
        .map(ProfileIndex::from);
    let mut profiles = Vec::new();
    for entry in onboard.read_directory(&info).await.map_err(err)? {
        let name = onboard
            .read_profile_name(&info, entry.sector)
            .await
            .unwrap_or_else(|error| {
                debug!(profile = %entry.index, ?error, "profile name read failed");
                None
            });
        profiles.push(OnboardProfile {
            index: entry.index.into(),
            name,
            enabled: entry.enabled,
        });
    }
    Ok(OnboardState {
        mode,
        active_profile,
        profiles,
    })
}

async fn read_onboard_profile_on_channel(
    channel: &Arc<HidppChannel>,
    index: u8,
    sector: u16,
) -> Result<OnboardProfileSector, OnboardProfileWriteError> {
    let mut device = Device::new(Arc::clone(channel), index)
        .await
        .map_err(|_| WriteError::DeviceUnreachable { index })?;
    let onboard = open_feature::<OnboardProfilesFeature>(&mut device).await?;
    let err = |e| classify_hidpp_error(e, HidppOperation::ReadOnboard, 0x8100);
    let info = onboard.get_info().await.map_err(err)?;
    ensure_format3_hardware(&info)?;

    let bytes = onboard
        .read_sector(sector, info.sector_size)
        .await
        .map_err(err)?;
    Ok(OnboardProfileSector::decode(&bytes)?)
}

async fn write_onboard_profile_verified_on_channel(
    channel: &Arc<HidppChannel>,
    index: u8,
    sector: u16,
    profile: &OnboardProfileSector,
    options: OnboardProfileWriteOptions,
) -> Result<OnboardProfileWriteOutcome, OnboardProfileWriteError> {
    if sector >= ROM_DIRECTORY_SECTOR {
        return Err(OnboardProfileWriteError::ReadOnlyFactorySector { sector });
    }
    // Validate and seal profile before opening flash I/O.
    let sealed_profile = profile.encode()?;
    verify_sector_crc(&sealed_profile)?;
    let profile_crc = u16::from_be_bytes([
        sealed_profile[FORMAT3_CRC_OFFSET],
        sealed_profile[FORMAT3_CRC_OFFSET + 1],
    ]);

    let mut device = Device::new(Arc::clone(channel), index)
        .await
        .map_err(|_| WriteError::DeviceUnreachable { index })?;
    let onboard = open_feature::<OnboardProfilesFeature>(&mut device).await?;
    let err = |e| classify_hidpp_error(e, HidppOperation::ReadOnboard, 0x8100);
    let info = onboard.get_info().await.map_err(err)?;
    ensure_format3_hardware(&info)?;

    if sector == USER_DIRECTORY_SECTOR || sector >= u16::from(info.sector_count) {
        return Err(OnboardProfileWriteError::InvalidProfileSector {
            sector,
            sector_count: info.sector_count,
        });
    }

    check_battery_for_flash_write(&mut device).await?;

    // Back up directory sector 0 and target profile sector before any flash write.
    let dir_backup = onboard
        .read_sector(USER_DIRECTORY_SECTOR, info.sector_size)
        .await
        .map_err(err)?;
    let mut directory = DirectorySector::decode(&dir_backup)?;

    let planned_dir = plan_directory_update(&mut directory, &dir_backup, &info, sector, options)?;
    // BLE HID++ channels are long-report-only; never write directory sector 0 over BLE.
    if planned_dir.is_some() && !channel.supports_short {
        return Err(OnboardProfileWriteError::BleDirectoryWriteUnsupported);
    }

    let profile_backup = onboard
        .read_sector(sector, info.sector_size)
        .await
        .map_err(err)?;

    verify_sector_crc(&profile_backup)?;

    // Write profile sector first, then directory sector 0 last (commit point).
    let profile_changed = profile_backup != sealed_profile;
    if profile_changed {
        write_sector_or_rollback(
            &onboard,
            sector,
            &sealed_profile,
            &[(sector, &profile_backup)],
        )
        .await?;
    }

    let directory_updated = if let Some(sealed_dir) = planned_dir {
        let mut backups = Vec::new();
        if profile_changed {
            backups.push((sector, profile_backup.as_slice()));
        }
        backups.push((USER_DIRECTORY_SECTOR, dir_backup.as_slice()));
        write_sector_or_rollback(&onboard, USER_DIRECTORY_SECTOR, &sealed_dir, &backups).await?;
        true
    } else {
        false
    };

    let reloaded = profile_changed && reload_if_active(&onboard, sector, profile, &directory).await;

    Ok(OnboardProfileWriteOutcome {
        sector,
        crc: profile_crc,
        directory_updated,
        reloaded,
    })
}

fn ensure_format3_hardware(info: &OnboardProfilesInfo) -> Result<(), OnboardProfileWriteError> {
    if info.memory_model == 1
        && info.profile_format == 3
        && usize::from(info.sector_size) == FORMAT3_SECTOR_SIZE
    {
        Ok(())
    } else {
        Err(OnboardProfileWriteError::UnsupportedHardware {
            memory_model: info.memory_model,
            profile_format: info.profile_format,
            sector_size: info.sector_size,
        })
    }
}

async fn check_battery_for_flash_write(
    device: &mut Device,
) -> Result<(), OnboardProfileWriteError> {
    // Prefer 0x1004 UnifiedBattery when present; fall back to 0x1000 BatteryStatus (G604).
    if let Ok(unified) = open_feature::<UnifiedBatteryFeature>(device).await
        && let Ok(info) = unified.get_battery_info().await
    {
        let discharging = match info.status {
            UnifiedBatteryStatus::Discharging => true,
            UnifiedBatteryStatus::Charging
            | UnifiedBatteryStatus::ChargingNearlyFull
            | UnifiedBatteryStatus::Full
            | UnifiedBatteryStatus::ChargingSlow => false,
            _ => return Err(OnboardProfileWriteError::UnsafeBattery),
        };
        return check_battery_level(info.charging_percentage, discharging);
    }
    let legacy = open_feature::<BatteryStatusFeature>(device)
        .await
        .map_err(|_| OnboardProfileWriteError::UnsafeBattery)?;
    let info = legacy
        .get_battery_level_status()
        .await
        .map_err(|_| OnboardProfileWriteError::UnsafeBattery)?;
    let discharging = match info.status {
        LegacyBatteryStatus::Discharging => true,
        LegacyBatteryStatus::Recharging
        | LegacyBatteryStatus::AlmostFull
        | LegacyBatteryStatus::Full
        | LegacyBatteryStatus::SlowRecharge => false,
        _ => return Err(OnboardProfileWriteError::UnsafeBattery),
    };
    check_battery_level(info.discharge_level, discharging)
}

fn check_battery_level(percentage: u8, discharging: bool) -> Result<(), OnboardProfileWriteError> {
    // This is the safe range for a radio flash write, independent of the
    // battery warning shown in the UI.
    match percentage {
        101.. => Err(OnboardProfileWriteError::UnsafeBattery),
        0..MIN_BATTERY_FOR_RADIO_SAVE if discharging => Err(OnboardProfileWriteError::LowBattery {
            percentage,
            minimum: MIN_BATTERY_FOR_RADIO_SAVE,
        }),
        _ => Ok(()),
    }
}

fn plan_directory_update(
    dir: &mut DirectorySector,
    backup: &[u8],
    info: &OnboardProfilesInfo,
    sector: u16,
    options: OnboardProfileWriteOptions,
) -> Result<Option<[u8; FORMAT3_SECTOR_SIZE]>, OnboardProfileWriteError> {
    if dir.entries.len() > usize::from(info.profile_count)
        || dir.entries.iter().enumerate().any(|(i, entry)| {
            entry.sector == USER_DIRECTORY_SECTOR
                || entry.sector >= u16::from(info.sector_count)
                || dir.entries[..i]
                    .iter()
                    .any(|other| other.sector == entry.sector)
        })
    {
        return Err(OnboardProfileWriteError::InvalidDirectory);
    }
    let index = dir
        .entries
        .iter()
        .position(|entry| entry.sector == sector)
        .ok_or(OnboardProfileWriteError::InvalidDirectory)?;
    let Some(enabled) = options.set_enabled else {
        return Ok(None);
    };
    if dir.entries[index].enabled == enabled {
        return Ok(None);
    }
    dir.entries[index].enabled = enabled;
    if !dir.entries.iter().any(|entry| entry.enabled) {
        return Err(OnboardProfileWriteError::LastEnabledProfile);
    }

    // Modify only the enable byte and CRC. Keep the device's padding and
    // unknown fields intact, including bytes after the directory terminator.
    let mut sealed: [u8; FORMAT3_SECTOR_SIZE] = backup
        .try_into()
        .map_err(|_| OnboardProfileWriteError::InvalidDirectory)?;
    sealed[index * 4 + 2] = u8::from(enabled);
    let crc = crc16_ccitt(&sealed[..FORMAT3_CRC_OFFSET]);
    sealed[FORMAT3_CRC_OFFSET..].copy_from_slice(&crc.to_be_bytes());
    verify_sector_crc(&sealed)?;
    Ok(Some(sealed))
}

async fn write_sector_or_rollback(
    onboard: &OnboardProfilesFeature,
    sector: u16,
    expected: &[u8; FORMAT3_SECTOR_SIZE],
    rollback_plan: &[(u16, &[u8])],
) -> Result<(), OnboardProfileWriteError> {
    match write_sector_verified(onboard, sector, expected).await {
        Ok(()) => Ok(()),
        Err(SectorWriteError::Mismatch) => {
            let rolled_back = rollback_sectors(onboard, rollback_plan).await;
            Err(OnboardProfileWriteError::VerificationMismatch {
                sector,
                rolled_back,
            })
        }
        Err(SectorWriteError::Transport(source)) => {
            let rolled_back = rollback_sectors(onboard, rollback_plan).await;
            Err(OnboardProfileWriteError::WriteFailed {
                sector,
                rolled_back,
                source,
            })
        }
    }
}

enum SectorWriteError {
    Mismatch,
    Transport(WriteError),
}

async fn write_sector_verified(
    onboard: &OnboardProfilesFeature,
    sector: u16,
    expected: &[u8],
) -> Result<(), SectorWriteError> {
    let err = |e| {
        SectorWriteError::Transport(classify_hidpp_error(e, HidppOperation::ReadOnboard, 0x8100))
    };
    let sector_len = u16::try_from(expected.len()).map_err(|_| {
        SectorWriteError::Transport(WriteError::Hidpp("sector length overflow".into()))
    })?;

    onboard
        .memory_addr_write(sector, 0, sector_len)
        .await
        .map_err(err)?;

    for chunk in expected.chunks(WRITE_CHUNK_LEN) {
        let mut frame = [0u8; WRITE_CHUNK_LEN];
        frame[..chunk.len()].copy_from_slice(chunk);
        // Single-shot append: never retry fn7.
        onboard.memory_write(frame).await.map_err(err)?;
    }

    // Some hosts return an error from fn8 even when flash committed; verify via
    // read-back before treating the sector as failed.
    if let Err(end_error) = onboard.memory_write_end().await {
        warn!(
            sector,
            ?end_error,
            "memoryWriteEnd returned error; verifying via read-back"
        );
    }

    let readback = onboard.read_sector(sector, sector_len).await.map_err(err)?;

    if readback.as_slice() == expected {
        Ok(())
    } else {
        Err(SectorWriteError::Mismatch)
    }
}

async fn rollback_sectors(onboard: &OnboardProfilesFeature, backups: &[(u16, &[u8])]) -> bool {
    let mut all_ok = true;
    for &(sector, backup) in backups {
        if let Err(error) = write_sector_verified(onboard, sector, backup).await {
            match error {
                SectorWriteError::Mismatch => {
                    warn!(sector, "rollback read-back mismatch");
                }
                SectorWriteError::Transport(write_err) => {
                    warn!(sector, %write_err, "rollback write failed");
                }
            }
            all_ok = false;
        }
    }
    all_ok
}

async fn reload_if_active(
    onboard: &OnboardProfilesFeature,
    sector: u16,
    profile: &OnboardProfileSector,
    directory: &DirectorySector,
) -> bool {
    let Ok(mode) = onboard.get_mode().await else {
        return false;
    };
    if mode != onboard_profiles::OnboardMode::Onboard {
        return false;
    }
    let Ok(Some(active)) = onboard.get_current_profile().await else {
        return false;
    };
    if u16::from(active.get()) != sector {
        return false;
    }

    let saved_dpi_index = onboard.get_current_dpi_index().await.ok();

    if !directory
        .entries
        .iter()
        .any(|entry| entry.sector == sector && entry.enabled)
    {
        return false;
    }
    let other_enabled = directory
        .entries
        .iter()
        .filter(|entry| {
            entry.enabled && entry.sector != sector && entry.sector < ROM_DIRECTORY_SECTOR
        })
        .find_map(|entry| u8::try_from(entry.sector).ok().and_then(NonZeroU8::new));

    let reloaded = if let Some(other) = other_enabled {
        onboard.set_current_profile(other).await.is_ok()
            && onboard.set_current_profile(active).await.is_ok()
    } else {
        onboard
            .set_mode(onboard_profiles::OnboardMode::Host)
            .await
            .is_ok()
            && onboard
                .set_mode(onboard_profiles::OnboardMode::Onboard)
                .await
                .is_ok()
    };

    if reloaded
        && let Some(dpi_idx) = saved_dpi_index
        && usize::from(dpi_idx) < profile.active_dpi_levels().len()
        && let Err(error) = onboard.set_current_dpi_index(dpi_idx).await
    {
        debug!(
            dpi_idx,
            ?error,
            "could not restore DPI index after profile reload"
        );
    }

    reloaded
}

#[cfg(test)]
mod tests;
