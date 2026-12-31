use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use hidpp::feature::onboard_profiles::{
    ROM_DIRECTORY_SECTOR, USER_DIRECTORY_SECTOR,
    format3::{
        ButtonDescriptor, DirectoryEntry, DirectorySector, FORMAT3_SECTOR_SIZE,
        OnboardProfileSector, special_code,
    },
};

use super::*;
use crate::SharedChannel;
use crate::channel::route::DeviceRoute;
use crate::channel::scripted::{ScriptedRawHidChannel, feature_error, scripted_channel};

const FEAT_BATTERY: u8 = 0x06;
const FEAT_ONBOARD: u8 = 0x09;

#[derive(Clone)]
struct FakeG604Flash {
    sectors: BTreeMap<u16, Vec<u8>>,
    mode: u8,
    active_profile: u8,
    dpi_index: u8,
    battery_pct: u8,
    battery_status: u8, // 0 = Discharging, 1 = Recharging
    change_rom_after_read: bool,
    corrupt_next_write_sector: Option<u16>,
    fail_write_end_but_commit: bool,
    write_in_progress: Option<(u16, Vec<u8>)>,
    written_sectors: Vec<u16>,
    profile_switches: Vec<u8>,
    mode_switches: Vec<u8>,
    dpi_index_writes: Vec<u8>,
}

impl FakeG604Flash {
    fn new() -> Self {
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
                    enabled: false,
                    reserved: 0x00,
                },
            ],
        };
        let mut p1 = OnboardProfileSector::g604_stock();
        p1.set_name(Some("Default")).expect("valid name");
        let mut p2 = OnboardProfileSector::g604_stock();
        p2.set_name(Some("Gaming")).expect("valid name");
        let p3 = OnboardProfileSector::g604_stock();

        let mut sectors = BTreeMap::new();
        sectors.insert(0, dir.encode().expect("dir encodes").to_vec());
        sectors.insert(1, p1.encode().expect("p1 encodes").to_vec());
        sectors.insert(2, p2.encode().expect("p2 encodes").to_vec());
        sectors.insert(3, p3.encode().expect("p3 encodes").to_vec());

        Self {
            sectors,
            mode: 1, // Onboard
            active_profile: 1,
            dpi_index: 2,
            battery_pct: 90,
            battery_status: 0, // Discharging
            change_rom_after_read: false,
            corrupt_next_write_sector: None,
            fail_write_end_but_commit: false,
            write_in_progress: None,
            written_sectors: Vec::new(),
            profile_switches: Vec::new(),
            mode_switches: Vec::new(),
            dpi_index_writes: Vec::new(),
        }
    }

    fn reply_short(request: &[u8], payload: [u8; 3]) -> Vec<u8> {
        let mut resp = vec![0u8; 7];
        resp[0] = 0x10;
        resp[1..4].copy_from_slice(&request[1..4]);
        resp[4..7].copy_from_slice(&payload);
        resp
    }

    fn reply_long(request: &[u8], payload: [u8; 16]) -> Vec<u8> {
        let mut resp = vec![0u8; 20];
        resp[0] = 0x11;
        resp[1..4].copy_from_slice(&request[1..4]);
        resp[4..20].copy_from_slice(&payload);
        resp
    }

    fn handle_request(&mut self, request: &[u8]) -> Option<Vec<u8>> {
        if request.len() < 7 || !matches!(request[0], 0x10 | 0x11) {
            return None;
        }
        let feat = request[2];
        let func = request[3] >> 4;
        match (feat, func) {
            (0x00, 0x01) => Some(Self::reply_short(request, [0x04, 0x02, request[6]])),
            (0x00, 0x00) => {
                let id = u16::from_be_bytes([request[4], request[5]]);
                let idx = match id {
                    0x1000 if self.battery_status != 255 => FEAT_BATTERY,
                    0x8100 => FEAT_ONBOARD,
                    _ => 0x00,
                };
                Some(Self::reply_short(request, [idx, 0x00, 0x00]))
            }
            (FEAT_BATTERY, 0x00) => Some(Self::reply_short(
                request,
                [self.battery_pct, 50, self.battery_status],
            )),
            (FEAT_ONBOARD, func) => self.handle_onboard_request(func, request),
            _ => None,
        }
    }

    fn handle_onboard_request(&mut self, func: u8, request: &[u8]) -> Option<Vec<u8>> {
        match func {
            0x00 => {
                let mut p = [0u8; 16];
                p[..11].copy_from_slice(&[
                    0x01, 0x03, 0x01, 0x05, 0x01, 0x10, 0x10, 0x00, 0xff, 0x0a, 0x04,
                ]);
                Some(Self::reply_long(request, p))
            }
            0x01 => {
                self.mode = request[4];
                self.mode_switches.push(self.mode);
                Some(Self::reply_short(request, [0, 0, 0]))
            }
            0x02 => Some(Self::reply_short(request, [self.mode, 0, 0])),
            0x03 => {
                self.active_profile = request[5];
                self.profile_switches.push(self.active_profile);
                Some(Self::reply_short(request, [0, 0, 0]))
            }
            0x04 => Some(Self::reply_short(request, [0, self.active_profile, 0])),
            0x05 => {
                let sector = u16::from_be_bytes([request[4], request[5]]);
                let offset = usize::from(u16::from_be_bytes([request[6], request[7]]));
                let data = self
                    .sectors
                    .get(&sector)
                    .cloned()
                    .unwrap_or_else(|| vec![0xff; FORMAT3_SECTOR_SIZE]);
                if offset + 16 > data.len() {
                    return Some(feature_error(request, 0x02));
                }
                let mut payload = [0u8; 16];
                payload.copy_from_slice(&data[offset..offset + 16]);
                if self.change_rom_after_read && sector == 0x101 && offset + 16 == data.len() {
                    self.sectors.get_mut(&sector).unwrap()[0x0d] ^= 1;
                }
                Some(Self::reply_long(request, payload))
            }
            0x06 => {
                let sector = u16::from_be_bytes([request[4], request[5]]);
                let offset = u16::from_be_bytes([request[6], request[7]]);
                let len = u16::from_be_bytes([request[8], request[9]]);
                if offset != 0 || usize::from(len) != FORMAT3_SECTOR_SIZE {
                    return Some(feature_error(request, 0x02));
                }
                self.write_in_progress = Some((sector, Vec::with_capacity(FORMAT3_SECTOR_SIZE)));
                Some(Self::reply_long(request, [0; 16]))
            }
            0x07 => {
                let Some((_, ref mut buf)) = self.write_in_progress else {
                    return Some(feature_error(request, 0x02));
                };
                let remaining = FORMAT3_SECTOR_SIZE.saturating_sub(buf.len());
                let take = remaining.min(16);
                buf.extend_from_slice(&request[4..4 + take]);
                Some(Self::reply_long(request, [0; 16]))
            }
            0x08 => {
                let Some((sector, mut buf)) = self.write_in_progress.take() else {
                    return Some(feature_error(request, 0x02));
                };
                if self.corrupt_next_write_sector == Some(sector) {
                    self.corrupt_next_write_sector = None;
                    buf[42] ^= 0xff;
                }
                self.sectors.insert(sector, buf);
                self.written_sectors.push(sector);
                if self.fail_write_end_but_commit {
                    self.fail_write_end_but_commit = false;
                    return Some(feature_error(request, 0x04));
                }
                Some(Self::reply_long(request, [0; 16]))
            }
            0x0b => Some(Self::reply_short(request, [self.dpi_index, 0, 0])),
            0x0c => {
                self.dpi_index = request[4];
                self.dpi_index_writes.push(self.dpi_index);
                Some(Self::reply_short(request, [0, 0, 0]))
            }
            _ => None,
        }
    }
}

async fn make_g604_channel(state: Arc<Mutex<FakeG604Flash>>, ble_long_only: bool) -> SharedChannel {
    let responder_state = Arc::clone(&state);
    let (raw, _handle) = ScriptedRawHidChannel::with_dynamic_responder(move |request| {
        responder_state.lock().unwrap().handle_request(request)
    });
    let raw = if ble_long_only { raw.long_only() } else { raw };
    let channel = scripted_channel(raw).await;
    let route = if ble_long_only {
        DeviceRoute::Direct {
            vendor_id: 0x046d,
            product_id: 0xb024,
        }
    } else {
        DeviceRoute::Bolt {
            receiver_uid: "c539:deadbeef".into(),
            slot: 1,
        }
    };
    SharedChannel::new(channel, route)
}

#[tokio::test]
async fn read_modify_write_verified_reloads_active_profile_and_restores_dpi_index() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    let shared = make_g604_channel(Arc::clone(&state), false).await;

    let mut profile = read_onboard_profile_on(&shared, 1)
        .await
        .expect("profile 1 reads cleanly");
    assert_eq!(profile.name().as_deref(), Some("Default"));
    assert_eq!(profile.active_dpi_levels(), vec![400, 800, 1600, 3200]);

    profile.set_name(Some("Work")).expect("valid name");
    profile.report_interval_ms = 2;
    profile.dpi_levels = [800, 1600, 3200, 6400, 0];
    profile.buttons[3] = ButtonDescriptor::g604_special(special_code::G_SHIFT);

    let outcome = write_onboard_profile_verified_on(
        &shared,
        1,
        &profile,
        OnboardProfileWriteOptions::default(),
    )
    .await
    .expect("verified write succeeds");

    assert_eq!(outcome.sector, 1);
    assert!(!outcome.directory_updated);
    assert!(outcome.reloaded);

    let reread = read_onboard_profile_on(&shared, 1)
        .await
        .expect("updated profile reads back");
    assert_eq!(reread, profile);
    assert_eq!(reread.name().as_deref(), Some("Work"));
    assert_eq!(reread.report_rate_hz(), Some(500));

    let guard = state.lock().unwrap();
    assert_eq!(guard.written_sectors, vec![1]);
    // Reload toggled to profile 2 then back to active profile 1, restoring DPI index 2.
    assert_eq!(guard.profile_switches, vec![2, 1]);
    assert_eq!(guard.dpi_index_writes, vec![2]);
}

#[tokio::test]
async fn writes_profile_first_and_directory_sector_0_last_over_receiver() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    let shared = make_g604_channel(Arc::clone(&state), false).await;

    let mut profile = read_onboard_profile_on(&shared, 3)
        .await
        .expect("profile 3 reads");
    profile.set_name(Some("Productivity")).expect("valid name");

    let outcome = write_onboard_profile_verified_on(
        &shared,
        3,
        &profile,
        OnboardProfileWriteOptions {
            set_enabled: Some(true),
        },
    )
    .await
    .expect("receiver write with directory update succeeds");

    assert!(outcome.directory_updated);
    assert!(!outcome.reloaded); // active profile is 1, we wrote 3

    let guard = state.lock().unwrap();
    assert_eq!(guard.written_sectors, vec![3, USER_DIRECTORY_SECTOR]);
    let dir = DirectorySector::decode(&guard.sectors[&0]).expect("directory CRC valid");
    assert!(dir.entries.iter().any(|e| e.sector == 3 && e.enabled));
}

#[tokio::test]
async fn readback_mismatch_automatically_rolls_back_to_backup() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    let original_sector_1 = state.lock().unwrap().sectors[&1].clone();
    state.lock().unwrap().corrupt_next_write_sector = Some(1);
    let shared = make_g604_channel(Arc::clone(&state), false).await;

    let mut modified = read_onboard_profile_on(&shared, 1)
        .await
        .expect("profile 1 reads");
    modified.set_name(Some("Corrupted")).expect("valid name");

    let err = write_onboard_profile_verified_on(
        &shared,
        1,
        &modified,
        OnboardProfileWriteOptions::default(),
    )
    .await
    .expect_err("corrupted write must fail verification");

    assert!(matches!(
        err,
        OnboardProfileWriteError::VerificationMismatch {
            sector: 1,
            rolled_back: true
        }
    ));
    assert_eq!(
        state.lock().unwrap().sectors[&1],
        original_sector_1,
        "flash must match pre-write backup byte-for-byte after rollback"
    );
}

#[tokio::test]
async fn directory_mismatch_rolls_back_both_profile_and_directory() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    let original_dir = state.lock().unwrap().sectors[&0].clone();
    let original_p3 = state.lock().unwrap().sectors[&3].clone();
    state.lock().unwrap().corrupt_next_write_sector = Some(USER_DIRECTORY_SECTOR);
    let shared = make_g604_channel(Arc::clone(&state), false).await;

    let mut modified = read_onboard_profile_on(&shared, 3)
        .await
        .expect("profile 3 reads");
    modified.set_name(Some("RollbackMe")).expect("valid name");

    let err = write_onboard_profile_verified_on(
        &shared,
        3,
        &modified,
        OnboardProfileWriteOptions {
            set_enabled: Some(true),
        },
    )
    .await
    .expect_err("corrupted directory commit must roll back");

    assert!(matches!(
        err,
        OnboardProfileWriteError::VerificationMismatch {
            sector: 0,
            rolled_back: true
        }
    ));
    let guard = state.lock().unwrap();
    assert_eq!(guard.sectors[&3], original_p3);
    assert_eq!(guard.sectors[&0], original_dir);
}

#[test]
fn radio_save_accepts_the_threshold_and_rejects_invalid_reports_even_while_charging() {
    check_battery_level(15, true).unwrap();
    check_battery_level(100, true).unwrap();
    check_battery_level(0, false).unwrap();
    for discharging in [true, false] {
        assert!(matches!(
            check_battery_level(101, discharging),
            Err(OnboardProfileWriteError::UnsafeBattery)
        ));
    }
}

#[tokio::test]
async fn low_battery_while_discharging_refuses_flash_write() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    state.lock().unwrap().battery_pct = 14;
    state.lock().unwrap().battery_status = 0; // Discharging
    let shared = make_g604_channel(Arc::clone(&state), false).await;

    let profile = OnboardProfileSector::g604_stock();
    let err = write_onboard_profile_verified_on(
        &shared,
        1,
        &profile,
        OnboardProfileWriteOptions::default(),
    )
    .await
    .expect_err("low discharging battery must refuse flash write");

    assert!(matches!(
        err,
        OnboardProfileWriteError::LowBattery {
            percentage: 14,
            minimum: MIN_BATTERY_FOR_RADIO_SAVE
        }
    ));
    assert!(
        state.lock().unwrap().written_sectors.is_empty(),
        "no flash writes should occur when refused by battery guard"
    );

    // Charging at 14% is allowed.
    state.lock().unwrap().battery_status = 1; // Recharging
    write_onboard_profile_verified_on(&shared, 1, &profile, OnboardProfileWriteOptions::default())
        .await
        .expect("charging battery bypasses discharging low-battery refusal");
}

#[tokio::test]
async fn ble_guard_refuses_directory_write_but_allows_profile_sector_write() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    let shared = make_g604_channel(Arc::clone(&state), true).await;

    let mut profile = read_onboard_profile_on(&shared, 3)
        .await
        .expect("BLE profile read works");
    profile.set_name(Some("BleEdit")).expect("valid name");

    // Trying to flip enabled flag (writes sector 0) over BLE must be refused.
    let err = write_onboard_profile_verified_on(
        &shared,
        3,
        &profile,
        OnboardProfileWriteOptions {
            set_enabled: Some(true),
        },
    )
    .await
    .expect_err("BLE must refuse directory sector 0 write");
    assert!(matches!(
        err,
        OnboardProfileWriteError::BleDirectoryWriteUnsupported
    ));
    assert!(state.lock().unwrap().written_sectors.is_empty());

    // Writing the profile sector itself (without touching directory sector 0) succeeds over BLE.
    let outcome = write_onboard_profile_verified_on(
        &shared,
        3,
        &profile,
        OnboardProfileWriteOptions::default(),
    )
    .await
    .expect("BLE profile-only write succeeds");
    assert_eq!(outcome.sector, 3);
    assert!(!outcome.directory_updated);
    assert_eq!(state.lock().unwrap().written_sectors, vec![3]);
}

#[tokio::test]
async fn refuses_factory_sector_and_directory_sector_as_profile_target() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    let shared = make_g604_channel(Arc::clone(&state), false).await;
    let profile = OnboardProfileSector::g604_stock();

    let err = write_onboard_profile_verified_on(
        &shared,
        ROM_DIRECTORY_SECTOR + 1,
        &profile,
        OnboardProfileWriteOptions::default(),
    )
    .await
    .expect_err("factory sector must be refused");
    assert!(matches!(
        err,
        OnboardProfileWriteError::ReadOnlyFactorySector { sector: 0x0101 }
    ));

    let err = write_onboard_profile_verified_on(
        &shared,
        USER_DIRECTORY_SECTOR,
        &profile,
        OnboardProfileWriteOptions::default(),
    )
    .await
    .expect_err("sector 0 must not be written as a profile");
    assert!(matches!(
        err,
        OnboardProfileWriteError::InvalidProfileSector { sector: 0, .. }
    ));
    assert!(state.lock().unwrap().written_sectors.is_empty());
}

#[tokio::test]
async fn single_enabled_profile_reloads_via_mode_toggle_and_tolerates_fn8_commit_error() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    {
        let mut guard = state.lock().unwrap();
        let dir = DirectorySector {
            entries: vec![DirectoryEntry {
                sector: 1,
                enabled: true,
                reserved: 0x00,
            }],
        };
        guard
            .sectors
            .insert(0, dir.encode().expect("single-entry dir encodes").to_vec());
        guard.fail_write_end_but_commit = true;
    }
    let shared = make_g604_channel(Arc::clone(&state), false).await;

    let mut profile = read_onboard_profile_on(&shared, 1)
        .await
        .expect("profile 1 reads");
    profile.set_name(Some("Solo")).expect("valid name");

    let outcome = write_onboard_profile_verified_on(
        &shared,
        1,
        &profile,
        OnboardProfileWriteOptions::default(),
    )
    .await
    .expect("read-back proves commit succeeded despite fn8 error");

    assert!(outcome.reloaded);
    let guard = state.lock().unwrap();
    assert!(guard.profile_switches.is_empty());
    assert_eq!(guard.mode_switches, vec![2, 1]);
}

#[tokio::test]
async fn refuses_untrusted_flash_inputs_before_any_write() {
    for case in [
        "directory CRC",
        "profile CRC",
        "battery error",
        "missing battery",
        "unlisted sector",
        "last profile",
    ] {
        let mut flash = FakeG604Flash::new();
        let mut sector = 1;
        let mut enabled = Some(false);
        match case {
            "directory CRC" => flash.sectors.get_mut(&0).unwrap()[1] ^= 1,
            "profile CRC" => flash.sectors.get_mut(&1).unwrap()[1] ^= 1,
            "battery error" => flash.battery_status = 6,
            "missing battery" => flash.battery_status = 255,
            "unlisted sector" => {
                sector = 4;
                flash.sectors.insert(4, flash.sectors[&1].clone());
                enabled = None;
            }
            "last profile" => {
                let mut dir = DirectorySector::decode(&flash.sectors[&0]).unwrap();
                dir.entries.truncate(1);
                flash.sectors.insert(0, dir.encode().unwrap().to_vec());
            }
            _ => unreachable!(),
        }
        let state = Arc::new(Mutex::new(flash));
        let shared = make_g604_channel(Arc::clone(&state), false).await;
        write_onboard_profile_verified_on(
            &shared,
            sector,
            &OnboardProfileSector::g604_stock(),
            OnboardProfileWriteOptions {
                set_enabled: enabled,
            },
        )
        .await
        .expect_err(case);
        let guard = state.lock().unwrap();
        assert!(
            guard.written_sectors.is_empty() && guard.write_in_progress.is_none(),
            "{case}"
        );
    }
}

#[tokio::test]
async fn enabling_only_preserves_opaque_directory_bytes_and_skips_unchanged_flash() {
    let mut flash = FakeG604Flash::new();
    let bytes = flash.sectors.get_mut(&0).unwrap();
    bytes[100] = 0x42;
    let crc = crc16_ccitt(&bytes[..FORMAT3_CRC_OFFSET]);
    bytes[FORMAT3_CRC_OFFSET..].copy_from_slice(&crc.to_be_bytes());
    let state = Arc::new(Mutex::new(flash));
    let shared = make_g604_channel(Arc::clone(&state), false).await;
    let profile = read_onboard_profile_on(&shared, 3).await.unwrap();
    for changed in [true, false] {
        let outcome = write_onboard_profile_verified_on(
            &shared,
            3,
            &profile,
            OnboardProfileWriteOptions {
                set_enabled: Some(true),
            },
        )
        .await
        .unwrap();
        assert_eq!(outcome.directory_updated, changed);
        assert!(!outcome.reloaded);
    }
    let guard = state.lock().unwrap();
    assert_eq!(guard.written_sectors, [USER_DIRECTORY_SECTOR]);
    assert_eq!(guard.sectors[&0][100], 0x42);
    verify_sector_crc(&guard.sectors[&0]).unwrap();
}

#[tokio::test]
async fn unsealed_rom_is_inspection_only_and_user_crc_checks_remain_strict() {
    let state = Arc::new(Mutex::new(FakeG604Flash::new()));
    let shared = make_g604_channel(Arc::clone(&state), false).await;
    {
        let mut flash = state.lock().unwrap();
        let mut data = flash.sectors[&1].clone();
        data[FORMAT3_CRC_OFFSET..].fill(0xff);
        flash.sectors.insert(0x101, data.clone());
        flash.sectors.insert(1, data);
    }

    let read = |sector| inspect_factory_on_channel(shared.channel(), shared.device_index(), sector);
    let rom = read(0x101).await.unwrap();
    assert!(!rom.crc_verified);
    state.lock().unwrap().change_rom_after_read = true;
    assert!(matches!(
        read(0x101).await,
        Err(OnboardProfileWriteError::InconsistentFactorySector(0x101))
    ));
    assert_eq!(rom.profile.name().as_deref(), Some("Default"));
    for sector in [0, 1, 0x100, 0x102, 0x201] {
        assert!(
            matches!(read(sector).await, Err(OnboardProfileWriteError::UnknownFactorySector(s)) if s == sector)
        );
    }
    for sector in [1, 0x101] {
        assert!(matches!(
            read_onboard_profile_on(&shared, sector).await,
            Err(OnboardProfileWriteError::Format(
                Format3Error::CrcMismatch { .. }
            ))
        ));
    }
    {
        let mut flash = state.lock().unwrap();
        flash.sectors.get_mut(&0x101).unwrap()[FORMAT3_CRC_OFFSET] = 0x01;
    }
    assert!(matches!(
        read(0x101).await,
        Err(OnboardProfileWriteError::Format(
            Format3Error::CrcMismatch { .. }
        ))
    ));
    let flash = state.lock().unwrap();
    assert!(flash.written_sectors.is_empty());
    assert!(flash.mode_switches.is_empty());
}
