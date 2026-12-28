use anyhow::{Context, Result, anyhow, bail};
use clap::Args;
use openlogi_hid::{
    ButtonDescriptor, DeviceRoute, OnboardMode, OnboardProfileSector, OnboardProfileWriteOptions,
    special_code,
};

use crate::cmd::diag::{Candidate, online_devices, select_device, select_named_candidate};
use openlogi_core::binding::G604_LIGHTSPEED;

mod buttons;

#[derive(Debug, Args)]
pub struct OnboardArgs {
    /// Run against the device whose name contains this string.
    #[arg(long, value_name = "NAME")]
    pub device: Option<String>,
    /// Read (or modify, when combined with `--set-*` / `--enable` / `--disable`)
    /// a specific format-3 onboard profile sector (e.g. `1`–`5`, or `257` for factory ROM).
    #[arg(long, value_name = "SECTOR")]
    pub profile: Option<u16>,
    /// Assign a G604 button, e.g. G4=g-shift or shift:G7=Ctrl+C. Repeat for more buttons.
    #[arg(long, value_name = "[shift:]G#=ACTION", requires_all = ["device", "profile"])]
    bind: Vec<buttons::Assignment>,
    /// Preview the edited profile without writing to the device.
    #[arg(long, requires = "profile")]
    dry_run: bool,
    /// Update the profile's stored UTF-16LE name (pass empty string to clear).
    #[arg(long, value_name = "NAME", requires = "profile")]
    pub set_name: Option<String>,
    /// Update the profile's polling rate in Hz (`1000`, `500`, `250`, or `125`).
    #[arg(long, value_name = "HZ", requires = "profile")]
    pub set_report_rate: Option<u16>,
    /// Update the profile's DPI presets as 1–5 comma-separated values (e.g. `400,800,1600,3200`).
    #[arg(long, value_name = "DPI_LIST", requires = "profile")]
    pub set_dpi: Option<String>,
    /// Update the profile's 0-based default DPI level index (`0`–`4`).
    #[arg(long, value_name = "INDEX", requires = "profile")]
    pub set_default_dpi_index: Option<u8>,
    /// Update the profile's 0-based DPI-shift level index (`0`–`4`).
    #[arg(long, value_name = "INDEX", requires = "profile")]
    pub set_shift_dpi_index: Option<u8>,
    /// Mark the profile enabled in directory sector 0 (receiver/USB only; guarded off on BLE).
    #[arg(long, requires = "profile", conflicts_with = "disable")]
    pub enable: bool,
    /// Mark the profile disabled in directory sector 0 (receiver/USB only; guarded off on BLE).
    #[arg(long, requires = "profile", conflicts_with = "enable")]
    pub disable: bool,
}

impl OnboardArgs {
    fn has_write_flags(&self) -> bool {
        !self.bind.is_empty()
            || self.set_name.is_some()
            || self.set_report_rate.is_some()
            || self.set_dpi.is_some()
            || self.set_default_dpi_index.is_some()
            || self.set_shift_dpi_index.is_some()
            || self.enable
            || self.disable
    }
}

pub async fn run(args: OnboardArgs) -> Result<()> {
    let (route, name) = if args.bind.is_empty() {
        select_device(args.device.as_deref(), &[0x8100]).await?
    } else {
        if !matches!(args.profile, Some(1..=5)) {
            bail!("--bind needs a G604 user profile (1 through 5)");
        }
        let query = args
            .device
            .as_deref()
            .filter(|q| !q.trim().is_empty())
            .context("--bind needs a device name")?;
        let devices = online_devices().await?;
        select_bind_target(&devices, query)?
    };
    println!("device: {name} ({route})");

    if let Some(sector) = args.profile {
        if sector >= 0x100 {
            if args.has_write_flags() {
                bail!("factory profiles are read-only");
            }
            let rom = openlogi_hid::write::inspect_factory_profile(
                &*openlogi_hid::host::backend(),
                &route,
                sector,
            )
            .await?;
            if !rom.crc_verified {
                println!(
                    "  factory ROM: unverified CRC (0xffff), two identical reads, display only"
                );
            }
            print_profile_sector(sector, &rom.profile);
            return Ok(());
        }
        let mut profile = openlogi_hid::read_onboard_profile(&route, sector)
            .await
            .with_context(|| format!("read onboard profile sector {sector}"))?;

        if args.has_write_flags() {
            apply_cli_edits(&mut profile, &args)?;
            let set_enabled = if args.enable {
                Some(true)
            } else if args.disable {
                Some(false)
            } else {
                None
            };
            if args.dry_run {
                println!("preview only (no writes)");
                if let Some(enabled) = set_enabled {
                    println!("  requested directory enabled: {enabled}");
                }
                print_profile_sector(sector, &profile);
                return Ok(());
            }
            let outcome = openlogi_hid::write_onboard_profile_verified(
                &route,
                sector,
                &profile,
                OnboardProfileWriteOptions { set_enabled },
            )
            .await
            .with_context(|| format!("write onboard profile sector {sector}"))?;
            println!(
                "wrote sector {} (crc {:#06x}, directory_updated={}, reloaded={})",
                outcome.sector, outcome.crc, outcome.directory_updated, outcome.reloaded
            );
        }

        print_profile_sector(sector, &profile);
        return Ok(());
    }

    let state = openlogi_hid::get_onboard(&route)
        .await
        .context("read onboard memory")?;
    let mode = match state.mode {
        OnboardMode::Onboard => "onboard",
        OnboardMode::Host => "host",
    };
    println!("mode: {mode}");
    for profile in &state.profiles {
        let active = if state.active_profile == Some(profile.index) {
            "  [active]"
        } else {
            ""
        };
        let enabled = if profile.enabled { "" } else { "  (disabled)" };
        let name = profile.name.as_deref().unwrap_or("—");
        println!("  profile {}: {name}{enabled}{active}", profile.index);
    }
    Ok(())
}

fn select_bind_target(devices: &[Candidate], query: &str) -> Result<(DeviceRoute, String)> {
    let (chosen, route) = select_named_candidate(devices, query)?;
    require_g604(chosen.model_key.as_deref())?;
    Ok((route.clone(), chosen.name.clone()))
}

fn require_g604(key: Option<&str>) -> Result<()> {
    if !key.is_some_and(|key| G604_LIGHTSPEED.model_keys.contains(&key)) {
        bail!("--bind needs a confirmed G604 model ID");
    }
    Ok(())
}

fn apply_cli_edits(profile: &mut OnboardProfileSector, args: &OnboardArgs) -> Result<()> {
    if let Some(name) = &args.set_name {
        let next = (!name.is_empty()).then_some(name.as_str());
        profile.set_name(next).context("invalid profile name")?;
    }
    if let Some(hz) = args.set_report_rate {
        profile.report_interval_ms = hz_to_interval_ms(hz)?;
    }
    if let Some(raw_list) = &args.set_dpi {
        profile.dpi_levels = parse_dpi_list(raw_list)?;
    }
    if let Some(idx) = args.set_default_dpi_index {
        profile.default_dpi_index = idx;
    }
    if let Some(idx) = args.set_shift_dpi_index {
        profile.shifted_dpi_index = idx;
    }
    buttons::apply(profile, &args.bind)?;
    profile.validate().context("profile validation failed")?;
    Ok(())
}

fn hz_to_interval_ms(hz: u16) -> Result<u8> {
    match hz {
        1000 => Ok(1),
        500 => Ok(2),
        250 => Ok(4),
        125 => Ok(8),
        other => bail!("unsupported report rate {other} Hz (expected 1000, 500, 250, or 125)"),
    }
}

fn parse_dpi_list(raw: &str) -> Result<[u16; 5]> {
    let mut levels = [0u16; 5];
    let parts: Vec<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() || parts.len() > levels.len() {
        bail!(
            "expected 1..=5 comma-separated DPI values, got {}",
            parts.len()
        );
    }
    for (slot, part) in levels.iter_mut().zip(parts) {
        *slot = part
            .parse::<u16>()
            .map_err(|e| anyhow!("invalid DPI value `{part}`: {e}"))?;
    }
    Ok(levels)
}

fn print_profile_sector(sector: u16, profile: &OnboardProfileSector) {
    let name = profile.name();
    let display_name = name.as_deref().unwrap_or("—");
    let rate = profile.report_rate_hz().map_or_else(
        || format!("{} ms", profile.report_interval_ms),
        |hz| format!("{hz} Hz"),
    );
    println!("sector {sector} ({display_name}):");
    println!("  report rate: {rate}");
    print!("  DPI presets:");
    for (i, dpi) in profile.active_dpi_levels().into_iter().enumerate() {
        let mut tags = Vec::new();
        if usize::from(profile.default_dpi_index) == i {
            tags.push("default");
        }
        if usize::from(profile.shifted_dpi_index) == i {
            tags.push("shift");
        }
        if tags.is_empty() {
            print!(" {dpi}");
        } else {
            print!(" {dpi}[{}]", tags.join(","));
        }
    }
    println!();
    println!("  primary buttons:");
    for (slot, desc) in profile.buttons.iter().enumerate() {
        println!(
            "    G{:>2} (slot {:>2}): {}",
            slot + 1,
            slot,
            format_descriptor(*desc)
        );
    }
    let active_gshift: Vec<(usize, ButtonDescriptor)> = profile
        .gshift_buttons
        .iter()
        .copied()
        .enumerate()
        .filter(|&(_, desc)| desc != ButtonDescriptor::Disabled)
        .collect();
    if !active_gshift.is_empty() {
        println!("  G-Shift buttons:");
        for (slot, desc) in active_gshift {
            println!(
                "    G{:>2} (slot {:>2}): {}",
                slot + 1,
                slot,
                format_descriptor(desc)
            );
        }
    }
}

fn format_descriptor(desc: ButtonDescriptor) -> String {
    match desc {
        ButtonDescriptor::MouseButton(mask) => format!("MouseButton({mask:#06x})"),
        ButtonDescriptor::KeyboardKey { modifiers, usage } => {
            format!("KeyboardKey(mod={modifiers:#04x}, usage={usage:#04x})")
        }
        ButtonDescriptor::ConsumerControl(usage) => format!("ConsumerControl({usage:#06x})"),
        ButtonDescriptor::SpecialFunction {
            code,
            param1,
            param2,
        } => {
            let label = match code {
                special_code::NO_ACTION => "NoAction",
                special_code::TILT_LEFT => "TiltLeft",
                special_code::TILT_RIGHT => "TiltRight",
                special_code::DPI_UP => "DpiUp",
                special_code::DPI_DOWN => "DpiDown",
                special_code::CYCLE_DPI => "CycleDpi",
                special_code::DEFAULT_DPI => "DefaultDpi",
                special_code::DPI_SHIFT => "DpiShift",
                special_code::NEXT_PROFILE => "NextProfile",
                special_code::PREV_PROFILE => "PrevProfile",
                special_code::CYCLE_PROFILE => "CycleProfile",
                special_code::G_SHIFT => "GShift",
                special_code::BATTERY_INDICATOR => "BatteryIndicator",
                special_code::ENABLE_PROFILE => "EnableProfile",
                special_code::PERFORMANCE_SWITCH => "PerformanceSwitch",
                special_code::HOST_SWITCH => "HostSwitch",
                special_code::SCROLL_DOWN => "ScrollDown",
                special_code::SCROLL_UP => "ScrollUp",
                _ => "Unknown",
            };
            format!("Special({label}, code={code:#04x}, params={param1:#04x},{param2:#04x})")
        }
        ButtonDescriptor::MacroPointer { sector, offset } => {
            format!("Macro(sector={sector}, offset={offset:#06x})")
        }
        ButtonDescriptor::Disabled => "Disabled".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_requires_a_named_mouse_a_profile_and_a_known_model() {
        use clap::Parser as _;
        #[derive(clap::Parser)]
        struct Command {
            #[command(flatten)]
            args: OnboardArgs,
        }
        for option in [["--device", "G604"], ["--profile", "1"]] {
            assert!(
                Command::try_parse_from(["diag", option[0], option[1], "--bind", "G4=g-shift"])
                    .is_err()
            );
        }
        let args = Command::try_parse_from([
            "diag",
            "--device",
            "G604",
            "--profile",
            "2",
            "--bind",
            "G4=g-shift",
            "--bind",
            "shift:G5=Alt+Tab",
            "--dry-run",
        ])
        .unwrap()
        .args;
        assert!(args.has_write_flags() && args.dry_run);
        let mut profile = OnboardProfileSector::g604_stock();
        apply_cli_edits(&mut profile, &args).unwrap();
        assert_eq!(profile.gshift_buttons[4].encode(), [0x80, 0x02, 4, 43]);
        assert!(require_g604(None).is_err());
        assert!(require_g604(Some("G604")).is_err());
        require_g604(Some("04085")).unwrap();
        require_g604(Some("0b024")).unwrap();
    }

    #[test]
    fn parses_valid_dpi_lists_and_rejects_out_of_bounds_counts() {
        assert_eq!(
            parse_dpi_list("400,800,1600,3200").unwrap(),
            [400, 800, 1600, 3200, 0]
        );
        assert_eq!(parse_dpi_list("800").unwrap(), [800, 0, 0, 0, 0]);
        let _ = parse_dpi_list("").unwrap_err();
        let _ = parse_dpi_list("100,200,300,400,500,600").unwrap_err();
    }

    #[test]
    fn converts_supported_report_rates_to_ms_intervals() {
        assert_eq!(hz_to_interval_ms(1000).unwrap(), 1);
        assert_eq!(hz_to_interval_ms(500).unwrap(), 2);
        assert_eq!(hz_to_interval_ms(250).unwrap(), 4);
        assert_eq!(hz_to_interval_ms(125).unwrap(), 8);
        let _ = hz_to_interval_ms(333).unwrap_err();
    }

    #[test]
    fn bind_target_selection_reports_missing_route_and_never_switches_on_ambiguity() {
        use openlogi_core::device::{
            DeviceInventory, DeviceKind, DeviceModelInfo, DeviceTransports, PairedDevice,
            ReceiverInfo,
        };
        use openlogi_hid::DIRECT_DEVICE_INDEX;

        use crate::cmd::diag::online_candidates_from;

        let g604_model = DeviceModelInfo {
            entity_count: 1,
            serial_number: None,
            unit_id: [0; 4],
            transports: DeviceTransports::default(),
            model_ids: [0x4085, 0, 0],
            extended_model_id: 0,
        };
        let g604 = |slot: u8, name: &str| PairedDevice {
            slot,
            codename: Some(name.into()),
            wpid: Some(0x4085),
            kind: DeviceKind::Mouse,
            online: true,
            battery: None,
            model_info: Some(g604_model.clone()),
            capabilities: None,
            settings_revision: 0,
            hidpp10: false,
        };

        let missing_only = online_candidates_from(&[DeviceInventory {
            receiver: ReceiverInfo {
                name: "Lightspeed Receiver".into(),
                vendor_id: 0x046d,
                product_id: 0xc53f,
                unique_id: None,
            },
            paired: vec![g604(1, "G604")],
        }]);
        let err = select_bind_target(&missing_only, "G604")
            .expect_err("onboard --bind must report missing receiver route")
            .to_string();
        assert!(err.contains("`G604` is online at slot 1"), "{err}");
        assert!(err.contains("Lightspeed Receiver"), "{err}");
        assert!(err.contains("unique ID could not be read"), "{err}");

        let ambiguous = online_candidates_from(&[
            DeviceInventory {
                receiver: ReceiverInfo {
                    name: "Lightspeed Receiver".into(),
                    vendor_id: 0x046d,
                    product_id: 0xc53f,
                    unique_id: None,
                },
                paired: vec![g604(1, "G604")],
            },
            DeviceInventory {
                receiver: ReceiverInfo {
                    name: "G604".into(),
                    vendor_id: 0x046d,
                    product_id: 0xb024,
                    unique_id: None,
                },
                paired: vec![g604(DIRECT_DEVICE_INDEX, "G604")],
            },
        ]);
        let err = select_bind_target(&ambiguous, "G604")
            .expect_err("ambiguous G604 must not silently fall back to Bluetooth")
            .to_string();
        assert!(
            err.contains("several online devices match `--device G604`"),
            "{err}"
        );
        assert!(err.contains("receiver ID unavailable"), "{err}");
        assert!(err.contains("direct 046d:b024"), "{err}");

        let routable = online_candidates_from(&[DeviceInventory {
            receiver: ReceiverInfo {
                name: "Lightspeed Receiver".into(),
                vendor_id: 0x046d,
                product_id: 0xc53f,
                unique_id: Some("LSUID".into()),
            },
            paired: vec![g604(1, "G604")],
        }]);
        let (route, name) = select_bind_target(&routable, "g604").expect("routable G604 resolves");
        assert_eq!(name, "G604");
        assert_eq!(
            route,
            DeviceRoute::Unifying {
                receiver_uid: "LSUID".into(),
                slot: 1,
            }
        );
    }
}
