//! Inspect the actual 0x19b0 catalog independently of the agent's ring bindings.

use anyhow::{Result, anyhow, ensure};
use clap::{Args, ValueEnum};
use openlogi_hid::{HapticWaveform, write::HapticInfo};

#[derive(Debug, Args)]
pub struct HapticsArgs {
    /// Select an online device by name.
    #[arg(long, value_name = "NAME")]
    pub device: Option<String>,
    /// Play one listed waveform by decimal ID, without changing settings.
    #[arg(long, value_name = "ID", requires = "device")]
    pub play: Option<u8>,
    /// Store an MX Master 4 intensity preset. Leaves power save and enablement unchanged.
    #[arg(long, value_enum, requires = "device", conflicts_with = "play")]
    preset: Option<Preset>,
}

// MX Master 4 and Business model presets in Options+ 3.0.
#[derive(Debug, Clone, Copy, ValueEnum)]
#[repr(u8)]
enum Preset {
    Subtle = 25,
    Low = 45,
    Medium = 60,
    High = 100,
}

fn preview(info: HapticInfo, id: u8) -> Result<HapticWaveform> {
    let waveform = HapticWaveform::try_from(id).map_err(|_| anyhow!("unknown waveform ID {id}"))?;
    ensure!(
        info.capabilities.waveforms.supports(waveform),
        "waveform {id} is unavailable on this device"
    );
    ensure!(
        info.enabled && info.intensity != 0,
        "firmware haptics are off"
    );
    ensure!(
        info.status.is_ready(),
        "firmware haptic status is {}",
        info.status.raw()
    );
    Ok(waveform)
}

pub async fn run(args: HapticsArgs) -> Result<()> {
    let (route, name) = super::select_device(args.device.as_deref(), &[0x19b0]).await?;
    let level = args
        .preset
        .map(|preset| {
            openlogi_hid::write::HapticIntensity::new(preset as u8)
                .ok_or_else(|| anyhow!("invalid preset intensity"))
        })
        .transpose()?;
    let info =
        openlogi_hid::write::diagnose_haptics(&*openlogi_hid::host::backend(), &route, level)
            .await?;
    let caps = info.capabilities;
    println!("device: {name} ({route})");
    println!(
        "enabled: {}, power save: {}, intensity: {}%, status: {}",
        info.enabled,
        info.power_save,
        info.intensity,
        info.status.raw()
    );
    if let Some(default) = caps.default_intensity {
        println!("default intensity: {}%", default.get());
    }
    println!(
        "level format: {}, waveform events: {}",
        caps.level_format,
        caps.supports_waveform_events()
    );
    println!("waveform mask: {:#010x}", caps.waveforms.bits());
    for waveform in caps.available() {
        println!("  {:2}  {waveform:?}", u8::from(waveform));
    }
    if let Some(id) = args.play {
        openlogi_hid::play_haptic(&route, preview(info, id)?).await?;
    }
    Ok(())
}
