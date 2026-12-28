//! Read-only device firmware inventory. No transition to the bootloader,
//! image download or device update belongs in the check path.

use anyhow::Result;
use clap::Subcommand;
use openlogi_hid::{DeviceRoute, FirmwareEntity, FirmwareEntityInfo};

use super::diag::MissingReceiverRoute;
use super::diag::features::{SectionTarget, sections};

#[derive(Debug, Subcommand)]
pub enum FirmwareCmd {
    /// Read installed firmware and the update interfaces advertised over HID++.
    Check {
        /// Also query the local fwupd catalog for devices, receivers and updates.
        #[cfg(target_os = "linux")]
        #[arg(long)]
        fwupd: bool,
    },
}

impl FirmwareCmd {
    pub async fn run(self) -> Result<()> {
        #[cfg(target_os = "macos")]
        super::input_monitoring::request().await?;

        let devices = sections(&openlogi_hid::enumerate().await?);
        if devices.is_empty() {
            println!("No online HID++ devices found.");
        }
        for device in devices {
            println!("{}", device.name.escape_default());
            match device.target {
                SectionTarget::Tables(route) => inspect(&route).await,
                SectionTarget::Hidpp10(_) => println!("  HID++ 1.0 has no firmware entity table"),
                SectionTarget::MissingReceiverId(missing) => {
                    println!(
                        "  route unavailable ({missing}). {}",
                        MissingReceiverRoute::recovery_hint()
                    );
                }
            }
        }
        #[cfg(target_os = "linux")]
        if matches!(self, Self::Check { fwupd: true }) {
            catalog::report()?;
        }
        Ok(())
    }
}

fn interface(id: u16) -> Option<&'static str> {
    match id {
        0x00c0 => Some("legacy DFU control"),
        0x00c1 => Some("unsigned DFU control"),
        0x00c2 => Some("signed DFU control"),
        0x00c3 => Some("Bolt DFU control"),
        0x00d0 => Some("DFU"),
        0x00d1 => Some("resumable DFU"),
        _ => None,
    }
}

/// The three-byte prefix can be NUL-padded or entirely absent on a G604.
/// Keep the numeric version and escape any remaining control characters.
pub(super) fn version_label(info: &FirmwareEntityInfo) -> String {
    let prefix = info.prefix.trim_end_matches('\0').escape_default();
    format!(
        "{prefix}{:02}.{:02}_B{:04}",
        info.number, info.revision, info.build
    )
}

async fn inspect(route: &DeviceRoute) {
    match openlogi_hid::dump_firmware_entities(route).await {
        Ok(entries) if entries.is_empty() => println!("  no firmware entities reported"),
        Ok(entries) => {
            for entry in entries {
                match entry {
                    FirmwareEntity::Readable { index, info } => {
                        let active = if info.active { " [active]" } else { "" };
                        println!(
                            "  entity {index} {:?} {}{active}",
                            info.kind,
                            version_label(&info)
                        );
                    }
                    FirmwareEntity::Unreadable { index, error } => {
                        println!("  entity {index} unreadable ({error})");
                    }
                }
            }
        }
        Err(error) => println!("  firmware read failed ({error})"),
    }
    match openlogi_hid::dump_features(route).await {
        Ok(entries) => {
            let mut found = false;
            for feature in entries {
                if let Some(label) = interface(feature.id) {
                    println!("  {label} (0x{:04x} v{})", feature.id, feature.version);
                    found = true;
                }
            }
            if !found {
                println!("  no DFU interface advertised");
            }
        }
        Err(error) => println!("  feature read failed ({error})"),
    }
}

#[cfg(target_os = "linux")]
mod catalog;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_advertised_interfaces_without_inferring_a_flash_path() {
        assert_eq!(interface(0x00d1), Some("resumable DFU"));
        assert_eq!(interface(0x00c2), Some("signed DFU control"));
        assert_eq!(interface(0x00d0), Some("DFU"));
        assert_eq!(interface(0x8100), None);
    }
}
