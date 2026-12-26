//! Keep fwupd's inventory separate from HID++. A marketing name is
//! insufficient to match an update to a physical device or its receiver.

use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, ensure};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Inventory {
    devices: Vec<Device>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Device {
    plugin: Option<String>,
    name: Option<String>,
    version: Option<String>,
    #[serde(default)]
    releases: Vec<Release>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Release {
    version: Option<String>,
}

fn query(operation: &str) -> Result<Vec<Device>> {
    let output = Command::new("fwupdmgr")
        .args([operation, "--json", "--no-metadata-check"])
        .stdin(Stdio::null())
        .output()
        .context("running fwupdmgr (install fwupd or omit --fwupd)")?;
    ensure!(
        output.status.success(),
        "fwupdmgr {operation} failed ({})",
        output.status
    );
    devices(&output.stdout)
}

fn devices(json: &[u8]) -> Result<Vec<Device>> {
    let inventory: Inventory = serde_json::from_slice(json).context("invalid fwupd inventory")?;
    Ok(inventory
        .devices
        .into_iter()
        .filter(|d| d.plugin.as_deref() == Some("logitech_hidpp"))
        .collect())
}

fn label(device: &Device) -> String {
    format!(
        "{} ({})",
        device
            .name
            .as_deref()
            .unwrap_or("unknown device")
            .escape_default(),
        device
            .version
            .as_deref()
            .unwrap_or("unknown version")
            .escape_default()
    )
}

pub(super) fn report() -> Result<()> {
    println!("fwupd HID++ devices and receivers:");
    let detected = query("get-devices")?;
    if detected.is_empty() {
        println!("  none detected by fwupd");
        return Ok(());
    }
    for device in detected {
        println!("  {}", label(&device));
    }
    let updates = query("get-updates")?;
    if updates.is_empty() {
        println!(
            "No HID++ updates listed in the local fwupd catalog. Vendor availability is unknown."
        );
    }
    for update in updates {
        ensure!(
            !update.releases.is_empty(),
            "missing release data from fwupd"
        );
        for release in &update.releases {
            let version = release
                .version
                .as_deref()
                .context("missing release version from fwupd")?;
            println!(
                "  update available for {} -> {}",
                label(&update),
                version.escape_default()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_hidpp_releases_are_reported_without_identifiers() {
        let list = devices(br#"{"Devices":[
            {"Plugin":"uefi_capsule","Name":"Other"},
            {"Plugin":"logitech_hidpp","Name":"Bolt","Version":"1","DeviceId":"private","Releases":[{"Version":"2"}]}
        ]}"#).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(label(&list[0]), "Bolt (1)");
        assert_eq!(list[0].releases[0].version.as_deref(), Some("2"));
    }

    #[test]
    fn empty_catalog_is_distinct_from_invalid_output() {
        assert!(devices(br#"{"Devices":[]}"#).unwrap().is_empty());
        assert!(devices(br#"{"Error":"offline"}"#).is_err());
        assert!(devices(b"").is_err());
    }
}
