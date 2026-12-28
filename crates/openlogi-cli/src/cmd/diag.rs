//! `openlogi diag` — real-device smoke tests for the HID++ write path.
//!
//! Most subcommands exercise direct HID++ reads and verified writes. The
//! intent is diagnosis, not persistent configuration: nothing here touches
//! `config.toml` or talks to the GUI. They run through the same `openlogi_hid`
//! API the GPUI app uses, so a green diag means the GUI's write path works on
//! this host. `host-switch` instead goes through the running agent, because
//! the agent owns the device's HID channel and the device leaves this
//! computer's radio link after the write.

use std::fmt;

use anyhow::{Result, anyhow};
use clap::Subcommand;
use openlogi_core::device::DeviceInventory;
use openlogi_hid::{DeviceRoute, dump_features};

pub mod battery;
pub mod controls;
pub mod dpi;
pub mod features;
pub mod haptics;
pub mod hidpp;
pub mod host_switch;
pub mod lighting;
pub mod mouse_buttons;
pub mod onboard;
pub mod pointer_speed;
pub mod sidetone;
pub mod smartshift;
pub mod wheel;
pub mod zones;

#[derive(Debug, Subcommand)]
pub enum DiagCmd {
    /// Show HID++ features for all online devices or one named device.
    Features(features::FeaturesArgs),
    /// List firmware haptics and optionally preview an advertised waveform.
    Haptics(haptics::HapticsArgs),
    /// Call one HID++ 2.0 feature with raw parameters and print its answers.
    Hidpp(hidpp::HidppArgs),
    /// Dump HID++ 0x1b04 reprogrammable controls with their current reporting
    /// state; `--reset` lands every control back on native first.
    Controls(controls::ControlsArgs),
    /// Read the raw battery report (0x1004, 0x1000, or 0x1F20 fields).
    Battery(battery::BatteryArgs),
    /// Read DPI → write a small delta → read back → restore → report.
    Dpi(dpi::DpiArgs),
    /// Read SmartShift mode → toggle → read back → toggle back → report.
    Smartshift(smartshift::SmartshiftArgs),
    /// Set an online RGB device to a solid colour (e.g. `ff0000` for red).
    Lighting(lighting::LightingArgs),
    /// Read or set the HID++ 0x2121 wheel reporting resolution.
    Wheel(wheel::WheelArgs),
    /// Read 0x2205 pointer scaling → write a test value → read back → restore.
    PointerSpeed(pointer_speed::PointerSpeedArgs),
    /// Read a G-series mouse's onboard profiles and mode.
    Onboard(onboard::OnboardArgs),
    /// Print which HID++ 0x8110 slot each button of a G-series mouse sends.
    MouseButtons(mouse_buttons::MouseButtonsArgs),
    /// Switch a multi-host device through the running agent (HID++ 0x1814).
    HostSwitch(host_switch::HostSwitchArgs),
    /// Read a headset's HID++ 0x8300 sidetone level, or set it.
    Sidetone(sidetone::SidetoneArgs),
    /// Light each HID++ 0x8081 zone of a keyboard alone and record its key.
    Zones(zones::ZonesArgs),
}

impl DiagCmd {
    pub async fn run(self) -> Result<()> {
        #[cfg(target_os = "macos")]
        if self.opens_devices_directly() {
            super::input_monitoring::request().await?;
        }

        match self {
            Self::Features(args) => features::run(args).await,
            Self::Haptics(args) => haptics::run(args).await,
            Self::Hidpp(args) => hidpp::run(args).await,
            Self::Controls(args) => controls::run(args).await,
            Self::Battery(args) => battery::run(args).await,
            Self::Dpi(args) => dpi::run(args).await,
            Self::Smartshift(args) => smartshift::run(args).await,
            Self::Lighting(args) => lighting::run(args).await,
            Self::Wheel(args) => wheel::run(args).await,
            Self::PointerSpeed(args) => pointer_speed::run(args).await,
            Self::Onboard(args) => onboard::run(args).await,
            Self::MouseButtons(args) => mouse_buttons::run(args).await,
            Self::HostSwitch(args) => host_switch::run(args).await,
            Self::Sidetone(args) => sidetone::run(args).await,
            Self::Zones(args) => zones::run(args).await,
        }
    }

    /// Whether this subcommand opens a device itself. `host-switch` writes
    /// through the agent's channel, so it needs no Input Monitoring grant of
    /// its own.
    #[cfg(target_os = "macos")]
    fn opens_devices_directly(&self) -> bool {
        !matches!(self, Self::HostSwitch(_))
    }
}

/// Details of an online paired device on a receiver whose unique ID was not
/// read during enumeration, so no safe [`DeviceRoute`] can be constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cmd) struct MissingReceiverRoute {
    pub(in crate::cmd) receiver_name: String,
    pub(in crate::cmd) vendor_id: u16,
    pub(in crate::cmd) product_id: u16,
    pub(in crate::cmd) slot: u8,
}

impl MissingReceiverRoute {
    /// Actionable recovery guidance when a receiver's unique ID was missing.
    pub(in crate::cmd) const fn recovery_hint() -> &'static str {
        "Retry the command. If the problem persists, reconnect the receiver and check `openlogi list`."
    }
}

impl fmt::Display for MissingReceiverRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "slot {} on {} {:04x}:{:04x}, receiver ID unavailable",
            self.slot, self.receiver_name, self.vendor_id, self.product_id
        )
    }
}

/// How an online paired device can (or cannot) be addressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::cmd) enum CandidateRoute {
    /// A concrete route resolved by [`DeviceRoute::for_slot`].
    Resolved(DeviceRoute),
    /// Online on a receiver slot whose receiver unique ID was not read.
    MissingReceiverId(MissingReceiverRoute),
}

impl CandidateRoute {
    fn resolved(&self) -> Option<&DeviceRoute> {
        match self {
            Self::Resolved(route) => Some(route),
            Self::MissingReceiverId(_) => None,
        }
    }
}

impl fmt::Display for CandidateRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolved(route) => write!(f, "{route}"),
            Self::MissingReceiverId(missing) => write!(f, "{missing}"),
        }
    }
}

/// One online, paired device discovered during enumeration, with either its
/// resolved [`DeviceRoute`] or why a safe route could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Candidate {
    route: CandidateRoute,
    name: String,
    model_key: Option<String>,
    hidpp10: bool,
}

/// Enumerate inventories and collect every *online* paired device.
async fn online_devices() -> Result<Vec<Candidate>> {
    let inventories = openlogi_hid::enumerate().await?;
    Ok(online_candidates_from(&inventories))
}

/// Collect every *online* paired device from `inventories` in enumeration order.
///
/// Online devices whose receiver unique ID was unreadable are kept with
/// [`CandidateRoute::MissingReceiverId`] instead of dropped, so named
/// diagnostics report an accurate route error and never guess another device.
fn online_candidates_from(inventories: &[DeviceInventory]) -> Vec<Candidate> {
    let mut out = Vec::new();
    for inventory in inventories {
        out.extend(online_candidates(inventory));
    }
    out
}

fn online_candidates(inventory: &DeviceInventory) -> Vec<Candidate> {
    let mut candidates = Vec::new();
    for paired in inventory.paired.iter().filter(|paired| paired.online) {
        let name = paired
            .codename
            .clone()
            .unwrap_or_else(|| format!("Slot {}", paired.slot));
        let route = if let Some(route) = DeviceRoute::for_slot(inventory, paired.slot) {
            CandidateRoute::Resolved(route)
        } else {
            tracing::warn!(
                receiver = %inventory.receiver.name,
                slot = paired.slot,
                "online device has no resolvable route (receiver unique ID unavailable)"
            );
            CandidateRoute::MissingReceiverId(MissingReceiverRoute {
                receiver_name: inventory.receiver.name.clone(),
                vendor_id: inventory.receiver.vendor_id,
                product_id: inventory.receiver.product_id,
                slot: paired.slot,
            })
        };
        candidates.push(Candidate {
            route,
            name,
            model_key: paired
                .model_info
                .as_ref()
                .map(openlogi_core::device::DeviceModelInfo::model_key),
            hidpp10: paired.hidpp10,
        });
    }
    candidates
}

fn missing_route_err(name: &str, missing: &MissingReceiverRoute) -> anyhow::Error {
    anyhow!(
        "`{name}` is online at slot {} on {} ({:04x}:{:04x}), but has no safe route \
         because the receiver's unique ID could not be read.\n  {}",
        missing.slot,
        missing.receiver_name,
        missing.vendor_id,
        missing.product_id,
        MissingReceiverRoute::recovery_hint()
    )
}

/// The one device in `devices` whose name contains `query`,
/// case-insensitively.
///
/// When several names contain it, the one whose whole name equals `query`
/// wins, so "MX Master 3S" still picks that mouse beside an "MX Master 3S for
/// Mac". Any other ambiguity is an error that lists the matches: a diag must
/// not pick one of them by enumeration order, and an online device without a
/// safe route still participates in matching so it is never silently skipped
/// in favour of another device. A chosen route that another online device
/// shares is likewise refused: two Bluetooth-direct devices with one
/// vendor/product id have one route, whatever their names.
fn select_named_candidate<'a>(
    devices: &'a [Candidate],
    query: &str,
) -> Result<(&'a Candidate, &'a DeviceRoute)> {
    anyhow::ensure!(!query.trim().is_empty(), "--device needs a name");
    let needle = query.to_lowercase();
    let matches: Vec<&Candidate> = devices
        .iter()
        .filter(|c| c.name.to_lowercase().contains(&needle))
        .collect();
    let chosen = match matches.as_slice() {
        [] => return Err(no_match_err(devices, Some(query))),
        [only] => *only,
        several => {
            let mut exact = several.iter().filter(|c| c.name.to_lowercase() == needle);
            match (exact.next(), exact.next()) {
                (Some(only), None) => *only,
                _ => return Err(ambiguous_err(several, query)),
            }
        }
    };
    let route = match &chosen.route {
        CandidateRoute::Resolved(route) => route,
        CandidateRoute::MissingReceiverId(missing) => {
            return Err(missing_route_err(&chosen.name, missing));
        }
    };
    let sharing: Vec<&Candidate> = devices
        .iter()
        .filter(|c| c.route.resolved() == Some(route))
        .collect();
    if sharing.len() > 1 {
        let list = candidate_list(&sharing);
        return Err(anyhow!(
            "several online devices share the route {route}:\n{list}\n  \
             it cannot address `{}` alone; no operation was attempted.",
            chosen.name
        ));
    }
    Ok((chosen, route))
}

fn select_named_device(devices: &[Candidate], query: &str) -> Result<(DeviceRoute, String)> {
    let (chosen, route) = select_named_candidate(devices, query)?;
    Ok((route.clone(), chosen.name.clone()))
}

fn candidate_list(candidates: &[&Candidate]) -> String {
    candidates
        .iter()
        .map(|c| format!("    - {} ({})", c.name, c.route))
        .collect::<Vec<_>>()
        .join("\n")
}

fn ambiguous_err(matches: &[&Candidate], query: &str) -> anyhow::Error {
    let list = candidate_list(matches);
    anyhow!(
        "several online devices match `--device {query}`:\n{list}\n  \
         pass a longer or exact name to choose one."
    )
}

/// Pick an online device by name from an inventory the agent reported, for
/// subcommands that write through the agent instead of opening a device.
pub(crate) fn select_inventory_device(
    inventories: &[DeviceInventory],
    query: &str,
) -> Result<(DeviceRoute, String)> {
    let devices = online_candidates_from(inventories);
    select_named_device(&devices, query)
}

/// Build a helpful "couldn't pick a device" error that lists what *is* online.
fn no_match_err(devices: &[Candidate], query: Option<&str>) -> anyhow::Error {
    if devices.is_empty() {
        return anyhow!("no online HID++ device found — is a Logi device paired and awake?");
    }
    let list = devices
        .iter()
        .map(|c| format!("    - {} ({})", c.name, c.route))
        .collect::<Vec<_>>()
        .join("\n");
    match query {
        Some(q) => anyhow!("no online device matches `--device {q}`.\n  online devices:\n{list}"),
        None => anyhow!(
            "could not pick a device automatically.\n  online devices:\n{list}\n  \
             pass --device <name> to choose one."
        ),
    }
}

fn select_first_routable(devices: &[Candidate]) -> Result<(DeviceRoute, String)> {
    if let Some((route, name)) = devices.iter().find_map(|c| {
        c.route
            .resolved()
            .map(|route| (route.clone(), c.name.clone()))
    }) {
        return Ok((route, name));
    }
    match devices {
        [] => Err(no_match_err(&[], None)),
        [only] => match &only.route {
            CandidateRoute::MissingReceiverId(missing) => {
                Err(missing_route_err(&only.name, missing))
            }
            CandidateRoute::Resolved(_) => unreachable!("resolved candidate handled above"),
        },
        several => {
            let refs: Vec<&Candidate> = several.iter().collect();
            let list = candidate_list(&refs);
            Err(anyhow!(
                "online HID++ devices were found, but none has a safe route because \
                 the receiver's unique ID could not be read:\n{list}\n  {}",
                MissingReceiverRoute::recovery_hint()
            ))
        }
    }
}

/// Pick the device a diag should run against.
///
/// Selection order:
/// 1. If `query` is set, the one online device whose name contains it
///    (case-insensitive), as [`select_named_device`] decides — ambiguous
///    matches and online devices lacking a safe route are refused.
/// 2. Else, if `required_features` is non-empty, the first online routable
///    device whose HID++ feature table exposes *any* of them. This is what
///    stops a mouse-only diag (DPI, SmartShift) from picking a paired keyboard
///    when several devices are online — a real hazard on Bluetooth-direct
///    setups where each device enumerates as its own inventory.
/// 3. Else, the first online routable device (the original behaviour), or an
///    actionable missing-route error if online devices exist only on receivers
///    without a readable unique ID.
pub(crate) async fn select_device(
    query: Option<&str>,
    required_features: &[u16],
) -> Result<(DeviceRoute, String)> {
    let devices = online_devices().await?;

    if let Some(q) = query {
        return select_named_device(&devices, q);
    }

    if !required_features.is_empty() {
        for c in &devices {
            let Some(route) = c.route.resolved() else {
                continue;
            };
            match dump_features(route).await {
                Ok(entries) => {
                    if entries.iter().any(|e| required_features.contains(&e.id)) {
                        return Ok((route.clone(), c.name.clone()));
                    }
                }
                Err(e) => {
                    // Sleepy/offline devices can fail legitimately; log so the
                    // silent fallthrough is visible if a healthy device is skipped.
                    tracing::warn!(
                        "skipping {} ({}): feature probe failed: {e:#}",
                        c.name,
                        route
                    );
                }
            }
        }
        // None advertised the feature — fall through to first-online so the
        // caller's own "device does not expose feature 0x….." error still
        // fires against a concrete device.
    }

    select_first_routable(&devices)
}

#[cfg(test)]
mod tests {
    use openlogi_core::device::{
        Capabilities, DeviceInventory, DeviceKind, PairedDevice, ReceiverInfo,
    };
    use openlogi_hid::{DIRECT_DEVICE_INDEX, DeviceRoute};

    use super::{
        Candidate, CandidateRoute, MissingReceiverRoute, no_match_err, online_candidates,
        online_candidates_from, select_first_routable, select_inventory_device,
        select_named_device,
    };

    fn candidate(name: &str, product_id: u16) -> Candidate {
        Candidate {
            route: CandidateRoute::Resolved(DeviceRoute::Direct {
                vendor_id: 0x046d,
                product_id,
            }),
            name: name.to_string(),
            model_key: None,
            hidpp10: false,
        }
    }

    #[test]
    fn no_devices_at_all_gives_a_generic_not_found_message() {
        let err = no_match_err(&[], None).to_string();
        assert_eq!(
            err,
            "no online HID++ device found — is a Logi device paired and awake?"
        );
    }

    #[test]
    fn no_devices_at_all_ignores_a_query_and_still_uses_the_generic_message() {
        // `devices.is_empty()` short-circuits before `query` is inspected.
        let err = no_match_err(&[], Some("mouse")).to_string();
        assert_eq!(
            err,
            "no online HID++ device found — is a Logi device paired and awake?"
        );
    }

    #[test]
    fn unmatched_query_names_the_query_and_lists_online_devices() {
        let devices = vec![
            candidate("MX Master 3S", 0xb034),
            candidate("G Pro", 0xc094),
        ];
        let err = no_match_err(&devices, Some("keyboard")).to_string();

        assert!(err.contains("no online device matches `--device keyboard`"));
        assert!(err.contains("MX Master 3S"));
        assert!(err.contains("G Pro"));
    }

    #[test]
    fn no_query_suggests_the_device_flag_and_lists_online_devices() {
        let devices = vec![candidate("MX Master 3S", 0xb034)];
        let err = no_match_err(&devices, None).to_string();

        assert!(err.contains("could not pick a device automatically"));
        assert!(err.contains("pass --device <name> to choose one"));
        assert!(err.contains("MX Master 3S"));
    }

    #[test]
    fn a_blank_filter_cannot_select_the_only_online_device() {
        let devices = [candidate("G604", 0xb024)];
        for blank in ["", "  "] {
            let error = select_named_device(&devices, blank).unwrap_err();
            assert!(error.to_string().contains("--device needs a name"));
        }
    }

    #[test]
    fn ambiguous_query_is_refused_and_lists_the_matches() {
        let devices = vec![
            candidate("MX Master 3S", 0xb034),
            candidate("MX Mechanical", 0xb366),
        ];

        let err = select_named_device(&devices, "mx")
            .expect_err("two substring matches must be refused")
            .to_string();

        assert!(err.contains("several online devices match `--device mx`"));
        assert!(err.contains("MX Master 3S"));
        assert!(err.contains("MX Mechanical"));
    }

    #[test]
    fn a_unique_exact_name_wins_over_longer_matches() {
        let devices = vec![
            candidate("MX Master 3S for Mac", 0xb043),
            candidate("MX Master 3S", 0xb034),
        ];

        let (_, name) =
            select_named_device(&devices, "mx master 3s").expect("the exact name is chosen");

        assert_eq!(name, "MX Master 3S");
    }

    #[test]
    fn identical_names_stay_ambiguous() {
        let devices = vec![
            candidate("MX Master 3S", 0xb034),
            candidate("MX Master 3S", 0xb043),
        ];

        select_named_device(&devices, "MX Master 3S")
            .expect_err("two devices with one name must be refused");
    }

    #[test]
    fn a_unique_name_on_a_shared_route_is_refused() {
        // Two Bluetooth-direct devices with one vendor/product id share a
        // route, so the agent could act on either of them.
        let devices = vec![
            candidate("MX Master 3S", 0xb034),
            candidate("MX Master 3S (work)", 0xb034),
            candidate("G Pro", 0xc094),
        ];

        let err = select_named_device(&devices, "(work)")
            .expect_err("a route two devices share must be refused")
            .to_string();

        assert!(err.contains("several online devices share the route"));
        assert!(err.contains("MX Master 3S (work)"));
        assert!(!err.contains("G Pro"));
        let (_, name) = select_named_device(&devices, "g pro").expect("a route of its own");
        assert_eq!(name, "G Pro");
    }

    #[test]
    fn unresolved_receiver_route_is_retained_with_missing_receiver_metadata() {
        let inventory = inventory(0xc53f, None, vec![paired(1, "G604", true)]);
        let candidates = online_candidates(&inventory);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, "G604");
        assert_eq!(
            candidates[0].route,
            CandidateRoute::MissingReceiverId(MissingReceiverRoute {
                receiver_name: "Test device".into(),
                vendor_id: 0x046d,
                product_id: 0xc53f,
                slot: 1,
            })
        );
    }

    #[test]
    fn named_selection_reports_actionable_error_for_online_device_missing_receiver_id() {
        let inventories = [
            inventory(0xc53f, None, vec![paired(1, "G604", true)]),
            inventory(
                0xc548,
                Some("bolt-uid"),
                vec![paired(1, "MX Master 3S", true)],
            ),
        ];
        let devices = online_candidates_from(&inventories);

        let err = select_named_device(&devices, "g604")
            .expect_err("online device without receiver UID must report missing route")
            .to_string();

        assert!(err.contains("`G604` is online at slot 1"), "{err}");
        assert!(err.contains("046d:c53f"), "{err}");
        assert!(err.contains("unique ID could not be read"), "{err}");
        assert!(err.contains("openlogi list"), "{err}");
        assert!(!err.contains("no online device matches"), "{err}");

        // Unrelated routable devices remain selectable.
        let (route, name) =
            select_named_device(&devices, "mx master 3s").expect("other device still resolves");
        assert_eq!(name, "MX Master 3S");
        assert_eq!(
            route,
            DeviceRoute::Bolt {
                receiver_uid: "bolt-uid".into(),
                slot: 1,
            }
        );

        // Agent-inventory selection (`diag host-switch`) shares the same error.
        let host_switch_err = select_inventory_device(&inventories, "G604")
            .expect_err("inventory selection must report missing receiver ID")
            .to_string();
        assert!(
            host_switch_err.contains("`G604` is online at slot 1"),
            "{host_switch_err}"
        );
        assert!(
            host_switch_err.contains("unique ID could not be read"),
            "{host_switch_err}"
        );
    }

    #[test]
    fn missing_route_device_participates_in_ambiguity_and_never_switches_to_another() {
        let same_name = online_candidates_from(&[
            inventory(0xc53f, None, vec![paired(1, "G604", true)]),
            inventory(
                0xb024,
                None,
                vec![paired(DIRECT_DEVICE_INDEX, "G604", true)],
            ),
        ]);
        let err = select_named_device(&same_name, "G604")
            .expect_err("two online G604s must stay ambiguous")
            .to_string();
        assert!(
            err.contains("several online devices match `--device G604`"),
            "{err}"
        );
        assert!(err.contains("receiver ID unavailable"), "{err}");
        assert!(err.contains("direct 046d:b024"), "{err}");

        let prefix_match = online_candidates_from(&[
            inventory(0xc53f, None, vec![paired(1, "G604", true)]),
            inventory(0xc547, Some("ls-uid"), vec![paired(2, "G502 X Plus", true)]),
        ]);
        let err = select_named_device(&prefix_match, "G")
            .expect_err("unroutable match must not be dropped to pick another device")
            .to_string();
        assert!(
            err.contains("several online devices match `--device G`"),
            "{err}"
        );
        assert!(err.contains("G604"), "{err}");
        assert!(err.contains("G502 X Plus"), "{err}");

        let exact_missing = online_candidates_from(&[
            inventory(0xc53f, None, vec![paired(1, "G604", true)]),
            inventory(
                0xb024,
                None,
                vec![paired(DIRECT_DEVICE_INDEX, "G604 LIGHTSPEED", true)],
            ),
        ]);
        let err = select_named_device(&exact_missing, "G604")
            .expect_err("exact match without safe route must fail instead of falling back")
            .to_string();
        assert!(err.contains("`G604` is online at slot 1"), "{err}");
        assert!(err.contains("unique ID could not be read"), "{err}");
    }

    #[test]
    fn unfiltered_fallback_reports_missing_route_when_only_unroutable_devices_are_online() {
        let single =
            online_candidates_from(&[inventory(0xc53f, None, vec![paired(1, "G604", true)])]);
        let err = select_first_routable(&single)
            .expect_err("sole online device without route must fail")
            .to_string();
        assert!(err.contains("`G604` is online at slot 1"), "{err}");
        assert!(err.contains("unique ID could not be read"), "{err}");

        let multiple = online_candidates_from(&[inventory(
            0xc53f,
            None,
            vec![paired(1, "G604", true), paired(2, "G915", true)],
        )]);
        let err = select_first_routable(&multiple)
            .expect_err("multiple unroutable devices must report missing receiver ID")
            .to_string();
        assert!(err.contains("none has a safe route"), "{err}");
        assert!(err.contains("G604"), "{err}");
        assert!(err.contains("G915"), "{err}");
    }

    #[test]
    fn receiver_route_retains_uid_and_slot() {
        let inventory = inventory(
            0xc547,
            Some("receiver-uid"),
            vec![paired(4, "G502 X Plus", true)],
        );
        let candidates = online_candidates(&inventory);

        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].name, "G502 X Plus");
        assert_eq!(
            candidates[0].route,
            CandidateRoute::Resolved(DeviceRoute::Unifying {
                receiver_uid: "receiver-uid".into(),
                slot: 4,
            })
        );
    }

    #[test]
    fn direct_route_retains_direct_device_index() {
        let inventory = inventory(
            0xc095,
            None,
            vec![paired(DIRECT_DEVICE_INDEX, "G502 X Plus", true)],
        );
        let candidates = online_candidates(&inventory);

        assert_eq!(candidates.len(), 1);
        assert_eq!(
            candidates[0].route,
            CandidateRoute::Resolved(DeviceRoute::Direct {
                vendor_id: 0x046d,
                product_id: 0xc095,
            })
        );
        assert_eq!(
            candidates[0]
                .route
                .resolved()
                .expect("direct route resolved")
                .device_index(),
            DIRECT_DEVICE_INDEX
        );
    }

    #[test]
    fn offline_device_is_ignored() {
        let inventory = inventory(
            0xc547,
            Some("receiver-uid"),
            vec![paired(2, "G502 X Plus", false)],
        );

        assert!(online_candidates(&inventory).is_empty());
    }

    #[test]
    fn agent_inventory_selection_skips_offline_devices() {
        let inventories = [inventory(
            0xc547,
            Some("receiver-uid"),
            vec![
                paired(1, "MX Master 3S", false),
                paired(2, "MX Master 3S", true),
            ],
        )];

        let (route, name) =
            select_inventory_device(&inventories, "master").expect("the online device matches");

        assert_eq!(name, "MX Master 3S");
        assert_eq!(
            route,
            DeviceRoute::Unifying {
                receiver_uid: "receiver-uid".into(),
                slot: 2,
            }
        );
    }

    fn inventory(
        product_id: u16,
        unique_id: Option<&str>,
        paired: Vec<PairedDevice>,
    ) -> DeviceInventory {
        DeviceInventory {
            receiver: ReceiverInfo {
                name: "Test device".into(),
                vendor_id: 0x046d,
                product_id,
                unique_id: unique_id.map(str::to_string),
            },
            paired,
        }
    }

    fn paired(slot: u8, name: &str, online: bool) -> PairedDevice {
        PairedDevice {
            slot,
            codename: Some(name.into()),
            wpid: None,
            kind: DeviceKind::Mouse,
            online,
            battery: None,
            model_info: None,
            capabilities: Some(Capabilities::default()),
            settings_revision: 0,
            hidpp10: false,
        }
    }
}
