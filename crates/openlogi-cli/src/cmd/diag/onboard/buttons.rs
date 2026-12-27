//! G604 format-3 assignments, independent of the host-mode remap table.

use std::str::FromStr;

use anyhow::{Context as _, Result, bail, ensure};
use openlogi_core::binding::{G604_LIGHTSPEED, KeyCombo};
use openlogi_hid::{ButtonDescriptor, OnboardProfileSector, special_code};

#[derive(Clone, Copy, Debug)]
pub(super) struct Assignment {
    shifted: bool,
    slot: usize,
    action: ButtonDescriptor,
}

impl FromStr for Assignment {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        let (button, action) = raw
            .split_once('=')
            .context("expected G7=Ctrl+C or shift:G7=Ctrl+C")?;
        let button = button.trim().to_ascii_lowercase();
        let shifted = button.starts_with("shift:");
        let number = button
            .strip_prefix("shift:")
            .unwrap_or(&button)
            .strip_prefix('g')
            .context("expected a G number")?
            .parse::<u8>()?;
        ensure!(
            number > 2 && G604_LIGHTSPEED.button_for_g_number(number).is_some(),
            "choose G3 through G13 (G1 and G2 are protected)"
        );
        let slot = usize::from(number - 1);
        let action = match action.trim().to_ascii_lowercase().as_str() {
            "stock" if shifted => OnboardProfileSector::g604_stock().gshift_buttons[slot],
            "stock" => OnboardProfileSector::g604_stock().buttons[slot],
            "disabled" => ButtonDescriptor::Disabled,
            "play-pause" => ButtonDescriptor::ConsumerControl(0x00cd),
            "middle" => ButtonDescriptor::MouseButton(4),
            "back" => ButtonDescriptor::MouseButton(8),
            "forward" => ButtonDescriptor::MouseButton(16),
            "g-shift" if shifted => bail!("G-Shift needs a primary button"),
            "g-shift" => ButtonDescriptor::g604_special(special_code::G_SHIFT),
            "dpi-shift" => ButtonDescriptor::g604_special(special_code::DPI_SHIFT),
            "dpi-up" => ButtonDescriptor::g604_special(special_code::DPI_UP),
            "dpi-down" => ButtonDescriptor::g604_special(special_code::DPI_DOWN),
            "cycle-dpi" => ButtonDescriptor::g604_special(special_code::CYCLE_DPI),
            "cycle-profile" => ButtonDescriptor::g604_special(special_code::CYCLE_PROFILE),
            "battery" => ButtonDescriptor::g604_special(special_code::BATTERY_INDICATOR),
            _ => shortcut(&action.parse().context("unknown action or shortcut")?),
        };
        Ok(Self {
            shifted,
            slot,
            action,
        })
    }
}

/// A hardware shortcut sends USB modifier bits on every OS, regardless of
/// which system wrote the profile. OpenLogi's IPC bits have a different order.
fn shortcut(combo: &KeyCombo) -> ButtonDescriptor {
    let modifiers = u8::from(combo.has_control())
        | (u8::from(combo.has_shift()) << 1)
        | (u8::from(combo.has_option()) << 2)
        | (u8::from(combo.has_super() || combo.has_command()) << 3);
    ButtonDescriptor::KeyboardKey {
        modifiers,
        usage: combo.key().code(),
    }
}

pub(super) fn apply(profile: &mut OnboardProfileSector, assignments: &[Assignment]) -> Result<()> {
    if assignments.is_empty() {
        return Ok(());
    }
    let mut primary = profile.buttons;
    let mut shifted = profile.gshift_buttons;
    let mut seen = std::collections::HashSet::new();
    for edit in assignments {
        ensure!(
            seen.insert((edit.shifted, edit.slot)),
            "duplicate assignment for G{} on the same layer",
            edit.slot + 1
        );
        let layer = if edit.shifted {
            &mut shifted
        } else {
            &mut primary
        };
        layer[edit.slot] = edit.action;
    }
    let slots = G604_LIGHTSPEED.slots.len();
    for click in [
        ButtonDescriptor::MouseButton(1),
        ButtonDescriptor::MouseButton(2),
    ] {
        ensure!(
            !profile.buttons[..slots].contains(&click) || primary[..slots].contains(&click),
            "cannot remove the last left or right click"
        );
    }
    let is_shift = |b: &ButtonDescriptor| {
        matches!(
            b,
            ButtonDescriptor::SpecialFunction {
                code: special_code::G_SHIFT,
                ..
            }
        )
    };
    if shifted[..slots]
        .iter()
        .any(|b| *b != ButtonDescriptor::Disabled)
    {
        ensure!(
            primary[..slots].iter().any(is_shift),
            "assign a primary G-Shift button for the shifted layer"
        );
    }
    for edit in assignments {
        ensure!(
            !is_shift(&primary[edit.slot]) || shifted[edit.slot] == ButtonDescriptor::Disabled,
            "G{} cannot hold G-Shift and have its own shifted action",
            edit.slot + 1
        );
    }
    profile.buttons = primary;
    profile.gshift_buttons = shifted;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_layers_preserve_every_other_byte() {
        let mut profile = OnboardProfileSector::g604_stock();
        let mut expected = profile.clone();
        expected.buttons[3] = ButtonDescriptor::g604_special(special_code::G_SHIFT);
        expected.buttons[6] = ButtonDescriptor::KeyboardKey {
            modifiers: 3,
            usage: 6,
        };
        expected.gshift_buttons[6] = ButtonDescriptor::KeyboardKey {
            modifiers: 12,
            usage: 25,
        };
        let edits =
            ["shift:G7=Super+Alt+V", "G4=g-shift", "G7=Ctrl+Shift+C"].map(|s| s.parse().unwrap());
        apply(&mut profile, &edits).unwrap();
        assert_eq!(profile.encode().unwrap(), expected.encode().unwrap());
        let reset = ["G4=stock", "G7=stock", "shift:G7=stock"].map(|s| s.parse().unwrap());
        apply(&mut profile, &reset).unwrap();
        assert_eq!(
            profile.encode().unwrap(),
            OnboardProfileSector::g604_stock().encode().unwrap()
        );
    }

    #[test]
    fn preserves_relocated_clicks_and_maps_media_to_the_consumer_page() {
        let mut profile = OnboardProfileSector::g604_stock();
        profile.buttons.swap(0, 4);
        assert!(apply(&mut profile, &["G5=disabled".parse().unwrap()]).is_err());
        apply(&mut profile, &["G9=play-pause".parse().unwrap()]).unwrap();
        assert_eq!(profile.buttons[8].encode(), [0x80, 3, 0, 0xcd]);
        assert_eq!(profile.buttons[4], ButtonDescriptor::MouseButton(1));
    }

    #[test]
    fn invalid_or_unreachable_assignments_leave_the_profile_unchanged() {
        for raw in [
            "G0=C",
            "G1=C",
            "shift:G2=D",
            "G14=F",
            "G17=F",
            "G3=Ctrl+",
            "shift:G7=g-shift",
            "G3=unknown",
        ] {
            assert!(raw.parse::<Assignment>().is_err(), "{raw}");
        }
        for pair in [
            ["G4=A", "g4=Ctrl+B"],
            ["shift:G5=C", "G3=D"],
            ["G5=g-shift", "shift:G5=D"],
        ] {
            let mut profile = OnboardProfileSector::g604_stock();
            let before = profile.encode().unwrap();
            assert!(apply(&mut profile, &pair.map(|s| s.parse().unwrap())).is_err());
            assert_eq!(profile.encode().unwrap(), before);
        }
    }
}
