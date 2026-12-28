//! G604 format-3 assignments, independent of the host-mode remap table.

use std::str::FromStr;

use anyhow::{Context as _, Result, bail, ensure};
use openlogi_core::binding::{G604_LIGHTSPEED, KeyCombo};
use openlogi_hid::{ButtonDescriptor, OnboardProfileSector, special_code};

/// G1 and G2, the left and right click, cannot be assigned on either layer.
const PROTECTED_BUTTONS: usize = 2;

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
            usize::from(number) > PROTECTED_BUTTONS
                && G604_LIGHTSPEED.button_for_g_number(number).is_some(),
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

fn is_trigger(button: ButtonDescriptor) -> bool {
    matches!(
        button,
        ButtonDescriptor::SpecialFunction {
            code: special_code::G_SHIFT,
            ..
        }
    )
}

/// Refuses to remove the last G-Shift button while shifted actions depend on
/// it. G1 and G2 are protected, so `--bind` cannot clear their shifted actions
/// and moving the trigger is the only way out.
fn ensure_nothing_stranded(shifted: &[ButtonDescriptor]) -> Result<()> {
    let stranded: Vec<usize> = (1..)
        .zip(shifted)
        .filter(|(_, action)| **action != ButtonDescriptor::Disabled)
        .map(|(number, _)| number)
        .collect();
    let Some(first) = stranded.first() else {
        return Ok(());
    };
    let list = |separator: &str, format: fn(&usize) -> String| {
        stranded
            .iter()
            .map(format)
            .collect::<Vec<_>>()
            .join(separator)
    };
    let buttons = list(", ", |number| format!("G{number}"));
    if *first <= PROTECTED_BUTTONS {
        bail!(
            "removing the last G-Shift button would leave {buttons} without access to their shifted actions. Please \
             move G-Shift to another button (shifted G1 and G2 are protected and cannot be cleared)"
        );
    }
    let clear = list(" ", |number| format!("--bind shift:G{number}=disabled"));
    bail!(
        "removing the last G-Shift button would leave {buttons} without access to their shifted actions. Please \
         move G-Shift to another button, or clear them with {clear}"
    );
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
    if !primary[..slots].iter().copied().any(is_trigger) {
        if let Some(edit) = assignments
            .iter()
            .find(|edit| edit.shifted && edit.action != ButtonDescriptor::Disabled)
        {
            bail!(
                "shift:G{} needs a G-Shift button on the primary layer. Please add --bind G#=g-shift",
                edit.slot + 1
            );
        }
        // Without a trigger before the edit, stored shifted actions were
        // already dormant, so an unrelated edit keeps them as they are.
        if profile.buttons[..slots].iter().copied().any(is_trigger) {
            ensure_nothing_stranded(&shifted[..slots])?;
        }
    }
    for edit in assignments {
        if !is_trigger(primary[edit.slot]) || shifted[edit.slot] == ButtonDescriptor::Disabled {
            continue;
        }
        let number = edit.slot + 1;
        if seen.contains(&(true, edit.slot)) {
            bail!(
                "G{number} cannot hold G-Shift and have its own shifted action. Please \
                 choose another button for one of them"
            );
        }
        bail!(
            "G{number} cannot hold G-Shift while the profile stores a shifted action on it. Please \
             add --bind shift:G{number}=disabled to clear that action"
        );
    }
    profile.buttons = primary;
    profile.gshift_buttons = shifted;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shape found on a real G604: the shifted layer mirrors the primary
    /// one, and no button is a G-Shift trigger.
    fn dormant_mirror() -> OnboardProfileSector {
        let mut profile = OnboardProfileSector::g604_stock();
        profile.gshift_buttons = profile.buttons;
        profile
    }

    fn edit(profile: &mut OnboardProfileSector, binds: &[&str]) -> Result<()> {
        let edits: Vec<Assignment> = binds.iter().map(|s| s.parse().unwrap()).collect();
        apply(profile, &edits)
    }

    /// The refusal message, after checking that the profile kept every byte.
    fn refusal(profile: &OnboardProfileSector, binds: &[&str]) -> String {
        let mut edited = profile.clone();
        let error = edit(&mut edited, binds).expect_err("the edit must be refused");
        assert_eq!(edited.encode().unwrap(), profile.encode().unwrap());
        error.to_string()
    }

    #[test]
    fn primary_edits_preserve_a_dormant_shifted_layer() {
        let mut profile = dormant_mirror();
        let mut expected = profile.clone();
        expected.buttons[6] = ButtonDescriptor::KeyboardKey {
            modifiers: 1,
            usage: 6,
        };
        edit(&mut profile, &["G7=Ctrl+C"]).unwrap();
        assert_eq!(profile.encode().unwrap(), expected.encode().unwrap());
    }

    #[test]
    fn dormant_actions_can_be_cleared_one_at_a_time() {
        let mut profile = dormant_mirror();
        let mut expected = profile.clone();
        expected.gshift_buttons[3] = ButtonDescriptor::Disabled;
        expected.gshift_buttons[6] = ButtonDescriptor::Disabled;
        edit(&mut profile, &["shift:G4=disabled", "shift:G7=stock"]).unwrap();
        assert_eq!(profile.encode().unwrap(), expected.encode().unwrap());
    }

    #[test]
    fn a_new_shifted_action_still_needs_a_trigger() {
        for profile in [OnboardProfileSector::g604_stock(), dormant_mirror()] {
            let error = refusal(&profile, &["G7=Ctrl+C", "shift:G7=Ctrl+V"]);
            assert!(error.contains("shift:G7"), "{error}");
            assert!(error.contains("--bind G#=g-shift"), "{error}");
        }
    }

    #[test]
    fn a_trigger_on_a_stored_shifted_action_names_the_bind_that_clears_it() {
        let mut profile = dormant_mirror();
        let example = ["G4=g-shift", "G7=Ctrl+C", "shift:G7=Ctrl+V"];
        let error = refusal(&profile, &example);
        assert!(error.contains("add --bind shift:G4=disabled"), "{error}");

        let mut expected = profile.clone();
        expected.buttons[3] = ButtonDescriptor::g604_special(special_code::G_SHIFT);
        expected.gshift_buttons[3] = ButtonDescriptor::Disabled;
        expected.buttons[6] = ButtonDescriptor::KeyboardKey {
            modifiers: 1,
            usage: 6,
        };
        expected.gshift_buttons[6] = ButtonDescriptor::KeyboardKey {
            modifiers: 1,
            usage: 25,
        };
        let recovered = [&example[..], &["shift:G4=disabled"]].concat();
        edit(&mut profile, &recovered).unwrap();
        assert_eq!(profile.encode().unwrap(), expected.encode().unwrap());
    }

    #[test]
    fn a_requested_shifted_action_on_the_trigger_is_not_told_to_bind_it_twice() {
        let error = refusal(&dormant_mirror(), &["G4=g-shift", "shift:G4=Ctrl+V"]);
        assert!(error.contains("choose another button"), "{error}");
        assert!(!error.contains("shift:G4=disabled"), "{error}");
    }

    #[test]
    fn removing_the_last_trigger_cannot_strand_shifted_actions() {
        let mut profile = OnboardProfileSector::g604_stock();
        edit(
            &mut profile,
            &["G4=g-shift", "shift:G5=Ctrl+C", "shift:G7=Ctrl+V"],
        )
        .unwrap();
        let error = refusal(&profile, &["G4=stock", "shift:G5=disabled"]);
        assert!(error.contains("--bind shift:G7=disabled"), "{error}");
        assert!(!error.contains("shift:G5"), "{error}");

        // Moving the trigger, or clearing the layer with it, stays possible.
        let mut moved = profile.clone();
        edit(&mut moved, &["G4=stock", "G6=g-shift"]).unwrap();
        edit(
            &mut profile,
            &["G4=stock", "shift:G5=disabled", "shift:G7=disabled"],
        )
        .unwrap();
        assert_eq!(profile, OnboardProfileSector::g604_stock());
    }

    #[test]
    fn protected_shifted_clicks_are_not_offered_for_clearing() {
        let mut profile = dormant_mirror();
        edit(&mut profile, &["G4=g-shift", "shift:G4=disabled"]).unwrap();
        let error = refusal(&profile, &["G4=stock"]);
        assert!(error.contains("G1, G2"), "{error}");
        assert!(error.contains("move G-Shift to another button"), "{error}");
        assert!(!error.contains("=disabled"), "{error}");
    }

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
