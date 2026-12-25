//! The virtual gamepads the orchestrator asks the agent to keep.

use openlogi_core::binding::VIRTUAL_GAMEPAD_SUPPORTED;

use super::*;

fn haptic(mut device: AgentDevice) -> AgentDevice {
    device.capabilities = Some(Capabilities {
        haptic_feedback: true,
        ..Capabilities::presumed_from_kind(DeviceKind::Mouse)
    });
    device
}

/// A pad stands for every mouse that switches one on, and rumbles that
/// mouse only while it is online with a haptic motor and its rumble is on.
#[test]
fn each_switched_on_mouse_gets_a_pad_that_rumbles_it() {
    let mut config = Config::default();
    for key in ["mx4", "asleep", "silent", "motorless"] {
        config.set_virtual_gamepad(key, true);
    }
    config.set_gamepad_rumble("silent", false);
    config.set_gamepad_button("off", ButtonId::Back, None);
    let mut orch = orchestrator(config);
    orch.devices = vec![
        haptic(dev("mx4", 1, true)),
        haptic(dev("asleep", 2, false)),
        haptic(dev("silent", 3, true)),
        dev("motorless", 4, true),
        haptic(dev("off", 5, true)),
    ];

    let plans = orch.gamepad_plans();

    if !VIRTUAL_GAMEPAD_SUPPORTED {
        assert!(plans.is_empty(), "{plans:?}");
        return;
    }
    let rumble = |key: &str| {
        plans
            .iter()
            .find(|plan| plan.device_key == key)
            .map(|plan| plan.rumble.clone())
    };
    assert_eq!(plans.len(), 4, "{plans:?}");
    assert_eq!(rumble("mx4"), Some(dev("mx4", 1, true).route));
    assert_eq!(rumble("asleep"), Some(None));
    assert_eq!(rumble("silent"), Some(None));
    assert_eq!(rumble("motorless"), Some(None));
    assert_eq!(rumble("off"), None, "a mouse that never switched one on");
}

/// When a haptic mouse is paired on more than one route (for example an
/// offline Bolt slot sorting ahead of an online Bluetooth-direct connection),
/// both the Actions Ring and virtual gamepad rumble must pick the online copy
/// instead of silently dropping haptics.
#[test]
fn multi_route_haptic_mouse_prefers_online_copy_for_ring_and_rumble() {
    let mut config = Config::default();
    config.set_virtual_gamepad("mx4", true);
    let mut orch = orchestrator(config);
    let offline_bolt = haptic(dev("mx4", 2, false));
    let mut online_bt = haptic(dev("mx4", DIRECT_DEVICE_INDEX, true));
    online_bt.route = Some(DeviceRoute::Direct {
        vendor_id: 0x046d,
        product_id: 0xb042,
    });
    let expected_route = online_bt.route.clone();
    orch.devices = vec![offline_bolt, online_bt];

    let session = orch
        .action_ring_session(Some("mx4"), None)
        .expect("default action_ring config enables the ring with haptics");
    assert_eq!(session.haptic_route, expected_route);

    if VIRTUAL_GAMEPAD_SUPPORTED {
        let plans = orch.gamepad_plans();
        let rumble = plans
            .iter()
            .find(|plan| plan.device_key == "mx4")
            .map(|plan| plan.rumble.clone());
        assert_eq!(rumble, Some(expected_route));
    }
}

#[test]
fn action_ring_session_omits_haptics_when_disabled_offline_or_unsupported() {
    let mut config = Config::default();
    config.set_action_ring_haptics("disabled", false);
    let mut orch = orchestrator(config);
    orch.devices = vec![
        haptic(dev("disabled", 1, true)),
        haptic(dev("offline", 2, false)),
        dev("motorless", 3, true),
    ];

    for key in ["disabled", "offline", "motorless"] {
        let session = orch
            .action_ring_session(Some(key), None)
            .expect("ring remains usable even without haptics");
        assert_eq!(
            session.haptic_route, None,
            "device {key} must not play haptics"
        );
    }
}
