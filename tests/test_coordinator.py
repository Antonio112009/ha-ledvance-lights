"""Tests for the Ledvance Lights coordinator.

The lamp connection is mocked here; these tests cover what the coordinator
adds on top of it: publishing pushed state, optimistic updates, debouncing,
command failures, the power-switch option and the start/stop lifecycle.
The connection itself is tested against a fake lamp in test_connection.py.
"""

from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from custom_components.ha_ledvance_lights.const import (
    CONF_POWER_ENTITY,
    DP_BRIGHTNESS,
    DP_COLOR_HSV,
    DP_COLOR_TEMP,
    DP_MODE,
    DP_POWER,
    DP_SCENE_NUM,
    POWER_ON_BOOST_SECONDS,
)
from custom_components.ha_ledvance_lights.tuya import TuyaCommandError

LAMP_STATE = {
    "20": True,
    "21": "white",
    "22": 500,
    "23": 500,
    "24": "00b401f40320",
    "26": 1,
}


def _make_coordinator(mock_entry_data, options=None):
    """Create a LedvanceDataUpdateCoordinator with a mocked lamp connection."""
    mock_entry = MagicMock()
    mock_entry.data = dict(mock_entry_data)
    mock_entry.options = options or {}
    mock_entry.title = "Ledvance Light qwer"

    mock_hass = MagicMock()

    connection = MagicMock()
    connection.connected = True
    connection.dps = dict(LAMP_STATE)
    connection.name = "Ledvance Light qwer (192.168.1.100)"
    connection.address = "192.168.1.100"
    connection.async_set_dps = AsyncMock()
    connection.async_request_status = AsyncMock()
    connection.run = MagicMock(return_value="run-coroutine")

    with patch(
        "custom_components.ha_ledvance_lights.coordinator.TuyaConnection",
        return_value=connection,
    ) as connection_cls:
        from custom_components.ha_ledvance_lights.coordinator import (
            LedvanceDataUpdateCoordinator,
        )

        coordinator = LedvanceDataUpdateCoordinator(mock_hass, mock_entry)
        coordinator.connection_kwargs = connection_cls.call_args.kwargs
        coordinator.async_set_updated_data = MagicMock(
            side_effect=lambda data: setattr(coordinator, "data", data)
        )
        coordinator.async_update_listeners = MagicMock()
        # Pre-populate data so optimistic updates work
        coordinator.data = dict(LAMP_STATE)
        return coordinator


async def _flush_debounce(coordinator) -> None:
    """Wait for the debounce timer to fire and the command to be sent."""
    if coordinator._debounce_task is not None:
        await coordinator._debounce_task


class TestAsyncTurnOnWithAttrs:
    """Tests for the async_turn_on_with_attrs method (debounced)."""

    @pytest.mark.asyncio
    async def test_brightness_only_white_mode(self, mock_entry_data):
        """Test setting brightness in white mode sends DP22."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(brightness=500)
        await _flush_debounce(coordinator)

        coordinator.connection.async_set_dps.assert_awaited_once()
        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_POWER)] is True
        assert dps[str(DP_BRIGHTNESS)] == 500

    @pytest.mark.asyncio
    async def test_color_temp(self, mock_entry_data):
        """Test setting color temperature sets mode to white."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(color_temp=750)
        await _flush_debounce(coordinator)

        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_POWER)] is True
        assert dps[str(DP_MODE)] == "white"
        assert dps[str(DP_COLOR_TEMP)] == 750

    @pytest.mark.asyncio
    async def test_color_temp_with_brightness(self, mock_entry_data):
        """Test setting color temperature with brightness."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(color_temp=750, brightness=300)
        await _flush_debounce(coordinator)

        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_POWER)] is True
        assert dps[str(DP_MODE)] == "white"
        assert dps[str(DP_COLOR_TEMP)] == 750
        assert dps[str(DP_BRIGHTNESS)] == 300

    @pytest.mark.asyncio
    async def test_hsv_color(self, mock_entry_data):
        """Test setting HSV color sets mode to colour."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(hsv_hex="007803e803e8")
        await _flush_debounce(coordinator)

        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_POWER)] is True
        assert dps[str(DP_MODE)] == "colour"
        assert dps[str(DP_COLOR_HSV)] == "007803e803e8"

    @pytest.mark.asyncio
    async def test_hsv_does_not_send_dp_brightness(self, mock_entry_data):
        """Test that DP_BRIGHTNESS is NOT sent when HSV is set.

        Ledvance devices switch to white mode when DP22 is sent in colour mode.
        Brightness in colour mode is encoded in the V component of HSV hex.
        """
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(hsv_hex="007803e803e8", brightness=500)
        await _flush_debounce(coordinator)

        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_MODE)] == "colour"
        assert dps[str(DP_COLOR_HSV)] == "007803e803e8"
        # DP_BRIGHTNESS must NOT be sent — it triggers white mode on Ledvance
        assert str(DP_BRIGHTNESS) not in dps

    @pytest.mark.asyncio
    async def test_scene_num(self, mock_entry_data):
        """Test setting scene number (takes priority over hsv/color_temp)."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(scene_num=2)
        await _flush_debounce(coordinator)

        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_POWER)] is True
        assert dps[str(DP_SCENE_NUM)] == 2
        assert str(DP_MODE) not in dps
        assert str(DP_COLOR_HSV) not in dps

    @pytest.mark.asyncio
    async def test_scene_takes_priority_over_hsv(self, mock_entry_data):
        """Test that scene_num takes priority when both scene and hsv are set."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(scene_num=3, hsv_hex="007803e803e8")
        await _flush_debounce(coordinator)

        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_SCENE_NUM)] == 3
        assert str(DP_COLOR_HSV) not in dps
        assert str(DP_MODE) not in dps

    @pytest.mark.asyncio
    async def test_no_attrs_just_power_on(self, mock_entry_data):
        """Test turning on with no attributes sets only power."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs()
        await _flush_debounce(coordinator)

        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps == {str(DP_POWER): True}

    @pytest.mark.asyncio
    async def test_optimistic_update_immediate(self, mock_entry_data):
        """Test that optimistic update is applied immediately (before debounce)."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(brightness=500)

        # Optimistic update should fire immediately, not after debounce.
        coordinator.async_set_updated_data.assert_called_once()
        updated = coordinator.async_set_updated_data.call_args[0][0]
        assert updated[str(DP_POWER)] is True
        assert updated[str(DP_BRIGHTNESS)] == 500

        # Device command hasn't been sent yet (still debouncing).
        coordinator.connection.async_set_dps.assert_not_awaited()

        # After debounce, device gets the command.
        await _flush_debounce(coordinator)
        coordinator.connection.async_set_dps.assert_awaited_once()


class TestDebounceCoalescing:
    """Tests that rapid calls are coalesced into a single device command."""

    @pytest.mark.asyncio
    async def test_rapid_brightness_changes_coalesce(self, mock_entry_data):
        """Test that multiple rapid brightness changes send only the last value."""
        coordinator = _make_coordinator(mock_entry_data)

        # Simulate rapid slider drags — no await between calls.
        await coordinator.async_turn_on_with_attrs(brightness=100)
        await coordinator.async_turn_on_with_attrs(brightness=300)
        await coordinator.async_turn_on_with_attrs(brightness=800)

        # Only the last debounce task should fire.
        await _flush_debounce(coordinator)

        # Device should receive exactly ONE command with the final brightness.
        coordinator.connection.async_set_dps.assert_awaited_once()
        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_BRIGHTNESS)] == 800

    @pytest.mark.asyncio
    async def test_mode_switch_then_brightness_coalesce(self, mock_entry_data):
        """Test that mode switch + brightness change merge into one command."""
        coordinator = _make_coordinator(mock_entry_data)

        # Switch to colour mode, then immediately change brightness.
        await coordinator.async_turn_on_with_attrs(hsv_hex="007803e803e8")
        await coordinator.async_turn_on_with_attrs(brightness=600)

        await _flush_debounce(coordinator)

        # Single merged command should have both mode + brightness.
        coordinator.connection.async_set_dps.assert_awaited_once()
        dps = coordinator.connection.async_set_dps.await_args[0][0]
        assert dps[str(DP_MODE)] == "colour"
        assert dps[str(DP_COLOR_HSV)] == "007803e80258"
        assert str(DP_BRIGHTNESS) not in dps

    async def test_rapid_rgb_white_round_trips(self, mock_entry_data):
        """Reproduce the card's split white/level commands with stale white brightness."""
        from custom_components.ha_ledvance_lights.light import LedvanceLight

        coordinator = _make_coordinator(mock_entry_data)
        coordinator.data.update({"21": "colour", "22": 770, "24": "00b403e800f4"})
        light = object.__new__(LedvanceLight)
        light.coordinator = coordinator
        level = light.brightness
        for _ in range(4):
            await light.async_turn_on(color_temp_kelvin=4600)
            await light.async_turn_on(brightness=61)
            await light.async_turn_on(hs_color=(180, 100))
        await _flush_debounce(coordinator)
        coordinator.connection.async_set_dps.assert_awaited_once_with(
            {"20": True, "21": "colour", "24": "00b403e800f6"}
        )
        assert light.brightness == level

    async def test_last_white_clears_colour_and_scene(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        await coordinator.async_turn_on_with_attrs(scene_num=3)
        await coordinator.async_turn_on_with_attrs(hsv_hex="007803e803e8")
        await coordinator.async_turn_on_with_attrs(color_temp=455, brightness=310)
        await _flush_debounce(coordinator)
        coordinator.connection.async_set_dps.assert_awaited_once_with(
            {"20": True, "21": "white", "22": 310, "23": 455}
        )

    async def test_power_off_cancels_unsent_turn_on(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        await coordinator.async_turn_on_with_attrs(hsv_hex="007803e803e8")
        await coordinator.async_turn_off()
        await _flush_debounce(coordinator)
        coordinator.connection.async_set_dps.assert_awaited_once_with({"20": False})
        assert not coordinator._pending_dps

    @pytest.mark.asyncio
    async def test_optimistic_updates_applied_for_each_call(self, mock_entry_data):
        """Test that optimistic updates fire for each call, not just the last."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on_with_attrs(brightness=100)
        await coordinator.async_turn_on_with_attrs(brightness=800)

        # Two optimistic updates should have been applied.
        assert coordinator.async_set_updated_data.call_count == 2

        await _flush_debounce(coordinator)


class TestAsyncTurnOff:
    """Tests for the async_turn_off method."""

    @pytest.mark.asyncio
    async def test_turn_off_sets_power_false(self, mock_entry_data):
        """Test that turn_off sets power DP to False."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_off()

        coordinator.connection.async_set_dps.assert_awaited_once_with({str(DP_POWER): False})

    @pytest.mark.asyncio
    async def test_turn_off_optimistic_update(self, mock_entry_data):
        """Test that turn_off applies optimistic update."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_off()

        coordinator.async_set_updated_data.assert_called_once()
        updated = coordinator.async_set_updated_data.call_args[0][0]
        assert updated[str(DP_POWER)] is False


class TestAsyncTurnOn:
    """Tests for the async_turn_on method (simple power on)."""

    @pytest.mark.asyncio
    async def test_turn_on_sets_power_true(self, mock_entry_data):
        """Test that turn_on sets power DP to True."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on()

        coordinator.connection.async_set_dps.assert_awaited_once_with({str(DP_POWER): True})

    @pytest.mark.asyncio
    async def test_turn_on_optimistic_update(self, mock_entry_data):
        """Test that turn_on applies optimistic update."""
        coordinator = _make_coordinator(mock_entry_data)

        await coordinator.async_turn_on()

        coordinator.async_set_updated_data.assert_called_once()
        updated = coordinator.async_set_updated_data.call_args[0][0]
        assert updated[str(DP_POWER)] is True


class TestCoordinatorBaseClass:
    """Diagnostics depends on the Timestamp coordinator variant."""

    def test_subclasses_timestamp_coordinator(self):
        """Diagnostics reads ``last_update_success_time``, which real HA only
        provides on TimestampDataUpdateCoordinator — the plain coordinator
        would make the diagnostics download crash with AttributeError.
        """
        from homeassistant.helpers.update_coordinator import (
            TimestampDataUpdateCoordinator,
        )

        from custom_components.ha_ledvance_lights.coordinator import (
            LedvanceDataUpdateCoordinator,
        )

        assert issubclass(LedvanceDataUpdateCoordinator, TimestampDataUpdateCoordinator)


def _state(value):
    state = MagicMock()
    state.state = value
    return state


def _power_event(old, new):
    event = MagicMock()
    event.data = {
        "old_state": _state(old) if old is not None else None,
        "new_state": _state(new) if new is not None else None,
    }
    return event


class TestConnectionSetup:
    """The coordinator hands the entry's settings to the connection."""

    def test_connection_gets_entry_settings(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        kwargs = coordinator.connection_kwargs
        assert kwargs["address"] == mock_entry_data["ip_address"]
        assert kwargs["dev_id"] == mock_entry_data["device_id"]
        assert kwargs["local_key"] == mock_entry_data["local_key"]
        assert kwargs["version"] == mock_entry_data["protocol_version"]

    def test_is_push_based_with_no_polling_interval(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        assert coordinator.update_interval is None

    def test_start_runs_the_connection_in_the_background(self, mock_entry_data):
        """Setup must not wait for a lamp that may have no power."""
        coordinator = _make_coordinator(mock_entry_data)
        coordinator.async_start()
        create = coordinator.config_entry.async_create_background_task
        create.assert_called_once()
        assert create.call_args[0][1] == "run-coroutine"
        coordinator.connection.async_set_dps.assert_not_awaited()

    def test_connected_mirrors_the_connection(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        assert coordinator.connected is True
        coordinator.connection.connected = False
        assert coordinator.connected is False


class TestPushedState:
    """State pushed by the lamp is published immediately."""

    def test_status_push_becomes_coordinator_data(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        coordinator.connection_kwargs["on_status"]({**LAMP_STATE, "22": 900})
        assert coordinator.data["22"] == 900

    def test_pending_user_change_survives_a_push(self, mock_entry_data):
        """A slider being dragged must not jump back when the lamp reports old state."""
        coordinator = _make_coordinator(mock_entry_data)
        coordinator._pending_dps = {"22": 750}
        coordinator.connection_kwargs["on_status"]({**LAMP_STATE, "22": 500})
        assert coordinator.data["22"] == 750

    def test_connection_state_change_updates_listeners(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        coordinator.connection_kwargs["on_state"]()
        coordinator.async_update_listeners.assert_called_once()

    def test_detected_version_is_saved_to_the_entry(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        coordinator.connection_kwargs["on_version"]("3.5")
        update = coordinator.hass.config_entries.async_update_entry
        update.assert_called_once()
        assert update.call_args.kwargs["data"]["protocol_version"] == "3.5"
        assert update.call_args.kwargs["data"]["local_key"] == mock_entry_data["local_key"]

    def test_unchanged_version_is_not_rewritten(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        coordinator.connection_kwargs["on_version"](mock_entry_data["protocol_version"])
        coordinator.hass.config_entries.async_update_entry.assert_not_called()


class TestCommandFailure:
    """A command the lamp did not take must not leave a wrong state on screen."""

    @pytest.mark.asyncio
    async def test_failed_power_command_raises_and_reverts(self, mock_entry_data):
        from homeassistant.exceptions import HomeAssistantError

        coordinator = _make_coordinator(mock_entry_data)
        coordinator.connection.async_set_dps.side_effect = TuyaCommandError("lamp is offline")

        with pytest.raises(HomeAssistantError, match="lamp is offline"):
            await coordinator.async_turn_off()

        assert coordinator.data[str(DP_POWER)] is True  # back to what the lamp reported

    @pytest.mark.asyncio
    async def test_failed_debounced_command_reverts_without_raising(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        coordinator.connection.async_set_dps.side_effect = TuyaCommandError("no ack")

        await coordinator.async_turn_on_with_attrs(brightness=900)
        assert coordinator.data[str(DP_BRIGHTNESS)] == 900  # optimistic
        await _flush_debounce(coordinator)

        assert coordinator.data[str(DP_BRIGHTNESS)] == 500  # reverted
        coordinator.connection.async_set_dps.assert_awaited_once()  # and not retried

    @pytest.mark.asyncio
    async def test_successful_command_does_not_query_the_lamp(self, mock_entry_data):
        """The lamp confirms with a push; no follow-up poll is needed."""
        coordinator = _make_coordinator(mock_entry_data)
        await coordinator.async_turn_on()
        coordinator.connection.async_request_status.assert_not_awaited()


class TestExplicitRefresh:
    """homeassistant.update_entity asks the lamp for its status."""

    @pytest.mark.asyncio
    async def test_refresh_requests_status(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        result = await coordinator._async_update_data()
        coordinator.connection.async_request_status.assert_awaited_once()
        assert result == LAMP_STATE

    @pytest.mark.asyncio
    async def test_refresh_while_offline_fails_with_the_reason(self, mock_entry_data):
        from homeassistant.helpers.update_coordinator import UpdateFailed

        coordinator = _make_coordinator(mock_entry_data)
        coordinator.connection.async_request_status.side_effect = TuyaCommandError(
            "lamp is offline (timeout)"
        )
        with pytest.raises(UpdateFailed, match="timeout"):
            await coordinator._async_update_data()


class TestPowerSwitch:
    """The optional switch that feeds the lamp speeds up reconnecting."""

    OPTIONS = {CONF_POWER_ENTITY: "switch.studio_lights"}  # noqa: RUF012

    def test_no_subscription_without_the_option(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data)
        coordinator.hass.state_subscriptions = []
        coordinator.async_start()
        assert coordinator.power_entity_id is None
        assert coordinator.hass.state_subscriptions == []

    def test_start_subscribes_to_the_power_switch(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data, self.OPTIONS)
        coordinator.hass.state_subscriptions = []
        coordinator.async_start()
        entity_ids, _action = coordinator.hass.state_subscriptions[0]
        assert entity_ids == ["switch.studio_lights"]

    def test_switch_on_starts_fast_reconnect(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data, self.OPTIONS)
        coordinator._handle_power_event(_power_event("off", "on"))
        # A socket that survived the power cut is stale: close it, then retry fast.
        coordinator.connection.drop.assert_called_once()
        coordinator.connection.boost.assert_called_once_with(POWER_ON_BOOST_SECONDS, power_on=True)

    def test_switch_becoming_known_as_on_does_not_drop_a_live_socket(self, mock_entry_data):
        """After an HA restart the switch goes unknown -> on; the lamp never lost power."""
        coordinator = _make_coordinator(mock_entry_data, self.OPTIONS)
        coordinator._handle_power_event(_power_event("unavailable", "on"))
        coordinator.connection.drop.assert_not_called()
        coordinator.connection.boost.assert_called_once()

    def test_switch_off_closes_the_socket_at_once(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data, self.OPTIONS)
        coordinator._handle_power_event(_power_event("on", "off"))
        coordinator.connection.drop.assert_called_once_with("power relay switched off")
        coordinator.connection.boost.assert_not_called()

    @pytest.mark.parametrize(
        ("old", "new"), [("on", "on"), ("off", "off"), ("on", "unavailable"), ("on", None)]
    )
    def test_other_transitions_are_ignored(self, mock_entry_data, old, new):
        coordinator = _make_coordinator(mock_entry_data, self.OPTIONS)
        coordinator._handle_power_event(_power_event(old, new))
        coordinator.connection.drop.assert_not_called()
        coordinator.connection.boost.assert_not_called()

    def test_power_events_never_send_a_command(self, mock_entry_data):
        """Reconnecting must only ever read from the lamp."""
        coordinator = _make_coordinator(mock_entry_data, self.OPTIONS)
        for old, new in (("off", "on"), ("on", "off"), ("unknown", "on")):
            coordinator._handle_power_event(_power_event(old, new))
        coordinator.connection.async_set_dps.assert_not_called()


class TestShutdown:
    """Unloading stops everything the coordinator started."""

    @pytest.mark.asyncio
    async def test_shutdown_cancels_the_connection_and_pending_command(self, mock_entry_data):
        coordinator = _make_coordinator(mock_entry_data, TestPowerSwitch.OPTIONS)
        coordinator.hass.state_subscriptions = []

        async def forever():
            await asyncio.Event().wait()

        run_task = asyncio.ensure_future(forever())
        coordinator.config_entry.async_create_background_task = MagicMock(return_value=run_task)
        coordinator.async_start()
        await coordinator.async_turn_on_with_attrs(brightness=300)  # leaves a debounce pending

        await coordinator.async_shutdown_device()

        assert run_task.cancelled()
        assert coordinator.hass.state_subscriptions == []
        assert coordinator._pending_dps == {}
        coordinator.connection.async_set_dps.assert_not_awaited()
