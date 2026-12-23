"""Smoke test of the integration on a real Home Assistant core, against the fake lamp.

The unit tests in ``tests/`` run against hand-written Home Assistant stubs, so
they cannot notice a wrong assumption about Home Assistant itself.  This file
loads the integration into a real core: config entry setup, entity state from
pushes, the power-switch option, service calls, diagnostics, the options flow
and unload.  It talks only to the in-process fake lamp.

It lives outside ``tests/`` because the stubs there replace ``homeassistant``
in ``sys.modules``.  Run it in an environment that has Home Assistant, on the
Python version your Home Assistant runs (3.14 for Home Assistant 2026.x):

    uv venv --python 3.14 .venv-ha
    uv pip install --python .venv-ha/bin/python pytest-homeassistant-custom-component
    .venv-ha/bin/python -m pytest tests_real_ha
"""

from __future__ import annotations

import asyncio
import functools
import json
import time
from typing import TYPE_CHECKING
from unittest.mock import patch

import pytest
from homeassistant.config_entries import ConfigEntryState
from pytest_homeassistant_custom_component.common import MockConfigEntry
from tests.fake_lamp import DEV_ID, KEY, FakeLamp

from custom_components.ha_ledvance_lights.const import DOMAIN
from custom_components.ha_ledvance_lights.diagnostics import async_get_config_entry_diagnostics
from custom_components.ha_ledvance_lights.tuya import Timing, TuyaConnection

if TYPE_CHECKING:
    from homeassistant.core import HomeAssistant

FAST = Timing(
    connect_timeout=1.0,
    io_timeout=0.5,
    heartbeat_interval=0.1,
    silence_timeout=0.7,
    resync_every=3,
    ack_timeout=0.6,
    command_wait=0.8,
    retry_first=0.05,
    retry_fast=0.1,
    fast_window=0.3,
    retry_growth=2.0,
    retry_max=0.4,
    stable_after=30.0,
    boost_interval=0.05,
    boost_connect_timeout=0.5,
    proven_version_tries=2,
)
ENTITY = "light.ledvance_light_test"


@pytest.fixture(autouse=True)
def _enable(enable_custom_integrations, socket_enabled):
    yield


async def until(predicate, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        await asyncio.sleep(0.02)
    return predicate()


def make_entry(hass, version="3.3", options=None):
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Ledvance Light test",
        unique_id=DEV_ID,
        data={
            "ip_address": "127.0.0.1",
            "device_id": DEV_ID,
            "local_key": KEY.decode(),
            "protocol_version": version,
        },
        options=options or {},
    )
    entry.add_to_hass(hass)
    return entry


def patched(lamp):
    return patch(
        "custom_components.ha_ledvance_lights.coordinator.TuyaConnection",
        functools.partial(TuyaConnection, port=lamp.port, timing=FAST),
    )


def state(hass):
    found = hass.states.get(ENTITY)
    return found.state if found else None


async def test_full_lifecycle(hass: HomeAssistant):
    with FakeLamp("3.3") as lamp, patched(lamp):
        hass.states.async_set("switch.relay", "on")
        entry = make_entry(hass, options={"power_entity": "switch.relay"})
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.state is ConfigEntryState.LOADED

        # State arrives from the lamp without any poll.
        assert await until(lambda: state(hass) == "on")
        attrs = hass.states.get(ENTITY).attributes
        assert attrs["color_mode"] == "color_temp"
        assert attrs["brightness"] == 126

        # Push from the lamp shows up at once.
        lamp.push({"20": False})
        assert await until(lambda: state(hass) == "off")

        # Lamp loses power: unavailable; relay off -> on: picked up again.
        lamp.power_off()
        hass.states.async_set("switch.relay", "off")
        assert await until(lambda: state(hass) == "unavailable")
        lamp.power_on()
        hass.states.async_set("switch.relay", "on")
        assert await until(lambda: state(hass) == "off")

        # Everything so far only read from the lamp.
        assert lamp.controls == []

        # Commands travel over the same connection.
        connections = lamp.connections
        await hass.services.async_call("light", "turn_on", {"entity_id": ENTITY}, blocking=True)
        assert await until(lambda: lamp.controls == [{"20": True}])
        assert await until(lambda: state(hass) == "on")
        await hass.services.async_call(
            "light", "turn_on", {"entity_id": ENTITY, "hs_color": (120, 100)}, blocking=True
        )
        assert await until(lambda: len(lamp.controls) == 2)
        assert lamp.controls[1]["21"] == "colour"
        assert "22" not in lamp.controls[1]
        assert await until(lambda: hass.states.get(ENTITY).attributes["color_mode"] == "hs")
        assert lamp.connections == connections

        # Diagnostics is JSON and hides the key.
        diagnostics = await async_get_config_entry_diagnostics(hass, entry)
        json.dumps(diagnostics)
        assert diagnostics["config_entry"]["local_key"] == "**REDACTED**"
        assert diagnostics["health"]["connected"] is True
        # The relay switching earlier in this test is remembered as outages.
        outages = diagnostics["health"]["outages"]
        assert outages and all(outage["restored_at"] for outage in outages)
        assert {"power relay switched off", "power relay switched on"} & {
            outage["reason"] for outage in outages
        }

        # Options flow: clear the power switch -> entry reloads and reconnects.
        result = await hass.config_entries.options.async_init(entry.entry_id)
        assert result["type"] == "form" and result["step_id"] == "init"
        result = await hass.config_entries.options.async_configure(result["flow_id"], user_input={})
        assert result["type"] == "create_entry"
        await hass.async_block_till_done()
        assert entry.options == {}
        assert entry.state is ConfigEntryState.LOADED
        assert await until(lambda: state(hass) == "on")
        assert len(lamp.controls) == 2  # the reload did not re-send anything

        # Unload closes the socket.
        assert await hass.config_entries.async_unload(entry.entry_id)
        await hass.async_block_till_done()
        assert await until(lambda: lamp.closed == lamp.connections)
        assert state(hass) == "unavailable"


async def test_setup_does_not_wait_for_an_unpowered_lamp(hass: HomeAssistant):
    with FakeLamp("3.3") as lamp, patched(lamp):
        lamp.power_off()
        entry = make_entry(hass)
        started = time.monotonic()
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        assert time.monotonic() - started < 2
        assert entry.state is ConfigEntryState.LOADED  # not "Failed setup, will retry"
        assert state(hass) == "unavailable"
        lamp.power_on()
        assert await until(lambda: state(hass) == "on")
        assert lamp.controls == []
        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_detected_version_is_cached_without_a_reload_loop(hass: HomeAssistant):
    with FakeLamp("3.3") as lamp, patched(lamp):
        entry = make_entry(hass, version="3.4")
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        assert await until(lambda: state(hass) == "on", timeout=8)
        assert entry.data["protocol_version"] == "3.3"
        connections = lamp.connections
        await asyncio.sleep(0.5)
        await hass.async_block_till_done()
        assert lamp.connections == connections  # no reload, no reconnect
        assert entry.state is ConfigEntryState.LOADED
        assert await hass.config_entries.async_unload(entry.entry_id)


async def test_rapid_mode_switches_keep_the_active_level(hass: HomeAssistant):
    """Check the final command at the lamp, beyond the optimistic HA state."""
    with FakeLamp("3.3") as lamp, patched(lamp):
        lamp.dps.update({"21": "colour", "22": 770, "24": "00b403e800f6"})
        entry = make_entry(hass)
        assert await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        try:
            assert await until(lambda: state(hass) == "on")

            async def change(**values):
                await hass.services.async_call(
                    "light", "turn_on", {"entity_id": ENTITY, **values}, blocking=True
                )

            for _ in range(4):
                await change(color_temp_kelvin=4600)
                await change(brightness=61)
                await change(hs_color=(180, 100))
            assert await until(lambda: bool(lamp.controls))
            assert lamp.controls == [{"20": True, "21": "colour", "24": "00b403e800f6"}]
            assert hass.states.get(ENTITY).attributes["brightness"] == 60
            await change(hs_color=(120, 100))
            await change(color_temp_kelvin=4600, brightness=61)
            assert await until(lambda: len(lamp.controls) == 2)
            assert lamp.controls[-1] == {"20": True, "21": "white", "22": 246, "23": 500}
            assert hass.states.get(ENTITY).attributes["brightness"] == 60
        finally:
            await hass.config_entries.async_unload(entry.entry_id)
            await hass.async_block_till_done()
