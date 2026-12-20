"""Coordinator for Ledvance Lights.

The lamp is held on one persistent connection (see ``tuya/connection.py``).
State is pushed by the lamp and handed to Home Assistant the moment it
arrives; nothing is polled.  The coordinator owns the connection, applies
optimistic updates, debounces slider drags and watches the optional power
switch that feeds the lamp.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import STATE_OFF, STATE_ON
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.event import async_track_state_change_event
from homeassistant.helpers.update_coordinator import (
    TimestampDataUpdateCoordinator,
    UpdateFailed,
)

from .const import (
    CONF_DEVICE_ID,
    CONF_IP_ADDRESS,
    CONF_LOCAL_KEY,
    CONF_POWER_ENTITY,
    CONF_PROTOCOL_VERSION,
    DOMAIN,
    DP_BRIGHTNESS,
    DP_COLOR_HSV,
    DP_COLOR_TEMP,
    DP_MODE,
    DP_POWER,
    DP_SCENE_NUM,
    POWER_ON_BOOST_SECONDS,
)
from .tuya import TuyaCommandError, TuyaConnection

_LOGGER = logging.getLogger(__name__)

# Debounce delay: wait this long after the last change before sending to the
# device.  Rapid slider drags will coalesce into a single command.
_DEBOUNCE_SECONDS = 0.3

type LedvanceConfigEntry = ConfigEntry[LedvanceDataUpdateCoordinator]


class LedvanceDataUpdateCoordinator(TimestampDataUpdateCoordinator[dict[str, Any]]):
    """Hold the lamp connection and publish its state.

    Extends the Timestamp variant because diagnostics reads
    ``last_update_success_time``, which the plain coordinator lacks.
    """

    config_entry: LedvanceConfigEntry

    def __init__(self, hass: HomeAssistant, entry: LedvanceConfigEntry) -> None:
        """Initialize the coordinator.  Does not touch the network."""
        super().__init__(
            hass,
            _LOGGER,
            name=DOMAIN,
            update_interval=None,  # push-based: the lamp tells us when something changes
            config_entry=entry,
        )
        self.config_entry = entry

        self.connection = TuyaConnection(
            address=entry.data[CONF_IP_ADDRESS],
            dev_id=entry.data[CONF_DEVICE_ID],
            local_key=entry.data[CONF_LOCAL_KEY],
            version=entry.data.get(CONF_PROTOCOL_VERSION),
            name=entry.title,
            on_status=self._handle_status,
            on_state=self._handle_connection_state,
            on_version=self._handle_version,
        )
        self.power_entity_id: str | None = entry.options.get(CONF_POWER_ENTITY) or None

        self._run_task: asyncio.Task[None] | None = None
        self._unsub_power: Any = None

        # Debounce state: accumulates DPs from rapid calls, sends once settled.
        self._pending_dps: dict[str, Any] = {}
        self._debounce_task: asyncio.Task[None] | None = None
        self._debounce_generation: int = 0
        self._command_lock = asyncio.Lock()

    # ── Lifecycle ───────────────────────────────────────────────────────────

    @property
    def connected(self) -> bool:
        """Return True while the lamp connection is up."""
        return self.connection.connected

    @callback
    def async_start(self) -> None:
        """Start connecting in the background.

        Setup never waits for the lamp: a lamp without power is a normal state
        here, and its entity simply stays unavailable until it answers.
        """
        self._run_task = self.config_entry.async_create_background_task(
            self.hass,
            self.connection.run(),
            name=f"{DOMAIN} connection {self.connection.address}",
        )
        if self.power_entity_id:
            self._unsub_power = async_track_state_change_event(
                self.hass, [self.power_entity_id], self._handle_power_event
            )

    async def async_shutdown_device(self) -> None:
        """Cancel pending work and close the lamp socket.

        Called from ``async_unload_entry`` after platforms are unloaded so no
        entity method can fire against a closed socket.
        """
        if self._unsub_power is not None:
            self._unsub_power()
            self._unsub_power = None

        await self._cancel_pending_command()

        run_task, self._run_task = self._run_task, None
        if run_task is not None:
            run_task.cancel()
            await asyncio.gather(run_task, return_exceptions=True)

    # ── Callbacks from the connection ───────────────────────────────────────

    @callback
    def _handle_status(self, dps: dict[str, Any]) -> None:
        """Publish the lamp's state the moment it arrives.

        Changes the user has made but that have not gone out yet stay on top,
        so a slider does not jump back while it is being dragged.
        """
        self.async_set_updated_data({**dps, **self._pending_dps})

    @callback
    def _handle_connection_state(self) -> None:
        """Tell the entity that availability changed."""
        self.async_update_listeners()

    @callback
    def _handle_version(self, version: str) -> None:
        """Remember the protocol version that turned out to work."""
        entry = self.config_entry
        if entry.data.get(CONF_PROTOCOL_VERSION) == version:
            return
        _LOGGER.info(
            "%s speaks protocol v%s (was configured as v%s); saved",
            self.connection.name,
            version,
            entry.data.get(CONF_PROTOCOL_VERSION),
        )
        self.hass.config_entries.async_update_entry(
            entry, data={**entry.data, CONF_PROTOCOL_VERSION: version}
        )

    @callback
    def _handle_power_event(self, event: Event) -> None:
        """React to the switch that feeds the lamp.

        Power on: the lamp will join Wi-Fi within seconds, so retry every
        second instead of waiting out a backoff.  Any socket that survived the
        power cut is stale and is closed first.
        Power off: the lamp is gone; close the socket now instead of waiting
        for the heartbeat to notice.
        """
        new_state = event.data.get("new_state")
        old_state = event.data.get("old_state")
        if new_state is None:
            return
        was = old_state.state if old_state is not None else None

        if new_state.state == STATE_ON and was != STATE_ON:
            _LOGGER.info(
                "Power for %s switched on (%s); trying to connect every second for %d s",
                self.connection.name,
                self.power_entity_id,
                POWER_ON_BOOST_SECONDS,
            )
            if was == STATE_OFF:
                self.connection.drop("power relay switched on")
            self.connection.boost(POWER_ON_BOOST_SECONDS, power_on=True)
        elif new_state.state == STATE_OFF and was == STATE_ON:
            _LOGGER.info(
                "Power for %s switched off (%s)", self.connection.name, self.power_entity_id
            )
            self.connection.drop("power relay switched off")

    async def _async_update_data(self) -> dict[str, Any]:
        """Handle an explicit refresh request (``homeassistant.update_entity``).

        Asks the lamp for its full status; the answer arrives like any push.
        """
        try:
            await self.connection.async_request_status()
        except TuyaCommandError as err:
            raise UpdateFailed(str(err)) from err
        return self.data or self.connection.dps

    # ── Optimistic state and debounced sending ──────────────────────────────

    async def _cancel_pending_command(self) -> None:
        """Discard unsent adjustments before power-off or unload."""
        # Bump generation so any in-flight task bails out even if we lose the
        # cancel race.
        self._debounce_generation += 1
        task = self._debounce_task
        self._debounce_task = None
        self._pending_dps.clear()
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    def _apply_optimistic_update(self, dps: dict[str, Any]) -> None:
        """Apply DPs to local data immediately so the UI reflects changes instantly.

        Called BEFORE sending the command to the device so that any subsequent
        calls (e.g. brightness change right after a mode switch) see the
        intended state, avoiding race conditions.
        """
        if not hasattr(self, "data") or self.data is None:
            return
        updated = {**self.data, **dps}
        self.async_set_updated_data(updated)

    def _revert_to_lamp_state(self) -> None:
        """Drop optimistic guesses and show what the lamp last reported."""
        actual = self.connection.dps
        if actual:
            self.async_set_updated_data({**actual, **self._pending_dps})

    async def _async_send(self, dps: dict[str, Any]) -> None:
        """Send DPs on the persistent connection.

        Raises ``TuyaCommandError`` if the lamp did not take the command.  A
        command for an offline lamp waits a few seconds for the connection and
        is then dropped for good - it is never replayed when the lamp returns.
        """
        try:
            await self.connection.async_set_dps(dps)
        except TuyaCommandError:
            self._revert_to_lamp_state()
            raise

    async def _async_send_debounced(self, generation: int) -> None:
        """Wait for the debounce period, then send accumulated DPs to the device.

        If new DPs arrive during the wait, the timer resets and the new values
        are merged in.  Only the final merged set is sent to the device.

        ``generation`` is captured at scheduling time so that, even if this
        task wins a race against ``cancel()``, it can detect that a newer
        scheduling has superseded it and bail out without sending.
        """
        try:
            await asyncio.sleep(_DEBOUNCE_SECONDS)
        except asyncio.CancelledError:
            # A newer call cancelled us — the new task will send instead.
            return

        # Grab the accumulated DPs and clear, while holding the lock so a
        # concurrent _schedule_debounced_send cannot interleave between the
        # generation check and the snapshot.
        async with self._command_lock:
            if generation != self._debounce_generation:
                # Superseded by a newer scheduling that won the cancel race.
                return
            dps = self._pending_dps.copy()
            self._pending_dps.clear()
            self._debounce_task = None

        if not dps:
            return

        # The lamp confirms with a status push, which updates the state; no
        # follow-up query is needed.
        try:
            await self._async_send(dps)
        except TuyaCommandError as err:
            _LOGGER.warning("Command %s not delivered to %s: %s", dps, self.connection.name, err)

    def _schedule_debounced_send(self, dps: dict[str, Any]) -> None:
        """Merge *dps* into the pending set and (re)start the debounce timer.

        Optimistic update is applied immediately so the UI stays responsive.
        The actual device command is delayed until no new changes arrive for
        ``_DEBOUNCE_SECONDS``.
        """
        # The white and colour registers are mutually exclusive on the wire.
        # Sending stale DP22 alongside DP24 can force a lamp back to white.
        pending = self._pending_dps
        if str(DP_SCENE_NUM) in dps or str(DP_SCENE_NUM) in pending:
            pending.clear()
        if dps.get(str(DP_MODE)) == "colour":
            pending.pop(str(DP_BRIGHTNESS), None)
            pending.pop(str(DP_COLOR_TEMP), None)
        elif dps.get(str(DP_MODE)) == "white":
            pending.pop(str(DP_COLOR_HSV), None)
        elif str(DP_BRIGHTNESS) in dps and str(DP_COLOR_HSV) in pending:
            # A level-only update following RGB changes V, retaining H and S.
            level = dps.pop(str(DP_BRIGHTNESS))
            dps[str(DP_COLOR_HSV)] = pending[str(DP_COLOR_HSV)][:8] + f"{level:04x}"
        pending.update(dps)

        # Optimistic: update local state now.
        self._apply_optimistic_update(dps)

        # Bump the generation so any in-flight task that wins the cancel race
        # will detect it has been superseded.
        self._debounce_generation += 1
        my_generation = self._debounce_generation

        # Cancel previous debounce timer if still waiting.
        if self._debounce_task is not None and not self._debounce_task.done():
            self._debounce_task.cancel()

        # Start a new debounce timer.
        self._debounce_task = asyncio.ensure_future(self._async_send_debounced(my_generation))

    # ── Commands from the light entity ──────────────────────────────────────

    async def _async_set_power(self, on: bool) -> None:
        """Set power immediately (not debounced) with optimistic update."""
        self._apply_optimistic_update({str(DP_POWER): on})
        try:
            await self._async_send({str(DP_POWER): on})
        except TuyaCommandError as err:
            raise HomeAssistantError(
                f"Could not turn {'on' if on else 'off'} {self.connection.name}: {err}"
            ) from err

    async def async_turn_on(self) -> None:
        """Turn the light on (immediate — not debounced)."""
        await self._async_set_power(True)

    async def async_turn_off(self) -> None:
        """Turn the light off (immediate — not debounced)."""
        await self._cancel_pending_command()
        await self._async_set_power(False)

    async def async_turn_on_with_attrs(
        self,
        brightness: int | None = None,
        color_temp: int | None = None,
        hsv_hex: str | None = None,
        scene_num: int | None = None,
    ) -> None:
        """Turn on and set attributes with debouncing.

        Rapid sequential calls (e.g. dragging a brightness slider) are merged
        into a single device command.  The optimistic update is applied
        immediately so the UI stays responsive, but the actual command is
        delayed by ``_DEBOUNCE_SECONDS`` to coalesce rapid changes.

        IMPORTANT: In colour mode, brightness is encoded in the V component of
        the HSV hex string (DP24).  DP22 (DP_BRIGHTNESS) must NOT be sent in
        colour mode — Ledvance devices interpret it as a white-mode command and
        switch away from colour mode.
        """
        dps: dict[str, Any] = {str(DP_POWER): True}

        if scene_num is not None:
            dps[str(DP_SCENE_NUM)] = scene_num
        elif hsv_hex is not None:
            dps[str(DP_MODE)] = "colour"
            dps[str(DP_COLOR_HSV)] = hsv_hex
            # Do NOT send DP_BRIGHTNESS — it triggers white mode on Ledvance.
            # Brightness in colour mode is the V component of the HSV hex.
        elif color_temp is not None:
            dps[str(DP_MODE)] = "white"
            dps[str(DP_COLOR_TEMP)] = color_temp
            if brightness is not None:
                dps[str(DP_BRIGHTNESS)] = brightness
        else:
            # No mode change — brightness-only in white mode.
            if brightness is not None:
                dps[str(DP_BRIGHTNESS)] = brightness

        self._schedule_debounced_send(dps)
