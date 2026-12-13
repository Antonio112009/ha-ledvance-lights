"""Ledvance Lights integration for Home Assistant."""

from __future__ import annotations

from homeassistant.core import HomeAssistant

from .const import CONF_POWER_ENTITY, PLATFORMS
from .coordinator import LedvanceConfigEntry, LedvanceDataUpdateCoordinator


async def async_setup_entry(hass: HomeAssistant, entry: LedvanceConfigEntry) -> bool:
    """Set up Ledvance Lights from a config entry.

    Setup never waits for the lamp.  The lamps are fed through a relay and are
    routinely without power; the entity is created right away, stays
    unavailable, and becomes available the moment the connection comes up.
    """
    coordinator = LedvanceDataUpdateCoordinator(hass, entry)
    entry.runtime_data = coordinator

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    coordinator.async_start()

    entry.async_on_unload(entry.add_update_listener(_async_entry_updated))
    return True


async def _async_entry_updated(hass: HomeAssistant, entry: LedvanceConfigEntry) -> None:
    """Reload when the options change.

    The listener also fires when the detected protocol version is cached in
    the entry data; that must not trigger a reload, or it would loop.
    """
    coordinator: LedvanceDataUpdateCoordinator = entry.runtime_data
    if (entry.options.get(CONF_POWER_ENTITY) or None) != coordinator.power_entity_id:
        await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: LedvanceConfigEntry) -> bool:
    """Unload a config entry and close the device socket.

    Order matters: unload platforms first so no entity method can fire after
    the socket is closed, then cancel any pending debounced command, then
    close the socket.
    """
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        coordinator: LedvanceDataUpdateCoordinator = entry.runtime_data
        await coordinator.async_shutdown_device()
    return unload_ok
