"""Config flow for Ledvance Lights."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import voluptuous as vol
from homeassistant.config_entries import (
    SOURCE_DISCOVERY,
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.helpers import selector

from .const import (
    CONF_DEVICE_ID,
    CONF_IP_ADDRESS,
    CONF_LOCAL_KEY,
    CONF_POWER_ENTITY,
    CONF_PROTOCOL_VERSION,
    DOMAIN,
    ERR_CONNECT,
    ERR_KEY_OR_VER,
    ERR_OFFLINE,
    ERR_PAYLOAD,
)
from .tuya import TuyaDevice
from .tuya.scanner import detect_version, scan_devices, scan_devices_udp

_LOGGER = logging.getLogger(__name__)

STEP_MANUAL_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_IP_ADDRESS): str,
        vol.Required(CONF_DEVICE_ID): str,
        vol.Required(CONF_LOCAL_KEY): str,
    }
)

# Protocol versions to try (newest first)
PROTOCOL_VERSIONS = ["3.5", "3.4", "3.3"]


@dataclass
class ConnectionResult:
    """Result of a connection test."""

    success: bool
    version: str | None = None
    dps: dict | None = None
    error: str | None = None


def _test_connection(data: dict[str, Any]) -> ConnectionResult:
    """Test connection, auto-detect protocol version, return DPS on success.

    Uses version detection to try the most likely version first, then falls
    back to trying all versions if needed.

    A transport error (ERR_CONNECT/ERR_OFFLINE) on a single version is no
    longer treated as fatal: we continue trying the remaining versions in
    case the failure was a one-off socket hiccup, and only return
    ``device_not_found`` if every version failed at the transport layer.
    """
    last_error: str | None = None
    saw_transport_error = False
    saw_other_error = False
    ip = data[CONF_IP_ADDRESS]

    # Detect version first — puts the right version at the front of the list
    detected = detect_version(ip)
    if detected and detected in PROTOCOL_VERSIONS:
        versions_to_try = [detected] + [v for v in PROTOCOL_VERSIONS if v != detected]
    else:
        versions_to_try = list(PROTOCOL_VERSIONS)

    for version in versions_to_try:
        device = TuyaDevice(
            dev_id=data[CONF_DEVICE_ID],
            address=ip,
            local_key=data[CONF_LOCAL_KEY],
            version=version,
        )
        device.set_socketTimeout(5)
        device.set_socketRetryLimit(1)

        result = device.status()

        if result and "dps" in result:
            return ConnectionResult(
                success=True,
                version=version,
                dps=result["dps"],
            )

        err_code = result.get("Err", "") if result else ""

        if err_code in (ERR_CONNECT, ERR_OFFLINE):
            saw_transport_error = True
            last_error = "device_not_found"
            continue

        if err_code in (ERR_PAYLOAD, ERR_KEY_OR_VER):
            saw_other_error = True
            last_error = "invalid_key"
            continue

        saw_other_error = True
        last_error = "cannot_connect"

    # If every attempt was a transport error, the device really is unreachable.
    # If even one version produced a key/payload error, the device responded
    # — surface that more specific error rather than "device_not_found".
    if saw_transport_error and not saw_other_error:
        return ConnectionResult(success=False, error="device_not_found")
    return ConnectionResult(success=False, error=last_error or "cannot_connect")


class LedvanceWifiConfigFlow(ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Ledvance Lights."""

    VERSION = 1

    def __init__(self) -> None:
        """Initialize the config flow."""
        self._discovered_devices: list[dict] = []
        self._selected_device: dict | None = None

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> LedvanceOptionsFlow:
        """Return the options flow for an existing lamp."""
        return LedvanceOptionsFlow()

    def _get_configured_device_ids(self) -> set[str]:
        """Return device IDs and IPs that are already configured."""
        configured: set[str] = set()
        for entry in self._async_current_entries(include_ignore=True):
            dev_id = entry.data.get(CONF_DEVICE_ID, "")
            if dev_id:
                configured.add(dev_id)
            ip = entry.data.get(CONF_IP_ADDRESS, "")
            if ip:
                configured.add(ip)
        return configured

    def _filter_unconfigured(self, devices: list[dict]) -> list[dict]:
        """Remove already-configured devices from a scan result list."""
        configured = self._get_configured_device_ids()
        return [
            d
            for d in devices
            if d.get("id", "") not in configured and d.get("ip", "") not in configured
        ]

    def _fire_discovery_for_remaining(self) -> None:
        """Create discovery flows for remaining unconfigured devices.

        After the user configures one device from a scan, this fires
        discovery flows for the other devices so they appear as
        "Discovered" in the HA integrations page — no re-scan needed.
        """
        if not self._discovered_devices:
            return

        remaining = self._filter_unconfigured(self._discovered_devices)
        for dev in remaining:
            dev_id = dev.get("id", "")
            if not dev_id:
                continue
            self.hass.async_create_task(
                self.hass.config_entries.flow.async_init(
                    DOMAIN,
                    context={"source": SOURCE_DISCOVERY},
                    data={
                        CONF_IP_ADDRESS: dev["ip"],
                        CONF_DEVICE_ID: dev_id,
                        "version": dev.get("version", "unknown"),
                    },
                )
            )

    async def async_step_discovery(self, discovery_info: dict[str, Any]) -> ConfigFlowResult:
        """Handle a device discovered from a previous scan.

        Shows the credentials form directly — no need to re-scan.
        """
        dev_id = discovery_info[CONF_DEVICE_ID]
        ip = discovery_info[CONF_IP_ADDRESS]

        await self.async_set_unique_id(dev_id)
        self._abort_if_unique_id_configured()

        self._selected_device = {
            "id": dev_id,
            "ip": ip,
            "version": discovery_info.get("version", "unknown"),
        }

        # Set a nice title for the discovery notification
        self.context["title_placeholders"] = {
            "name": f"Ledvance Light ({ip})",
        }

        return await self.async_step_credentials()

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Initial step — choose scan or manual entry.

        Optionally accepts a network (CIDR/range) for cross-VLAN TCP scanning.
        If no network is given, only UDP broadcast (same subnet) is used.
        """
        if user_input is not None:
            action = user_input.get("action", "manual")
            if action == "scan":
                self._scan_network = user_input.get("network", "").strip() or None
                return await self.async_step_scan()
            return await self.async_step_manual()

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {
                    vol.Required("action", default="scan"): vol.In(
                        {
                            "scan": "Scan network for devices",
                            "manual": "Enter device details manually",
                        }
                    ),
                    vol.Optional("network"): str,
                }
            ),
        )

    async def async_step_scan(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Scan the network for Tuya devices.

        Uses UDP broadcast for same-subnet discovery, plus TCP probing if
        a network (CIDR/range) was specified for cross-VLAN scanning.
        Already-configured devices are filtered out automatically.
        """
        if user_input is not None:
            # User selected a device from the scan results
            selected_id = user_input.get("device")
            if selected_id:
                self._selected_device = next(
                    (
                        d
                        for d in self._discovered_devices
                        if d["id"] == selected_id or f"tcp_{d['ip']}" == selected_id
                    ),
                    None,
                )
                if self._selected_device:
                    return await self.async_step_credentials()

        # Scan: UDP broadcast + optional TCP probe for cross-VLAN
        network = getattr(self, "_scan_network", None)
        try:
            if network:
                # Full scan: UDP + TCP for the specified network
                all_devices = await self.hass.async_add_executor_job(scan_devices, 10.0, network)
            else:
                # UDP-only scan (same subnet)
                all_devices = await self.hass.async_add_executor_job(scan_devices_udp, 8.0)
        except Exception:
            _LOGGER.exception("Error scanning for devices")
            all_devices = []

        # Filter out devices that are already configured
        self._discovered_devices = self._filter_unconfigured(all_devices)

        if not self._discovered_devices:
            if all_devices:
                # Devices were found but all are already configured
                return await self.async_step_manual(
                    _show_scan_failed=True,
                    _all_configured=True,
                )
            return await self.async_step_manual(_show_scan_failed=True)

        # Build device selection list
        device_options = {}
        for d in self._discovered_devices:
            is_tcp = d.get("discovered_via") == "tcp_probe"
            if is_tcp:
                key = f"tcp_{d['ip']}"
                ver = f"v{d['version']}" if d.get("version", "unknown") != "unknown" else ""
                label = f"{d['ip']} {ver} (TCP scan)".strip()
            else:
                key = d["id"]
                label = f"{d['ip']} (v{d['version']}) — {d['id'][-8:]}"
            device_options[key] = label

        return self.async_show_form(
            step_id="scan",
            data_schema=vol.Schema({vol.Required("device"): vol.In(device_options)}),
        )

    async def async_step_credentials(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Enter credentials for the selected device."""
        errors: dict[str, str] = {}
        dev = self._selected_device or {}
        ip = dev.get("ip", "unknown")
        dev_id = dev.get("id", "")
        is_tcp = dev.get("discovered_via") == "tcp_probe"

        # TCP-discovered devices need device_id + local_key
        # UDP-discovered devices already have device ID — only need the local key
        if is_tcp:
            schema = vol.Schema(
                {
                    vol.Required(CONF_DEVICE_ID): str,
                    vol.Required(CONF_LOCAL_KEY): str,
                }
            )
        else:
            schema = vol.Schema({vol.Required(CONF_LOCAL_KEY): str})

        if user_input is not None:
            connection_data = {
                CONF_IP_ADDRESS: ip,
                CONF_DEVICE_ID: user_input.get(CONF_DEVICE_ID, dev_id),
                CONF_LOCAL_KEY: user_input[CONF_LOCAL_KEY],
            }

            await self.async_set_unique_id(connection_data[CONF_DEVICE_ID])
            self._abort_if_unique_id_configured()

            try:
                result = await self.hass.async_add_executor_job(_test_connection, connection_data)
            except Exception:
                _LOGGER.exception("Unexpected error connecting to device")
                errors["base"] = "cannot_connect"
            else:
                if result.success:
                    device_id = connection_data[CONF_DEVICE_ID]
                    device_name = f"Ledvance Light {device_id[-4:]}"

                    # Fire discovery flows for remaining unconfigured devices
                    self._fire_discovery_for_remaining()

                    return self.async_create_entry(
                        title=device_name,
                        data={
                            **connection_data,
                            CONF_PROTOCOL_VERSION: result.version,
                        },
                    )
                errors["base"] = result.error or "cannot_connect"

        return self.async_show_form(
            step_id="credentials",
            data_schema=schema,
            errors=errors,
            description_placeholders={
                "ip": ip,
                "device_id": dev_id or "unknown",
            },
        )

    async def async_step_manual(
        self,
        user_input: dict[str, Any] | None = None,
        _show_scan_failed: bool = False,
        _all_configured: bool = False,
    ) -> ConfigFlowResult:
        """Manual device entry."""
        errors: dict[str, str] = {}

        if _all_configured:
            errors["base"] = "all_devices_configured"
        elif _show_scan_failed:
            errors["base"] = "no_devices_found"

        if user_input is not None:
            await self.async_set_unique_id(user_input[CONF_DEVICE_ID])
            self._abort_if_unique_id_configured()

            try:
                result = await self.hass.async_add_executor_job(_test_connection, user_input)
            except Exception:
                _LOGGER.exception("Unexpected error connecting to Ledvance device")
                errors["base"] = "cannot_connect"
            else:
                if result.success:
                    device_id = user_input[CONF_DEVICE_ID]
                    device_name = f"Ledvance Light {device_id[-4:]}"

                    return self.async_create_entry(
                        title=device_name,
                        data={
                            **user_input,
                            CONF_PROTOCOL_VERSION: result.version,
                        },
                    )
                errors["base"] = result.error or "cannot_connect"

        return self.async_show_form(
            step_id="manual",
            data_schema=STEP_MANUAL_SCHEMA,
            errors=errors,
        )


class LedvanceOptionsFlow(OptionsFlow):
    """Options for one lamp: the switch that feeds it."""

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """Pick (or clear) the power switch.

        When that switch turns on, the integration retries the lamp every
        second for two minutes, so the lamp is picked up as soon as it has
        joined Wi-Fi instead of on the next slow retry.
        """
        if user_input is not None:
            options = dict(self.config_entry.options)
            power_entity = user_input.get(CONF_POWER_ENTITY)
            if power_entity:
                options[CONF_POWER_ENTITY] = power_entity
            else:
                options.pop(CONF_POWER_ENTITY, None)
            return self.async_create_entry(title="", data=options)

        current = self.config_entry.options.get(CONF_POWER_ENTITY)
        schema = vol.Schema(
            {
                vol.Optional(
                    CONF_POWER_ENTITY,
                    description={"suggested_value": current},
                ): selector.EntitySelector(
                    selector.EntitySelectorConfig(domain=["switch", "input_boolean"])
                ),
            }
        )
        return self.async_show_form(step_id="init", data_schema=schema)
