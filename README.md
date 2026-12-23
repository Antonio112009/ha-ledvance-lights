# Ledvance Lights

[![HACS Validation](https://github.com/Antonio112009/ha-ledvance-lights/actions/workflows/hacs.yml/badge.svg)](https://github.com/Antonio112009/ha-ledvance-lights/actions/workflows/hacs.yml)
[![CI](https://github.com/Antonio112009/ha-ledvance-lights/actions/workflows/ci.yml/badge.svg)](https://github.com/Antonio112009/ha-ledvance-lights/actions/workflows/ci.yml)

Home Assistant custom integration for controlling **Ledvance Smart+ WiFi** lights locally via the Tuya protocol — no cloud required.

## Features

- Local control over your network (no cloud dependency)
- Local push: one persistent connection per lamp, state arrives the moment the lamp reports it
- Fast recovery: a dropped lamp is retried every 3 seconds for the first 3 minutes, and never
  slower than every 30 seconds after that
- Optional power switch: when the relay feeding a lamp turns on, the lamp is picked up within seconds
- Auto-discovery of devices on the local network
- Supports brightness, colour temperature, HSV colour, and scene effects
- Plain-language connection logs and diagnostics for troubleshooting

## Installation

### HACS (Recommended)

1. Open HACS in your Home Assistant instance.
2. Go to **Integrations** → **⋮** → **Custom repositories**.
3. Add `https://github.com/Antonio112009/ha-ledvance-lights` with category **Integration**.
4. Install **Ledvance Lights**.
5. Restart Home Assistant.

### Manual

1. Copy the `custom_components/ha_ledvance_lights` folder into your Home Assistant `config/custom_components/` directory.
2. Restart Home Assistant.

## Configuration

1. Go to **Settings** → **Devices & Services** → **Add Integration**.
2. Search for **Ledvance Lights**.
3. Follow the setup flow — you can scan for devices on your network or enter details manually.
4. You will need the device's **Local Key** (obtainable from the Tuya IoT Platform).

## Options

Open the lamp's entry under **Settings** → **Devices & Services** → **Ledvance Lights** → **Configure**.

- **Power switch** (optional): the switch or relay that feeds the lamp. When it turns on, the
  integration retries the lamp every second for two minutes instead of waiting for the next
  regular retry, so the lamp becomes available as soon as it has joined Wi-Fi. When it turns
  off, the lamp is marked unavailable at once.

## How the connection behaves

- Setup never waits for a lamp. A lamp without power simply shows as unavailable and is picked
  up when it answers.
- The lamp is available in Home Assistant exactly while its connection is up. A heartbeat every
  10 seconds detects a lamp that lost power without closing the connection.
- After a drop the lamp is retried after 1 second, then every 3 seconds for the first 3 minutes
  of the outage, so a lamp that was only power-cycled is picked up within seconds of rejoining
  Wi-Fi. After that the pause grows to at most 30 seconds. There is no slower fallback.
- Reconnecting only *reads* the lamp's state. A command sent while a lamp is offline waits up to
  5 seconds for it and is then dropped; it is never replayed when the lamp comes back.
- The protocol version (3.3, 3.4 or 3.5) is detected automatically and remembered.

## Troubleshooting

The log says why a lamp is not connected, for example:

```text
Connected to Front Left (192.168.1.50): protocol v3.3, 41 ms to connect and read status, was offline 12.3 s (3 failed attempts: timeout x3), 8.9 s after power-on
Lost connection to Front Left (192.168.1.50) after 3600.2 s: heartbeat timeout - no data from the lamp for 25 s
Cannot connect to Front Left (192.168.1.50): refused - host is up but nothing accepts on port 6668; retrying
```

| Reason | Meaning |
| --- | --- |
| `timeout` | No answer to the TCP connect: lamp unpowered, stale IP address, or packets dropped between networks |
| `unreachable` | The router says nobody owns this IP address |
| `refused` | The host is up but its Tuya port is closed: still booting, or the IP belongs to another device |
| `closed by peer` | The lamp closed the connection |
| `heartbeat timeout` | The connection went silent, typically because the lamp lost power |
| `handshake failed (v3.x)` / `no reply` | TCP works but the lamp does not answer: wrong protocol version or wrong local key |
| `bad key` | The lamp answered with a different local key (it changes when a lamp is re-paired) |

These lines are logged at INFO, which Home Assistant does not show by default. The same answer
is kept in the entry's diagnostics (**Download diagnostics**), under `health` → `outages`: for
each of the last 10 outages, when and why the connection was lost, when it came back, how long
the lamp was offline and how the connect attempts in between failed, for example
`"failed_attempts": {"timeout": 37}`. This survives the reconnect, so "why was it unavailable
last night?" can still be answered the next day. The history is kept in memory: it starts over
when Home Assistant restarts or the entry is reloaded (saving the lamp's options reloads it).

For raw packets, enable debug logging:

```yaml
logger:
  logs:
    custom_components.ha_ledvance_lights: debug
```

`scripts/tuya_diag.py` checks a lamp without Home Assistant in the way: TCP socket, protocol
version, local key, and whether the lamp holds a connection and answers heartbeats. It needs only
Python 3.10+, reads the lamps from Home Assistant's storage when run on the Home Assistant host,
never prints keys and is strictly read-only (it cannot send a control command).

```bash
python3 scripts/tuya_diag.py --help
```

`scripts/lamp_monitor.py` goes one step further: it runs the integration's own connection code
against real lamps without installing anything, holds the connections and reports whether each
lamp keeps one connection open, answers heartbeats and pushes status. It is read-only as well.
Both scripts can take the lamps from a local file (copy `lamps.example.json` to `lamps.json`,
which is git-ignored because it holds local keys):

```bash
python3 scripts/lamp_monitor.py --lamps lamps.json --duration 300
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

The unit tests run against a fake lamp (`tests/fake_lamp.py`) that speaks protocol 3.3, 3.4 and
3.5 and is itself checked against the `tinytuya` client. `tests_real_ha/` holds a smoke test that
loads the integration into a real Home Assistant core; see its docstring for how to run it.

## Requirements

- Ledvance Smart+ WiFi light(s)
- Device Local Key from the [Tuya IoT Platform](https://iot.tuya.com/)

## License

This project is provided as-is for personal use.
