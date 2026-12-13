#!/usr/bin/env python3
"""Run the integration's real lamp connection outside Home Assistant and watch it.

This is the code Home Assistant will run - ``tuya/connection.py`` - pointed at
real lamps, without installing anything: it connects, holds the connection,
and reports what the lamps do.  It answers the questions a fake lamp cannot:

* does the lamp keep one connection open for minutes?
* does it answer heartbeats, or must status queries keep the link alive?
* does it push status on its own when something changes?
* how long does a (re)connect take, and why does a connection drop?

READ-ONLY: it never sends a control command.  The connection class used here
refuses to, so power, brightness, colour and mode cannot be changed by this
script.  It also never prints local keys.

Needs the ``cryptography`` package (``pip install cryptography``); Home
Assistant itself is not needed.

Usage:
    python3 scripts/lamp_monitor.py --lamps lamps.json                 # 2 minutes, all lamps
    python3 scripts/lamp_monitor.py --lamps lamps.json --only Front --duration 600
    python3 scripts/lamp_monitor.py --lamps lamps.json --debug         # with raw packets
"""

from __future__ import annotations

import argparse
import asyncio
import importlib
import importlib.util
import logging
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
TUYA_DIR = ROOT / "custom_components" / "ha_ledvance_lights" / "tuya"

DP_NAMES = {
    "20": "power",
    "21": "mode",
    "22": "brightness",
    "23": "color_temp",
    "24": "color_hsv",
    "25": "scene_data",
    "26": "scene",
    "41": "music",
}


def _load_by_path(name: str, path: Path, *, package: bool = False) -> Any:
    """Import a module from a file, registering it under ``name``."""
    if name in sys.modules:
        return sys.modules[name]
    locations = [str(path.parent)] if package else None
    spec = importlib.util.spec_from_file_location(name, path, submodule_search_locations=locations)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def load_tuya() -> Any:
    """Return the integration's ``tuya.connection`` module.

    Inside Home Assistant (or its test stubs) it is imported normally.  Stand
    alone, the ``tuya`` package is loaded straight from its folder, because
    importing the integration package itself would need Home Assistant.
    """
    regular = "custom_components.ha_ledvance_lights.tuya.connection"
    if regular in sys.modules:
        return sys.modules[regular]
    try:
        _load_by_path("ledvance_tuya", TUYA_DIR / "__init__.py", package=True)
        return importlib.import_module("ledvance_tuya.connection")
    except ModuleNotFoundError as exc:
        if exc.name and exc.name.startswith("cryptography"):
            raise SystemExit(
                "The 'cryptography' package is missing: pip install cryptography"
            ) from exc
        raise


diag = _load_by_path("tuya_diag", Path(__file__).resolve().parent / "tuya_diag.py")


def stamp() -> str:
    return time.strftime("%H:%M:%S")


def describe(dps: dict[str, Any]) -> str:
    """Render data points with their names; values are lamp state, never secrets."""
    return ", ".join(f"{DP_NAMES.get(key, 'dp' + key)}={value!r}" for key, value in dps.items())


@dataclass
class Watch:
    """What happened on one lamp's connection."""

    name: str
    connection: Any = None
    started: float = field(default_factory=time.monotonic)
    known: dict[str, Any] = field(default_factory=dict)
    connected_since: float | None = None
    connected_total: float = 0.0
    first_connect_after: float | None = None
    drops: list[str] = field(default_factory=list)
    pushes: int = 0
    keepalive: str = "unknown"

    def on_status(self, dps: dict[str, Any]) -> None:
        changed = {key: value for key, value in dps.items() if self.known.get(key) != value}
        first = not self.known
        self.known = dict(dps)
        if first:
            print(f"{stamp()} {self.name}: status  {describe(dps)}")
        elif changed:
            self.pushes += 1
            print(f"{stamp()} {self.name}: PUSH    {describe(changed)}")

    def on_state(self) -> None:
        now = time.monotonic()
        if self.connection.connected:
            self.connected_since = now
            if self.first_connect_after is None:
                self.first_connect_after = now - self.started
        else:
            self.drops.append(self.connection.last_error or "?")
            self._close_interval(now)

    def _close_interval(self, now: float) -> None:
        if self.connected_since is not None:
            self.connected_total += now - self.connected_since
            self.connected_since = None

    def sample(self) -> None:
        """Remember the keep-alive mode once the lamp has shown which one it needs."""
        mode = self.connection.keepalive
        if mode != "unknown":
            self.keepalive = mode

    def finish(self) -> None:
        self.sample()
        self._close_interval(time.monotonic())

    @property
    def healthy(self) -> bool:
        """True when the lamp connected and then held that one connection."""
        return self.connection.connect_count == 1 and not self.drops


async def monitor(
    lamps: list[Any],
    duration: float,
    *,
    port: int = 6668,
    timing: Any = None,
    watches: list[Watch] | None = None,
) -> list[Watch]:
    """Hold a read-only connection to every lamp for ``duration`` seconds.

    ``watches`` may be passed in so the caller still has the results when the
    run is interrupted.
    """
    tuya = load_tuya()
    watches = [] if watches is None else watches

    class ReadOnlyConnection(tuya.TuyaConnection):
        """The integration's connection with every way of changing a lamp removed."""

        async def async_set_dps(self, dps: dict[str, Any]) -> None:
            raise RuntimeError("lamp_monitor is read-only: it never sends control commands")

    for lamp in lamps:
        watch = Watch(lamp.title)
        watch.connection = ReadOnlyConnection(
            lamp.ip,
            lamp.dev_id,
            lamp.local_key.decode("latin1"),
            lamp.stored_version or None,
            port=port,
            name=lamp.title,
            on_status=watch.on_status,
            on_state=watch.on_state,
            timing=timing,
        )
        watches.append(watch)

    tasks = [asyncio.create_task(watch.connection.run()) for watch in watches]
    deadline = time.monotonic() + duration
    try:
        while (remaining := deadline - time.monotonic()) > 0:
            await asyncio.sleep(min(1.0, remaining))
            for watch in watches:
                watch.sample()
    finally:
        for watch in watches:
            watch.finish()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    return watches


def report(watches: list[Watch], duration: float) -> bool:
    """Print one verdict per lamp.  Returns True when every lamp held its connection."""
    print(f"\n=== Summary after {duration:.0f} s ===")
    for watch in watches:
        connection = watch.connection
        if connection.connect_count == 0:
            detail = connection.last_error_detail
            reason = f"{connection.last_error}{' - ' + detail if detail else ''}"
            print(f"{watch.name}: NEVER CONNECTED - {reason}")
            continue
        share = 100 * watch.connected_total / duration if duration else 0
        verdict = "HELD one connection" if watch.healthy else "UNSTABLE"
        print(
            f"{watch.name}: {verdict} | protocol v{connection.version} | "
            f"first connect after {watch.first_connect_after:.1f} s | "
            f"connected {share:.0f}% of the time | connects {connection.connect_count} | "
            f"keep-alive: {watch.keepalive} | status pushes seen: {watch.pushes}"
        )
        if watch.drops:
            print(f"    drops: {', '.join(watch.drops)}")
    return all(watch.healthy for watch in watches)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    diag.add_lamp_arguments(parser)
    parser.add_argument("--duration", type=float, default=120.0, help="seconds to watch")
    parser.add_argument("--debug", action="store_true", help="log raw packets")
    parser.set_defaults(connect_only=False)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(message)s",
        datefmt="%H:%M:%S",
        stream=sys.stdout,
    )
    print("Lamp monitor - read-only, runs the integration's own connection code")
    lamps = [lamp for lamp in diag.select_lamps(args) if lamp.local_key]
    if not lamps:
        raise SystemExit("No lamps with a local key to monitor.")
    print(f"Watching {len(lamps)} lamp(s) for {args.duration:g} s. Ctrl+C stops early.\n")
    started = time.monotonic()
    watches: list[Watch] = []
    try:
        asyncio.run(monitor(lamps, args.duration, port=args.port, watches=watches))
    except KeyboardInterrupt:
        print("\nInterrupted.")
    return 0 if report(watches, time.monotonic() - started) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
