"""Tests for scripts/lamp_monitor.py: the integration's connection, run read-only."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
from pathlib import Path

import pytest

from tests.fake_lamp import DEV_ID, KEY, FakeLamp, diag
from tests.test_connection import FAST, READ_ONLY

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "lamp_monitor.py"
_SPEC = importlib.util.spec_from_file_location("lamp_monitor", _PATH)
monitor = importlib.util.module_from_spec(_SPEC)
sys.modules["lamp_monitor"] = monitor
_SPEC.loader.exec_module(monitor)


def _lamps(name: str = "Front left"):
    return [diag.Lamp(name, "127.0.0.1", DEV_ID, KEY, "3.3")]


async def _watch(lamp: FakeLamp, duration: float, during=None):
    task = asyncio.create_task(monitor.monitor(_lamps(), duration, port=lamp.port, timing=FAST))
    if during is not None:
        await asyncio.sleep(duration / 3)
        during()
    (watch,) = await task
    return watch


async def test_holds_one_connection_and_reports_pushes(capsys):
    with FakeLamp("3.3") as lamp:
        watch = await _watch(lamp, 1.2, during=lambda: lamp.push({"22": 900}))
        assert watch.healthy
        assert watch.pushes == 1
        assert watch.keepalive == "heartbeat"
        assert watch.first_connect_after < 0.5
        assert lamp.connections == 1
        # The whole run only read from the lamp.
        assert lamp.controls == []
        assert set(lamp.seen_cmds) <= READ_ONLY
        assert monitor.report([watch], 1.2) is True
    out = capsys.readouterr().out
    assert "PUSH    brightness=900" in out
    assert "HELD one connection" in out
    assert "keep-alive: heartbeat" in out
    assert KEY.decode() not in out


async def test_reports_a_lamp_that_ignores_heartbeats(capsys):
    with FakeLamp("3.3") as lamp:
        lamp.answer_heartbeats = False
        watch = await _watch(lamp, 1.2)
        assert watch.healthy
        assert watch.keepalive == "status query"
        monitor.report([watch], 1.2)
    assert "keep-alive: status query" in capsys.readouterr().out


async def test_reports_a_dropped_connection(capsys):
    with FakeLamp("3.3") as lamp:
        watch = await _watch(lamp, 1.2, during=lamp.kick)
        assert not watch.healthy
        assert watch.drops == ["closed by peer"]
        assert monitor.report([watch], 1.2) is False
    out = capsys.readouterr().out
    assert "UNSTABLE" in out
    assert "drops: closed by peer" in out


async def test_reports_a_lamp_that_never_connects(capsys):
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        watch = await _watch(lamp, 0.5)
        assert not watch.healthy
        assert monitor.report([watch], 0.5) is False
    assert "NEVER CONNECTED - refused" in capsys.readouterr().out


async def test_the_monitor_connection_cannot_send_a_command():
    with FakeLamp("3.3") as lamp:
        watches: list = []
        task = asyncio.create_task(
            monitor.monitor(_lamps(), 0.8, port=lamp.port, timing=FAST, watches=watches)
        )
        await asyncio.sleep(0.3)
        with pytest.raises(RuntimeError, match="read-only"):
            await watches[0].connection.async_set_dps({"24": "00f003e803e8"})
        await task
        assert lamp.controls == []
        assert set(lamp.seen_cmds) <= READ_ONLY


def test_main_reads_a_lamps_file_and_never_prints_the_key(tmp_path, capsys):
    with FakeLamp("3.3") as lamp:
        lamps_file = tmp_path / "lamps.json"
        lamps_file.write_text(
            json.dumps(
                [
                    {"name": "Rear", "ip": "127.0.0.1", "id": DEV_ID, "key": KEY.decode()},
                    {"name": "No key", "ip": "127.0.0.1", "id": DEV_ID},
                ]
            )
        )
        args = ["--lamps", str(lamps_file), "--port", str(lamp.port), "--duration", "0.6"]
        assert monitor.main(args) == 0
        assert lamp.controls == []
    out = capsys.readouterr().out
    assert "skipping 'No key'" in out
    assert "Rear: HELD one connection" in out
    assert KEY.decode() not in out
