"""Tests for the persistent lamp connection, run against the fake lamp."""

from __future__ import annotations

import asyncio
import time

import pytest

from custom_components.ha_ledvance_lights.tuya.connection import (
    Timing,
    TuyaCommandError,
    TuyaConnection,
)
from custom_components.ha_ledvance_lights.tuya.protocol import SUPPORTED_VERSIONS, TuyaCodec
from tests.fake_lamp import DEV_ID, DPS, KEY, OTHER_KEY, FakeLamp, diag

# Everything sped up so a "25 s silence" is a fraction of a second.
FAST = Timing(
    connect_timeout=1.0,
    io_timeout=0.5,
    heartbeat_interval=0.1,
    silence_timeout=0.7,  # wide margin over the beat so a slow CI runner does not flake
    resync_every=3,
    ack_timeout=0.6,
    command_wait=0.8,
    retry_first=0.05,
    retry_fast=0.1,
    fast_attempts=2,
    retry_growth=2.0,
    retry_max=0.4,
    stable_after=30.0,
    boost_interval=0.05,
    boost_connect_timeout=0.5,
    proven_version_tries=2,
)
HANDSHAKE_CMDS = {diag.SESS_KEY_NEG_START, diag.SESS_KEY_NEG_FINISH}
READ_ONLY = HANDSHAKE_CMDS | {diag.DP_QUERY, diag.DP_QUERY_NEW, diag.HEART_BEAT}


class Client:
    """Run a TuyaConnection against a fake lamp and record its callbacks."""

    def __init__(
        self,
        lamp: FakeLamp,
        version: str | None,
        key: bytes = KEY,
        timing: Timing = FAST,
    ) -> None:
        self.statuses: list[dict] = []
        self.states: list[bool] = []
        self.versions: list[str] = []
        self.conn = TuyaConnection(
            "127.0.0.1",
            DEV_ID,
            key.decode(),
            version,
            port=lamp.port,
            name="test lamp",
            on_status=self.statuses.append,
            on_state=lambda: self.states.append(self.conn.connected),
            on_version=self.versions.append,
            timing=timing,
        )
        self.task: asyncio.Task | None = None

    async def __aenter__(self) -> Client:
        self.task = asyncio.create_task(self.conn.run())
        return self

    async def __aexit__(self, *exc_info) -> None:
        await self.stop()

    async def stop(self) -> None:
        if self.task is not None:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None

    async def until(self, predicate, timeout: float = 3.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            await asyncio.sleep(0.01)
        return predicate()

    async def connected(self) -> bool:
        return await self.until(lambda: self.conn.connected)


async def _lamp_wait(lamp: FakeLamp, predicate, timeout: float = 3.0) -> bool:
    return await asyncio.to_thread(lamp.wait_for, predicate, timeout)


# ── Connecting and receiving state ──────────────────────────────────────────


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
async def test_connects_and_reports_the_full_status(version):
    with FakeLamp(version) as lamp:
        async with Client(lamp, version) as client:
            assert await client.connected()
            assert client.conn.dps == DPS
            assert client.statuses[0] == DPS
            assert client.states == [True]
            assert client.conn.version == version
            assert client.versions == []  # the configured version worked, nothing to store


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
@pytest.mark.parametrize("push_retcode", [True, False])
async def test_push_is_merged_into_the_known_state(version, push_retcode):
    with FakeLamp(version, push_retcode=push_retcode) as lamp:
        async with Client(lamp, version) as client:
            assert await client.connected()
            lamp.push({"22": 900})
            assert await client.until(lambda: client.conn.dps.get("22") == 900)
            # A push carries only what changed; everything else must survive.
            assert client.conn.dps == {**DPS, "22": 900}
            assert client.statuses[-1] == {**DPS, "22": 900}


async def test_heartbeat_keeps_one_connection_open():
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3") as client:
            assert await client.connected()
            await asyncio.sleep(FAST.silence_timeout * 3)
            assert client.conn.connected
            assert lamp.connections == 1
            assert lamp.seen_cmds.count(diag.HEART_BEAT) >= 4
            # Every third beat is a full status query, as a safety net for lost pushes.
            assert lamp.seen_cmds.count(diag.DP_QUERY) >= 2
            assert set(lamp.seen_cmds) <= READ_ONLY


async def test_frames_split_and_glued_on_the_wire_are_reassembled():
    """TCP may deliver half a frame, or two frames at once."""
    status = diag.pack_55aa(
        1, diag.DP_QUERY, b"\x00" * 4 + diag.ecb_encrypt(KEY, b'{"dps":{"20":true}}')
    )
    push = diag.pack_55aa(
        0, 0x08, b"3.3" + b"\x00" * 12 + diag.ecb_encrypt(KEY, b'{"dps":{"22":77}}')
    )

    async def lamp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(1024)  # the status query
        for chunk in (status[:5], status[5:20], status[20:] + push[:9], push[9:]):
            writer.write(chunk)
            await writer.drain()
            await asyncio.sleep(0.02)
        await reader.read(1024)
        writer.close()

    server = await asyncio.start_server(lamp, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    conn = TuyaConnection("127.0.0.1", DEV_ID, KEY.decode(), "3.3", port=port, timing=FAST)
    task = asyncio.create_task(conn.run())
    try:
        deadline = time.monotonic() + 3
        while conn.dps != {"20": True, "22": 77} and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        assert conn.dps == {"20": True, "22": 77}
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        server.close()


# ── Commands ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
async def test_command_reaches_the_lamp_and_state_follows(version):
    with FakeLamp(version) as lamp:
        async with Client(lamp, version) as client:
            assert await client.connected()
            await client.conn.async_set_dps({"20": True, "22": 250})
            assert lamp.controls == [{"20": True, "22": 250}]
            assert await client.until(lambda: client.conn.dps.get("22") == 250)
            assert lamp.connections == 1  # sent on the same socket, no new connection


async def test_command_waits_briefly_for_a_lamp_that_is_coming_back():
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3") as client:
            await client.until(lambda: client.conn.last_error == "refused")
            command = asyncio.create_task(client.conn.async_set_dps({"22": 400}))
            await asyncio.sleep(0.1)
            lamp.power_on()
            await asyncio.wait_for(command, 3)
            assert lamp.controls == [{"22": 400}]


async def test_command_for_an_offline_lamp_expires_and_is_never_replayed():
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3") as client:
            await client.until(lambda: client.conn.last_error == "refused")
            with pytest.raises(TuyaCommandError, match="offline"):
                await client.conn.async_set_dps({"24": "00f003e803e8"})
            lamp.power_on()
            assert await client.connected()
            await asyncio.sleep(0.3)
            # The lamp came back and was only asked for its state.
            assert lamp.controls == []
            assert set(lamp.seen_cmds) <= READ_ONLY


async def test_command_without_acknowledgement_fails():
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3") as client:
            assert await client.connected()
            lamp.mute = True
            with pytest.raises(TuyaCommandError):
                await client.conn.async_set_dps({"22": 10})


# ── Losing and regaining the lamp ───────────────────────────────────────────


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
async def test_reconnects_after_the_lamp_closes_and_sends_no_control(version):
    with FakeLamp(version) as lamp:
        async with Client(lamp, version) as client:
            assert await client.connected()
            lamp.kick()
            assert await client.until(lambda: client.states[:2] == [True, False])
            assert client.conn.last_error == "closed by peer"
            assert await client.until(lambda: client.states == [True, False, True])
            assert lamp.connections == 2
            assert client.conn.connect_count == 2
            # Reconnecting must never push state back into the lamp.
            assert lamp.controls == []
            assert set(lamp.seen_cmds) <= READ_ONLY


async def test_power_cut_without_fin_is_detected_by_silence():
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3") as client:
            assert await client.connected()
            lamp.mute = True  # the lamp is gone but the socket still looks open
            assert await client.until(lambda: not client.conn.connected, timeout=2)
            assert client.conn.last_error in ("heartbeat timeout", "no reply")
            lamp.mute = False
            assert await client.connected()
            assert lamp.connections >= 2


async def test_lamp_that_ignores_heartbeats_is_kept_alive_without_a_single_drop(caplog):
    """Not every Tuya firmware answers heartbeats; that must not cost the link even once."""
    caplog.set_level("INFO")
    # As in production, the periodic resync is rarer than the silence timeout.
    timing = Timing(**{**FAST.__dict__, "resync_every": 50})
    with FakeLamp("3.3") as lamp:
        lamp.answer_heartbeats = False
        async with Client(lamp, "3.3", timing=timing) as client:
            assert await client.connected()
            await asyncio.sleep(FAST.silence_timeout * 3)
            assert client.conn.connected
            assert client.states == [True]
            assert lamp.connections == 1
            assert "does not answer heartbeats" in caplog.text
            assert lamp.seen_cmds.count(diag.HEART_BEAT) == 1  # one probe, then queries
            assert set(lamp.seen_cmds) <= READ_ONLY


async def test_lamp_that_answers_heartbeats_is_not_flooded_with_queries():
    timing = Timing(**{**FAST.__dict__, "resync_every": 50})
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3", timing=timing) as client:
            assert await client.connected()
            await asyncio.sleep(FAST.heartbeat_interval * 6)
            assert lamp.seen_cmds.count(diag.DP_QUERY) == 1  # only the one at connect
            assert lamp.seen_cmds.count(diag.HEART_BEAT) >= 4


async def test_backoff_starts_over_when_a_boost_window_ends_without_success():
    """Dozens of rapid boost attempts must not push the next retry to the 30 s cap."""
    slow = Timing(**{**FAST.__dict__, "retry_fast": 0.2, "retry_max": 30.0, "retry_growth": 50.0})
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3", timing=slow) as client:
            client.conn.boost(0.4)
            await asyncio.sleep(0.6)  # the boost window passes, many failures counted
            assert not client.conn.boosting
            lamp.power_on()
            # Picked up on a quick retry, not after a capped 30 s pause.
            assert await client.until(lambda: client.conn.connected, timeout=2)


async def test_a_bug_in_a_listener_does_not_disturb_the_connection(caplog):
    with FakeLamp("3.3") as lamp:
        client = Client(lamp, "3.3")
        calls = []

        def broken(dps):
            calls.append(dps)
            raise RuntimeError("boom")

        client.conn._on_status = broken
        async with client:
            assert await client.connected()
            lamp.push({"22": 42})
            assert await client.until(lambda: len(calls) >= 2)
            assert client.conn.connected
            assert client.conn.connect_count == 1
            assert lamp.connections == 1
            assert "Unexpected error in a status listener" in caplog.text


async def test_unpowered_lamp_is_logged_once_not_on_every_retry(caplog):
    caplog.set_level("INFO")
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3") as client:
            await client.until(lambda: client.conn.last_error == "refused")
            await asyncio.sleep(0.8)  # several more refused attempts
        refused = [r for r in caplog.records if "Cannot connect" in r.getMessage()]
        assert len(refused) == 1
        assert "refused" in refused[0].getMessage()


async def test_unpowered_lamp_is_picked_up_when_it_appears():
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3") as client:
            assert await client.until(lambda: client.conn.last_error == "refused")
            assert not client.conn.connected
            assert client.states == []  # never was available, nothing to announce
            lamp.power_on()
            started = time.monotonic()
            assert await client.connected()
            assert time.monotonic() - started < FAST.retry_max + 0.5
            assert client.conn.dps == DPS


async def test_boost_cuts_a_long_retry_pause_short():
    slow = Timing(**{**FAST.__dict__, "retry_first": 30, "retry_fast": 30, "retry_max": 30})
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3", timing=slow) as client:
            assert await client.until(lambda: client.conn.last_error == "refused")
            lamp.power_on()
            await asyncio.sleep(0.2)
            assert not client.conn.connected  # parked in a 30 s pause
            client.conn.boost(5, power_on=True)
            assert client.conn.boosting
            assert await client.until(lambda: client.conn.connected, timeout=1)


async def test_drop_closes_the_socket_with_the_given_reason():
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3") as client:
            assert await client.connected()
            client.conn.drop("power relay switched off")
            assert await client.until(lambda: client.states[:2] == [True, False])
            assert client.conn.last_error == "power relay switched off"
            assert await client.until(lambda: client.states == [True, False, True])


async def test_stopping_closes_the_socket_and_silences_callbacks():
    with FakeLamp("3.3", idle_timeout=30) as lamp:
        client = Client(lamp, "3.3")
        async with client:
            assert await client.connected()
            states_before = list(client.states)
        assert not client.conn.connected
        assert client.states == states_before  # no callbacks into a torn-down integration
        # The lamp sees the socket go away instead of a half-open leftover.
        assert await _lamp_wait(lamp, lambda lamp: lamp.closed == 1)


# ── Wrong key, wrong version ────────────────────────────────────────────────


async def test_wrong_key_on_v33_is_reported_as_no_reply():
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3", key=OTHER_KEY) as client:
            assert await client.until(lambda: client.conn.last_error == "no reply")
            assert "wrong version or wrong key" in client.conn.last_error_detail
            assert not client.conn.connected


async def test_wrong_key_on_v34_is_reported_as_handshake_failure():
    with FakeLamp("3.4") as lamp:
        async with Client(lamp, "3.4", key=OTHER_KEY) as client:
            assert await client.until(lambda: client.conn.last_error == "handshake failed (v3.4)")


@pytest.mark.parametrize(("configured", "actual"), [("3.3", "3.4"), (None, "3.5"), ("3.5", "3.3")])
async def test_protocol_version_is_detected_and_reported_once(configured, actual):
    with FakeLamp(actual) as lamp:
        async with Client(lamp, configured) as client:
            assert await client.until(lambda: client.conn.connected, timeout=8)
            assert client.conn.version == actual
            assert client.versions == [actual]
            lamp.kick()
            assert await client.until(lambda: client.states == [True, False, True], timeout=8)
            assert client.versions == [actual]  # remembered; not rediscovered or re-reported


async def test_a_proven_version_survives_a_few_silent_connects():
    """A lamp that accepts TCP while still booting must not trigger a version hunt."""
    patient = Timing(**{**FAST.__dict__, "proven_version_tries": 10})  # the production value
    with FakeLamp("3.3") as lamp:
        lamp.mute = True
        async with Client(lamp, "3.3", timing=patient) as client:
            assert await client.until(lambda: client.conn.last_error == "no reply")
            await asyncio.sleep(FAST.io_timeout * 3)  # a few more silent connects
            lamp.mute = False
            assert await client.connected()
            assert client.conn.version == "3.3"
            assert HANDSHAKE_CMDS.isdisjoint(lamp.seen_cmds)


async def test_refused_connections_do_not_rotate_the_version():
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3") as client:
            await client.until(lambda: client.conn.last_error == "refused")
            await asyncio.sleep(0.6)  # several refused attempts
            lamp.power_on()
            assert await client.connected()
            assert client.conn.version == "3.3"
            assert client.versions == []
            assert HANDSHAKE_CMDS.isdisjoint(lamp.seen_cmds)


# ── Retry schedule ──────────────────────────────────────────────────────────


def test_retry_delays_start_fast_and_never_exceed_thirty_seconds():
    conn = TuyaConnection("192.0.2.1", DEV_ID, KEY.decode(), "3.3")
    now = time.monotonic()
    delays = [conn._retry_delay(failures, now) for failures in range(40)]
    assert delays[0] == 1.0  # an established connection just dropped
    assert delays[1:6] == [3.0] * 5  # quick attempts
    assert delays == sorted(delays)
    assert max(delays) == 30.0
    assert delays[-1] == 30.0  # stays at the cap for good, no slower fallback


def test_retry_delay_while_boosting_is_one_second_between_attempt_starts():
    conn = TuyaConnection("192.0.2.1", DEV_ID, KEY.decode(), "3.3")
    conn.boost(120)
    now = time.monotonic()
    assert conn._retry_delay(25, now) == pytest.approx(1.0, abs=0.05)
    assert conn._retry_delay(25, now - 0.7) == pytest.approx(0.3, abs=0.05)
    assert conn._retry_delay(25, now - 5) == 0.05


# ── Codec against the reference frames ──────────────────────────────────────


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_codec_rejects_unknown_versions_and_names_its_commands(version):
    codec = TuyaCodec(DEV_ID, KEY, version)
    assert codec.needs_handshake == (version != "3.3")
    assert codec.status_cmd == (diag.DP_QUERY if version == "3.3" else diag.DP_QUERY_NEW)
    with pytest.raises(ValueError, match="unsupported"):
        TuyaCodec(DEV_ID, KEY, "3.1")
