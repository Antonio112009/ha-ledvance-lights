"""Tests for the persistent lamp connection, run against the fake lamp."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import UTC, datetime
from itertools import pairwise

import pytest

from custom_components.ha_ledvance_lights.tuya import connection
from custom_components.ha_ledvance_lights.tuya.connection import (
    Outage,
    Timing,
    TuyaCommandError,
    TuyaConnection,
    retry_delay,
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
    fast_window=0.3,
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
    # The fast window is shorter than the boost, so without a restart of the
    # window the first pause after the boost would already be the 30 s cap.
    slow = Timing(
        **{
            **FAST.__dict__,
            "retry_fast": 0.2,
            "fast_window": 1.0,
            "retry_max": 30.0,
            "retry_growth": 500.0,
        }
    )
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3", timing=slow) as client:
            client.conn.boost(1.2)
            await asyncio.sleep(1.3)  # the boost window passes, the outage is old by now
            assert not client.conn.boosting
            lamp.power_on()
            # Picked up on a quick retry, not after a capped 30 s pause.
            assert await client.until(lambda: client.conn.connected, timeout=2)


async def test_lamp_that_drops_every_new_connection_is_still_backed_off():
    """Accept-then-close must not be retried at the fast cadence for ever."""
    timing = Timing(**{**FAST.__dict__, "fast_window": 0.3, "retry_max": 30.0})
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3", timing=timing) as client:
            assert await client.connected()
            stop = asyncio.Event()

            async def kicker() -> None:
                while not stop.is_set():
                    lamp.kick()
                    await asyncio.sleep(0.02)

            task = asyncio.create_task(kicker())
            try:
                await asyncio.sleep(0.6)  # past the fast window: the cadence has slowed
                before = lamp.connections
                await asyncio.sleep(0.6)
                # At the fast cadence (0.1 s) this would be about six more connects.
                assert lamp.connections - before <= 2
            finally:
                stop.set()
                await task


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


def _schedule(timing: Timing, attempt_takes: float, until: float) -> list[float]:
    """Return the start times of the attempts of one outage, lost at t=0."""
    starts = []
    now = retry_delay(timing, outage_age=0.0, attempt_elapsed=0.0, just_lost=True)
    while now <= until:
        starts.append(now)
        ended = now + attempt_takes
        now = ended + retry_delay(timing, outage_age=ended, attempt_elapsed=attempt_takes)
    return starts


def _gaps(starts: list[float]) -> list[float]:
    return [round(b - a, 6) for a, b in pairwise(starts)]


@pytest.mark.parametrize("attempt_takes", [0.0, 1.2, 3.0])  # refused, slow SYN, timed out
def test_first_minutes_of_an_outage_are_retried_every_three_seconds(attempt_takes):
    timing = Timing()
    starts = _schedule(timing, attempt_takes, until=timing.fast_window)
    assert starts[0] == 1.0  # an established connection just dropped
    # Attempt *starts* are 3 s apart however long each attempt takes to fail.
    assert max(_gaps(starts)) <= 3.0 + 0.1
    assert len(starts) >= 55


@pytest.mark.parametrize("attempt_takes", [0.0, 3.0])
def test_a_long_outage_backs_off_to_thirty_seconds_and_stays_there(attempt_takes):
    timing = Timing()
    starts = _schedule(timing, attempt_takes, until=4 * 3600)
    gaps = _gaps([s for s in starts if s >= timing.fast_window])
    assert gaps == sorted(gaps)  # only ever slows down
    assert 3.0 < gaps[0] < 10.0  # and does so gradually
    assert max(gaps) == pytest.approx(30.0)  # never slower than every 30 s
    assert gaps[-1] == pytest.approx(30.0)  # no slower fallback hours later
    assert sum(1 for gap in gaps if gap < 29.9) <= 8  # reaches the cap within a few attempts


def test_retry_delay_survives_weeks_without_power():
    """1.5.1 computed ``1.6 ** failures`` and overflowed at the 1516th failure (~14 h)."""
    timing = Timing()
    for days in (1, 30, 3650):
        delay = retry_delay(timing, outage_age=days * 86400.0, attempt_elapsed=0.0)
        assert delay == timing.retry_max


async def test_lamp_is_picked_up_after_thousands_of_failed_attempts(monkeypatch):
    """A lamp whose relay was off overnight must come back on its own."""
    monkeypatch.setattr(connection, "MIN_RETRY_PAUSE", 0.0)
    timing = Timing(
        **{
            **FAST.__dict__,
            "retry_first": 0.0001,
            "retry_fast": 0.0001,
            "retry_max": 0.0001,
            "fast_window": 0.01,
        }
    )
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3", timing=timing) as client:
            assert await client.until(lambda: client.conn.failed_attempts > 2000, timeout=30)
            lamp.power_on()
            assert await client.connected()


async def test_a_bug_in_the_retry_loop_does_not_end_it(monkeypatch, caplog):
    """Whatever goes wrong between two attempts, the lamp must still be retried."""
    real, calls = connection.retry_delay, []

    def fails_once(*args, **kwargs) -> float:
        calls.append(1)
        if len(calls) == 1:
            raise OverflowError(34, "Result too large")
        return real(*args, **kwargs)

    monkeypatch.setattr(connection, "retry_delay", fails_once)
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3") as client:
            assert await client.until(lambda: calls)
            assert await client.until(lambda: client.conn.last_error == "internal error")
            lamp.power_on()
            assert await client.connected()
            assert not client.task.done()
    assert "Connection loop of test lamp" in caplog.text
    assert "OverflowError" in caplog.text


def test_lamp_that_returns_two_minutes_after_a_power_cycle_is_picked_up_within_seconds():
    """The case seen on real lamps: back on Wi-Fi 110-140 s after the relay switched."""
    timing = Timing()
    starts = _schedule(timing, attempt_takes=timing.connect_timeout, until=200)
    for lamp_back_at in (8, 60, 112, 141, 170):
        first_success = next(s for s in starts if s >= lamp_back_at)
        assert first_success - lamp_back_at <= 3.0


def test_retry_delay_while_boosting_is_one_second_between_attempt_starts():
    timing = Timing()
    late = {"outage_age": 3600.0, "boosting": True}
    assert retry_delay(timing, attempt_elapsed=0.0, **late) == pytest.approx(1.0)
    assert retry_delay(timing, attempt_elapsed=0.7, **late) == pytest.approx(0.3)
    assert retry_delay(timing, attempt_elapsed=5.0, **late) == 0.05


# ── Outage history ──────────────────────────────────────────────────────────


async def test_outage_is_remembered_after_the_lamp_is_back():
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3") as client:
            assert await client.connected()
            assert client.conn.outage_history() == []  # a clean start is not an outage

            lamp.power_off()
            lamp.kick()
            assert await client.until(lambda: client.conn.failed_attempts >= 3)
            ongoing = client.conn.outage_history()
            assert len(ongoing) == 1
            assert ongoing[0]["reason"] == "closed by peer"
            assert ongoing[0]["restored_at"] is None
            assert ongoing[0]["failed_attempts"] == {"refused": client.conn.failed_attempts}

            lamp.power_on()
            assert await client.connected()
            assert client.conn.last_error is None  # as before: cleared once connected
            assert client.conn.failed_attempts == 0
            (outage,) = client.conn.outage_history()
            assert outage["reason"] == "closed by peer"
            assert outage["failed_attempts"]["refused"] >= 3
            assert outage["offline_seconds"] > 0
            assert outage["connection_lasted_seconds"] >= 0
            lost = datetime.fromisoformat(outage["lost_at"])
            restored = datetime.fromisoformat(outage["restored_at"])
            assert lost.tzinfo is not None and lost <= restored
            assert abs((restored - datetime.now(UTC)).total_seconds()) < 5
            json.dumps(client.conn.outage_history())


async def test_lamp_that_was_off_at_start_is_listed_with_its_failed_attempts(caplog):
    caplog.set_level("INFO")
    with FakeLamp("3.3") as lamp:
        lamp.power_off()
        async with Client(lamp, "3.3") as client:
            assert await client.until(lambda: client.conn.failed_attempts >= 2)
            (ongoing,) = client.conn.outage_history()
            assert ongoing["reason"] == "not connected yet"
            assert ongoing["lost_at"] is None
            client.conn.boost(5, power_on=True)
            lamp.power_on()
            assert await client.connected()
            (outage,) = client.conn.outage_history()
            assert outage["failed_attempts"]["refused"] >= 2
            assert outage["seconds_after_power_on"] >= 0
            connected = [r.getMessage() for r in caplog.records if "Connected to" in r.getMessage()]
            assert "failed attempt" in connected[0]
            assert "refused x" in connected[0]


async def test_only_the_last_outages_are_kept():
    with FakeLamp("3.3") as lamp:
        async with Client(lamp, "3.3") as client:
            assert await client.connected()
            for count in range(2, 15):
                lamp.kick()
                assert await client.until(lambda c=count: client.conn.connect_count >= c)
            history = client.conn.outage_history()
            assert len(history) == 10
            assert all(outage["restored_at"] for outage in history)
            assert [o["lost_at"] for o in history] == sorted(o["lost_at"] for o in history)


def test_outage_describes_its_failed_attempts_in_words():
    outage = Outage("heartbeat timeout")
    assert outage.attempts_text() == "no failed attempts"
    outage.count_failure("timeout")
    assert outage.attempts_text() == "1 failed attempt: timeout x1"
    outage.count_failure("timeout")
    outage.count_failure("refused")
    assert outage.attempts_text() == "3 failed attempts: timeout x2, refused x1"
    assert outage.as_dict(offline_now=12.34)["offline_seconds"] == 12.3


# ── Codec against the reference frames ──────────────────────────────────────


@pytest.mark.parametrize("version", SUPPORTED_VERSIONS)
def test_codec_rejects_unknown_versions_and_names_its_commands(version):
    codec = TuyaCodec(DEV_ID, KEY, version)
    assert codec.needs_handshake == (version != "3.3")
    assert codec.status_cmd == (diag.DP_QUERY if version == "3.3" else diag.DP_QUERY_NEW)
    with pytest.raises(ValueError, match="unsupported"):
        TuyaCodec(DEV_ID, KEY, "3.1")
