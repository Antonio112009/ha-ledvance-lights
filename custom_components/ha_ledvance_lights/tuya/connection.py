"""Persistent asyncio connection to one Tuya lamp.

The lamp is held on a single long-lived TCP connection.  State arrives as push
messages on that socket, a heartbeat every few seconds proves the link is
alive, and commands go out on the same socket.  When the link drops the old
socket is always closed first, then reconnect attempts start: one every few
seconds for the first minutes of an outage, then backing off to at most
``Timing.retry_max`` seconds.  The last outages are remembered, so "why was it
unavailable at 23:30?" can still be answered after the lamp is back.

Nothing here blocks the event loop and nothing here ever re-sends lamp state:
after a reconnect the lamp is only *asked* for its status.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import logging
import socket
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from .message import HEART_BEAT, STATUS
from .protocol import (
    SUPPORTED_VERSIONS,
    TuyaCodec,
    TuyaFrame,
    TuyaProtocolError,
    body_length,
    frame_remainder,
)

if TYPE_CHECKING:
    from collections.abc import Callable

_LOGGER = logging.getLogger(__name__)

TUYA_PORT = 6668
MIN_RETRY_PAUSE = 0.05  # never spin: even a back-to-back retry yields to the loop
OUTAGES_KEPT = 10


@dataclass(frozen=True)
class Timing:
    """Every timeout and interval of a connection, in seconds."""

    connect_timeout: float = 3.0
    io_timeout: float = 5.0  # handshake reply, first status reply
    heartbeat_interval: float = 10.0
    silence_timeout: float = 25.0  # no frame at all for this long: the link is dead
    resync_every: int = 6  # every Nth heartbeat is a full status query instead
    ack_timeout: float = 3.0  # wait for a command acknowledgement
    command_wait: float = 5.0  # how long a command may wait for an offline lamp
    retry_first: float = 1.0  # after losing an established connection
    retry_fast: float = 3.0  # attempt cadence during the first minutes of an outage
    # How long an outage is retried at the fast cadence.  A lamp that was only
    # power-cycled is back on Wi-Fi within seconds to a couple of minutes, and
    # it must be picked up within seconds of that, not at the slow cadence.
    fast_window: float = 180.0
    retry_growth: float = 1.6  # how quickly the cadence slows down after that
    retry_max: float = 30.0
    stable_after: float = 30.0  # losing a connection this old starts a new outage
    boost_interval: float = 1.0  # attempt cadence while boosting
    # Longer than one TCP SYN retransmit (1 s): on real lamps the first SYN is
    # sometimes lost, and such a connect completes after about 1.1-1.2 s.
    boost_connect_timeout: float = 1.5
    # Protocol-level failures in a row before giving up on a version that has worked before.
    proven_version_tries: int = 10


class TuyaConnectionError(Exception):
    """The connection could not be opened or was lost.

    ``reason`` is one of a small set of plain words meant for the log:
    ``refused``, ``timeout``, ``unreachable``, ``closed by peer``,
    ``handshake failed (v3.x)``, ``bad key``, ``no reply``, ``heartbeat timeout``.
    ``protocol`` is True when TCP connected but the Tuya exchange failed, which
    points at the protocol version or the local key rather than the network.
    """

    def __init__(self, reason: str, detail: str = "", *, protocol: bool = False) -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail
        self.protocol = protocol


class TuyaCommandError(Exception):
    """A command was not delivered to the lamp."""


def retry_delay(
    timing: Timing,
    *,
    outage_age: float,
    attempt_elapsed: float,
    just_lost: bool = False,
    boosting: bool = False,
) -> float:
    """Return how long to pause before the next connect attempt.

    ``outage_age`` is the time since the lamp was last properly connected,
    ``attempt_elapsed`` the time since the attempt that just ended was started.
    Cadences are measured between attempt *starts*, so a connect that spent
    3 s timing out is not followed by another 3 s of waiting.

    * boosting: one attempt per ``boost_interval``;
    * a healthy connection was just lost: ``retry_first``;
    * first ``fast_window`` seconds of the outage: one attempt per ``retry_fast``;
    * after that the cadence grows by ``retry_growth`` per attempt up to
      ``retry_max`` and stays there - there is no slower fallback.
    """
    if boosting:
        cadence = timing.boost_interval
    elif just_lost:
        return timing.retry_first
    elif outage_age < timing.fast_window:
        cadence = timing.retry_fast
    else:
        # Closed form of "multiply by retry_growth after every attempt": the
        # sum of that geometric series is the time spent past the fast window.
        past_window = outage_age - timing.fast_window
        grown = timing.retry_fast * timing.retry_growth + past_window * (timing.retry_growth - 1)
        cadence = min(timing.retry_max, grown)
    return max(MIN_RETRY_PAUSE, cadence - attempt_elapsed)


def _iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, UTC).isoformat(timespec="seconds")


@dataclass
class Outage:
    """One stretch of time without a connection, kept for the diagnostics."""

    reason: str
    detail: str = ""
    lost_at: float | None = None  # wall clock; None: never connected since start
    connection_lasted: float | None = None
    restored_at: float | None = None
    offline_seconds: float | None = None
    seconds_after_power_on: float | None = None
    failed_attempts: dict[str, int] = field(default_factory=dict)

    def count_failure(self, reason: str) -> None:
        self.failed_attempts[reason] = self.failed_attempts.get(reason, 0) + 1

    @property
    def attempts(self) -> int:
        return sum(self.failed_attempts.values())

    def attempts_text(self) -> str:
        """Return e.g. ``11 failed attempts: timeout x9, refused x2``."""
        if not self.failed_attempts:
            return "no failed attempts"
        parts = ", ".join(f"{reason} x{count}" for reason, count in self.failed_attempts.items())
        return f"{self.attempts} failed attempt{'s' if self.attempts != 1 else ''}: {parts}"

    def as_dict(self, offline_now: float | None = None) -> dict[str, Any]:
        """Return a JSON-friendly description; ``offline_now`` for an ongoing outage."""
        offline = self.offline_seconds if self.restored_at is not None else offline_now
        info: dict[str, Any] = {
            "lost_at": _iso(self.lost_at),
            "reason": self.reason,
        }
        if self.detail:
            info["detail"] = self.detail
        if self.connection_lasted is not None:
            info["connection_lasted_seconds"] = round(self.connection_lasted, 1)
        info["restored_at"] = _iso(self.restored_at)
        if offline is not None:
            info["offline_seconds"] = round(offline, 1)
        info["failed_attempts"] = dict(self.failed_attempts)
        if self.seconds_after_power_on is not None:
            info["seconds_after_power_on"] = round(self.seconds_after_power_on, 1)
        return info


class TuyaConnection:
    """Keep one lamp connected and report its state."""

    def __init__(
        self,
        address: str,
        dev_id: str,
        local_key: str,
        version: str | None = None,
        *,
        port: int = TUYA_PORT,
        name: str | None = None,
        on_status: Callable[[dict[str, Any]], None] | None = None,
        on_state: Callable[[], None] | None = None,
        on_version: Callable[[str], None] | None = None,
        timing: Timing | None = None,
    ) -> None:
        self.address = address
        self.dev_id = dev_id
        self.port = port
        self.name = f"{name} ({address})" if name else address
        self._key = local_key.encode("latin1")
        self._on_status = on_status
        self._on_state = on_state
        self._on_version = on_version
        self._timing = timing or Timing()

        # Protocol versions to try, the configured one first.
        self._known_good = version if version in SUPPORTED_VERSIONS else None
        first = [self._known_good] if self._known_good else []
        self._candidates = first + [v for v in SUPPORTED_VERSIONS if v not in first]
        self._candidate = 0
        self._protocol_failures = 0

        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._codec: TuyaCodec | None = None
        self._write_lock = asyncio.Lock()
        self._request_lock = asyncio.Lock()
        self._pending: asyncio.Future[TuyaFrame] | None = None
        self._connected_event = asyncio.Event()
        self._wake = asyncio.Event()
        self._drop_reason: str | None = None
        self._stopped = False

        self._dps: dict[str, Any] = {}
        self.connected = False
        self.version: str | None = self._known_good
        self.last_error: str | None = None
        self.last_error_detail: str = ""
        self.connect_count = 0
        self._state_since = time.monotonic()
        self._logged_reason: str | None = None
        self._warned_reasons: set[str] = set()
        # Keep-alive: heartbeats normally; status queries for a lamp that ignores heartbeats.
        self._keepalive_with_status = False
        self._heartbeat_answered = False
        self._beats_sent = 0
        self._boost_until = 0.0
        self._power_on_at: float | None = None
        # The outage in progress (None while connected) and the finished ones.
        self._outage: Outage | None = Outage("not connected yet")
        self._outages: deque[Outage] = deque(maxlen=OUTAGES_KEPT)

    # ── Public state ────────────────────────────────────────────────────────

    @property
    def dps(self) -> dict[str, Any]:
        """Return the lamp's last known data points (as reported by the lamp)."""
        return dict(self._dps)

    @property
    def boosting(self) -> bool:
        """True while reconnect attempts run at the fast "power just came on" cadence."""
        return time.monotonic() < self._boost_until

    @property
    def seconds_in_state(self) -> float:
        """Return how long the connection has been in its current state."""
        return time.monotonic() - self._state_since

    @property
    def keepalive(self) -> str:
        """Say how the link is kept alive: ``heartbeat``, ``status query`` or ``unknown``.

        ``unknown`` until the lamp has answered a heartbeat or has been found
        to ignore them.
        """
        if self._keepalive_with_status:
            return "status query"
        return "heartbeat" if self._heartbeat_answered else "unknown"

    @property
    def failed_attempts(self) -> int:
        """Return the number of failed connect attempts in the outage in progress."""
        return self._outage.attempts if self._outage is not None else 0

    def outage_history(self) -> list[dict[str, Any]]:
        """Return the last outages, oldest first, as JSON-friendly dicts.

        Each says when and why the connection was lost, when it came back, how
        long the lamp was offline and how the connect attempts in between
        failed.  An outage still in progress is last, with ``restored_at`` None.
        A clean first connect after start is not an outage and is not listed.
        """
        history = [outage.as_dict() for outage in self._outages]
        if self._outage is not None and not self.connected:
            history.append(self._outage.as_dict(offline_now=self.seconds_in_state))
        return history

    def boost(self, duration: float, *, power_on: bool = False) -> None:
        """Retry every ``Timing.boost_interval`` seconds for ``duration`` seconds.

        Called when the lamp is expected to appear any moment, e.g. its power
        relay was just switched on.  Also cuts short the current retry pause.
        """
        self._boost_until = time.monotonic() + duration
        if power_on:
            self._power_on_at = time.monotonic()
        self._wake.set()

    def drop(self, reason: str) -> None:
        """Close the current socket right now; the run loop reconnects.

        Used when something outside says the link is stale (power relay
        switched), so a half-open socket is never kept around.
        """
        if self._writer is not None:
            self._drop_reason = reason
            self._abort_transport()
        self._wake.set()

    # ── Run loop ────────────────────────────────────────────────────────────

    async def run(self) -> None:
        """Connect and stay connected until cancelled.

        Only cancellation ends this.  Nothing watches the task from outside, so
        a loop that died of a bug would leave the lamp unavailable, silently,
        until Home Assistant restarts.  1.5.1 did exactly that: after some 14
        hours without power its backoff overflowed a float.
        """
        self._stopped = False
        try:
            while True:
                try:
                    await self._connect_loop()
                except Exception:
                    delay = self._timing.retry_max
                    _LOGGER.exception(
                        "Connection loop of %s failed; restarting it in %g s", self.name, delay
                    )
                    self._set_disconnected("internal error")
                    await self._close_transport()
                    await self._wait(delay)
        finally:
            self._stopped = True
            self._set_disconnected()

    async def _connect_loop(self) -> None:
        """Connect, serve the connection until it is lost, pause, repeat."""
        if self._outage is None:
            self._outage = Outage("not connected yet")
        # The retry cadence slows down with the age of the outage.  An outage
        # starts here and whenever a connection that had lasted is lost; a lamp
        # that accepts and drops at once does not restart it, so it still backs off.
        outage_started = time.monotonic()
        boosted = False
        while True:
            started = time.monotonic()
            just_lost = False
            try:
                await self._open()
            except TuyaConnectionError as err:
                self._note_connect_failure(err)
            except Exception:
                # A bug here must not leave the lamp unavailable for good.
                _LOGGER.exception("Unexpected error connecting to %s; retrying", self.name)
                self._set_disconnected("internal error")
                self._count_failed_attempt("internal error")
            else:
                try:
                    err = await self._serve()
                except Exception:
                    _LOGGER.exception("Unexpected error talking to %s; reconnecting", self.name)
                    err = TuyaConnectionError("internal error")
                if self.seconds_in_state >= self._timing.stable_after:
                    just_lost = True
                    outage_started = time.monotonic()
                self._note_lost(err)
            finally:
                await self._close_transport()
            if self.boosting:
                boosted = True
            elif boosted:
                # A boost window just ended without success: the lamp may
                # still be on its way, so give it a full fast window again.
                boosted = False
                outage_started = time.monotonic()
            await self._pause(started, outage_started, just_lost=just_lost)

    async def _open(self) -> None:
        """Open the socket, negotiate the session and fetch the full status."""
        version = self._candidates[self._candidate]
        codec = TuyaCodec(self.dev_id, self._key, version)
        timing = self._timing
        timeout = timing.boost_connect_timeout if self.boosting else timing.connect_timeout
        started = time.monotonic()
        self._drop_reason = None

        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.address, self.port), timeout
            )
        except TimeoutError as exc:
            raise TuyaConnectionError(
                "timeout", f"no answer to TCP connect within {timeout:g} s"
            ) from exc
        except ConnectionRefusedError as exc:
            raise TuyaConnectionError(
                "refused", f"host is up but nothing accepts on port {self.port}"
            ) from exc
        except OSError as exc:
            if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN):
                raise TuyaConnectionError("unreachable", exc.strerror or str(exc)) from exc
            raise TuyaConnectionError("socket error", exc.strerror or str(exc)) from exc

        self._reader, self._writer, self._codec = reader, writer, codec
        sock = writer.get_extra_info("socket")
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        stage = "handshake"
        try:
            if codec.needs_handshake:
                await self._write(codec.handshake_start())
                reply = await self._read_frame(timing.io_timeout)
                await self._write(codec.handshake_finish(reply))
            stage = "status"
            await self._write(codec.status_query())
            dps = await self._await_status(codec, timing.io_timeout)
        except TuyaProtocolError as exc:
            reason = exc.reason
            if stage == "handshake" and reason != "bad key":
                reason = f"handshake failed (v{version})"
            raise TuyaConnectionError(reason, f"{exc.detail} [v{version}]", protocol=True) from exc
        except TuyaConnectionError as exc:
            if exc.reason != "timeout":
                raise
            if stage == "handshake":
                raise TuyaConnectionError(
                    f"handshake failed (v{version})",
                    "no reply to the session-key request (wrong version or wrong key)",
                    protocol=True,
                ) from exc
            raise TuyaConnectionError(
                "no reply",
                f"connected, but the v{version} status query got no answer "
                "(wrong version or wrong key)",
                protocol=True,
            ) from exc

        self._dps = dict(dps)
        self._mark_connected(version, time.monotonic() - started)

    async def _await_status(self, codec: TuyaCodec, timeout: float) -> dict[str, Any]:
        """Read frames until one carries the data points."""
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TuyaConnectionError("timeout")
            frame = codec.decode(await self._read_frame(remaining))
            dps = frame.dps()
            if dps is not None:
                return dps
            if frame.payload and frame.cmd == codec.status_cmd:
                text = frame.payload.decode("utf-8", errors="replace")
                raise TuyaProtocolError("bad reply", f"lamp answered the query with {text!r}")

    async def _serve(self) -> TuyaConnectionError:
        """Pump frames until the connection is lost.  Returns why it was lost."""
        assert self._codec is not None
        self._heartbeat_answered = False
        self._beats_sent = 0
        beat = asyncio.create_task(self._heartbeat_loop())
        try:
            while True:
                raw = await self._read_frame(self._timing.silence_timeout)
                self._dispatch(self._codec.decode(raw))
        except TuyaConnectionError as err:
            if self._drop_reason:
                return TuyaConnectionError(self._drop_reason)
            if err.reason == "timeout":
                return TuyaConnectionError(
                    "heartbeat timeout",
                    f"no data from the lamp for {self._timing.silence_timeout:g} s",
                )
            return err
        except TuyaProtocolError as exc:
            return TuyaConnectionError(exc.reason, exc.detail, protocol=True)
        finally:
            beat.cancel()
            await asyncio.gather(beat, return_exceptions=True)

    async def _heartbeat_loop(self) -> None:
        """Keep the link alive and resynchronise the full status now and then.

        Not every Tuya firmware answers heartbeats.  Until this lamp has
        answered one, every beat after the first is a status query instead:
        that keeps the link alive either way, without ever dropping it to find
        out.  See ``_dispatch`` for where the lamp is recognised as such.
        """
        assert self._codec is not None
        codec, timing = self._codec, self._timing
        beats = 0
        try:
            while True:
                await asyncio.sleep(timing.heartbeat_interval)
                beats += 1
                resync = timing.resync_every and beats % timing.resync_every == 0
                unproven = beats > 1 and not self._heartbeat_answered
                query = resync or unproven or self._keepalive_with_status
                await self._write(codec.status_query() if query else codec.heartbeat())
                self._beats_sent = beats
        except TuyaConnectionError as err:
            # The reader may be parked on a silent socket: kill it so it notices.
            self._drop_reason = self._drop_reason or err.reason
            self._abort_transport()

    def _dispatch(self, frame: TuyaFrame) -> None:
        """Route one frame: status goes to the listener, acks to the waiting command."""
        assert self._codec is not None
        if frame.cmd == HEART_BEAT:
            self._heartbeat_answered = True
            return
        dps = frame.dps()
        if (
            frame.cmd == self._codec.status_cmd
            and self._beats_sent >= 2
            and not self._heartbeat_answered
            and not self._keepalive_with_status
        ):
            # It answers status queries but has ignored every heartbeat.
            self._keepalive_with_status = True
            _LOGGER.info(
                "%s does not answer heartbeats; keeping the link alive with status queries",
                self.name,
            )
        if dps:
            # Pushes carry only what changed, so merge instead of replacing.
            self._dps.update(dps)
            self._notify_status()
        pending = self._pending
        if (
            pending is not None
            and not pending.done()
            and frame.cmd in (self._codec.control_cmd, STATUS)
        ):
            pending.set_result(frame)

    async def _pause(
        self, attempt_started: float, outage_started: float, *, just_lost: bool
    ) -> None:
        """Wait before the next attempt; ``boost`` and ``drop`` cut the wait short."""
        now = time.monotonic()
        delay = retry_delay(
            self._timing,
            outage_age=now - outage_started,
            attempt_elapsed=now - attempt_started,
            just_lost=just_lost,
            boosting=self.boosting,
        )
        await self._wait(delay)

    async def _wait(self, delay: float) -> None:
        """Sleep for ``delay`` seconds, or until ``boost`` or ``drop`` wakes the loop."""
        self._wake.clear()
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(self._wake.wait(), delay)

    # ── Commands ────────────────────────────────────────────────────────────

    async def async_set_dps(self, dps: dict[str, Any]) -> None:
        """Send data points to the lamp and wait for its acknowledgement.

        If the lamp is offline the command waits up to ``Timing.command_wait``
        seconds for the connection and is then dropped - it is never replayed
        later, so a stale command cannot change a lamp that comes back.
        """
        timing = self._timing
        if not self.connected:
            try:
                await asyncio.wait_for(self._connected_event.wait(), timing.command_wait)
            except TimeoutError as exc:
                raise TuyaCommandError(
                    f"lamp is offline ({self.last_error or 'not connected yet'})"
                ) from exc

        async with self._request_lock:
            codec = self._codec
            if not self.connected or codec is None:
                raise TuyaCommandError(f"lamp is offline ({self.last_error or 'connection lost'})")
            pending: asyncio.Future[TuyaFrame] = asyncio.get_running_loop().create_future()
            self._pending = pending
            try:
                await self._write(codec.control(dps))
                frame = await asyncio.wait_for(pending, timing.ack_timeout)
            except TimeoutError as exc:
                raise TuyaCommandError("lamp did not acknowledge the command") from exc
            except TuyaConnectionError as exc:
                raise TuyaCommandError(f"send failed ({exc.reason})") from exc
            finally:
                self._pending = None
            if frame.retcode:
                text = frame.payload.decode("utf-8", errors="replace")
                raise TuyaCommandError(f"lamp rejected the command (code {frame.retcode}) {text}")

    async def async_request_status(self) -> None:
        """Ask the lamp for all data points; the answer arrives as a status update."""
        codec = self._codec
        if not self.connected or codec is None:
            raise TuyaCommandError(f"lamp is offline ({self.last_error or 'not connected yet'})")
        try:
            await self._write(codec.status_query())
        except TuyaConnectionError as exc:
            raise TuyaCommandError(f"send failed ({exc.reason})") from exc

    # ── Socket I/O ──────────────────────────────────────────────────────────

    async def _write(self, data: bytes) -> None:
        writer = self._writer
        if writer is None:
            raise TuyaConnectionError("closed by peer", "socket is already closed")
        if _LOGGER.isEnabledFor(logging.DEBUG):
            _LOGGER.debug("%s >> %s", self.name, data.hex())
        try:
            async with self._write_lock:
                writer.write(data)
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError) as exc:
            raise TuyaConnectionError("closed by peer", "send failed, connection reset") from exc
        except OSError as exc:
            raise TuyaConnectionError("socket error", exc.strerror or str(exc)) from exc

    async def _read_frame(self, timeout: float) -> bytes:
        """Read exactly one frame, however the bytes are split across packets."""
        try:
            raw = await asyncio.wait_for(self._read_frame_bytes(), timeout)
        except TimeoutError as exc:
            raise TuyaConnectionError("timeout") from exc
        except asyncio.IncompleteReadError as exc:
            raise TuyaConnectionError("closed by peer", "lamp closed the connection") from exc
        except (ConnectionResetError, BrokenPipeError) as exc:
            raise TuyaConnectionError("closed by peer", "connection reset by the lamp") from exc
        except OSError as exc:
            raise TuyaConnectionError("socket error", exc.strerror or str(exc)) from exc
        if _LOGGER.isEnabledFor(logging.DEBUG):
            _LOGGER.debug("%s << %s", self.name, raw.hex())
        return raw

    async def _read_frame_bytes(self) -> bytes:
        reader = self._reader
        if reader is None:
            raise ConnectionResetError("socket is already closed")
        head = await reader.readexactly(4)
        while True:
            try:
                rest, _trailer = frame_remainder(head)
                break
            except TuyaProtocolError:
                head = head[1:] + await reader.readexactly(1)  # resynchronise on garbage
        header = head + await reader.readexactly(rest)
        return header + await reader.readexactly(body_length(header))

    def _abort_transport(self) -> None:
        writer = self._writer
        if writer is not None:
            writer.transport.abort()

    async def _close_transport(self) -> None:
        """Close the socket.  Always runs before the next connect attempt."""
        writer, self._writer, self._reader, self._codec = self._writer, None, None, None
        if writer is None:
            return
        writer.transport.abort()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(writer.wait_closed(), 1.0)

    # ── State bookkeeping and logging ───────────────────────────────────────

    def _mark_connected(self, version: str, elapsed: float) -> None:
        offline = self.seconds_in_state
        self.connected = True
        self.version = version
        self.last_error = None
        self.last_error_detail = ""
        self.connect_count += 1
        self._protocol_failures = 0
        self._logged_reason = None
        self._warned_reasons.clear()
        self._state_since = time.monotonic()
        self._connected_event.set()

        outage, self._outage = self._outage, None
        extra = ""
        if outage is not None and outage.attempts:
            extra = f" ({outage.attempts_text()})"
        after_power_on = None
        if self._power_on_at is not None:
            after_power_on = time.monotonic() - self._power_on_at
            extra += f", {after_power_on:.1f} s after power-on"
            self._power_on_at = None
        if outage is not None and (outage.lost_at is not None or outage.attempts):
            # A clean first connect after start is not worth remembering.
            outage.restored_at = time.time()
            outage.offline_seconds = offline
            outage.seconds_after_power_on = after_power_on
            self._outages.append(outage)
        _LOGGER.info(
            "Connected to %s: protocol v%s, %.0f ms to connect and read status, "
            "was offline %.1f s%s",
            self.name,
            version,
            elapsed * 1000,
            offline,
            extra,
        )

        if version != self._known_good:
            self._known_good = version
            self._candidates.remove(version)
            self._candidates.insert(0, version)
            self._candidate = 0
            if self._on_version is not None:
                try:
                    self._on_version(version)
                except Exception:
                    _LOGGER.exception("Unexpected error saving the version of %s", self.name)

        self._notify_status()
        self._notify_state()

    def _set_disconnected(self, reason: str | None = None, detail: str = "") -> None:
        was_connected = self.connected
        self.connected = False
        self._connected_event.clear()
        if reason is not None:
            self.last_error = reason
            self.last_error_detail = detail
        pending = self._pending
        if pending is not None and not pending.done():
            pending.set_exception(TuyaConnectionError(reason or "connection closed"))
        if was_connected:
            self._state_since = time.monotonic()
            self._notify_state()

    def _note_lost(self, err: TuyaConnectionError) -> None:
        """An established connection ended."""
        lasted = self.seconds_in_state
        self._logged_reason = err.reason
        self._outage = Outage(err.reason, err.detail, lost_at=time.time(), connection_lasted=lasted)
        self._set_disconnected(err.reason, err.detail)
        _LOGGER.info(
            "Lost connection to %s after %.1f s: %s%s",
            self.name,
            lasted,
            err.reason,
            f" - {err.detail}" if err.detail else "",
        )

    def _note_connect_failure(self, err: TuyaConnectionError) -> None:
        """A connect attempt failed.

        A lamp without power is routine and is retried for hours, so only the
        first failure after being connected (or after start) is logged at INFO.
        Protocol-level failures point at a wrong key or version and need a
        human, so each distinct one is logged once at WARNING.  Everything
        else goes to DEBUG.
        """
        self._set_disconnected(err.reason, err.detail)
        self._count_failed_attempt(err.reason)
        if err.protocol:
            self._rotate_version()
        if err.protocol and err.reason not in self._warned_reasons:
            self._warned_reasons.add(err.reason)
            level = logging.WARNING
        elif self._logged_reason is None:
            level = logging.INFO
        else:
            level = logging.DEBUG
        self._logged_reason = err.reason
        _LOGGER.log(
            level,
            "Cannot connect to %s: %s%s; retrying",
            self.name,
            err.reason,
            f" - {err.detail}" if err.detail else "",
        )

    def _count_failed_attempt(self, reason: str) -> None:
        if self._outage is None:
            self._outage = Outage("not connected yet")
        self._outage.count_failure(reason)

    def _rotate_version(self) -> None:
        """Move to the next protocol version after repeated protocol-level failures.

        Only failures *after* TCP connected count: a refused or timed-out
        connect says nothing about the protocol.  A version that has worked
        before is very likely still right (a lamp that accepts TCP while it is
        still booting also looks like "no reply"), so it gets many tries; an
        unproven one gets a single try.
        """
        self._protocol_failures += 1
        current = self._candidates[self._candidate]
        allowed = self._timing.proven_version_tries if current == self._known_good else 1
        if self._protocol_failures >= allowed:
            self._protocol_failures = 0
            self._candidate = (self._candidate + 1) % len(self._candidates)

    def _notify_status(self) -> None:
        if self._on_status is None or self._stopped:
            return
        try:
            self._on_status(dict(self._dps))
        except Exception:
            # A listener bug must not cost the lamp its connection.
            _LOGGER.exception("Unexpected error in a status listener for %s", self.name)

    def _notify_state(self) -> None:
        if self._on_state is None or self._stopped:
            return
        try:
            self._on_state()
        except Exception:
            _LOGGER.exception("Unexpected error in a state listener for %s", self.name)
