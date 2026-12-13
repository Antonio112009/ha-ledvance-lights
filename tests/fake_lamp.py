"""An in-process fake Tuya lamp for tests.

It speaks v3.3, v3.4 and v3.5 over a real TCP socket on localhost and is built
on the framing code of ``scripts/tuya_diag.py`` - deliberately *not* on the
integration's own codec, so the two implementations check each other.  The
tinytuya client is run against this lamp in the tests as the reference.

Besides answering status queries and heartbeats it can accept control
commands, push partial status updates, drop the connection, go silent (a lamp
whose power was cut sends no FIN) and be powered off and on again.
"""

from __future__ import annotations

import contextlib
import importlib.util
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "tuya_diag.py"
if "tuya_diag" in sys.modules:
    diag = sys.modules["tuya_diag"]
else:
    _SPEC = importlib.util.spec_from_file_location("tuya_diag", _PATH)
    diag = importlib.util.module_from_spec(_SPEC)
    sys.modules["tuya_diag"] = diag
    _SPEC.loader.exec_module(diag)

KEY = b"0123456789abcdef"
OTHER_KEY = b"fedcba9876543210"
DEV_ID = "bf0123456789abcdefgh"
DPS = {"20": True, "21": "white", "22": 500, "23": 300, "24": "000003e803e8"}
RETCODE_OK = b"\x00\x00\x00\x00"

CONTROL = 0x07
STATUS = 0x08
CONTROL_NEW = 0x0D


class FakeLamp:
    """A minimal Tuya lamp."""

    def __init__(
        self,
        version: str,
        key: bytes = KEY,
        *,
        drop: bool = False,
        idle_timeout: float = 5.0,
        push_retcode: bool = True,
    ) -> None:
        self.version = version
        self.local_key = key
        self.drop = drop  # hang up as soon as a client connects
        self.idle_timeout = idle_timeout  # hang up after this long without a frame
        self.push_retcode = push_retcode  # whether status pushes start with a return code
        self.mute = False  # read but never answer: a lamp that lost power sends no FIN
        self.answer_heartbeats = True
        self.dps = dict(DPS)
        self.seen_cmds: list[int] = []  # every command id any client ever sent
        self.controls: list[dict] = []  # the dps of every control command received
        self.connections = 0  # sockets accepted
        self.closed = 0  # sockets that have ended, from either side
        self.port = 0
        self._server: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._live: tuple[object, bytes] | None = None  # (connection, current key)
        self._lock = threading.Lock()

    def __enter__(self) -> FakeLamp:
        self.power_on()
        return self

    def __exit__(self, *exc_info) -> None:
        self.power_off()

    # ── Test controls ───────────────────────────────────────────────────────

    def power_on(self) -> None:
        """Start listening (on the same port as before, if any)."""
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", self.port))
        server.listen(4)
        self.port = server.getsockname()[1]
        self._server = server
        self.mute = False
        self._accept_thread = threading.Thread(
            target=self._accept_loop, args=(server,), daemon=True
        )
        self._accept_thread.start()

    def power_off(self) -> None:
        """Stop listening and cut the live connection.

        When this returns the port is really closed: on Linux, closing a
        listening socket does not interrupt an ``accept()`` blocked in another
        thread, and the kernel would keep accepting connections for it.  So
        the socket is shut down first and the accept thread is waited for.
        """
        server, self._server = self._server, None
        thread, self._accept_thread = self._accept_thread, None
        if server is not None:
            with contextlib.suppress(OSError):
                server.shutdown(socket.SHUT_RDWR)  # wakes accept() on Linux
            server.close()
        if thread is not None:
            thread.join(2.0)
        self.kick()

    def kick(self) -> None:
        """Close the live connection from the lamp's side."""
        with self._lock:
            live, self._live = self._live, None
        if live is not None:
            with contextlib.suppress(OSError):
                live[0].sock.shutdown(socket.SHUT_RDWR)
            live[0].close()

    def push(self, changed: dict) -> None:
        """Change data points on the lamp and push them to the connected client."""
        self.dps.update(changed)
        with self._lock:
            live = self._live
        if live is not None:
            self._send_status_push(live[0], live[1], changed)

    def wait_for(self, predicate, timeout: float = 3.0) -> bool:
        """Poll until ``predicate(lamp)`` is true (the lamp runs in other threads)."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate(self):
                return True
            time.sleep(0.01)
        return predicate(self)

    # ── Wire ────────────────────────────────────────────────────────────────

    def _accept_loop(self, server: socket.socket) -> None:
        server.settimeout(0.05)  # so the loop notices power_off on any platform
        while self._server is server:
            try:
                sock, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            sock.setblocking(True)
            self.connections += 1
            threading.Thread(target=self._handle, args=(sock,), daemon=True).start()

    def _handle(self, sock: socket.socket) -> None:
        try:
            with contextlib.suppress(diag.DiagError, OSError), sock:
                if not self.drop:
                    self._serve(diag.Connection(sock))
        finally:
            self.closed += 1

    def _send(
        self, conn, key: bytes, seq: int, cmd: int, payload: bytes, *, header: bool = False
    ) -> None:
        """Send one device frame: return code, optional "3.x" header, encrypted payload."""
        if self.mute:
            return
        version_header = self.version.encode() + b"\x00" * 12 if header else b""
        retcode = RETCODE_OK if (cmd != STATUS or self.push_retcode) else b""
        if self.version == "3.5":
            conn.send(diag.pack_6699(seq, cmd, retcode + version_header + payload, key))
        elif self.version == "3.4":
            body = version_header + payload
            encrypted = diag.ecb_encrypt(key, body) if body else b""
            conn.send(diag.pack_55aa(seq, cmd, retcode + encrypted, key))
        else:
            encrypted = diag.ecb_encrypt(key, payload) if payload else b""
            conn.send(diag.pack_55aa(seq, cmd, retcode + version_header + encrypted))

    def _send_status_push(self, conn, key: bytes, changed: dict) -> None:
        if self.version == "3.3":
            body = {"devId": DEV_ID, "dps": changed, "t": int(time.time())}
        else:
            body = {"protocol": 4, "t": int(time.time()), "data": {"dps": changed}}
        with contextlib.suppress(diag.DiagError, OSError):
            self._send(conn, key, 0, STATUS, json.dumps(body).encode(), header=True)

    def _status(self) -> bytes:
        body = {"dps": self.dps} if self.version != "3.3" else {"devId": DEV_ID, "dps": self.dps}
        return json.dumps(body).encode()

    def _open(self, frame, key: bytes) -> bytes | None:
        """Decrypt a client frame the way a real lamp would; None for anything invalid."""
        raw = frame.raw
        try:
            if self.version == "3.5":
                if frame.prefix != diag.PREFIX_6699:
                    return None
                body = raw[18:-4]
                plain = diag.gcm_decrypt(key, body[:12], body[12:-16], body[-16:], raw[4:18])
            elif frame.prefix != diag.PREFIX_55AA:
                return None
            elif self.version == "3.4":
                if diag._hmac(key, raw[:-36]) != raw[-36:-4]:
                    return None
                plain = diag.ecb_decrypt(key, raw[16:-36])
            else:
                body = raw[16:-8]
                if body[:3] == b"3.3":
                    body = body[15:]  # v3.3 control frames carry the header in the clear
                plain = diag.ecb_decrypt(key, body)
        except ValueError:
            return None
        if plain[:3] == self.version.encode() and frame.cmd in (CONTROL, CONTROL_NEW):
            plain = plain[15:]
        return plain

    def _serve(self, conn) -> None:
        key = self.local_key
        local_nonce = remote_nonce = b""
        with self._lock:
            self._live = (conn, key)
        while True:
            frame = conn.read_frame(self.idle_timeout)
            self.seen_cmds.append(frame.cmd)
            plain = self._open(frame, key)
            if plain is None:
                continue  # a real lamp stays silent on anything it cannot verify

            if frame.cmd == diag.SESS_KEY_NEG_START:
                local_nonce, remote_nonce = plain, os.urandom(16)
                reply = remote_nonce + diag._hmac(key, local_nonce)
                self._send(conn, key, frame.seq, diag.SESS_KEY_NEG_RESP, reply)
            elif frame.cmd == diag.SESS_KEY_NEG_FINISH:
                if plain != diag._hmac(self.local_key, remote_nonce):
                    return
                mixed = bytes(a ^ b for a, b in zip(local_nonce, remote_nonce, strict=True))
                if self.version == "3.5":
                    key = diag.gcm_encrypt(self.local_key, local_nonce[:12], mixed)[0]
                else:
                    key = diag.ecb_encrypt(self.local_key, mixed, pad=False)
                with self._lock:
                    self._live = (conn, key)
            elif frame.cmd in (diag.DP_QUERY, diag.DP_QUERY_NEW):
                self._send(conn, key, frame.seq, frame.cmd, self._status())
            elif frame.cmd == diag.HEART_BEAT:
                if self.answer_heartbeats:
                    self._send(conn, key, frame.seq, diag.HEART_BEAT, b"")
            elif frame.cmd in (CONTROL, CONTROL_NEW):
                request = json.loads(plain)
                changed = request["dps"] if "dps" in request else request["data"]["dps"]
                self.controls.append(changed)
                self.dps.update(changed)
                self._send(conn, key, frame.seq, frame.cmd, b"")
                self._send_status_push(conn, key, changed)
