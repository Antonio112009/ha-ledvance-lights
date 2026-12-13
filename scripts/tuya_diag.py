#!/usr/bin/env python3
"""Standalone Tuya LAN diagnostic for Ledvance Smart+ WiFi lamps.

Answers one question per lamp: what exactly fails - the TCP socket, the
protocol version, or the local key?

READ-ONLY: it only reads telemetry.  The only things it sends are the session
handshake, status queries and heartbeats; power, brightness, colour and mode
are never touched, and the code refuses to send any control command.  It also
never prints local keys.

Needs nothing but the Python 3.10+ standard library, so it runs in the Home
Assistant "Terminal & SSH" add-on as well as on a laptop.  It deliberately does
not import the integration: it is an independent implementation, so a bug in
the integration's protocol code cannot hide here.

Usage:
    # On the Home Assistant host: test every lamp the integration is set up with
    python3 tuya_diag.py

    # One lamp, by title or IP substring
    python3 tuya_diag.py --only 192.168.1.50

    # From a laptop: lamps listed in a local file (copy lamps.example.json, keep it private)
    python3 tuya_diag.py --lamps lamps.json

    # One lamp by hand (key is asked for, or read from $TUYA_LOCAL_KEY)
    python3 tuya_diag.py --ip 192.168.1.50 --id <device id>

    # Socket check only, no key needed
    python3 tuya_diag.py --ip 192.168.1.50 --connect-only

    # Watch one lamp's socket for ten minutes (run it while the lamp is "unavailable")
    python3 tuya_diag.py --only 192.168.1.50 --connect-only --repeat 120 --interval 5
"""

from __future__ import annotations

import argparse
import binascii
import contextlib
import errno
import getpass
import hashlib
import hmac
import json
import os
import platform
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

DOMAIN = "ha_ledvance_lights"
TUYA_PORT = 6668
VERSIONS = ("3.3", "3.4", "3.5")
STORAGE_CANDIDATES = (
    "/config/.storage/core.config_entries",
    "/homeassistant/.storage/core.config_entries",
    "/root/config/.storage/core.config_entries",
    "/root/homeassistant/.storage/core.config_entries",
    "/usr/share/hassio/homeassistant/.storage/core.config_entries",
    "/mnt/data/supervisor/homeassistant/.storage/core.config_entries",
    ".storage/core.config_entries",
)

# Tuya command ids
SESS_KEY_NEG_START = 0x03
SESS_KEY_NEG_RESP = 0x04
SESS_KEY_NEG_FINISH = 0x05
STATUS = 0x08
HEART_BEAT = 0x09
DP_QUERY = 0x0A
DP_QUERY_NEW = 0x10
CMD_NAMES = {
    0x03: "SESS_KEY_NEG_START",
    0x04: "SESS_KEY_NEG_RESP",
    0x05: "SESS_KEY_NEG_FINISH",
    0x07: "CONTROL",
    0x08: "STATUS",
    0x09: "HEART_BEAT",
    0x0A: "DP_QUERY",
    0x0D: "CONTROL_NEW",
    0x10: "DP_QUERY_NEW",
}

# The only commands this script may ever put on the wire after the session handshake.
# Everything that could change what a lamp shows (CONTROL, CONTROL_NEW, ...) is refused.
READ_ONLY_CMDS = frozenset({DP_QUERY, DP_QUERY_NEW, HEART_BEAT})

PREFIX_55AA = b"\x00\x00\x55\xaa"
SUFFIX_55AA = b"\x00\x00\xaa\x55"
PREFIX_6699 = b"\x00\x00\x66\x99"
SUFFIX_6699 = b"\x00\x00\x99\x66"
MAX_FRAME_LEN = 4096


class DiagError(Exception):
    """A classified failure: ``reason`` is the short verdict, ``detail`` explains it."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


# ─────────────────────────────────────────────────────────────────────────────
#  AES-128 (ECB and GCM) in pure Python, so the script has no dependencies.
#  Slow, but a diagnostic run only touches a few dozen blocks.
# ─────────────────────────────────────────────────────────────────────────────


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _build_sbox() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ _xtime(p)  # multiply by 3
        q ^= q << 1  # divide by 3
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for shift in (1, 2, 3, 4):
            x ^= ((q << shift) | (q >> (8 - shift))) & 0xFF
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    inverse = [0] * 256
    for i, value in enumerate(sbox):
        inverse[value] = i
    return sbox, inverse


_SBOX, _INV_SBOX = _build_sbox()


def _expand_key(key: bytes) -> list[bytes]:
    if len(key) != 16:
        raise DiagError("bad key", f"local key must be 16 bytes, got {len(key)}")
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ rcon, _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
            rcon = _xtime(rcon)
        words.append([a ^ b for a, b in zip(words[i - 4], temp, strict=False)])
    return [bytes(b for word in words[r * 4 : r * 4 + 4] for b in word) for r in range(11)]


def _encrypt_block(round_keys: list[bytes], block: bytes) -> bytes:
    state = [a ^ b for a, b in zip(block, round_keys[0], strict=False)]
    for rnd in range(1, 11):
        state = [_SBOX[b] for b in state]
        state = [state[4 * ((c + r) % 4) + r] for c in range(4) for r in range(4)]
        if rnd != 10:
            mixed = []
            for c in range(4):
                a = state[4 * c : 4 * c + 4]
                mixed += [
                    _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3],
                    a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3],
                    a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3),
                    _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2),
                ]
            state = mixed
        state = [a ^ b for a, b in zip(state, round_keys[rnd], strict=False)]
    return bytes(state)


def _decrypt_block(round_keys: list[bytes], block: bytes) -> bytes:
    state = [a ^ b for a, b in zip(block, round_keys[10], strict=False)]
    for rnd in range(9, -1, -1):
        state = [state[4 * ((c - r) % 4) + r] for c in range(4) for r in range(4)]
        state = [_INV_SBOX[b] for b in state]
        state = [a ^ b for a, b in zip(state, round_keys[rnd], strict=False)]
        if rnd != 0:
            mixed = []
            for c in range(4):
                a = state[4 * c : 4 * c + 4]
                mixed += [
                    _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9),
                    _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13),
                    _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11),
                    _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14),
                ]
            state = mixed
    return bytes(state)


def ecb_encrypt(key: bytes, data: bytes, pad: bool = True) -> bytes:
    """AES-128-ECB encrypt, with PKCS7 padding unless ``pad`` is False."""
    if pad:
        pad_len = 16 - len(data) % 16
        data += bytes([pad_len]) * pad_len
    round_keys = _expand_key(key)
    return b"".join(_encrypt_block(round_keys, data[i : i + 16]) for i in range(0, len(data), 16))


def ecb_decrypt(key: bytes, data: bytes) -> bytes:
    """AES-128-ECB decrypt and strip PKCS7 padding.  Raises ValueError on bad padding."""
    if not data or len(data) % 16:
        raise ValueError(f"ciphertext length {len(data)} is not a multiple of 16")
    round_keys = _expand_key(key)
    plain = b"".join(_decrypt_block(round_keys, data[i : i + 16]) for i in range(0, len(data), 16))
    pad_len = plain[-1]
    if not 1 <= pad_len <= 16 or plain[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("bad PKCS7 padding")
    return plain[:-pad_len]


def _ghash_mult(x: int, y: int) -> int:
    z = 0
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= y
        y = (y >> 1) ^ (0xE1 << 120) if y & 1 else y >> 1
    return z


def _gcm_crypt(round_keys: list[bytes], iv: bytes, data: bytes) -> bytes:
    out = bytearray()
    for index in range(0, len(data), 16):
        counter = iv + struct.pack(">I", index // 16 + 2)
        keystream = _encrypt_block(round_keys, counter)
        out += bytes(a ^ b for a, b in zip(data[index : index + 16], keystream, strict=False))
    return bytes(out)


def _gcm_tag(round_keys: list[bytes], iv: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    h = int.from_bytes(_encrypt_block(round_keys, b"\x00" * 16), "big")
    blocks = aad + b"\x00" * (-len(aad) % 16) + ciphertext + b"\x00" * (-len(ciphertext) % 16)
    blocks += struct.pack(">QQ", len(aad) * 8, len(ciphertext) * 8)
    y = 0
    for index in range(0, len(blocks), 16):
        y = _ghash_mult(y ^ int.from_bytes(blocks[index : index + 16], "big"), h)
    mask = _encrypt_block(round_keys, iv + b"\x00\x00\x00\x01")
    return bytes(a ^ b for a, b in zip(y.to_bytes(16, "big"), mask, strict=False))


def gcm_encrypt(key: bytes, iv: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """AES-128-GCM encrypt with a 12-byte IV.  Returns (ciphertext, tag)."""
    round_keys = _expand_key(key)
    ciphertext = _gcm_crypt(round_keys, iv, plaintext)
    return ciphertext, _gcm_tag(round_keys, iv, ciphertext, aad)


def gcm_decrypt(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    """AES-128-GCM decrypt.  Raises ValueError when the tag does not match."""
    round_keys = _expand_key(key)
    if not hmac.compare_digest(_gcm_tag(round_keys, iv, ciphertext, aad), tag):
        raise ValueError("GCM tag mismatch")
    return _gcm_crypt(round_keys, iv, ciphertext)


# ─────────────────────────────────────────────────────────────────────────────
#  Framing
# ─────────────────────────────────────────────────────────────────────────────


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def pack_55aa(seq: int, cmd: int, payload: bytes, hmac_key: bytes | None = None) -> bytes:
    """Frame for v3.3 (CRC32 footer) and v3.4 (HMAC-SHA256 footer)."""
    footer_len = 36 if hmac_key else 8
    data = PREFIX_55AA + struct.pack(">3I", seq, cmd, len(payload) + footer_len) + payload
    if hmac_key:
        return data + _hmac(hmac_key, data) + SUFFIX_55AA
    return data + struct.pack(">I", binascii.crc32(data) & 0xFFFFFFFF) + SUFFIX_55AA


def pack_6699(seq: int, cmd: int, plaintext: bytes, key: bytes, iv: bytes | None = None) -> bytes:
    """Frame for v3.5: AES-GCM, the header after the prefix is the AAD."""
    iv = iv or os.urandom(12)
    header = PREFIX_6699 + struct.pack(">HIII", 0, seq, cmd, len(plaintext) + 12 + 16)
    ciphertext, tag = gcm_encrypt(key, iv, plaintext, header[4:])
    return header + iv + ciphertext + tag + SUFFIX_6699


@dataclass
class Frame:
    """One raw frame as read from the socket."""

    prefix: bytes
    seq: int
    cmd: int
    raw: bytes

    @property
    def cmd_name(self) -> str:
        return CMD_NAMES.get(self.cmd, f"0x{self.cmd:02x}")


def _strip_retcode(data: bytes) -> tuple[int | None, bytes]:
    """Device frames start with a 4-byte return code; split it off when present."""
    if len(data) >= 4 and data[:3] == b"\x00\x00\x00":
        return data[3], data[4:]
    return None, data


def _strip_version_header(data: bytes) -> bytes:
    """Drop the 15-byte "3.x" + 12 bytes protocol header when present."""
    if len(data) >= 15 and data[:2] == b"3." and data[2:3] in b"12345":
        return data[15:]
    return data


class Connection:
    """A TCP connection that yields whole Tuya frames."""

    def __init__(self, sock: socket.socket, debug: bool = False) -> None:
        self.sock = sock
        self.debug = debug
        self._buffer = b""

    def close(self) -> None:
        with contextlib.suppress(OSError):
            self.sock.close()

    def send(self, data: bytes) -> None:
        if self.debug:
            print(f"      >> {data.hex()}")
        try:
            self.sock.sendall(data)
        except (BrokenPipeError, ConnectionResetError) as exc:
            raise DiagError("closed by peer", f"send failed: {exc}") from exc
        except OSError as exc:
            raise DiagError("socket error", f"send failed: {exc}") from exc

    def _fill(self, size: int, deadline: float) -> None:
        while len(self._buffer) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DiagError("timeout", "no reply")
            self.sock.settimeout(remaining)
            try:
                chunk = self.sock.recv(4096)
            except TimeoutError as exc:
                raise DiagError("timeout", "no reply") from exc
            except ConnectionResetError as exc:
                raise DiagError("closed by peer", "connection reset (RST)") from exc
            except OSError as exc:
                raise DiagError("socket error", str(exc)) from exc
            if not chunk:
                raise DiagError("closed by peer", "lamp closed the connection (FIN)")
            self._buffer += chunk

    def read_frame(self, timeout: float) -> Frame:
        deadline = time.monotonic() + timeout
        while True:
            self._fill(4, deadline)
            if self._buffer[:4] in (PREFIX_55AA, PREFIX_6699):
                break
            self._buffer = self._buffer[1:]  # resynchronise on garbage
        prefix = self._buffer[:4]
        if prefix == PREFIX_55AA:
            self._fill(16, deadline)
            seq, cmd, length = struct.unpack(">3I", self._buffer[4:16])
            total = 16 + length
        else:
            self._fill(18, deadline)
            _, seq, cmd, length = struct.unpack(">HIII", self._buffer[4:18])
            total = 18 + length + 4
        if length > MAX_FRAME_LEN:
            raise DiagError("bad reply", f"frame claims {length} bytes")
        self._fill(total, deadline)
        raw, self._buffer = self._buffer[:total], self._buffer[total:]
        if self.debug:
            print(f"      << {raw.hex()}")
        return Frame(prefix, seq, cmd, raw)


def tcp_connect(ip: str, port: int, timeout: float) -> tuple[socket.socket, float]:
    """Open a TCP connection, translating every failure into a plain reason."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.connect((ip, port))
    except ConnectionRefusedError as exc:
        sock.close()
        raise DiagError("refused", "host answered with RST: nothing accepts on this port") from exc
    except TimeoutError as exc:
        sock.close()
        raise DiagError("timeout", f"no SYN-ACK within {timeout:g} s") from exc
    except OSError as exc:
        sock.close()
        if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN):
            raise DiagError("unreachable", f"{exc.strerror} (errno {exc.errno})") from exc
        raise DiagError("socket error", f"{exc.strerror or exc} (errno {exc.errno})") from exc
    return sock, time.monotonic() - started


# ─────────────────────────────────────────────────────────────────────────────
#  Protocol session
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class Message:
    """A decoded device message."""

    cmd: int
    cmd_name: str
    retcode: int | None
    data: bytes

    def json(self) -> dict | None:
        text = self.data.decode("utf-8", errors="replace").strip("\x00 \r\n")
        if not text.startswith("{"):
            return None
        try:
            parsed = json.loads(text)
        except ValueError:
            return None
        if not isinstance(parsed, dict):
            return None
        nested = parsed.get("data")
        if isinstance(nested, dict) and "dps" in nested and "dps" not in parsed:
            parsed["dps"] = nested["dps"]
        return parsed


class Session:
    """One connection to a lamp speaking a fixed protocol version."""

    def __init__(
        self,
        ip: str,
        dev_id: str,
        local_key: bytes,
        version: str,
        port: int = TUYA_PORT,
        timeout: float = 5.0,
        debug: bool = False,
    ) -> None:
        self.ip = ip
        self.dev_id = dev_id
        self.local_key = local_key
        self.version = version
        self.port = port
        self.timeout = timeout
        self.debug = debug
        self.key = local_key  # replaced by the session key on v3.4+
        self.conn: Connection | None = None
        self._seq = 0

    def open(self) -> float:
        sock, elapsed = tcp_connect(self.ip, self.port, self.timeout)
        self.conn = Connection(sock, self.debug)
        if self.version in ("3.4", "3.5"):
            self._negotiate_session_key()
        return elapsed

    def close(self) -> None:
        if self.conn:
            self.conn.close()
            self.conn = None

    def _next_seq(self) -> int:
        self._seq += 1
        return self._seq

    def send(self, cmd: int, payload: bytes) -> None:
        """Send a read-only command (status query or heartbeat).

        Refuses anything else: this is a diagnostic, it must never change a lamp.
        """
        if cmd not in READ_ONLY_CMDS:
            raise ValueError(f"refusing to send {CMD_NAMES.get(cmd, hex(cmd))}: read-only tool")
        assert self.conn is not None
        if self.version == "3.5":
            frame = pack_6699(self._next_seq(), cmd, payload, self.key)
        elif self.version == "3.4":
            frame = pack_55aa(self._next_seq(), cmd, ecb_encrypt(self.key, payload), self.key)
        else:
            frame = pack_55aa(self._next_seq(), cmd, ecb_encrypt(self.key, payload))
        self.conn.send(frame)

    def receive(self, timeout: float | None = None) -> Message:
        assert self.conn is not None
        frame = self.conn.read_frame(self.timeout if timeout is None else timeout)
        retcode, data = self._open_frame(frame)
        return Message(frame.cmd, frame.cmd_name, retcode, data)

    def _open_frame(self, frame: Frame) -> tuple[int | None, bytes]:
        """Verify and decrypt a frame.  Returns (retcode, plaintext)."""
        raw = frame.raw
        if frame.prefix == PREFIX_6699:
            if self.version != "3.5":
                raise DiagError("wrong version", "lamp answered with a v3.5 (6699) frame")
            body = raw[18:-4]
            try:
                plain = gcm_decrypt(self.key, body[:12], body[12:-16], body[-16:], raw[4:18])
            except ValueError as exc:
                raise DiagError(
                    "bad key", "reply failed AES-GCM authentication with this key"
                ) from exc
            retcode, plain = _strip_retcode(plain)
            return retcode, _strip_version_header(plain)

        if self.version == "3.5":
            raise DiagError("wrong version", "lamp answered with a v3.3/v3.4 (55AA) frame")

        if self.version == "3.4":
            body, mac = raw[16:-36], raw[-36:-4]
            if len(raw) < 52 or not hmac.compare_digest(_hmac(self.key, raw[:-36]), mac):
                raise DiagError("bad key", "reply HMAC does not match this key (or not v3.4)")
            retcode, body = _strip_retcode(body) if len(body) % 16 == 4 else (None, body)
            if not body:
                return retcode, b""
            try:
                plain = ecb_decrypt(self.key, body)
            except ValueError as exc:
                raise DiagError("bad key", f"v3.4 reply did not decrypt ({exc})") from exc
            return retcode, _strip_version_header(plain)

        # v3.3: retcode + optional clear "3.3" header + AES-ECB ciphertext, CRC32 footer
        body = raw[16:-8]
        crc = struct.unpack(">I", raw[-8:-4])[0]
        if crc != binascii.crc32(raw[:-8]) & 0xFFFFFFFF:
            raise DiagError("wrong version", "reply CRC mismatch: lamp is probably v3.4 (HMAC)")
        retcode, body = _strip_retcode(body)
        body = _strip_version_header(body)
        if not body:
            return retcode, b""
        if len(body) % 16:
            return retcode, body  # a clear-text error string from the lamp
        try:
            return retcode, ecb_decrypt(self.key, body)
        except ValueError as exc:
            raise DiagError("bad key", "v3.3 reply did not decrypt with this key") from exc

    def _negotiate_session_key(self) -> None:
        """Three-step session key handshake of v3.4 and v3.5."""
        assert self.conn is not None
        tag = f"handshake failed (v{self.version})"
        local_nonce = os.urandom(16)
        is_35 = self.version == "3.5"

        if is_35:
            first = pack_6699(self._next_seq(), SESS_KEY_NEG_START, local_nonce, self.local_key)
        else:
            first = pack_55aa(
                self._next_seq(),
                SESS_KEY_NEG_START,
                ecb_encrypt(self.local_key, local_nonce),
                self.local_key,
            )
        self.conn.send(first)

        try:
            frame = self.conn.read_frame(self.timeout)
        except DiagError as exc:
            if exc.reason == "timeout":
                raise DiagError(
                    tag, "no reply to the session-key request (wrong version or wrong key)"
                ) from exc
            raise DiagError(tag, f"{exc.reason} during handshake ({exc.detail})") from exc
        if frame.cmd != SESS_KEY_NEG_RESP:
            raise DiagError(tag, f"unexpected reply {frame.cmd_name}")
        _, payload = self._open_frame(frame)  # raises "bad key" on HMAC/GCM mismatch
        if len(payload) < 48:
            raise DiagError(tag, f"session-key reply too short ({len(payload)} bytes)")
        remote_nonce = payload[:16]
        if not hmac.compare_digest(payload[16:48], _hmac(self.local_key, local_nonce)):
            raise DiagError("bad key", "lamp signed the handshake with a different key")

        proof = _hmac(self.local_key, remote_nonce)
        if is_35:
            last = pack_6699(self._next_seq(), SESS_KEY_NEG_FINISH, proof, self.local_key)
        else:
            last = pack_55aa(
                self._next_seq(),
                SESS_KEY_NEG_FINISH,
                ecb_encrypt(self.local_key, proof),
                self.local_key,
            )
        self.conn.send(last)

        mixed = bytes(a ^ b for a, b in zip(local_nonce, remote_nonce, strict=False))
        if is_35:
            self.key = gcm_encrypt(self.local_key, local_nonce[:12], mixed)[0]
        else:
            self.key = ecb_encrypt(self.local_key, mixed, pad=False)

    def query_status(self) -> dict:
        """Ask for all data points.  Returns the decoded reply (with a ``dps`` key)."""
        if self.version == "3.3":
            now = str(int(time.time()))
            body = {"gwId": self.dev_id, "devId": self.dev_id, "uid": self.dev_id, "t": now}
            self.send(DP_QUERY, json.dumps(body, separators=(",", ":")).encode())
        else:
            self.send(DP_QUERY_NEW, b"{}")

        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DiagError("timeout", "connected, but no status reply (wrong version or key)")
            try:
                msg = self.receive(remaining)
            except DiagError as exc:
                if exc.reason == "timeout":
                    raise DiagError(
                        "timeout", "connected, but no status reply (wrong version or key)"
                    ) from exc
                raise
            if not msg.data:
                continue  # bare ACK
            parsed = msg.json()
            if parsed is None:
                text = msg.data.decode("utf-8", errors="replace")
                if msg.data.isascii() and text.isprintable():
                    raise DiagError("device error", f"lamp says: {text!r}")
                raise DiagError("bad key", "reply decrypted to garbage, not JSON")
            if "dps" in parsed:
                return parsed

    def heartbeat(self) -> None:
        body = {"gwId": self.dev_id, "devId": self.dev_id}
        self.send(HEART_BEAT, json.dumps(body, separators=(",", ":")).encode())


# ─────────────────────────────────────────────────────────────────────────────
#  Diagnostic stages
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class Lamp:
    """What we know about one lamp."""

    title: str
    ip: str
    dev_id: str = ""
    local_key: bytes = b""
    stored_version: str = ""
    disabled: bool = False


def mask(value: str) -> str:
    return f"...{value[-4:]}" if len(value) > 4 else "(short)"


def ping(ip: str) -> str:
    """One ICMP echo; purely informational (lamps may not answer ping at all)."""
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", "1500", ip]
    elif system == "Darwin":
        cmd = ["ping", "-c", "1", "-W", "1500", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "2", ip]
    started = time.monotonic()
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=5, check=False)
    except FileNotFoundError:
        return "skipped (no ping command here)"
    except (subprocess.TimeoutExpired, OSError) as exc:
        return f"failed to run ({exc})"
    if done.returncode == 0:
        return f"reply in {(time.monotonic() - started) * 1000:.0f} ms"
    return "no reply"


def clock() -> str:
    """Wall-clock stamp, to line the output up with the HA log and the router's event log."""
    return time.strftime("%H:%M:%S")


def stage_tcp(lamp: Lamp, port: int, timeout: float, repeat: int, interval: float) -> list[str]:
    """Connect several times.  Returns the list of outcomes ("ok" or a reason)."""
    outcomes = []
    for attempt in range(1, repeat + 1):
        label = f"    {clock()} attempt {attempt}"
        try:
            sock, elapsed = tcp_connect(lamp.ip, port, timeout)
        except DiagError as exc:
            outcomes.append(exc.reason)
            print(f"{label}: {exc.reason} - {exc.detail}")
        else:
            # A healthy lamp keeps the socket open and stays silent.
            note = "socket stays open"
            sock.settimeout(0.4)
            try:
                if sock.recv(1) == b"":
                    note = "ACCEPTED, THEN CLOSED BY PEER at once"
                    outcomes.append("closed by peer")
                else:
                    outcomes.append("ok")
            except TimeoutError:
                outcomes.append("ok")
            except OSError as exc:
                note = f"accepted, then reset ({exc})"
                outcomes.append("closed by peer")
            print(f"{label}: connected in {elapsed * 1000:.0f} ms, {note}")
            sock.close()
        if attempt != repeat:
            time.sleep(interval)
    return outcomes


def stage_protocol(
    lamp: Lamp, port: int, timeout: float, listen: float, debug: bool
) -> tuple[str | None, dict[str, str], str]:
    """Try each protocol version.

    Returns (working version, {version: outcome}, what happened while holding the connection).
    """
    order = [v for v in VERSIONS if v == lamp.stored_version]
    order += [v for v in VERSIONS if v not in order]
    results: dict[str, str] = {}
    for index, version in enumerate(order):
        if index:
            time.sleep(1.5)  # the lamp serves one client; let it release the previous socket
        session = Session(lamp.ip, lamp.dev_id, lamp.local_key, version, port, timeout, debug)
        started = time.monotonic()
        try:
            session.open()
            reply = session.query_status()
        except DiagError as exc:
            results[version] = exc.reason
            print(f"    {clock()} v{version}: {exc.reason} - {exc.detail}")
            session.close()
            continue
        elapsed = (time.monotonic() - started) * 1000
        results[version] = "ok"
        print(f"    {clock()} v{version}: OK in {elapsed:.0f} ms (connect + query)")
        print(f"      dps = {json.dumps(reply['dps'], sort_keys=True)}")
        reported = reply.get("devId") or reply.get("gwId")
        if reported and reported != lamp.dev_id:
            print(f"      WARNING: lamp reports device id {mask(reported)}, expected another one")
        held = stage_hold(session, listen) if listen > 0 else ""
        session.close()
        return version, results, held
    return None, results, ""


def stage_hold(session: Session, seconds: float, interval: float = 10.0) -> str:
    """Keep the connection open, heartbeat, and report what the lamp pushes.

    Returns a one-line outcome; it starts with "DROPPED" when the lamp let go of the socket.
    """
    print(f"    holding the connection for {seconds:g} s (heartbeat every {interval:g} s)")
    started = time.monotonic()
    sent = answered = pushes = 0
    next_beat = started
    try:
        while (now := time.monotonic()) - started < seconds:
            if now >= next_beat:
                session.heartbeat()
                sent += 1
                next_beat = now + interval
            wait = min(next_beat, started + seconds) - time.monotonic()
            try:
                msg = session.receive(max(wait, 0.05))
            except DiagError as exc:
                if exc.reason == "timeout":
                    continue
                raise
            if msg.cmd == HEART_BEAT:
                answered += 1
                continue
            pushes += 1
            parsed = msg.json()
            shown = json.dumps(parsed.get("dps", parsed), sort_keys=True) if parsed else "(empty)"
            stamp = time.monotonic() - started
            print(f"      {clock()} +{stamp:5.1f} s push {msg.cmd_name}: {shown}")
    except DiagError as exc:
        lasted = time.monotonic() - started
        print(f"      {clock()} CONNECTION LOST after {lasted:.1f} s: {exc.reason} - {exc.detail}")
        return (
            f"DROPPED the held connection after {lasted:.1f} s ({exc.reason}), "
            f"heartbeats answered {answered}/{sent}"
        )
    outcome = f"held {seconds:g} s, heartbeats answered {answered}/{sent}, status pushes {pushes}"
    print(f"      connection stayed open: {outcome}")
    if sent and not answered:
        return f"DROPPED - no heartbeat was answered in {seconds:g} s"
    return outcome


TCP_HINTS = {
    "refused": (
        "The host at this IP answers, but nothing accepts on port 6668. Either the lamp's "
        "Tuya module has not started its LAN server (just powered on, or stuck - power-cycle "
        "it), or its connection slot is taken by another client, or this IP now belongs to "
        "a different device."
    ),
    "timeout": (
        "No answer to the TCP SYN at all. The lamp is unpowered, the IP is stale (compare it "
        "with the lamp's MAC in the router), or packets are dropped between the networks."
    ),
    "unreachable": (
        "The router reports that nobody owns this IP (no ARP answer). The lamp is off Wi-Fi "
        "or got another address from DHCP."
    ),
    "closed by peer": (
        "The lamp accepts the connection and drops it at once: it already serves another "
        "local client. A Tuya lamp accepts very few simultaneous LAN connections."
    ),
}


def diagnose(lamp: Lamp, args: argparse.Namespace) -> bool:
    """Run every stage for one lamp.  Returns True when the lamp is healthy."""
    state = "DISABLED in Home Assistant" if lamp.disabled else "enabled"
    print(f"\n=== {lamp.title} | {lamp.ip}:{args.port} | id {mask(lamp.dev_id)} ===")
    print(f"  stored protocol version: {lamp.stored_version or 'unknown'}, entry: {state}")
    print(f"  [1] ping: {ping(lamp.ip)}")

    print(f"  [2] TCP connect x{args.repeat} (timeout {args.timeout:g} s)")
    outcomes = stage_tcp(lamp, args.port, args.timeout, args.repeat, args.interval)
    good = outcomes.count("ok")
    if not good:
        reason = max(set(outcomes), key=outcomes.count)
        print(f"  VERDICT: SOCKET - {reason}. {TCP_HINTS.get(reason, '')}")
        return False
    flaky = ""
    if good != len(outcomes):
        failed = sorted({o for o in outcomes if o != "ok"})
        counts = ", ".join(f"{outcomes.count(o)} x {o}" for o in failed)
        flaky = (
            f" - BUT FLAKY: {len(outcomes) - good} of {len(outcomes)} connects failed ({counts})"
        )

    if args.connect_only or not lamp.local_key:
        why = "--connect-only" if args.connect_only else "no key given"
        print(f"  VERDICT: socket accepts connections{flaky}; protocol stage skipped ({why})")
        return not flaky

    time.sleep(1.0)
    print("  [3] protocol: session handshake + status query")
    working, results, held = stage_protocol(lamp, args.port, args.timeout, args.listen, args.debug)
    if working:
        note = ""
        if lamp.stored_version and lamp.stored_version != working:
            note = (
                f" BUT Home Assistant has v{lamp.stored_version} stored - "
                "the integration talks the wrong version"
            )
        dropped = held.startswith("DROPPED")
        status = "UNSTABLE" if dropped else "OK"
        tail = f"; {held}" if held else ""
        print(f"  VERDICT: {status} on protocol v{working}{note}{flaky}{tail}")
        return not (note or flaky or dropped)
    if "bad key" in results.values():
        print(
            "  VERDICT: KEY - the lamp answers, but not to this local key. The key changes "
            "every time a lamp is re-paired with the app."
        )
    elif set(results.values()) <= {"closed by peer"}:
        print(f"  VERDICT: SOCKET - closed by peer. {TCP_HINTS['closed by peer']}")
    else:
        summary = ", ".join(f"v{v}: {r}" for v, r in results.items())
        print(
            f"  VERDICT: PROTOCOL/KEY - connects, but no version gives a valid reply ({summary}). "
            "A lamp that stays silent on every version usually has a different local key."
        )
    return False


# ─────────────────────────────────────────────────────────────────────────────
#  Inputs
# ─────────────────────────────────────────────────────────────────────────────


def load_lamps_from_storage(path: str | None) -> tuple[list[Lamp], str]:
    """Read the integration's config entries from Home Assistant storage."""
    candidates = [path] if path else list(STORAGE_CANDIDATES)
    for candidate in candidates:
        if not os.path.isfile(candidate):
            continue
        try:
            with open(candidate, encoding="utf-8") as handle:
                stored = json.load(handle)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"Cannot read {candidate}: {exc}") from exc
        lamps = []
        for entry in stored.get("data", {}).get("entries", []):
            if entry.get("domain") != DOMAIN:
                continue
            data = entry.get("data", {})
            lamps.append(
                Lamp(
                    title=entry.get("title") or "?",
                    ip=data.get("ip_address", ""),
                    dev_id=data.get("device_id", ""),
                    local_key=str(data.get("local_key", "")).encode("latin1"),
                    stored_version=str(data.get("protocol_version") or ""),
                    disabled=bool(entry.get("disabled_by")),
                )
            )
        return lamps, candidate
    raise SystemExit(
        "Home Assistant storage not found. Pass --storage /path/to/.storage/core.config_entries "
        "or use --ip/--id.\nLooked in: " + ", ".join(candidates)
    )


def load_lamps_from_file(path: str) -> list[Lamp]:
    """Read lamps from a local JSON file (see ``lamps.example.json``).

    The file is a list of objects with ``name``, ``ip``, ``id``, ``key`` and
    optionally ``version`` - the same field names tinytuya's ``devices.json``
    uses, so that file works as it is.  Entries without an address or a key
    are skipped.  The file holds secrets: keep it out of version control.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            entries = json.load(handle)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Cannot read {path}: {exc}") from exc
    if isinstance(entries, dict):
        entries = entries.get("devices") or entries.get("lamps") or []
    lamps = []
    for index, entry in enumerate(entries if isinstance(entries, list) else [], 1):
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or f"lamp {index}")
        ip, key = str(entry.get("ip") or ""), str(entry.get("key") or "")
        if not ip or not key:
            print(f"  skipping {name!r}: no {'ip' if not ip else 'key'} in {path}")
            continue
        version = str(entry.get("version") or entry.get("ver") or "")
        lamps.append(Lamp(name, ip, str(entry.get("id") or ""), key.encode("latin1"), version))
    return lamps


def select_lamps(args: argparse.Namespace) -> list[Lamp]:
    """Work out which lamps to test from the command line.  Prints where they came from."""
    if args.ip:
        key = b""
        if not args.connect_only:
            secret = os.environ.get("TUYA_LOCAL_KEY") or getpass.getpass("Local key (hidden): ")
            key = secret.strip().encode("latin1")
            if not args.dev_id:
                raise SystemExit("--id is required unless --connect-only is given")
        return [Lamp("manual", args.ip, args.dev_id, key, args.version)]

    if args.lamps:
        lamps, source = load_lamps_from_file(args.lamps), args.lamps
    else:
        lamps, source = load_lamps_from_storage(args.storage)
    print(f"Lamps: {source} ({len(lamps)} lamp(s))")
    if args.only:
        lamps = [lamp for lamp in lamps if args.only in lamp.title or args.only in lamp.ip]
    if not lamps:
        raise SystemExit("No matching lamps found.")
    return lamps


def add_lamp_arguments(parser: argparse.ArgumentParser) -> None:
    """Options that say which lamps to talk to (shared with lamp_monitor.py)."""
    parser.add_argument("--storage", help="path to Home Assistant core.config_entries")
    parser.add_argument("--lamps", help="local JSON file with lamps (see lamps.example.json)")
    parser.add_argument("--only", help="only lamps whose title or IP contains this text")
    parser.add_argument("--ip", help="test this address instead of reading HA storage")
    parser.add_argument("--id", dest="dev_id", default="", help="Tuya device id (with --ip)")
    parser.add_argument("--version", default="", help="version to try first (with --ip)")
    parser.add_argument("--port", type=int, default=TUYA_PORT, help=argparse.SUPPRESS)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    add_lamp_arguments(parser)
    parser.add_argument("--connect-only", action="store_true", help="only test the TCP socket")
    parser.add_argument("--timeout", type=float, default=5.0, help="socket timeout, seconds")
    parser.add_argument("--repeat", type=int, default=3, help="TCP connect attempts")
    parser.add_argument(
        "--interval", type=float, default=1.0, help="seconds between TCP connect attempts"
    )
    parser.add_argument(
        "--listen",
        type=float,
        default=25.0,
        help="seconds to hold a working connection and watch heartbeats/pushes (0 = skip)",
    )
    parser.add_argument("--debug", action="store_true", help="hex-dump every frame")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    host = socket.gethostname()
    print(f"Tuya LAN diagnostic | host {host} | python {platform.python_version()}")

    lamps = select_lamps(args)

    healthy = [diagnose(lamp, args) for lamp in lamps]
    print(f"\nSummary: {sum(healthy)} of {len(lamps)} lamp(s) healthy")
    return 0 if all(healthy) else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
