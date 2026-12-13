"""Tuya LAN protocol codec for v3.3, v3.4 and v3.5.

Pure encoding and decoding - no sockets, no asyncio.  One ``TuyaCodec`` holds
the state of one connection: sequence numbers and, on v3.4+, the session key.

Wire format in short:

* v3.3  ``55AA`` frame, AES-ECB payload with the local key, CRC32 footer.
* v3.4  ``55AA`` frame, AES-ECB payload with a per-connection session key,
        HMAC-SHA256 footer.
* v3.5  ``6699`` frame, AES-GCM with the session key, header as AAD.

Device frames start with a 4-byte return code; client frames have none.
"""

from __future__ import annotations

import binascii
import hashlib
import hmac
import json
import os
import struct
import time
from dataclasses import dataclass
from typing import Any

from .crypto import aes_ecb_decrypt, aes_ecb_encrypt, aes_gcm_decrypt, aes_gcm_encrypt
from .message import (
    CONTROL,
    CONTROL_NEW,
    DP_QUERY,
    DP_QUERY_NEW,
    HEART_BEAT,
    MAX_PAYLOAD_SIZE,
    PREFIX_55AA_BIN,
    PREFIX_6699_BIN,
    SESS_KEY_NEG_FINISH,
    SESS_KEY_NEG_RESP,
    SESS_KEY_NEG_START,
)

SUPPORTED_VERSIONS = ("3.3", "3.4", "3.5")

_SUFFIX_55AA = b"\x00\x00\xaa\x55"
_SUFFIX_6699 = b"\x00\x00\x99\x66"
_HEADER_55AA = 16  # prefix, seqno, cmd, length
_HEADER_6699 = 18  # prefix, reserved(2), seqno, cmd, length
_VERSION_HEADER_PAD = b"\x00" * 12


class TuyaProtocolError(Exception):
    """A frame could not be decoded.  ``reason`` is short and fit for a log line."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


@dataclass(frozen=True)
class TuyaFrame:
    """A decoded frame from the device."""

    seqno: int
    cmd: int
    retcode: int | None
    payload: bytes

    def json(self) -> dict[str, Any] | None:
        """Return the payload as a dict, with ``data.dps`` promoted to ``dps``."""
        text = self.payload.decode("utf-8", errors="replace").strip("\x00 \r\n")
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

    def dps(self) -> dict[str, Any] | None:
        """Return the data points carried by this frame, if any."""
        parsed = self.json()
        if parsed is None or not isinstance(parsed.get("dps"), dict):
            return None
        return parsed["dps"]


def frame_remainder(head: bytes) -> tuple[int, int]:
    """Tell how to finish reading a frame whose 4-byte prefix is ``head``.

    Returns ``(rest_of_header, trailer)``: read ``rest_of_header`` more bytes,
    pass the whole header to :func:`body_length`, and read that many bytes.
    """
    if head == PREFIX_55AA_BIN:
        return _HEADER_55AA - 4, 0
    if head == PREFIX_6699_BIN:
        return _HEADER_6699 - 4, 4
    raise TuyaProtocolError("bad reply", f"unknown frame prefix {head.hex()}")


def body_length(header: bytes) -> int:
    """Return how many bytes follow a complete frame header."""
    length = struct.unpack(">I", header[-4:])[0]
    if length > MAX_PAYLOAD_SIZE:
        raise TuyaProtocolError("bad reply", f"frame claims {length} bytes")
    return length + (4 if header[:4] == PREFIX_6699_BIN else 0)


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def _ecb_decrypt_strict(key: bytes, data: bytes) -> bytes:
    """AES-ECB decrypt and remove PKCS7 padding, rejecting invalid padding.

    Invalid padding is the signature of a wrong key, so it must not be ignored.
    """
    if not data or len(data) % 16:
        raise ValueError(f"ciphertext length {len(data)} is not a multiple of 16")
    plain = aes_ecb_decrypt(key, data, unpad=False)
    pad = plain[-1]
    if not 1 <= pad <= 16 or plain[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad padding")
    return plain[:-pad]


def _split_retcode(data: bytes) -> tuple[int | None, bytes]:
    if len(data) >= 4 and data[:3] == b"\x00\x00\x00":
        return data[3], data[4:]
    return None, data


def _strip_version_header(data: bytes) -> bytes:
    if len(data) >= 15 and data[:2] == b"3." and data[2:3] in b"12345":
        return data[15:]
    return data


class TuyaCodec:
    """Encode requests and decode replies for one connection."""

    def __init__(self, dev_id: str, local_key: bytes, version: str) -> None:
        if version not in SUPPORTED_VERSIONS:
            raise ValueError(f"unsupported Tuya protocol version {version!r}")
        self.dev_id = dev_id
        self.version = version
        self._local_key = local_key
        self._key = local_key  # replaced by the session key on v3.4+
        self._seqno = 0
        self._local_nonce = b""

    @property
    def needs_handshake(self) -> bool:
        """True when the version negotiates a session key before any command."""
        return self.version != "3.3"

    @property
    def status_cmd(self) -> int:
        """Command id of a status query and of its reply."""
        return DP_QUERY if self.version == "3.3" else DP_QUERY_NEW

    @property
    def control_cmd(self) -> int:
        """Command id of a control request and of its acknowledgement."""
        return CONTROL if self.version == "3.3" else CONTROL_NEW

    # ── Encoding ────────────────────────────────────────────────────────────

    def _next_seqno(self) -> int:
        self._seqno += 1
        return self._seqno

    def _pack_55aa(self, cmd: int, payload: bytes, hmac_key: bytes | None) -> bytes:
        footer = 36 if hmac_key else 8
        data = PREFIX_55AA_BIN + struct.pack(">3I", self._next_seqno(), cmd, len(payload) + footer)
        data += payload
        if hmac_key:
            return data + _hmac(hmac_key, data) + _SUFFIX_55AA
        return data + struct.pack(">I", binascii.crc32(data) & 0xFFFFFFFF) + _SUFFIX_55AA

    def _pack_6699(self, cmd: int, plaintext: bytes, key: bytes) -> bytes:
        header = PREFIX_6699_BIN + struct.pack(
            ">HIII", 0, self._next_seqno(), cmd, len(plaintext) + 12 + 16
        )
        iv, ciphertext, tag = aes_gcm_encrypt(key, plaintext, iv=os.urandom(12), aad=header[4:])
        return header + iv + ciphertext + tag + _SUFFIX_6699

    def _encode(self, cmd: int, payload: bytes, *, version_header: bool = False) -> bytes:
        header = self.version.encode() + _VERSION_HEADER_PAD if version_header else b""
        if self.version == "3.5":
            return self._pack_6699(cmd, header + payload, self._key)
        if self.version == "3.4":
            # v3.4 encrypts the version header together with the payload.
            return self._pack_55aa(cmd, aes_ecb_encrypt(self._key, header + payload), self._key)
        # v3.3 leaves the version header in the clear, in front of the ciphertext.
        return self._pack_55aa(cmd, header + aes_ecb_encrypt(self._key, payload), None)

    def status_query(self) -> bytes:
        """Build a request for all data points."""
        if self.version == "3.3":
            body = {
                "gwId": self.dev_id,
                "devId": self.dev_id,
                "uid": self.dev_id,
                "t": str(int(time.time())),
            }
            return self._encode(DP_QUERY, json.dumps(body).encode())
        return self._encode(DP_QUERY_NEW, b"{}")

    def control(self, dps: dict[str, Any]) -> bytes:
        """Build a request that sets data points."""
        if self.version == "3.3":
            body: dict[str, Any] = {
                "devId": self.dev_id,
                "uid": self.dev_id,
                "t": str(int(time.time())),
                "dps": dps,
            }
            return self._encode(CONTROL, json.dumps(body).encode(), version_header=True)
        body = {"protocol": 5, "t": int(time.time()), "data": {"dps": dps}}
        return self._encode(CONTROL_NEW, json.dumps(body).encode(), version_header=True)

    def heartbeat(self) -> bytes:
        """Build a keep-alive request."""
        body = {"gwId": self.dev_id, "devId": self.dev_id}
        return self._encode(HEART_BEAT, json.dumps(body).encode())

    # ── Session key handshake (v3.4, v3.5) ──────────────────────────────────

    def handshake_start(self) -> bytes:
        """Build step 1 of the session-key negotiation: our random nonce."""
        self._key = self._local_key
        self._local_nonce = os.urandom(16)
        if self.version == "3.5":
            return self._pack_6699(SESS_KEY_NEG_START, self._local_nonce, self._local_key)
        return self._pack_55aa(
            SESS_KEY_NEG_START,
            aes_ecb_encrypt(self._local_key, self._local_nonce),
            self._local_key,
        )

    def handshake_finish(self, reply: bytes) -> bytes:
        """Check the device's step-2 reply, switch to the session key, build step 3."""
        frame = self.decode(reply)  # raises "bad key" when the HMAC or GCM tag is wrong
        if frame.cmd != SESS_KEY_NEG_RESP:
            raise TuyaProtocolError("handshake failed", f"unexpected reply 0x{frame.cmd:02x}")
        if len(frame.payload) < 48:
            raise TuyaProtocolError("handshake failed", "session-key reply too short")
        remote_nonce = frame.payload[:16]
        expected = _hmac(self._local_key, self._local_nonce)
        if not hmac.compare_digest(frame.payload[16:48], expected):
            raise TuyaProtocolError("bad key", "lamp signed the handshake with another key")

        proof = _hmac(self._local_key, remote_nonce)
        if self.version == "3.5":
            last = self._pack_6699(SESS_KEY_NEG_FINISH, proof, self._local_key)
        else:
            last = self._pack_55aa(
                SESS_KEY_NEG_FINISH, aes_ecb_encrypt(self._local_key, proof), self._local_key
            )

        mixed = bytes(a ^ b for a, b in zip(self._local_nonce, remote_nonce, strict=True))
        if self.version == "3.5":
            self._key = aes_gcm_encrypt(self._local_key, mixed, iv=self._local_nonce[:12])[1]
        else:
            self._key = aes_ecb_encrypt(self._local_key, mixed, pad=False)
        return last

    # ── Decoding ────────────────────────────────────────────────────────────

    def decode(self, raw: bytes) -> TuyaFrame:
        """Verify and decrypt one complete frame from the device."""
        prefix = raw[:4]
        if prefix == PREFIX_6699_BIN:
            return self._decode_6699(raw)
        if prefix != PREFIX_55AA_BIN:
            raise TuyaProtocolError("bad reply", f"unknown frame prefix {prefix.hex()}")
        if self.version == "3.5":
            raise TuyaProtocolError("wrong version", "lamp answered with a v3.3/v3.4 frame")
        seqno, cmd, _length = struct.unpack(">3I", raw[4:_HEADER_55AA])
        if self.version == "3.4":
            retcode, payload = self._open_34(raw)
        else:
            retcode, payload = self._open_33(raw)
        return TuyaFrame(seqno, cmd, retcode, payload)

    def _decode_6699(self, raw: bytes) -> TuyaFrame:
        if self.version != "3.5":
            raise TuyaProtocolError("wrong version", "lamp answered with a v3.5 frame")
        _, seqno, cmd, _length = struct.unpack(">HIII", raw[4:_HEADER_6699])
        body = raw[_HEADER_6699:-4]
        if len(body) < 12 + 16:
            raise TuyaProtocolError("bad reply", "v3.5 frame too short")
        try:
            plain = aes_gcm_decrypt(
                self._key, body[12:-16], body[:12], body[-16:], aad=raw[4:_HEADER_6699]
            )
        except Exception as exc:  # cryptography raises InvalidTag
            raise TuyaProtocolError("bad key", "reply failed AES-GCM authentication") from exc
        retcode, plain = _split_retcode(plain)
        return TuyaFrame(seqno, cmd, retcode, _strip_version_header(plain))

    def _open_34(self, raw: bytes) -> tuple[int | None, bytes]:
        if len(raw) < _HEADER_55AA + 36 or not hmac.compare_digest(
            _hmac(self._key, raw[:-36]), raw[-36:-4]
        ):
            raise TuyaProtocolError("bad key", "reply HMAC does not match (wrong key or not v3.4)")
        body = raw[_HEADER_55AA:-36]
        retcode, body = _split_retcode(body) if len(body) % 16 == 4 else (None, body)
        if not body:
            return retcode, b""
        try:
            plain = _ecb_decrypt_strict(self._key, body)
        except ValueError as exc:
            raise TuyaProtocolError("bad key", f"v3.4 reply did not decrypt ({exc})") from exc
        return retcode, _strip_version_header(plain)

    def _open_33(self, raw: bytes) -> tuple[int | None, bytes]:
        if len(raw) < _HEADER_55AA + 8:
            raise TuyaProtocolError("bad reply", "v3.3 frame too short")
        crc = struct.unpack(">I", raw[-8:-4])[0]
        if crc != binascii.crc32(raw[:-8]) & 0xFFFFFFFF:
            raise TuyaProtocolError("wrong version", "reply CRC mismatch (lamp is probably v3.4)")
        retcode, body = _split_retcode(raw[_HEADER_55AA:-8])
        body = _strip_version_header(body)
        if not body:
            return retcode, b""
        if len(body) % 16:
            return retcode, body  # a clear-text error string from the lamp
        try:
            return retcode, _ecb_decrypt_strict(self._key, body)
        except ValueError as exc:
            raise TuyaProtocolError("bad key", "v3.3 reply did not decrypt with this key") from exc
