"""Tests for scripts/tuya_diag.py against an in-process fake lamp.

The fake lamp speaks v3.3, v3.4 and v3.5.  Where tinytuya is installed, its
client is also run against the fake lamp, so the protocol understanding in the
script is checked against the reference implementation and not only against
itself.
"""

from __future__ import annotations

import json
import os
import socket

import pytest

from tests.fake_lamp import DEV_ID, DPS, KEY, OTHER_KEY, RETCODE_OK, FakeLamp, diag


def _session(lamp: FakeLamp, version: str, key: bytes = KEY):
    return diag.Session("127.0.0.1", DEV_ID, key, version, port=lamp.port, timeout=1.0)


# ── Crypto ──────────────────────────────────────────────────────────────────


def test_aes_ecb_matches_fips197_vector():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    cipher = diag.ecb_encrypt(key, plain, pad=False)
    assert cipher.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
    assert diag._decrypt_block(diag._expand_key(key), cipher) == plain


@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 100])
def test_crypto_matches_cryptography_library(size):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    data, iv, aad = os.urandom(size), os.urandom(12), os.urandom(14)

    encryptor = Cipher(algorithms.AES(KEY), modes.ECB()).encryptor()
    pad = 16 - size % 16
    expected = encryptor.update(data + bytes([pad]) * pad) + encryptor.finalize()
    assert diag.ecb_encrypt(KEY, data) == expected
    assert diag.ecb_decrypt(KEY, expected) == data

    ciphertext, tag = diag.gcm_encrypt(KEY, iv, data, aad)
    assert ciphertext + tag == AESGCM(KEY).encrypt(iv, data, aad)
    assert diag.gcm_decrypt(KEY, iv, ciphertext, tag, aad) == data
    with pytest.raises(ValueError, match="tag mismatch"):
        diag.gcm_decrypt(OTHER_KEY, iv, ciphertext, tag, aad)


# ── Client against the fake lamp ────────────────────────────────────────────


@pytest.mark.parametrize("version", diag.VERSIONS)
def test_status_query_and_heartbeat(version):
    with FakeLamp(version) as lamp:
        session = _session(lamp, version)
        session.open()
        assert session.query_status()["dps"] == DPS
        session.heartbeat()
        beat = session.receive()
        assert (beat.cmd, beat.data) == (diag.HEART_BEAT, b"")
        session.close()


@pytest.mark.parametrize("version", ["3.4", "3.5"])
def test_wrong_key_fails_the_handshake(version):
    with FakeLamp(version) as lamp:
        session = _session(lamp, version, OTHER_KEY)
        with pytest.raises(diag.DiagError) as err:
            session.open()
        assert err.value.reason == f"handshake failed (v{version})"
        session.close()


def test_wrong_key_on_v33_gets_no_status():
    with FakeLamp("3.3") as lamp:
        session = _session(lamp, "3.3", OTHER_KEY)
        session.open()
        with pytest.raises(diag.DiagError) as err:
            session.query_status()
        assert err.value.reason == "timeout"
        session.close()


def test_reply_encrypted_with_another_key_is_reported_as_bad_key():
    session = diag.Session("127.0.0.1", DEV_ID, KEY, "3.3")
    payload = RETCODE_OK + diag.ecb_encrypt(OTHER_KEY, b'{"dps":{}}')
    raw = diag.pack_55aa(1, diag.DP_QUERY, payload)
    with pytest.raises(diag.DiagError) as err:
        session._open_frame(diag.Frame(diag.PREFIX_55AA, 1, diag.DP_QUERY, raw))
    assert err.value.reason == "bad key"


def test_connect_errors_are_classified():
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()
    with pytest.raises(diag.DiagError) as err:
        diag.tcp_connect("127.0.0.1", closed_port, 1.0)
    assert err.value.reason == "refused"


def test_lamp_dropping_the_connection_is_closed_by_peer():
    with FakeLamp("3.3", drop=True) as lamp:
        session = _session(lamp, "3.3")
        session.open()
        with pytest.raises(diag.DiagError) as err:
            session.query_status()
        assert err.value.reason == "closed by peer"


# ── Whole run ───────────────────────────────────────────────────────────────


def _storage(tmp_path, version: str, key: bytes = KEY) -> str:
    entry = {
        "domain": diag.DOMAIN,
        "title": "Ledvance Light test",
        "disabled_by": None,
        "data": {
            "ip_address": "127.0.0.1",
            "device_id": DEV_ID,
            "local_key": key.decode(),
            "protocol_version": version,
        },
    }
    other = {"domain": "sun", "title": "Sun", "data": {}}
    path = tmp_path / "core.config_entries"
    path.write_text(json.dumps({"data": {"entries": [other, entry]}}))
    return str(path)


def _run(storage: str, port: int, listen: str = "0.3") -> int:
    options = ["--timeout", "1", "--repeat", "1", "--listen", listen]
    return diag.main(["--storage", storage, "--port", str(port), *options])


@pytest.mark.parametrize("version", diag.VERSIONS)
def test_run_reports_healthy_lamp_without_leaking_the_key(tmp_path, capsys, version):
    with FakeLamp(version) as lamp:
        assert _run(_storage(tmp_path, version), lamp.port) == 0
    out = capsys.readouterr().out
    assert f"VERDICT: OK on protocol v{version}" in out
    assert "heartbeats answered 1/1" in out
    assert KEY.decode() not in out
    assert DEV_ID not in out
    # A whole run puts nothing on the wire except handshake, status query and heartbeat.
    handshake = {diag.SESS_KEY_NEG_START, diag.SESS_KEY_NEG_FINISH}
    assert set(lamp.seen_cmds) <= handshake | diag.READ_ONLY_CMDS
    assert not lamp.controls


@pytest.mark.parametrize("cmd", [0x07, 0x0D, 0x12])
def test_session_refuses_to_send_control_commands(cmd):
    with FakeLamp("3.3") as lamp:
        session = _session(lamp, "3.3")
        session.open()
        with pytest.raises(ValueError, match="read-only"):
            session.send(cmd, b'{"dps":{"20":false}}')
        session.close()
    assert not lamp.seen_cmds
    assert not lamp.controls


def test_run_flags_a_lamp_that_drops_the_held_connection(tmp_path, capsys):
    with FakeLamp("3.3", idle_timeout=0.7) as lamp:
        assert _run(_storage(tmp_path, "3.3"), lamp.port, listen="2") == 1
    out = capsys.readouterr().out
    assert "VERDICT: UNSTABLE on protocol v3.3" in out
    assert "DROPPED the held connection" in out


def test_run_flags_a_stale_stored_version(tmp_path, capsys):
    with FakeLamp("3.4") as lamp:
        assert _run(_storage(tmp_path, "3.3"), lamp.port) == 1
    assert "Home Assistant has v3.3 stored" in capsys.readouterr().out


def test_run_reports_socket_failure(tmp_path, capsys):
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    closed_port = probe.getsockname()[1]
    probe.close()
    assert _run(_storage(tmp_path, "3.3"), closed_port) == 1
    assert "VERDICT: SOCKET - refused" in capsys.readouterr().out


def test_run_reports_wrong_key(tmp_path, capsys):
    with FakeLamp("3.4") as lamp:
        assert _run(_storage(tmp_path, "3.4", OTHER_KEY), lamp.port) == 1
    out = capsys.readouterr().out
    assert "VERDICT: PROTOCOL/KEY" in out
    assert OTHER_KEY.decode() not in out


def test_lamps_file_accepts_a_plain_list_and_tinytuya_devices_json(tmp_path, capsys):
    entries = [
        {"name": "A", "ip": "192.0.2.1", "id": "id-a", "key": KEY.decode(), "version": "3.4"},
        {"name": "No address", "id": "id-b", "key": KEY.decode()},
        {"name": "No key", "ip": "192.0.2.3", "id": "id-c", "key": ""},
    ]
    path = tmp_path / "lamps.json"
    path.write_text(json.dumps(entries))
    (lamp,) = diag.load_lamps_from_file(str(path))
    assert (lamp.title, lamp.ip, lamp.dev_id, lamp.local_key, lamp.stored_version) == (
        "A",
        "192.0.2.1",
        "id-a",
        KEY,
        "3.4",
    )
    out = capsys.readouterr().out
    assert "skipping 'No address': no ip" in out
    assert "skipping 'No key': no key" in out
    assert KEY.decode() not in out

    path.write_text(json.dumps({"devices": entries[:1]}))
    assert len(diag.load_lamps_from_file(str(path))) == 1


def test_run_from_a_lamps_file(tmp_path, capsys):
    with FakeLamp("3.3") as lamp:
        path = tmp_path / "lamps.json"
        entry = {"name": "Rear", "ip": "127.0.0.1", "id": DEV_ID, "key": KEY.decode()}
        path.write_text(json.dumps([entry]))
        options = ["--timeout", "1", "--repeat", "1", "--listen", "0.3"]
        assert diag.main(["--lamps", str(path), "--port", str(lamp.port), *options]) == 0
        assert not lamp.controls
    out = capsys.readouterr().out
    assert "=== Rear |" in out
    assert "VERDICT: OK on protocol v3.3" in out
    assert KEY.decode() not in out


# ── Reference implementation ────────────────────────────────────────────────


@pytest.mark.parametrize("version", diag.VERSIONS)
def test_tinytuya_client_accepts_the_fake_lamp(version):
    """The reference client must complete the same exchange the script relies on."""
    tinytuya = pytest.importorskip("tinytuya")
    with FakeLamp(version) as lamp:
        device = tinytuya.Device(
            DEV_ID, "127.0.0.1", KEY.decode(), version=float(version), port=lamp.port
        )
        device.set_socketTimeout(2)
        device.set_socketRetryLimit(1)
        assert device.status()["dps"] == DPS
        # Control round trip: the reference client's command must reach the fake lamp.
        device.set_value(22, 300)
        assert lamp.wait_for(lambda lamp: lamp.controls == [{"22": 300}])
        assert device.status()["dps"]["22"] == 300
        device.close()
