"""Unit tests for ClamdTcpScanner (zINSTREAM/zPING/zVERSION) and HttpRspamdScanner."""

from __future__ import annotations

import socket
import struct
import threading
import time
from datetime import UTC, datetime

import httpx

from packages.analyzers.scanners import (
    ClamdTcpScanner,
    HttpRspamdScanner,
)


def _build_safe_eicar_bytes() -> bytes:
    # Assembled strictly in memory; never stored literally as a static file on disk.
    p1 = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
    p2 = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    p3 = "$H+H*"
    return (p1 + p2 + p3).encode("ascii")


def _serve_fake_clamd(
    reply_mode: str,
    *,
    sleep_seconds: float = 0.0,
) -> tuple[int, threading.Thread, threading.Event]:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen(4)
    server.settimeout(0.2)
    port = int(server.getsockname()[1])
    stop_event = threading.Event()
    eicar_bytes = _build_safe_eicar_bytes()

    def _handle() -> None:
        try:
            while not stop_event.is_set():
                try:
                    conn, _ = server.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(2.0)
                    cmd = bytearray()
                    while not cmd.endswith(b"\x00") and len(cmd) < 64:
                        chunk = conn.recv(1)
                        if not chunk:
                            break
                        cmd.extend(chunk)

                    if cmd == b"zPING\x00":
                        conn.sendall(b"PONG\x00")
                    elif cmd == b"zVERSION\x00":
                        if reply_mode == "stale_version":
                            conn.sendall(b"ClamAV 1.4.0/27000/Mon Jan 01 00:00:00 2024\x00")
                        else:
                            conn.sendall(b"ClamAV 1.4.0/27480/Fri Nov 27 12:00:00 2026\x00")
                    elif cmd == b"zINSTREAM\x00":
                        payload = bytearray()
                        while True:
                            size_hdr = conn.recv(4)
                            if len(size_hdr) < 4:
                                break
                            (chunk_len,) = struct.unpack("!I", size_hdr)
                            if chunk_len == 0:
                                break
                            remaining = chunk_len
                            while remaining > 0:
                                data = conn.recv(remaining)
                                if not data:
                                    break
                                payload.extend(data)
                                remaining -= len(data)
                        if sleep_seconds > 0:
                            time.sleep(sleep_seconds)
                        if reply_mode == "encrypted":
                            conn.sendall(b"stream: Heuristics.Encrypted.Zip FOUND\x00")
                        elif reply_mode == "limit":
                            conn.sendall(b"stream: Heuristics.Limits.Exceeded FOUND\x00")
                        elif reply_mode == "error":
                            conn.sendall(b"stream: Can't allocate memory ERROR\x00")
                        elif bytes(payload) == eicar_bytes:
                            conn.sendall(b"stream: Win.Test.EICAR_HDB-1 FOUND\x00")
                        else:
                            conn.sendall(b"stream: OK\x00")
        finally:
            server.close()

    thread = threading.Thread(target=_handle, daemon=True)
    thread.start()
    return port, thread, stop_event


def test_clamd_tcp_scanner_handles_clean_eicar_encrypted_limit_error_and_version() -> None:
    now_dt = datetime(2026, 11, 27, 17, 30, tzinfo=UTC)

    port_ok, t_ok, stop_ok = _serve_fake_clamd("auto")
    try:
        scanner = ClamdTcpScanner(
            host="127.0.0.1",
            port=port_ok,
            max_stream_bytes=4096,
            timeout_seconds=2.0,
            max_signature_age_hours=48.0,
            clock=lambda: now_dt,
        )
        assert scanner.ping() is True
        v_fresh = scanner.check_version()
        assert v_fresh.healthy is True
        assert v_fresh.signatures_stale is False

        res_clean = scanner.scan_bytes(b"Documento limpio sintetico")
        assert res_clean.status == "clean"
        assert res_clean.is_eicar_test is False

        res_eicar = scanner.scan_bytes(_build_safe_eicar_bytes())
        assert res_eicar.status == "malware_confirmed"
        assert res_eicar.is_eicar_test is True
        assert res_eicar.signature_name == "Win.Test.EICAR_HDB-1"

        # Oversized payload rejected before opening socket
        res_big = scanner.scan_bytes(b"A" * 5000)
        assert res_big.status == "unanalyzable_limit_exceeded"
    finally:
        stop_ok.set()
        t_ok.join(timeout=2.0)

    for mode, expected_status in (
        ("encrypted", "unanalyzable_encrypted"),
        ("limit", "unanalyzable_limit_exceeded"),
        ("error", "error"),
    ):
        port_m, t_m, stop_m = _serve_fake_clamd(mode)
        try:
            res = ClamdTcpScanner(host="127.0.0.1", port=port_m, timeout_seconds=2.0).scan_bytes(
                b"archive-bytes"
            )
            assert res.status == expected_status
        finally:
            stop_m.set()
            t_m.join(timeout=2.0)

    port_stale, t_stale, stop_stale = _serve_fake_clamd("stale_version")
    try:
        v_stale = ClamdTcpScanner(
            host="127.0.0.1",
            port=port_stale,
            max_signature_age_hours=48.0,
            clock=lambda: now_dt,
        ).check_version()
        assert v_stale.signatures_stale is True
    finally:
        stop_stale.set()
        t_stale.join(timeout=2.0)

    port_slow, t_slow, stop_slow = _serve_fake_clamd("auto", sleep_seconds=0.5)
    try:
        res_timeout = ClamdTcpScanner(
            host="127.0.0.1",
            port=port_slow,
            timeout_seconds=0.1,
        ).scan_bytes(b"slow-bytes")
        assert res_timeout.status == "timeout"
    finally:
        stop_slow.set()
        t_slow.join(timeout=2.0)


def test_http_rspamd_scanner_separates_symbols_and_fails_closed() -> None:
    now_dt = datetime(2026, 11, 27, 17, 30, tzinfo=UTC)

    def _handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/ping":
            return httpx.Response(200, text="pong\n")
        return httpx.Response(
            200,
            json={
                "score": 8.5,
                "required_score": 15.0,
                "action": "add header",
                "symbols": {
                    "URIBL_BLOCKED": {"score": 0.0, "description": "DNSBL query blocked"},
                    "SUSPICIOUS_URL_IN_HTML": {"score": 4.5, "description": "URL pattern"},
                    "R_SPF_FAIL": {"score": 4.0, "description": "Missing SMTP peer in scanner"},
                    "DMARC_NA": {"score": 0.0, "description": "No SMTP DMARC"},
                },
            },
        )

    scanner = HttpRspamdScanner(
        base_url="http://rspamd:11333",
        max_scan_bytes=4096,
        transport=httpx.MockTransport(_handler),
        clock=lambda: now_dt,
    )
    assert scanner.healthcheck() is True
    res = scanner.scan_mime(b"From: a@firma.example\r\nSubject: Hi\r\n\r\nBody")
    assert res.status == "ok"
    assert res.score == 8.5
    assert [s.name for s in res.content_symbols] == ["SUSPICIOUS_URL_IN_HTML", "URIBL_BLOCKED"]
    assert [s.name for s in res.smtp_dependent_symbols] == ["DMARC_NA", "R_SPF_FAIL"]
    assert all(s.smtp_dependent for s in res.smtp_dependent_symbols)

    # Oversized -> limit_exceeded
    assert scanner.scan_mime(b"X" * 5000).status == "limit_exceeded"

    # Untrusted host blocked (SSRF)
    ssrf = HttpRspamdScanner(base_url="http://169.254.169.254:11333").scan_mime(b"test")
    assert ssrf.status == "error"
    assert "ssrf_blocked" in ssrf.detail_redacted

    # Redirect, 500, invalid JSON, timeout -> fail closed
    assert (
        HttpRspamdScanner(
            transport=httpx.MockTransport(
                lambda req: httpx.Response(302, headers={"Location": "http://evil.example"})
            )
        )
        .scan_mime(b"test")
        .detail_redacted
        == "redirect_blocked"
    )
    assert (
        HttpRspamdScanner(
            transport=httpx.MockTransport(lambda req: httpx.Response(503))
        )
        .scan_mime(b"test")
        .status
        == "error"
    )
    assert (
        HttpRspamdScanner(
            transport=httpx.MockTransport(lambda req: httpx.Response(200, text="not-json"))
        )
        .scan_mime(b"test")
        .detail_redacted
        == "rspamd_invalid_json"
    )

    def _raise_timeout(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=req)

    assert (
        HttpRspamdScanner(transport=httpx.MockTransport(_raise_timeout)).scan_mime(b"test").status
        == "timeout"
    )
