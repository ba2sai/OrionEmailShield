"""Security tests for hardened Compose scanner config and fail-closed mocks (S04/S06/S09)."""

from __future__ import annotations

import hashlib
import socket
from pathlib import Path

import pytest
import yaml

from packages.analyzers.scanners import MockClamAvScanner, MockRspamdScanner

REPO_ROOT = Path(__file__).resolve().parents[2]


def _forbid_socket(*args: object, **kwargs: object) -> None:
    del args, kwargs
    raise AssertionError("Offline scanner mock attempted forbidden socket I/O!")


def test_compose_base_hardens_all_services_and_scanners() -> None:
    compose_data = yaml.safe_load(
        (REPO_ROOT / "infra" / "compose" / "docker-compose.yml").read_text(encoding="utf-8")
    )
    services = compose_data["services"]
    assert {"postgres", "redis", "rspamd", "clamav"} == set(services.keys())

    networks = compose_data["networks"]
    assert networks["orion_internal"]["internal"] is True

    for name, svc in services.items():
        assert "@sha256:" in svc["image"], f"{name} must pin image digest"
        assert "ports" not in svc, f"{name} must NOT expose public ports in base compose"
        assert svc["read_only"] is True, f"{name} must use read_only rootfs"
        assert "ALL" in svc["cap_drop"], f"{name} must drop ALL capabilities"
        assert "no-new-privileges:true" in svc["security_opt"], f"{name} must set no-new-privileges"
        assert svc.get("user"), f"{name} must define non-root user"
        assert svc["user"] != "root" and svc["user"] != "0" and svc["user"] != "0:0"
        assert svc.get("mem_limit") and svc.get("cpus") and svc.get("pids_limit"), (
            f"{name} must define CPU/RAM/PID limits"
        )
        for vol in svc.get("volumes", []):
            assert "docker.sock" not in str(vol), f"{name} must never mount docker.sock"
        assert "orion_internal" in svc.get("networks", [])

    clamd_conf = (REPO_ROOT / "infra" / "compose" / "clamav" / "clamd.conf").read_text(
        encoding="utf-8"
    )
    assert "AlertEncrypted yes" in clamd_conf
    assert "AlertEncryptedArchive yes" in clamd_conf
    assert "MaxScanTime" in clamd_conf


def test_mock_scanners_fail_closed_with_zero_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "socket", _forbid_socket)
    monkeypatch.setattr(socket, "create_connection", _forbid_socket)

    eicar_bytes = (
        "X5O!P%@AP[4\\PZX54(P^)7CC)7}$"
        + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
        + "$H+H*"
    ).encode("ascii")
    encrypted_bytes = b"encrypted-zip-placeholder"
    enc_hash = hashlib.sha256(encrypted_bytes).hexdigest()

    clam = MockClamAvScanner(
        verdicts_by_sha256={enc_hash: ("unanalyzable_encrypted", "Heuristics.Encrypted.Zip")},
        signatures_stale=True,
    )
    assert clam.ping() is True
    assert clam.check_version().signatures_stale is True

    res_eicar = clam.scan_bytes(eicar_bytes)
    assert res_eicar.status == "malware_confirmed"
    assert res_eicar.is_eicar_test is True

    res_enc = clam.scan_bytes(encrypted_bytes)
    assert res_enc.status == "unanalyzable_encrypted"

    res_clean = clam.scan_bytes(b"benign")
    assert res_clean.status == "clean"

    rspamd = MockRspamdScanner()
    assert rspamd.healthcheck() is True
    assert rspamd.scan_mime(b"From: a@firma.example\r\n\r\nhello").status == "ok"
