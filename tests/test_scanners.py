"""OSV-Scanner install (pinned checksum) and the --source-scan path."""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
from pathlib import Path

import pytest

from mrsentry import flows, scanners
from mrsentry.config import Settings
from mrsentry.errors import MrsentryError

OSV = Path(__file__).parent / "fixtures" / "osv" / "osv-scanner.json"


@pytest.fixture
def bindir(tmp_path, monkeypatch):
    monkeypatch.setenv("MRSENTRY_BIN_DIR", str(tmp_path / "bin"))
    monkeypatch.setattr(scanners.shutil, "which", lambda name: None)  # no system osv-scanner
    return tmp_path / "bin"


def serve(monkeypatch, payload: bytes, *, pin: bytes | None = None):
    """Fake the download and pin the platform's expected hash (to `pin`, else to `payload`)."""
    key = scanners._platform()
    monkeypatch.setitem(scanners.OSV_SHA256, key, hashlib.sha256(payload if pin is None else pin).hexdigest())
    monkeypatch.setattr(scanners.urllib.request, "urlopen", lambda url, timeout: io.BytesIO(payload))


def test_install_verifies_the_pinned_checksum_and_marks_executable(bindir, monkeypatch):
    serve(monkeypatch, b"#!/bin/sh\necho ok\n")
    path = scanners.install_osv()
    assert path == bindir / "osv-scanner" and path.stat().st_mode & 0o111
    assert scanners.find_osv() == str(path)


def test_a_tampered_download_is_rejected_and_leaves_nothing_behind(bindir, monkeypatch):
    serve(monkeypatch, b"evil", pin=b"the real binary")
    with pytest.raises(MrsentryError, match="checksum"):
        scanners.install_osv()
    assert not (bindir / "osv-scanner").exists() and list(bindir.iterdir()) == []


def test_install_is_a_noop_when_the_right_binary_is_already_there(bindir, monkeypatch):
    serve(monkeypatch, b"bin")
    scanners.install_osv()
    monkeypatch.setattr(scanners.urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError))
    scanners.install_osv()  # no download


def test_pinned_hashes_cover_every_platform_we_download_for():
    assert set(scanners.OSV_SHA256) == {("darwin", "amd64"), ("darwin", "arm64"), ("linux", "amd64"),
                                        ("linux", "arm64")}
    assert all(len(h) == 64 for h in scanners.OSV_SHA256.values())


def fake_run(monkeypatch, code, stdout="", stderr=""):
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, code, stdout, stderr)

    monkeypatch.setattr(scanners.subprocess, "run", run)
    monkeypatch.setattr(scanners, "find_osv", lambda: "/x/osv-scanner")
    return calls


def test_scan_uses_exit_1_as_vulnerabilities_found(monkeypatch, tmp_path):
    calls = fake_run(monkeypatch, 1, OSV.read_text())
    assert scanners.osv_source_scan(tmp_path)["results"]
    assert calls[0][:5] == ["/x/osv-scanner", "scan", "source", "-r", "--format"] and calls[0][-1] == str(tmp_path)


def test_scan_treats_exit_128_as_nothing_to_scan(monkeypatch, tmp_path, caplog):
    fake_run(monkeypatch, 128, "", "no packages found")
    assert scanners.osv_source_scan(tmp_path) == {"results": []}
    assert "gradle.lockfile" in caplog.text


def test_scan_errors_surface_the_scanner_message(monkeypatch, tmp_path):
    fake_run(monkeypatch, 127, "", "boom")
    with pytest.raises(MrsentryError, match="exit 127.*boom"):
        scanners.osv_source_scan(tmp_path)


def test_scan_installs_on_first_use_unless_disabled(bindir, monkeypatch, tmp_path):
    monkeypatch.setenv("MRSENTRY_NO_AUTO_INSTALL", "1")
    with pytest.raises(MrsentryError, match="tools install"):
        scanners.osv_source_scan(tmp_path)


def test_source_scan_flow_filters_and_maps_to_the_repo(monkeypatch, tmp_path):
    monkeypatch.setattr(scanners, "osv_source_scan", lambda root, **kw: json.loads(OSV.read_text()))
    s = Settings.model_validate({"ecr": {"min_severity": "critical"}})
    scan = flows.scan_and_map(s, tmp_path, use_source_scan=True)
    assert [v.id for v in scan.vulnerabilities] == ["CVE-2021-44228"]
    assert scan.status == "imported" and scan.repository == tmp_path.name
    md = scan.to_markdown()
    assert "Dependency vulnerabilities" in md and "ECR scanning" not in md
    assert scan.summary_line().startswith(f"scan: {tmp_path.name} [source osv]")


def test_source_scan_needs_a_checkout():
    with pytest.raises(Exception, match="checkout"):
        flows.scan_and_map(Settings.model_validate({}), None, use_source_scan=True)


def test_source_scan_names_the_result_after_the_gitlab_project_not_the_temp_clone(monkeypatch, tmp_path):
    monkeypatch.delenv("CI_PROJECT_NAME", raising=False)
    monkeypatch.setattr(scanners, "osv_source_scan", lambda root, **kw: {"results": []})
    s = Settings.model_validate({"gitlab": {"project": "group/sub/my-service"}})
    assert flows.source_scan(s, tmp_path / "mrsentry-abc123").repository == "my-service"


def test_fix_mr_heading_says_dependency_for_source_scans():
    from mrsentry.ecr import ScanProfile, ScanResult
    from mrsentry.fix import FixResult
    from mrsentry.fix.deliver import mr_description

    def scan(status):
        return ScanResult(image_uri="x", repository="svc", tag="t", digest="", profile=ScanProfile(), source="osv",
                          status=status)

    head = lambda st: mr_description(FixResult(), scan(st)).splitlines()[0]  # noqa: E731
    assert head("imported").endswith("dependency vulnerability fix")
    assert head("COMPLETE").endswith("container vulnerability fix")
