"""Importing OSV-Scanner / Trivy / Grype reports so `scan` and `fix` work without ECR."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mrsentry import flows
from mrsentry.config import Settings, Severity
from mrsentry.ecr import filter_findings
from mrsentry.ecr.importers import detect_format, load_external_report, parse_osv
from mrsentry.errors import ConfigError

from .test_fix_flow import env, lock_sim, remote  # noqa: F401  (fixtures)

OSV = Path(__file__).parent / "fixtures" / "osv" / "osv-scanner.json"


def vulns():
    return {(v.package, v.id): v for v in parse_osv(json.loads(OSV.read_text()), Path("/work/demo"))}


def test_osv_maps_package_version_fix_and_ecosystem():
    log4j = vulns()[("org.apache.logging.log4j:log4j-core", "CVE-2021-44228")]
    assert log4j.version == "2.14.1" and log4j.ecosystem == "maven" and log4j.package_manager == "GRADLE"
    assert log4j.file_path == "gradle.lockfile"          # made relative to the repo root
    assert log4j.fixed_version == "2.15.0, 2.3.1"        # every fixed event; the chooser picks the right one
    assert log4j.related == ["GHSA-jfh8-c2jp-5v3q"] and log4j.source == "osv"
    assert vulns()[("lodash", "CVE-2021-23337")].ecosystem == "npm"


def test_osv_severity_comes_from_the_group_score_then_the_label():
    v = vulns()
    assert v[("org.apache.logging.log4j:log4j-core", "CVE-2021-44228")].severity is Severity.critical  # 10
    assert v[("org.apache.logging.log4j:log4j-core", "CVE-2021-45046")].severity is Severity.low        # 3.7
    assert v[("com.google.guava:guava", "CVE-2023-2976")].severity is Severity.high                    # 7.1
    assert v[("lodash", "CVE-2020-28500")].severity is Severity.medium                                 # 5.3
    assert v[("lodash", "CVE-2021-23337")].cvss == 7.2


def test_osv_os_packages_are_not_treated_as_dependencies():
    ssl = vulns()[("openssl", "CVE-2023-0286")]
    assert ssl.ecosystem == "os" and ssl.fixed_version == ""


def test_osv_duplicate_advisories_in_one_group_collapse():
    data = json.loads(OSV.read_text())
    pk = data["results"][0]["packages"][1]
    pk["vulnerabilities"].append({"id": "CVE-2023-2976", "aliases": ["GHSA-5mg8-w23w-74h3"], "summary": "dup"})
    pk["groups"][0]["ids"].append("CVE-2023-2976")
    guava = [v for v in parse_osv(data) if v.package == "com.google.guava:guava"]
    assert len(guava) == 1


def test_detects_formats_and_rejects_sarif():
    assert detect_format(json.loads(OSV.read_text())) == "osv"
    assert detect_format({"Results": []}) == "trivy"
    assert detect_format({"matches": []}) == "grype"
    assert detect_format({"scan": {}}) == "mrsentry"
    with pytest.raises(ConfigError, match="SARIF"):
        detect_format({"version": "2.1.0", "$schema": "x", "runs": []})
    with pytest.raises(ConfigError, match="unrecognised"):
        detect_format({"hello": 1})


def test_load_applies_the_same_severity_filter_and_ignores_as_ecr(tmp_path):
    s = Settings.model_validate({"ecr": {"min_severity": "high",
                                         "ignore": [{"id": "CVE-2023-2976", "reason": "accepted"}]}})
    scan = load_external_report(OSV, name="demo")
    assert scan.kind == "source" and scan.source == "osv" and scan.repository == "demo"
    filter_findings(scan, s.ecr)
    assert [v.id for v in scan.vulnerabilities] == ["CVE-2021-44228", "CVE-2023-0286", "CVE-2021-23337"]
    assert scan.ignored == [("CVE-2023-2976", "accepted")]


def test_trivy_and_grype_reports_load_through_the_same_path(tmp_path):
    t = tmp_path / "trivy.json"
    t.write_text(json.dumps({"SchemaVersion": 2, "Results": [{"Target": "app", "Class": "lang-pkgs", "Type": "npm",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "PkgName": "x", "InstalledVersion": "1.0.0",
                             "FixedVersion": "1.0.1", "Severity": "HIGH"}]}]}))
    scan = load_external_report(t)
    assert scan.source == "trivy" and scan.vulnerabilities[0].ecosystem == "npm"
    g = tmp_path / "grype.json"
    g.write_text(json.dumps({"matches": [{"vulnerability": {"id": "CVE-2", "severity": "High",
        "fix": {"versions": ["2.0.1"]}}, "artifact": {"name": "y", "version": "2.0.0", "type": "npm"}}]}))
    assert load_external_report(g).vulnerabilities[0].fixed_version == "2.0.1"


def test_load_scan_report_still_reads_an_mrsentry_report(tmp_path):
    from .test_fix_flow import fake_scan

    p = tmp_path / "r.json"
    p.write_text(json.dumps({"scan": fake_scan().to_json()}))
    assert flows.load_scan_report(p).repository == "team-api"


def test_fix_runs_from_an_osv_report_without_ecr(env, monkeypatch, tmp_path):  # noqa: F811
    fake, s, bare, holder, head = env
    lock_sim(monkeypatch)
    monkeypatch.setattr(flows, "ecr_scanner", lambda s: (_ for _ in ()).throw(AssertionError("must not hit ECR")))
    report = tmp_path / "osv.json"
    report.write_text(json.dumps({"results": [{"source": {"path": "package-lock.json", "type": "lockfile"},
        "packages": [{"package": {"name": "minimist", "version": "0.0.8", "ecosystem": "npm"},
                      "vulnerabilities": [{"id": "GHSA-xvch-5gv4-984h", "aliases": ["CVE-2021-44906"],
                                           "summary": "Prototype Pollution",
                                           "affected": [{"package": {"name": "minimist", "ecosystem": "npm"},
                                                         "ranges": [{"type": "SEMVER", "events": [
                                                             {"introduced": "0.0.0"}, {"fixed": "0.2.4"}]}]}]}],
                      "groups": [{"ids": ["GHSA-xvch-5gv4-984h"], "aliases": ["CVE-2021-44906"],
                                  "max_severity": "9.8"}]}]}]}))
    res = flows.fix_flow(s, mode="existing-mr", scan_report=str(report))
    assert res.scan.source == "osv" and res.fix.verify.ok, res.fix.verify
    assert [(c.package, c.to_version) for c in res.fix.changes] == [("minimist", "0.2.4")]


def test_kind_survives_a_report_round_trip_and_defaults_to_image():
    from mrsentry.ecr import ScanResult

    scan = load_external_report(OSV, name="demo")
    assert scan.to_json()["kind"] == "source" and ScanResult.from_json(scan.to_json()).kind == "source"
    legacy = scan.to_json()
    del legacy["kind"]                      # a report written before `kind` existed was an image scan
    assert ScanResult.from_json(legacy).kind == "image"
