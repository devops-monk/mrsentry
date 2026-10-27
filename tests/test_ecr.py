from datetime import UTC, datetime, timedelta

import pytest

from mrsentry import ecr as ecr_mod
from mrsentry.config import ECRConfig
from mrsentry.ecr import ECRScanner, parse_grype, parse_trivy
from mrsentry.errors import ScanStaleError

DIGEST = "sha256:" + "a" * 64
NOW = datetime.now(UTC)


class LimitExceededException(Exception):
    pass


def enhanced_finding(cve="CVE-2023-1", sev="HIGH", pm="JAR", name="com.fasterxml.jackson.core:jackson-databind",
                     ver="2.13.0", fixed="2.13.4.2", path="/app/lib/jackson-databind-2.13.0.jar"):
    return {"type": "PACKAGE_VULNERABILITY", "severity": sev, "title": f"{cve} - {name}", "score": 7.5,
            "exploitAvailable": "NO",
            "packageVulnerabilityDetails": {"vulnerabilityId": cve, "sourceUrl": f"https://nvd/{cve}",
                                            "vulnerablePackages": [{"name": name, "version": ver, "packageManager": pm,
                                                                    "fixedInVersion": fixed, "filePath": path}]}}


def basic_finding(cve="CVE-2024-9", sev="CRITICAL", pkg="openssl", ver="3.0.2"):
    return {"name": cve, "severity": sev, "uri": f"https://cve/{cve}",
            "attributes": [{"key": "package_name", "value": pkg}, {"key": "package_version", "value": ver},
                           {"key": "CVSS3_SCORE", "value": "9.8"}]}


class FakeECR:
    def __init__(self, *, scan_type="ENHANCED", frequency="CONTINUOUS_SCAN", completed=NOW, status="ACTIVE",
                 enhanced=None, basic=None, registry_denied=False, repo_cfg=True, legacy_on_push=True,
                 rescan_error=None):
        self.scan_type, self.frequency = scan_type, frequency
        self.completed, self.status = completed, status
        self.enhanced = enhanced if enhanced is not None else []
        self.basic = basic if basic is not None else []
        self.registry_denied, self.repo_cfg, self.legacy_on_push = registry_denied, repo_cfg, legacy_on_push
        self.rescan_error = rescan_error
        self.rescans = 0
        self.meta = type("M", (), {"region_name": "us-east-1"})()

    def get_registry_scanning_configuration(self):
        if self.registry_denied:
            raise PermissionError("AccessDenied")
        return {"scanningConfiguration": {"scanType": self.scan_type, "rules": [
            {"scanFrequency": self.frequency, "repositoryFilters": [{"filter": "team-*", "filterType": "WILDCARD"}]}]}}

    def batch_get_repository_scanning_configuration(self, repositoryNames):
        if not self.repo_cfg:
            raise PermissionError("AccessDenied")
        return {"scanningConfigurations": [{"repositoryName": repositoryNames[0], "scanFrequency": self.frequency,
                                            "appliedScanFilters": [{"filter": "team-*"}]}]}

    def describe_repositories(self, repositoryNames, **kw):
        return {"repositories": [{"imageScanningConfiguration": {"scanOnPush": self.legacy_on_push}}]}

    def describe_images(self, repositoryName, imageIds=None, **kw):
        imgs = [{"imageDigest": "sha256:" + "b" * 64, "imageTags": ["old"], "imagePushedAt": NOW - timedelta(days=9),
                 "registryId": "123456789012"},
                {"imageDigest": DIGEST, "imageTags": ["v1.2.0", "latest"], "imagePushedAt": NOW - timedelta(days=1),
                 "registryId": "123456789012"}]
        if imageIds:
            want = imageIds[0]
            return {"imageDetails": [i for i in imgs if want.get("imageTag") in i["imageTags"]
                                     or want.get("imageDigest") == i["imageDigest"]]}
        return {"imageDetails": imgs}

    def describe_image_scan_findings(self, repositoryName, imageId, **kw):
        f = {"imageScanCompletedAt": self.completed, "vulnerabilitySourceUpdatedAt": self.completed}
        if self.enhanced:
            f["enhancedFindings"] = self.enhanced
        if self.basic:
            f["findings"] = self.basic
        return {"imageScanStatus": {"status": self.status}, "imageScanFindings": f}

    def start_image_scan(self, repositoryName, imageId, **kw):
        if self.rescan_error:
            raise self.rescan_error
        self.rescans += 1
        self.completed, self.status = NOW, "COMPLETE"
        self.basic = [basic_finding(), basic_finding("CVE-2024-10", "HIGH", "zlib", "1.2.11")]


class FakeLocal:
    def __init__(self):
        self.calls = 0

    def scan(self, uri, reg, region):
        self.calls += 1
        return parse_trivy({"Results": [{"Type": "jar", "Class": "lang-pkgs", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-2025-5", "PkgName": "org.yaml:snakeyaml", "InstalledVersion": "1.33",
             "FixedVersion": "2.0", "Severity": "CRITICAL"}]}]})


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(ecr_mod.time, "sleep", lambda s: None)


def scanner(fake, **cfg):
    return ECRScanner(ECRConfig(**{"image": "team-api:latest", **cfg}), client=fake)


def test_enhanced_continuous_fresh_uses_ecr():
    fake = FakeECR(completed=NOW - timedelta(days=20), enhanced=[enhanced_finding()])
    local = FakeLocal()
    r = scanner(fake).scan(local_runner=local)
    assert r.profile.scan_type == "ENHANCED" and r.profile.frequency == "CONTINUOUS_SCAN" and r.profile.continuous
    assert not r.stale and r.source == "ecr-enhanced" and local.calls == 0
    v = r.vulnerabilities[0]
    assert v.ecosystem == "maven" and v.package == "com.fasterxml.jackson.core:jackson-databind"
    assert v.fixed_version == "2.13.4.2" and v.file_path.endswith(".jar")


def test_enhanced_on_push_stale_goes_local():
    fake = FakeECR(frequency="SCAN_ON_PUSH", status="COMPLETE", completed=NOW - timedelta(days=5),
                   enhanced=[enhanced_finding()])
    local = FakeLocal()
    r = scanner(fake).scan(local_runner=local)
    assert local.calls == 1 and r.source == "trivy" and not r.stale and fake.rescans == 0
    assert any("cannot be re-triggered" in a for a in r.actions)
    assert r.vulnerabilities[0].package == "org.yaml:snakeyaml"


def test_enhanced_on_push_fresh_no_local():
    fake = FakeECR(frequency="SCAN_ON_PUSH", status="COMPLETE", completed=NOW - timedelta(hours=2),
                   enhanced=[enhanced_finding()])
    local = FakeLocal()
    r = scanner(fake).scan(local_runner=local)
    assert local.calls == 0 and not r.stale


def test_basic_on_push_stale_triggers_rescan():
    fake = FakeECR(scan_type="BASIC", frequency="SCAN_ON_PUSH", status="COMPLETE",
                   completed=NOW - timedelta(days=3), basic=[basic_finding()])
    local = FakeLocal()
    r = scanner(fake).scan(local_runner=local)
    assert fake.rescans == 1 and local.calls == 0 and not r.stale and r.source == "ecr-basic"
    assert {v.package for v in r.vulnerabilities} == {"openssl", "zlib"}
    assert all(v.ecosystem == "os" for v in r.vulnerabilities)


def test_basic_rescan_limit_falls_back_to_local():
    fake = FakeECR(scan_type="BASIC", frequency="SCAN_ON_PUSH", status="COMPLETE", completed=NOW - timedelta(days=3),
                   basic=[basic_finding()], rescan_error=LimitExceededException("once per 24h"))
    local = FakeLocal()
    r = scanner(fake).scan(local_runner=local)
    assert local.calls == 1 and r.source == "trivy"


def test_on_stale_fail():
    fake = FakeECR(frequency="SCAN_ON_PUSH", status="COMPLETE", completed=NOW - timedelta(days=5),
                   enhanced=[enhanced_finding()])
    with pytest.raises(ScanStaleError):
        scanner(fake, on_stale="fail").scan()


def test_on_stale_warn_keeps_ecr_data():
    fake = FakeECR(frequency="SCAN_ON_PUSH", status="COMPLETE", completed=NOW - timedelta(days=5),
                   enhanced=[enhanced_finding()])
    r = scanner(fake, on_stale="warn").scan(local_runner=FakeLocal())
    assert r.stale and r.source == "ecr-enhanced" and "days ago" in r.stale_reason


def test_eligibility_expired_is_stale():
    fake = FakeECR(status="SCAN_ELIGIBILITY_EXPIRED", enhanced=[enhanced_finding()])
    r = scanner(fake, on_stale="warn").scan()
    assert r.stale and "eligibility" in r.stale_reason


def test_legacy_repo_setting_when_registry_denied():
    fake = FakeECR(registry_denied=True, repo_cfg=False, legacy_on_push=True, status="COMPLETE",
                   basic=[basic_finding()])
    prof = scanner(fake).scan_profile("team-api")
    assert prof.scan_type == "BASIC" and prof.frequency == "SCAN_ON_PUSH" and "legacy" in prof.source


def test_min_severity_and_ignore_with_expiry():
    fake = FakeECR(enhanced=[enhanced_finding("CVE-1", "HIGH"), enhanced_finding("CVE-2", "MEDIUM"),
                             enhanced_finding("CVE-3", "CRITICAL"), enhanced_finding("CVE-4", "HIGH")])
    r = scanner(fake, ignore=[{"id": "CVE-3", "reason": "not reachable", "expires": "2999-01-01"},
                              {"id": "CVE-4", "reason": "old", "expires": "2000-01-01"}]).scan()
    assert {v.id for v in r.vulnerabilities} == {"CVE-1", "CVE-4"}
    assert r.ignored == [("CVE-3", "not reachable")]


def test_latest_pushed_and_uri_parsing():
    fake = FakeECR(enhanced=[enhanced_finding()])
    r = scanner(fake, image="123456789012.dkr.ecr.us-east-1.amazonaws.com/team-api").scan()
    assert r.digest == DIGEST and r.tag == "v1.2.0"
    assert ECRScanner.parse_image(f"team-api@{DIGEST}") == (None, "team-api", None, DIGEST, None)


def test_dotenv_and_markdown():
    fake = FakeECR(enhanced=[enhanced_finding()])
    r = scanner(fake).scan()
    env = r.dotenv()
    assert env["MRSENTRY_SCAN_TYPE"] == "ENHANCED" and env["MRSENTRY_SCAN_FREQUENCY"] == "CONTINUOUS_SCAN"
    md = r.to_markdown()
    assert "enhanced (Amazon Inspector), continuous" in md and "jackson-databind" in md


def test_parse_grype_maven_purl():
    vs = parse_grype({"matches": [{"vulnerability": {"id": "GHSA-x", "severity": "High",
                                                     "fix": {"versions": ["5.3.20"]}},
                                   "artifact": {"name": "spring-core", "version": "5.3.10", "type": "java-archive",
                                                "purl": "pkg:maven/org.springframework/spring-core@5.3.10"}}]})
    assert vs[0].package == "org.springframework:spring-core" and vs[0].ecosystem == "maven"
