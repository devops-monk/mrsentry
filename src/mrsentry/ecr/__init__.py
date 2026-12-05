"""AWS ECR vulnerability ingestion with scan-mode awareness.

Teams configure ECR scanning differently, so we first detect the effective *scan profile* for the repository:

  scan type   BASIC (Clair-based, mostly OS packages)    | ENHANCED (Amazon Inspector, OS + language packages)
  frequency   SCAN_ON_PUSH | MANUAL                       | SCAN_ON_PUSH | CONTINUOUS_SCAN

and then decide whether the findings are fresh enough:

  ENHANCED + CONTINUOUS_SCAN  -> fresh (Inspector re-evaluates on new CVEs), unless SCAN_ELIGIBILITY_EXPIRED
  ENHANCED + SCAN_ON_PUSH     -> stale after `freshness_max_age`; cannot be re-triggered -> local scanner/warn/fail
  BASIC (+ on push / manual)  -> stale after `freshness_max_age`; `StartImageScan` (1/day/image) then local fallback
"""

from __future__ import annotations

import fnmatch
import json
import logging
import re
import shutil
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime
from typing import Any

from ..config import ECRConfig, OnStale, Severity, parse_duration
from ..errors import ConfigError, MrsentryError, ScanStaleError

log = logging.getLogger(__name__)

ECR_URI = re.compile(r"^(?P<acct>\d{12})\.dkr\.ecr(?:-fips)?\.(?P<region>[a-z0-9-]+)\.amazonaws\.com(?:\.cn)?/"
                     r"(?P<repo>[^:@]+)(?::(?P<tag>[^@]+))?(?:@(?P<digest>sha256:[0-9a-f]{64}))?$")
PM_TO_ECOSYSTEM = {
    "JAR": "maven", "POM": "maven", "GRADLE": "maven",
    "NPM": "npm", "YARN": "npm", "NODEPKG": "npm", "PNPM": "npm",
    "PIP": "pypi", "PIPENV": "pypi", "POETRY": "pypi", "PYTHONPKG": "pypi", "PYTHON": "pypi",
    "OS": "os", "DPKG": "os", "RPM": "os", "APK": "os",
    "GOBINARY": "go", "GOMOD": "go", "NUGET": "nuget", "DOTNET_CORE": "nuget", "BUNDLER": "gem",
    "GEMSPEC": "gem", "CARGO": "cargo", "COMPOSER": "composer",
}
TRIVY_TYPE = {"jar": "maven", "pom": "maven", "gradle": "maven", "npm": "npm", "node-pkg": "npm", "yarn": "npm",
              "pnpm": "npm", "pip": "pypi", "python-pkg": "pypi", "poetry": "pypi", "pipenv": "pypi",
              "uv": "pypi", "gobinary": "go", "gomod": "go"}
GRYPE_TYPE = {"java-archive": "maven", "npm": "npm", "python": "pypi", "go-module": "go", "deb": "os", "apk": "os",
              "rpm": "os"}


@dataclass
class ScanProfile:
    scan_type: str = "UNKNOWN"         # BASIC | ENHANCED
    frequency: str = "UNKNOWN"         # SCAN_ON_PUSH | CONTINUOUS_SCAN | MANUAL
    matched_filter: str = ""
    source: str = ""                   # where the info came from

    def describe(self) -> str:
        f = {"SCAN_ON_PUSH": "scan on push", "CONTINUOUS_SCAN": "continuous", "MANUAL": "manual"}.get(
            self.frequency, self.frequency.lower())
        t = {"BASIC": "basic", "ENHANCED": "enhanced (Amazon Inspector)"}.get(self.scan_type, self.scan_type.lower())
        return f"{t}, {f}" + (f" (filter `{self.matched_filter}`)" if self.matched_filter else "")

    @property
    def continuous(self) -> bool:
        return self.scan_type == "ENHANCED" and self.frequency == "CONTINUOUS_SCAN"


@dataclass
class Vulnerability:
    id: str
    severity: Severity
    package: str
    version: str
    fixed_version: str = ""
    ecosystem: str = "os"
    package_manager: str = ""
    file_path: str = ""
    title: str = ""
    url: str = ""
    cvss: float | None = None
    exploit_available: bool | None = None
    source: str = ""
    related: list[str] = field(default_factory=list)

    def to_json(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity.value
        return d


@dataclass
class ScanResult:
    image_uri: str
    repository: str
    tag: str
    digest: str
    profile: ScanProfile
    source: str                        # ecr-basic | ecr-enhanced | trivy | grype | osv
    kind: str = "image"                # image (container image findings) | source (source tree / imported report)
    scan_completed_at: datetime | None = None
    db_updated_at: datetime | None = None
    pushed_at: datetime | None = None
    status: str = ""
    stale: bool = False
    stale_reason: str = ""
    actions: list[str] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    ignored: list[tuple[str, str]] = field(default_factory=list)
    mapping: Any = None                # deps.MappingResult, attached later
    images: list[Any] = field(default_factory=list)        # deps.images.ImageUpdate found in the build files
    latest: dict[str, str] = field(default_factory=dict)   # "ecosystem:package" -> newest release on the registry
    min_severity: Severity = Severity.high

    # ---- views -----------------------------------------------------------------------------------------
    @property
    def app_vulns(self) -> list[Vulnerability]:
        return [v for v in self.vulnerabilities if v.ecosystem in ("maven", "npm", "pypi")]

    @property
    def os_vulns(self) -> list[Vulnerability]:
        return [v for v in self.vulnerabilities if v.ecosystem not in ("maven", "npm", "pypi")]

    def counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in Severity}
        for v in self.vulnerabilities:
            c[v.severity.value] += 1
        return c

    def max_severity(self) -> Severity | None:
        return max((v.severity for v in self.vulnerabilities), key=lambda s: s.rank, default=None)

    def fixable_count(self) -> int:
        if self.mapping is not None:
            return len(self.mapping.fixable())
        return sum(1 for v in self.app_vulns if v.fixed_version)

    def summary_line(self) -> str:
        c = self.counts()
        what = (self.repository if self.kind == "source"
                else f"{self.repository}:{self.tag or self.digest[:19]}")
        how = (f"source {self.source}" if self.kind == "source"
               else f"{self.profile.describe()}; source {self.source}")
        return (f"scan: {what} [{how}{'; STALE' if self.stale else ''}] critical={c['critical']} high={c['high']} "
                f"fixable={self.fixable_count()}")

    def dotenv(self) -> dict[str, Any]:
        return {"MRSENTRY_SCAN_VULNS": len(self.vulnerabilities), "MRSENTRY_FIXABLE": str(self.fixable_count() > 0)
                .lower(), "MRSENTRY_FIXABLE_COUNT": self.fixable_count(),
                "MRSENTRY_SCAN_STALE": str(self.stale).lower(), "MRSENTRY_SCAN_TYPE": self.profile.scan_type,
                "MRSENTRY_SCAN_FREQUENCY": self.profile.frequency, "MRSENTRY_IMAGE_DIGEST": self.digest}

    def to_json(self) -> dict:
        return {
            "image": self.image_uri, "repository": self.repository, "tag": self.tag, "digest": self.digest,
            "profile": asdict(self.profile), "source": self.source, "kind": self.kind, "status": self.status,
            "scan_completed_at": self.scan_completed_at.isoformat() if self.scan_completed_at else None,
            "db_updated_at": self.db_updated_at.isoformat() if self.db_updated_at else None,
            "pushed_at": self.pushed_at.isoformat() if self.pushed_at else None,
            "stale": self.stale, "stale_reason": self.stale_reason, "actions": self.actions,
            "counts": self.counts(), "vulnerabilities": [v.to_json() for v in self.vulnerabilities],
            "ignored": [{"id": i, "reason": r} for i, r in self.ignored],
            "mapping": self.mapping.to_json() if self.mapping is not None else None,
        }

    @classmethod
    def from_json(cls, d: dict) -> ScanResult:
        """Rebuild from `to_json()` output (e.g. the parent job's mrsentry-report.json)."""
        vulns = []
        for v in d.get("vulnerabilities", []):
            v = dict(v)
            v["severity"] = Severity.parse(v["severity"])
            vulns.append(Vulnerability(**{k: v[k] for k in Vulnerability.__dataclass_fields__ if k in v}))
        r = cls(image_uri=d["image"], repository=d["repository"], tag=d.get("tag", ""), digest=d["digest"],
                profile=ScanProfile(**d.get("profile", {})), source=d.get("source", ""), kind=d.get("kind", "image"),
                scan_completed_at=_dt(d.get("scan_completed_at")), db_updated_at=_dt(d.get("db_updated_at")),
                pushed_at=_dt(d.get("pushed_at")), status=d.get("status", ""), stale=d.get("stale", False),
                stale_reason=d.get("stale_reason", ""), actions=list(d.get("actions", [])), vulnerabilities=vulns,
                ignored=[(i["id"], i["reason"]) for i in d.get("ignored", [])])
        return r

    def to_markdown(self) -> str:
        from ..report.security import scan_markdown

        return scan_markdown(self)


# ---- helpers ------------------------------------------------------------------------------------------------
def _dt(v: Any) -> datetime | None:
    if v is None:
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=UTC)
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def _now() -> datetime:
    return datetime.now(UTC)


def maven_coords_from_path(path: str) -> str:
    """'/app/lib/jackson-databind-2.13.0.jar' -> 'jackson-databind' (artifactId guess)."""
    base = path.rsplit("/", 1)[-1]
    base = re.sub(r"\.(jar|war|ear)$", "", base)
    return re.sub(r"-\d[\w.\-]*$", "", base)


class ECRScanner:
    def __init__(self, cfg: ECRConfig, *, session: Any = None, client: Any = None):
        self.cfg = cfg
        if client is None:
            import boto3

            session = session or boto3.session.Session(region_name=cfg.region or None)
            client = session.client("ecr", region_name=cfg.region or session.region_name)
        self.ecr = client

    # ---- image ------------------------------------------------------------------------------------------
    @staticmethod
    def parse_image(image: str) -> tuple[str | None, str, str | None, str | None, str | None]:
        """Return (registry_id, repository, tag, digest, region)."""
        image = image.strip()
        m = ECR_URI.match(image)
        if m:
            return m.group("acct"), m.group("repo"), m.group("tag"), m.group("digest"), m.group("region")
        if "/" in image.split(":", 1)[0] and "." in image.split("/", 1)[0]:
            raise ConfigError(f"{image!r} is not an ECR image URI")
        repo, digest, tag = image, None, None
        if "@" in repo:
            repo, digest = repo.split("@", 1)
        if ":" in repo:
            repo, tag = repo.rsplit(":", 1)
        return None, repo, tag, digest, None

    def _rid(self, registry_id: str | None) -> dict:
        rid = registry_id or self.cfg.registry_id
        return {"registryId": rid} if rid else {}

    def resolve_image(self, repo: str, tag: str | None, digest: str | None,
                      registry_id: str | None = None) -> dict:
        rid = self._rid(registry_id)
        if digest or tag:
            ids = [{"imageDigest": digest}] if digest else [{"imageTag": tag}]
            details = self.ecr.describe_images(repositoryName=repo, imageIds=ids, **rid)["imageDetails"]
            if not details:
                raise MrsentryError(f"image {repo}:{tag or digest} not found")
            return details[0]
        # pick newest according to strategy
        images: list[dict] = []
        token = None
        while True:
            kw: dict[str, Any] = {"repositoryName": repo, "filter": {"tagStatus": "TAGGED"}, "maxResults": 1000, **rid}
            if token:
                kw["nextToken"] = token
            page = self.ecr.describe_images(**kw)
            images += page.get("imageDetails", [])
            token = page.get("nextToken")
            if not token:
                break
        rx = re.compile(self.cfg.tag_filter) if self.cfg.tag_filter else None
        if rx:
            images = [i for i in images if any(rx.search(t) for t in i.get("imageTags", []))]
        if not images:
            raise MrsentryError(f"no tagged images found in {repo}")
        if self.cfg.tag_strategy == "semver":
            from packaging.version import InvalidVersion, Version

            def best(i: dict) -> Any:
                vs = []
                for t in i.get("imageTags", []):
                    try:
                        vs.append(Version(t.lstrip("v")))
                    except InvalidVersion:
                        pass
                return max(vs) if vs else Version("0")
            return max(images, key=best)
        return max(images, key=lambda i: _dt(i.get("imagePushedAt")) or datetime.min.replace(tzinfo=UTC))

    # ---- scan profile -----------------------------------------------------------------------------------
    def scan_profile(self, repo: str, registry_id: str | None = None) -> ScanProfile:
        prof = ScanProfile()
        try:
            # Registry-level config is per account/region (the caller's registry); no registryId parameter.
            reg = self.ecr.get_registry_scanning_configuration()
            sc = reg.get("scanningConfiguration", {})
            prof.scan_type = sc.get("scanType", "BASIC")
            prof.source = "registry"
            for rule in sc.get("rules", []):
                for f in rule.get("repositoryFilters", []):
                    if fnmatch.fnmatchcase(repo, f.get("filter", "")):
                        prof.frequency, prof.matched_filter = rule.get("scanFrequency", "MANUAL"), f["filter"]
                        break
                if prof.matched_filter:
                    break
        except Exception as e:  # AccessDenied etc. -> fall through to repo-level calls
            log.debug("get_registry_scanning_configuration failed: %s", e)
        try:
            out = self.ecr.batch_get_repository_scanning_configuration(repositoryNames=[repo])
            for c in out.get("scanningConfigurations", []):
                if c.get("repositoryName") == repo:
                    prof.frequency = c.get("scanFrequency") or prof.frequency
                    filters = c.get("appliedScanFilters") or []
                    if filters:
                        prof.matched_filter = filters[0].get("filter", prof.matched_filter)
                    if prof.scan_type == "UNKNOWN":
                        prof.scan_type = "ENHANCED" if prof.frequency == "CONTINUOUS_SCAN" else "BASIC"
                    prof.source = (prof.source + "+repository").strip("+")
        except Exception as e:
            log.debug("batch_get_repository_scanning_configuration failed: %s", e)
        if prof.frequency == "UNKNOWN":
            try:
                r = self.ecr.describe_repositories(repositoryNames=[repo], **self._rid(registry_id))["repositories"][0]
                on_push = (r.get("imageScanningConfiguration") or {}).get("scanOnPush")
                prof.frequency = "SCAN_ON_PUSH" if on_push else "MANUAL"
                if prof.scan_type == "UNKNOWN":
                    prof.scan_type = "BASIC"
                prof.source = (prof.source + "+legacy-repository").strip("+")
            except Exception as e:
                log.debug("describe_repositories failed: %s", e)
        return prof

    # ---- findings ---------------------------------------------------------------------------------------
    def ecr_findings(self, repo: str, digest: str, registry_id: str | None = None) -> tuple[dict, list[dict],
                                                                                              list[dict]]:
        basic: list[dict] = []
        enhanced: list[dict] = []
        meta: dict = {}
        token = None
        while True:
            kw: dict[str, Any] = {"repositoryName": repo, "imageId": {"imageDigest": digest}, "maxResults": 1000,
                                  **self._rid(registry_id)}
            if token:
                kw["nextToken"] = token
            try:
                page = self.ecr.describe_image_scan_findings(**kw)
            except Exception as e:
                name = type(e).__name__
                if "ScanNotFound" in name or "ScanNotFound" in str(e):
                    return {"status": "NOT_FOUND"}, [], []
                raise
            st = page.get("imageScanStatus", {})
            f = page.get("imageScanFindings", {})
            meta = {"status": st.get("status", ""), "description": st.get("description", ""),
                    "completed": f.get("imageScanCompletedAt"), "db": f.get("vulnerabilitySourceUpdatedAt")}
            basic += f.get("findings", []) or []
            enhanced += f.get("enhancedFindings", []) or []
            token = page.get("nextToken")
            if not token:
                break
        return meta, basic, enhanced

    @staticmethod
    def parse_basic(findings: list[dict]) -> list[Vulnerability]:
        out = []
        for f in findings:
            attrs = {a.get("key"): a.get("value") for a in f.get("attributes", [])}
            cvss = attrs.get("CVSS3_SCORE") or attrs.get("CVSS2_SCORE")
            out.append(Vulnerability(
                id=f.get("name", ""), severity=Severity.parse(f.get("severity", "info")),
                package=attrs.get("package_name", ""), version=attrs.get("package_version", ""),
                ecosystem="os", package_manager="OS", title=(f.get("description") or "")[:200], url=f.get("uri", ""),
                cvss=float(cvss) if cvss else None, source="ecr-basic"))
        return out

    @staticmethod
    def parse_enhanced(findings: list[dict]) -> list[Vulnerability]:
        out = []
        for f in findings:
            if f.get("type") not in (None, "PACKAGE_VULNERABILITY"):
                continue
            pvd = f.get("packageVulnerabilityDetails", {}) or {}
            cvss_list = pvd.get("cvss") or []
            score = f.get("score") or (max((c.get("baseScore", 0) for c in cvss_list), default=None) if cvss_list
                                       else None)
            for p in pvd.get("vulnerablePackages", []) or []:
                pm = (p.get("packageManager") or "OS").upper()
                eco = PM_TO_ECOSYSTEM.get(pm, "os")
                name = p.get("name", "")
                if eco == "maven" and ":" not in name and p.get("filePath"):
                    name = name or maven_coords_from_path(p["filePath"])
                out.append(Vulnerability(
                    id=pvd.get("vulnerabilityId") or f.get("title", "").split(" ")[0],
                    severity=Severity.parse(f.get("severity", "info")),
                    package=name, version=p.get("version", ""), fixed_version=p.get("fixedInVersion", "") or "",
                    ecosystem=eco, package_manager=pm, file_path=p.get("filePath", "") or "",
                    title=(f.get("title") or "")[:200], url=pvd.get("sourceUrl", ""), cvss=score,
                    exploit_available=(f.get("exploitAvailable") == "YES") if f.get("exploitAvailable") else None,
                    source="ecr-enhanced", related=pvd.get("relatedVulnerabilities") or []))
        return out

    def start_rescan(self, repo: str, digest: str, registry_id: str | None = None) -> bool:
        try:
            self.ecr.start_image_scan(repositoryName=repo, imageId={"imageDigest": digest}, **self._rid(registry_id))
        except Exception as e:
            log.warning("StartImageScan not possible: %s", e)
            return False
        deadline = time.monotonic() + self.cfg.rescan_wait_s
        delay = 5.0
        while time.monotonic() < deadline:
            time.sleep(delay)
            delay = min(delay * 1.5, 30)
            meta, _, _ = self.ecr_findings(repo, digest, registry_id)
            if meta.get("status") in ("COMPLETE", "ACTIVE"):
                return True
            if meta.get("status") in ("FAILED", "UNSUPPORTED_IMAGE"):
                return False
        log.warning("StartImageScan did not complete within %ss", self.cfg.rescan_wait_s)
        return False

    # ---- main entry -------------------------------------------------------------------------------------
    def scan(self, image: str | None = None, *, local_runner: Any = None) -> ScanResult:
        image = image or self.cfg.image
        if not image:
            raise ConfigError("no image given (--image / ecr.image)")
        registry_id, repo, tag, digest, _region = self.parse_image(image)
        if not tag and not digest and self.cfg.tag_strategy == "explicit":
            raise ConfigError("ecr.tag_strategy=explicit requires a tag or digest")
        detail = self.resolve_image(repo, tag, digest, registry_id)
        digest = detail["imageDigest"]
        tags = detail.get("imageTags") or []
        tag = tag or (tags[0] if tags else "")
        reg = registry_id or detail.get("registryId") or self.cfg.registry_id
        region = self.ecr.meta.region_name if hasattr(self.ecr, "meta") else (self.cfg.region or "")
        uri = f"{reg}.dkr.ecr.{region}.amazonaws.com/{repo}@{digest}" if reg else f"{repo}@{digest}"
        profile = self.scan_profile(repo, registry_id)
        res = ScanResult(image_uri=uri, repository=repo, tag=tag, digest=digest, profile=profile, source="",
                         pushed_at=_dt(detail.get("imagePushedAt")), min_severity=self.cfg.min_severity)

        meta, basic, enhanced = self.ecr_findings(repo, digest, registry_id)
        self._apply_meta(res, meta)
        self._assess_freshness(res)

        if res.stale and self.cfg.on_stale == OnStale.rescan:
            if profile.scan_type == "BASIC" or (profile.scan_type == "UNKNOWN" and not enhanced):
                res.actions.append("triggered StartImageScan (basic scanning)")
                if self.start_rescan(repo, digest, registry_id):
                    meta, basic, enhanced = self.ecr_findings(repo, digest, registry_id)
                    self._apply_meta(res, meta)
                    self._assess_freshness(res)
                else:
                    res.actions.append("rescan unavailable (limit 1/24h or unsupported); using local scanner")
            else:
                res.actions.append("enhanced scan-on-push findings cannot be re-triggered; using local scanner")

        if res.stale and self.cfg.on_stale == OnStale.fail:
            raise ScanStaleError(f"ECR findings are stale: {res.stale_reason} (ecr.on_stale=fail)")

        local_ok = False
        if res.stale and self.cfg.on_stale in (OnStale.rescan, OnStale.local):
            runner = local_runner or LocalScanner(self.cfg.local_scanner, self)
            try:
                res.vulnerabilities = runner.scan(uri, reg, region)
                local_ok = True
                res.source = self.cfg.local_scanner
                res.actions.append(f"scanned locally with {self.cfg.local_scanner}")
                res.stale_reason = f"ECR data was stale ({res.stale_reason}); replaced by a fresh local scan"
                res.stale, res.scan_completed_at = False, _now()
            except MrsentryError as e:
                res.actions.append(f"local scan failed: {e}; using ECR data as-is")
        if not local_ok:
            res.vulnerabilities = self.parse_enhanced(enhanced) if enhanced else self.parse_basic(basic)
            res.source = "ecr-enhanced" if enhanced else "ecr-basic"
        if res.stale and self.cfg.on_stale == OnStale.warn:
            res.actions.append("findings may be outdated (ecr.on_stale=warn)")
        self._filter(res)
        return res

    def _apply_meta(self, res: ScanResult, meta: dict) -> None:
        res.status = meta.get("status", "")
        res.scan_completed_at = _dt(meta.get("completed"))
        res.db_updated_at = _dt(meta.get("db"))

    def _assess_freshness(self, res: ScanResult) -> None:
        max_age = parse_duration(self.cfg.freshness_max_age)
        res.stale, res.stale_reason = False, ""
        if res.status in ("NOT_FOUND", "FAILED", "UNSUPPORTED_IMAGE", "FINDINGS_UNAVAILABLE", ""):
            res.stale, res.stale_reason = True, f"no usable ECR scan (status {res.status or 'none'})"
            return
        if res.status == "SCAN_ELIGIBILITY_EXPIRED":
            res.stale, res.stale_reason = True, "continuous-scan eligibility expired for this image"
            return
        if res.status in ("IN_PROGRESS", "PENDING"):
            res.stale, res.stale_reason = True, "scan still in progress"
            return
        if res.profile.continuous and res.status in ("ACTIVE", "COMPLETE"):
            return
        ref = res.scan_completed_at
        if ref is None:
            res.stale, res.stale_reason = True, "scan completion time unknown"
            return
        age = _now() - ref
        if age > max_age:
            days = age.total_seconds() / 86400
            res.stale, res.stale_reason = True, (f"last scanned {days:.1f} days ago with {res.profile.describe()} "
                                                 f"(max age {self.cfg.freshness_max_age})")

    def _filter(self, res: ScanResult) -> None:
        filter_findings(res, self.cfg)

    def registry_auth(self, registry_id: str | None) -> tuple[str, str]:
        import base64

        kw = {"registryIds": [registry_id]} if registry_id else {}
        data = self.ecr.get_authorization_token(**kw)["authorizationData"][0]
        user, pwd = base64.b64decode(data["authorizationToken"]).decode().split(":", 1)
        return user, pwd


def filter_findings(res: ScanResult, cfg: ECRConfig) -> None:
    """Apply min_severity, OS-package and ignore rules; de-duplicate and sort. Shared by ECR and imported reports."""
    today = date.today()
    ignores = []
    for ig in cfg.ignore:
        if ig.expires:
            try:
                if date.fromisoformat(ig.expires) < today:
                    continue
            except ValueError:
                pass
        ignores.append(ig)
    kept = []
    seen = set()
    for v in res.vulnerabilities:
        if v.severity.rank < cfg.min_severity.rank:
            continue
        if cfg.include_os_packages == "ignore" and v.ecosystem == "os":
            continue
        hit = next((i for i in ignores if (i.id == v.id or i.id in v.related) and
                    (not i.package or i.package == v.package)), None)
        if hit:
            res.ignored.append((v.id, hit.reason))
            continue
        key = (v.id, v.package, v.version, v.file_path)
        if key in seen:
            continue
        seen.add(key)
        kept.append(v)
    kept.sort(key=lambda v: (-v.severity.rank, -(v.cvss or 0), v.package))
    res.vulnerabilities = kept


class LocalScanner:
    """Runs Trivy or Grype against the image (pulling with short-lived ECR credentials)."""

    def __init__(self, tool: str, ecr: ECRScanner | None = None):
        self.tool = tool
        self.ecr = ecr

    def scan(self, uri: str, registry_id: str | None, region: str) -> list[Vulnerability]:
        exe = shutil.which(self.tool)
        if not exe:
            raise MrsentryError(f"{self.tool} not installed (needed for local scan fallback)")
        import os

        env = dict(os.environ)
        if self.ecr is not None and registry_id:
            user, pwd = self.ecr.registry_auth(registry_id)
            if self.tool == "trivy":
                env.update({"TRIVY_USERNAME": user, "TRIVY_PASSWORD": pwd})
            else:
                env.update({"GRYPE_REGISTRY_AUTH_USERNAME": user, "GRYPE_REGISTRY_AUTH_PASSWORD": pwd,
                            "GRYPE_REGISTRY_AUTH_AUTHORITY": uri.split("/", 1)[0]})
        if self.tool == "trivy":
            cmd = [exe, "image", "--quiet", "--format", "json", "--scanners", "vuln", "--image-src", "remote", uri]
        else:
            cmd = [exe, f"registry:{uri}", "-o", "json", "-q"]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=1800)
        except subprocess.TimeoutExpired as e:
            raise MrsentryError(f"{self.tool} timed out") from e
        if p.returncode != 0:
            raise MrsentryError(f"{self.tool} failed: {p.stderr.strip()[-500:]}")
        data = json.loads(p.stdout or "{}")
        return parse_trivy(data) if self.tool == "trivy" else parse_grype(data)


def parse_trivy(data: dict) -> list[Vulnerability]:
    out = []
    for r in data.get("Results", []) or []:
        rtype = (r.get("Type") or "").lower()
        eco = "os" if r.get("Class") == "os-pkgs" else TRIVY_TYPE.get(rtype, rtype or "os")
        for v in r.get("Vulnerabilities", []) or []:
            cvss = None
            for src in (v.get("CVSS") or {}).values():
                cvss = max(cvss or 0, src.get("V3Score") or src.get("V2Score") or 0)
            out.append(Vulnerability(
                id=v.get("VulnerabilityID", ""), severity=Severity.parse(v.get("Severity", "info")),
                package=v.get("PkgName", ""), version=v.get("InstalledVersion", ""),
                fixed_version=v.get("FixedVersion", "") or "", ecosystem=eco, package_manager=rtype.upper(),
                file_path=v.get("PkgPath", "") or r.get("Target", ""), title=(v.get("Title") or "")[:200],
                url=v.get("PrimaryURL", ""), cvss=cvss, source="trivy"))
    return out


def parse_grype(data: dict) -> list[Vulnerability]:
    out = []
    for m in data.get("matches", []) or []:
        vuln, art = m.get("vulnerability", {}), m.get("artifact", {})
        eco = GRYPE_TYPE.get(art.get("type", ""), "os")
        name = art.get("name", "")
        purl = art.get("purl", "")
        if eco == "maven" and purl.startswith("pkg:maven/"):
            g_a = purl[len("pkg:maven/"):].split("@", 1)[0]
            name = g_a.replace("/", ":")
        locs = art.get("locations") or []
        fixes = (vuln.get("fix") or {}).get("versions") or []
        cvss = max((c.get("metrics", {}).get("baseScore", 0) for c in vuln.get("cvss", []) or []), default=None)
        out.append(Vulnerability(
            id=vuln.get("id", ""), severity=Severity.parse(vuln.get("severity", "info")), package=name,
            version=art.get("version", ""), fixed_version=", ".join(fixes), ecosystem=eco,
            package_manager=art.get("type", "").upper(), file_path=locs[0].get("path", "") if locs else "",
            title=(vuln.get("description") or "")[:200], url=vuln.get("dataSource", ""), cvss=cvss, source="grype"))
    return out
