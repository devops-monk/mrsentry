"""OSV-Scanner shipped with mrsentry: a pinned, checksum-verified download and a source-tree scan.

The binary comes from Google's GitHub release. Its sha256 is pinned in this file (not read from the release), so a
tampered or swapped release asset is rejected. `mrsentry tools install osv-scanner` fetches it into the cache directory
(`$MRSENTRY_BIN_DIR`, default `~/.cache/mrsentry/bin`); `--source-scan` installs it on first use if it is missing.

Privacy: OSV-Scanner sends package names and versions (not source code) to api.osv.dev.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import shutil
import subprocess
import tempfile
import urllib.request
from pathlib import Path

from .errors import MrsentryError

log = logging.getLogger(__name__)

OSV_VERSION = "2.7.1"
OSV_URL = "https://github.com/google/osv-scanner/releases/download/v{version}/osv-scanner_{os}_{arch}"
# sha256 of the release assets for OSV_VERSION (from osv-scanner_SHA256SUMS). Update both together.
OSV_SHA256 = {
    ("darwin", "amd64"): "b8420d5485ba792626315f1bf9a5a2046e971d38eea75bf9090c38852dbc3b1b",
    ("darwin", "arm64"): "b22c02877a811c8f78956e8643efa554932b7378f590d13f8e97d4e9448a29f3",
    ("linux", "amd64"): "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
    ("linux", "arm64"): "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
}


def bin_dir() -> Path:
    return Path(os.environ.get("MRSENTRY_BIN_DIR") or Path.home() / ".cache" / "mrsentry" / "bin")


def _platform() -> tuple[str, str]:
    sysname = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine, "")
    if (sysname, arch) not in OSV_SHA256:
        raise MrsentryError(f"no pinned OSV-Scanner build for {sysname}/{platform.machine()}; install it yourself "
                            "(https://google.github.io/osv-scanner/installation/) and put it on PATH")
    return sysname, arch


def find_osv() -> str | None:
    """PATH first (a system install wins), then the mrsentry cache directory."""
    found = shutil.which("osv-scanner")
    if found:
        return found
    cached = bin_dir() / "osv-scanner"
    return str(cached) if cached.is_file() and os.access(cached, os.X_OK) else None


def install_osv(dest_dir: Path | None = None, *, force: bool = False) -> Path:
    """Download OSV_VERSION for this platform, verify the pinned sha256, and install it. Returns the binary path."""
    sysname, arch = _platform()
    target = (dest_dir or bin_dir()) / "osv-scanner"
    expected = OSV_SHA256[(sysname, arch)]
    if target.is_file() and not force and _sha256(target) == expected:
        return target
    url = OSV_URL.format(version=OSV_VERSION, os=sysname, arch=arch)
    target.parent.mkdir(parents=True, exist_ok=True)
    log.info("downloading OSV-Scanner %s (%s/%s)", OSV_VERSION, sysname, arch)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".osv-scanner.")
    try:
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310
            shutil.copyfileobj(resp, out)
        got = _sha256(Path(tmp))
        if got != expected:
            raise MrsentryError(f"OSV-Scanner download failed its checksum (expected {expected[:12]}…, "
                                f"got {got[:12]}…); refusing to install")
        os.chmod(tmp, 0o755)
        os.replace(tmp, target)
    except OSError as e:
        raise MrsentryError(f"could not download OSV-Scanner from {url}: {e}") from e
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return target


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def osv_source_scan(root: Path, *, auto_install: bool = True, timeout: int = 900) -> dict:
    """Run `osv-scanner scan source -r <root>` and return its JSON. Exit 0 = clean, 1 = vulnerabilities found,
    128 = nothing to scan (no lockfiles); anything else is an error."""
    exe = find_osv()
    if exe is None:
        if not auto_install or os.environ.get("MRSENTRY_NO_AUTO_INSTALL"):
            raise MrsentryError("osv-scanner not found: run `mrsentry tools install osv-scanner`")
        exe = str(install_osv())
    cmd = [exe, "scan", "source", "-r", "--format", "json", str(root)]
    from .steps import step
    step("scan", "OSV-Scanner reads the dependency files under %s (lockfiles and manifests such as gradle.lockfile, "
         "pom.xml, package-lock.json). No LLM is used and no source code is uploaded: it only looks up package "
         "versions in the OSV vulnerability database.", root)
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as e:
        raise MrsentryError("osv-scanner timed out") from e
    if p.returncode == 128:
        log.warning("osv-scanner found nothing to scan under %s (no lockfiles or manifests it understands). "
                    "Gradle projects need a gradle.lockfile.", root)
        return {"results": []}
    step("scan", "OSV-Scanner finished (exit %d: %s)", p.returncode,
         "vulnerabilities found" if p.returncode == 1 else "clean" if p.returncode == 0 else "error")
    if p.returncode not in (0, 1):
        raise MrsentryError(f"osv-scanner failed (exit {p.returncode}): {(p.stderr or p.stdout).strip()[-500:]}")
    try:
        return json.loads(p.stdout or '{"results": []}')
    except ValueError as e:
        raise MrsentryError(f"osv-scanner did not return JSON: {p.stdout[:200]}") from e
