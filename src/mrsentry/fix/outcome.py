"""What a fix run covers and what it does not, per vulnerable package.

Used for the fix MR description and for chat notifications, so a reader sees at once which vulnerabilities the MR
removes and which stay (no fix published yet, needs a major upgrade, could not be traced, ...).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..config import Severity
from ..deps.versions import Ver
from ..report.security import PackageRow, package_rows, unresolved_at

if TYPE_CHECKING:
    from ..ecr import ScanResult
    from . import FixResult


@dataclass
class Item:
    package: str
    installed: str
    target: str          # version after the fix ("" when not fixed)
    severity: str
    ids: list[str]
    note: str = ""       # how it is fixed, or why it is not


@dataclass
class Outcome:
    fixed: list[Item] = field(default_factory=list)
    remaining: list[Item] = field(default_factory=list)

    @property
    def fixed_cves(self) -> int:
        return len({i for it in self.fixed for i in it.ids})

    @property
    def remaining_cves(self) -> int:
        return len({i for it in self.remaining for i in it.ids})


def _why_not(r: PackageRow, allow_major: bool) -> str:
    if not r.fixed_in:
        return "no fixed version has been published yet"
    if "major version" in r.fix_note and not allow_major:
        return f"fix needs a major upgrade to {r.fixed_in} (fix.allow_major_upgrades is off)"
    if "not traced" in r.origin:
        return f"fixed in {r.fixed_in}, but the dependency was not traced to a manifest"
    return f"fixed in {r.fixed_in}, but the change was not applied (see the run log)"


def build_outcome(res: FixResult, scan: ScanResult, *, allow_major: bool = False) -> Outcome:
    applied = {c.package: c for c in res.changes}
    by_child = {c.via: c for c in res.changes if c.via}
    out = Outcome()
    for r in package_rows(scan):
        ids = sorted({v.id for v in r.vulns})
        sev = r.severity.value
        c = applied.get(r.package) or by_child.get(r.package)
        if c is None:
            out.remaining.append(Item(r.package, r.installed, "", sev, ids, _why_not(r, allow_major)))
            continue
        how = f"upgrade parent `{c.package}` to {c.to_version}" if c.via else \
            ("pinned" if c.kind == "pin" else "upgraded")
        target = c.to_version if not c.via else r.fixed_in or c.to_version
        left = unresolved_at(target, r.vulns)
        left_ids = {v.id for v, _ in left}
        done = [i for i in ids if i not in left_ids]
        if done:
            out.fixed.append(Item(r.package, r.installed, target, sev, done, how))
        if left:
            nxt = max((n for _, n in left if n), key=Ver, default="")
            why = (f"still affected after the upgrade to {target}: fixed in {nxt} (a major upgrade; "
                   "fix.allow_major_upgrades is off)") if nxt else \
                f"still affected after the upgrade to {target}: no fixed version has been published yet"
            out.remaining.append(Item(r.package, target, "", max((v.severity.value for v, _ in left),
                                                                  key=lambda s: Severity.parse(s).rank),
                                      sorted(left_ids), why))
    return out


def outcome_markdown(o: Outcome) -> list[str]:
    """The 'fixed by this MR' and 'not fixed' tables for the MR description."""
    lines = [f"### ✅ Fixed by this MR: {len(o.fixed)} package(s), {o.fixed_cves} CVE(s)", ""]
    if o.fixed:
        lines += ["| Severity | Package | From → To | CVEs |", "|---|---|---|---|"]
        lines += [f"| {it.severity} | `{it.package}` | {it.installed} → **{it.target}** | "
                  f"{', '.join(it.ids[:4])}{f' +{len(it.ids) - 4}' if len(it.ids) > 4 else ''} |" for it in o.fixed]
    else:
        lines.append("Nothing could be fixed automatically.")
    lines += ["", f"### ⚠️ Not fixed by this MR: {len(o.remaining)} package(s), {o.remaining_cves} CVE(s)", ""]
    if o.remaining:
        lines += ["| Severity | Package | Installed | Why it stays |", "|---|---|---|---|"]
        lines += [f"| {it.severity} | `{it.package}` | {it.installed} | {it.note} |" for it in o.remaining]
    else:
        lines.append("Every reported vulnerability is fixed by this MR.")
    return lines
