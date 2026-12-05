"""Vulnerability report: a separate section of the overview note and of the fix-MR body.

It covers the whole repository or image at the time of the scan, whatever source the findings came from (ECR, the
built-in OSV-Scanner, or an imported Trivy/Grype/OSV report). It is never turned into line comments: a vulnerable
dependency belongs to the project, not to the lines a merge request happens to touch.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from ..deps.versions import Ver, candidates, choose_fix, max_version
from ..review.publisher import SEV_EMOJI

if TYPE_CHECKING:
    from ..ecr import ScanResult, Vulnerability

MAX_DETAIL_PACKAGES = 15
MAX_CVES_PER_PACKAGE = 8


def _fmt_dt(d) -> str:
    return d.strftime("%Y-%m-%d %H:%M UTC") if d else "unknown"


@dataclass
class PackageRow:
    package: str
    installed: str
    vulns: list[Vulnerability]
    fixed_in: str = ""            # one version that fixes every listed CVE ("" = no fix published)
    fix_note: str = ""
    where: str = ""               # the manifest or lockfile the package is declared in
    origin: str = ""              # "direct dependency" or which direct dependency pulls it in
    paths: list[str] = field(default_factory=list)
    latest: str = ""              # newest release on the registry ("" = not looked up)
    files: set[str] = field(default_factory=set)

    @property
    def severity(self):
        return max((v.severity for v in self.vulns), key=lambda s: s.rank)

    @property
    def cve_count(self) -> int:
        return len({v.id for v in self.vulns})


def fixing_version(installed: str, vulns: list[Vulnerability]) -> tuple[str, str]:
    """The lowest single version that fixes every CVE of one package, and a note when it cannot be one version.

    Each CVE can list several fixed versions (one per release line, e.g. "2.15.0, 2.12.2, 2.3.1"). For every CVE
    take the smallest fix above the installed version; the package needs the highest of those."""
    per_cve: list[str] = []
    unfixed = 0
    major = False
    for v in vulns:
        target, note = choose_fix(installed, v.fixed_version, allow_major=True)
        if target:
            per_cve.append(target)
            major = major or "major upgrade" in note
        else:
            unfixed += 1
    if not per_cve:
        return "", "no fixed version published"
    notes = []
    if unfixed:
        notes.append(f"{unfixed} CVE(s) have no published fix")
    if major:
        notes.append("major version upgrade")
    return max_version(per_cve), ", ".join(notes)


def unresolved_at(version: str, vulns: list[Vulnerability]) -> list[tuple[Vulnerability, str]]:
    """CVEs that are still present at `version`, each with the lowest version that would fix it ("" = none).

    A version fixes a CVE if it reaches a fixed version of its own major line, or the highest fix (so a major
    upgrade is not assumed to be needed when a later 1.x release fixes it)."""
    cur = Ver(version)
    out = []
    for v in vulns:
        fixes = [Ver(c) for c in candidates(v.fixed_version)]
        if fixes and any(cur >= f and (cur.major == f.major or cur >= max(fixes)) for f in fixes):
            continue
        higher = sorted(f for f in fixes if f > cur)
        out.append((v, higher[0].raw if higher else ""))
    return out


def _origin(vm) -> str:
    """Where a vulnerable package comes from: a direct dependency, or the direct dependency that pulls it in."""
    if vm.graph is None:
        return "not traced (no dependency tree available)"
    if vm.direct:
        return "**direct** dependency"
    roots: list[str] = []
    for path in vm.paths:
        if len(path) > 1 and path[0].label() not in roots:
            roots.append(path[0].label())
    if not roots:
        return "transitive (path unknown)"
    shown = ", ".join(f"`{r}`" for r in roots[:3]) + (f" +{len(roots) - 3} more" if len(roots) > 3 else "")
    return f"**transitive**, pulled in by {shown}"


def package_rows(scan: ScanResult) -> list[PackageRow]:
    m = scan.mapping
    rows: list[PackageRow] = []
    if m is not None and (m.mappings or m.unmapped):
        for vm in m.mappings + m.unmapped:
            row = PackageRow(vm.package, vm.installed, vm.vulns)
            computed, note = fixing_version(vm.installed, vm.vulns)
            row.fixed_in, row.fix_note = vm.target_version or computed, ("" if vm.target_version else note)
            left = unresolved_at(row.fixed_in, vm.vulns) if row.fixed_in else []
            if left:
                ids = sorted({v.id for v, _ in left})
                row.fix_note = (row.fix_note + "; " if row.fix_note else "") + \
                    f"still affected by {', '.join(ids[:2])}{f' +{len(ids) - 2}' if len(ids) > 2 else ''} " \
                    f"(needs {max((n for _, n in left if n), key=Ver, default='a newer release')})"
            row.origin = _origin(vm)
            row.paths = [p for p in vm.path_strings() if " → " in p][:3]
            if vm.graph is not None:
                row.files.add(vm.graph.manifest)
                row.where = f"`{vm.graph.manifest}`"
            row.files |= {v.file_path for v in vm.vulns if v.file_path}
            if not row.where:
                fp = next((v.file_path for v in vm.vulns if v.file_path), "")
                row.where = f"`{fp}`" if fp else ""
            rows.append(row)
    else:
        grouped: dict[tuple[str, str], list[Vulnerability]] = {}
        for v in scan.vulnerabilities:
            grouped.setdefault((v.package, v.version), []).append(v)
        for (pkg, ver), vs in grouped.items():
            fixed, note = fixing_version(ver, vs)
            fp = next((v.file_path for v in vs if v.file_path), "")
            rows.append(PackageRow(pkg, ver, vs, fixed, note, f"`{fp}`" if fp else "",
                                   "not traced (no dependency tree available)", [], files={fp} if fp else set()))
    for r in rows:
        eco = r.vulns[0].ecosystem if r.vulns else ""
        r.latest = scan.latest.get(f"{eco}:{r.package}", "")
    rows.sort(key=lambda r: (-r.severity.rank, -r.cve_count, r.package))
    return rows


def _cve_line(row: PackageRow, v: Vulnerability) -> str:
    fixed, _ = choose_fix(row.installed, v.fixed_version, allow_major=True)
    bits = [f"**{v.id}**", f"{SEV_EMOJI[v.severity.value]} {v.severity.value}"]
    if v.cvss:
        bits.append(f"CVSS {v.cvss:g}")
    if v.title:
        bits.append(v.title.strip()[:110].replace("|", "/"))
    bits.append(f"fixed in `{fixed}`" if fixed else "**no fix available yet**")
    line = "- " + " · ".join(bits)
    return line + (f" ([advisory]({v.url}))" if v.url else "")


def _unique(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """One entry per CVE id, worst first."""
    out: dict[str, Vulnerability] = {}
    for v in sorted(vulns, key=lambda v: (-v.severity.rank, -(v.cvss or 0), v.id)):
        out.setdefault(v.id, v)
    return list(out.values())


def _summary_cell(r: PackageRow) -> str:
    """The worst two CVEs with their title and score, and a count of the rest."""
    uniq = _unique(r.vulns)
    out = []
    for v in uniq[:2]:
        text = f"**{v.id}**" + (f" ({v.cvss:g})" if v.cvss else "")
        if v.title:
            text += f": {v.title.strip()[:70]}".replace("|", "/")
        out.append(text)
    if len(uniq) > 2:
        out.append(f"+{len(uniq) - 2} more, see details below")
    return "<br>".join(out)


def scan_markdown(scan: ScanResult, *, max_rows: int = 30, changed: set[str] | None = None) -> str:
    """`changed`: paths changed by the merge request, to mark findings in files that the MR touches."""
    c = scan.counts()
    fresh = "⚠️ stale" if scan.stale else "✅ fresh"
    source = scan.kind == "source"
    lines = [
        "### 🔐 Dependency vulnerabilities" if source else "### 🔐 Container image vulnerabilities",
        "",
        (f"`{scan.repository}` · {scan.source} scan" if source else
         f"Image `{scan.repository}:{scan.tag}` (`{scan.digest[:19]}`) · ECR scanning: **{scan.profile.describe()}**")
        + f" · findings source: `{scan.source}` · last scan: {_fmt_dt(scan.scan_completed_at)} · {fresh}",
        "",
        "_Scope: the " + ("whole repository" if source else "whole image") + " as of this scan, not only what "
        "this merge request changes._",
    ]
    if scan.stale_reason:
        lines.append(f"> {scan.stale_reason}")
    for a in scan.actions:
        lines.append(f"> • {a}")
    rows = package_rows(scan)
    lines += ["", f"{SEV_EMOJI['critical']} Critical: **{c['critical']}** · {SEV_EMOJI['high']} High: "
                  f"**{c['high']}** (threshold: {scan.min_severity.value}+)"
                  + (f" · in **{len(rows)}** package(s)" if rows else ""), ""]
    if rows:
        show_latest = any(r.latest for r in rows)
        head = "| Severity | Package | Installed | Comes from | Fixed in |"
        head += (" Latest release |" if show_latest else "") + " Vulnerabilities |"
        lines += [head, "|---|---|---|---|---|" + ("---|" if show_latest else "") + "---|"]
        for r in rows[:max_rows]:
            if r.fixed_in:
                fixed = f"**{r.fixed_in}**" + (f"<br><sub>{r.fix_note}</sub>" if r.fix_note else "")
            else:
                fixed = "❌ **No fix available yet**"
            mark = "<br>🆕 changed in this MR" if changed and (r.files & changed) else ""
            comes = r.origin + (f"<br><sub>{r.where}</sub>" if r.where else "") + mark
            lines.append(f"| {SEV_EMOJI[r.severity.value]} {r.severity.value} | `{r.package}` | {r.installed} | "
                         f"{comes.replace('|', '/')} | {fixed} | " + (f"{r.latest or '—'} | " if show_latest else "")
                         + f"{_summary_cell(r)} |")
        if len(rows) > max_rows:
            lines.append(f"| | … {len(rows) - max_rows} more package(s) | | | | |")
        lines.append("")
        for r in rows[:MAX_DETAIL_PACKAGES]:
            head = f"{r.package} {r.installed}" + (f" → {r.fixed_in}" if r.fixed_in else " (no fix yet)")
            lines += [f"<details><summary>{head} · {r.cve_count} CVE(s)</summary>", ""]
            for path in r.paths:
                lines.append(f"- **Dependency path:** {path}")
            if r.paths or r.origin:
                lines.append(f"- **Comes from:** {r.origin}" + (f" ({r.where})" if r.where else ""))
            fix = f"upgrade to `{r.fixed_in}`" if r.fixed_in else "no fixed version is available yet"
            lines.append("- **Fix:** " + fix + (f" ({r.fix_note})" if r.fix_note else ""))
            if r.latest:
                lines.append(f"- **Latest release:** `{r.latest}`")
            lines += ["", "**Vulnerabilities**", ""]
            shown = _unique(r.vulns)
            lines += [_cve_line(r, v) for v in shown[:MAX_CVES_PER_PACKAGE]]
            if len(shown) > MAX_CVES_PER_PACKAGE:
                lines.append(f"- … and {len(shown) - MAX_CVES_PER_PACKAGE} more (all are in `mrsentry-report.json`)")
            lines += ["", "</details>", ""]
        m = scan.mapping
        fixable = len(m.fixable()) if m is not None else 0
        if fixable:
            lines.append(f"🛠️ **{fixable}** dependency upgrade(s) can be applied automatically by the mrsentry fix job.")
        if m is not None and m.os_packages:
            pk = sorted({v.package for v in m.os_packages})
            lines.append(f"🐧 {len(m.os_packages)} finding(s) in OS/base-image packages ({', '.join(pk[:8])}"
                         f"{'…' if len(pk) > 8 else ''}): rebuild on a patched base image.")
        if m is not None:
            for n in m.notes[:5]:
                lines.append(f"<sub>ℹ️ {n}</sub>")
    else:
        lines.append(f"No {scan.min_severity.value}+ vulnerabilities found.")
    if scan.images:
        from ..deps.images import images_markdown

        lines += ["", *images_markdown(scan.images)]
    if scan.ignored:
        lines.append(f"<sub>Ignored by policy: {', '.join(i for i, _ in scan.ignored[:10])}</sub>")
    return "\n".join(lines)
