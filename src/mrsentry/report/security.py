"""Security section of the overview note / fix-MR body."""

from __future__ import annotations

from typing import TYPE_CHECKING

from ..review.publisher import SEV_EMOJI

if TYPE_CHECKING:
    from ..ecr import ScanResult


def _fmt_dt(d) -> str:
    return d.strftime("%Y-%m-%d %H:%M UTC") if d else "unknown"


def scan_markdown(scan: ScanResult, *, max_rows: int = 30) -> str:
    c = scan.counts()
    fresh = "⚠️ stale" if scan.stale else "✅ fresh"
    lines = [
        "### 🔐 Dependency vulnerabilities" if scan.status == "imported" else "### 🔐 Container image vulnerabilities",
        "",
        (f"`{scan.repository}` · {scan.source} scan" if scan.status == "imported" else
         f"Image `{scan.repository}:{scan.tag}` (`{scan.digest[:19]}`) · ECR scanning: **{scan.profile.describe()}**")
        + f" · findings source: `{scan.source}` · last scan: {_fmt_dt(scan.scan_completed_at)} · {fresh}",
    ]
    if scan.stale_reason:
        lines.append(f"> {scan.stale_reason}")
    for a in scan.actions:
        lines.append(f"> • {a}")
    lines += ["", f"{SEV_EMOJI['critical']} Critical: **{c['critical']}** · {SEV_EMOJI['high']} High: "
                  f"**{c['high']}** (threshold: {scan.min_severity.value}+)", ""]
    m = scan.mapping
    if m is not None and (m.mappings or m.unmapped):
        lines += ["| Severity | CVE(s) | Package | Installed → Fix | Introduced via |", "|---|---|---|---|---|"]
        for vm in (m.mappings + m.unmapped)[:max_rows]:
            via = "direct dependency" if vm.direct else (vm.path_strings()[0] if vm.paths else "—")
            fix = f"{vm.installed} → **{vm.target_version}**" if vm.target_version else f"{vm.installed} → ❌"
            if vm.note and not vm.target_version:
                fix += f"<br><sub>{vm.note[:160]}</sub>"
            ids = ", ".join(vm.ids[:3]) + (f" +{len(vm.ids) - 3}" if len(vm.ids) > 3 else "")
            loc = f"<br><sub>{vm.graph.manifest}</sub>" if vm.graph else ""
            lines.append(f"| {SEV_EMOJI[vm.severity.value]} {vm.severity.value} | {ids} | `{vm.package}`{loc} | "
                         f"{fix} | {via.replace('|', '/')} |")
        total = len(m.mappings) + len(m.unmapped)
        if total > max_rows:
            lines.append(f"| | | … {total - max_rows} more | | |")
        lines.append("")
        fixable = len(m.fixable())
        if fixable:
            lines.append(f"🛠️ **{fixable}** dependency upgrade(s) can be applied automatically by the mrsentry fix job.")
        if m.os_packages:
            pk = sorted({v.package for v in m.os_packages})
            lines.append(f"🐧 {len(m.os_packages)} finding(s) in OS/base-image packages ({', '.join(pk[:8])}"
                         f"{'…' if len(pk) > 8 else ''}): rebuild on a patched base image.")
        for n in m.notes[:5]:
            lines.append(f"<sub>ℹ️ {n}</sub>")
    elif scan.vulnerabilities:
        lines += ["| Severity | CVE | Package | Installed | Fixed in |", "|---|---|---|---|---|"]
        for v in scan.vulnerabilities[:max_rows]:
            lines.append(f"| {SEV_EMOJI[v.severity.value]} {v.severity.value} | {v.id} | `{v.package}` | {v.version} | "
                         f"{v.fixed_version or '—'} |")
    else:
        lines.append(f"No {scan.min_severity.value}+ vulnerabilities found.")
    if scan.ignored:
        lines.append(f"<sub>Ignored by policy: {', '.join(i for i, _ in scan.ignored[:10])}</sub>")
    return "\n".join(lines)
