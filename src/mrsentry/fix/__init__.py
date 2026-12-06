"""Vulnerability fix engine: plan -> edit manifests -> regenerate lockfiles -> verify -> (LLM repair) -> deliver."""

from __future__ import annotations

import hashlib
import logging
import shlex
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, Field

from ..config import FixConfig, Settings
from ..deps import MappingResult, VulnMapping, discover, map_vulnerabilities
from ..deps.graph import Graph
from ..deps.versions import Ver
from ..ecr import ScanResult
from ..errors import FixError, LLMError
from ..llm import LLM
from ..review.prompts import REPAIR_SYSTEM
from ..steps import step
from ..tools import Sandbox, build_tools, isolation
from . import editors
from .editors import Change
from .registry import Registry

log = logging.getLogger(__name__)


@dataclass
class PlannedGroup:
    graph: Graph
    changes: list[Change]


@dataclass
class VerifyOutcome:
    ok: bool
    remaining: list[str] = field(default_factory=list)       # packages still vulnerable
    command_failures: list[tuple[str, str, str]] = field(default_factory=list)  # (command, project dir, output)


@dataclass
class FixResult:
    applied: list[tuple[PlannedGroup, list[str]]] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    changed_files: list[str] = field(default_factory=list)
    verify: VerifyOutcome | None = None
    repair_summary: str = ""
    repaired: bool = False
    fingerprint: str = ""
    delivered: str = ""          # MR URL or note
    mode: str = ""
    commit_sha: str = ""
    nothing_to_do: bool = False
    image_updates: list = field(default_factory=list)   # deps.images.ImageUpdate bumped in this run

    @property
    def changes(self) -> list[Change]:
        return [c for g, _ in self.applied for c in g.changes]

    def summary_line(self) -> str:
        if self.nothing_to_do:
            return "fix: nothing to fix"
        v = "verified" if self.verify and self.verify.ok else "VERIFY FAILED" if self.verify else "unverified"
        return (f"fix: {len(self.changes)} change(s) in {len(self.changed_files)} file(s), {v}"
                f"{' (LLM repaired)' if self.repaired else ''} -> {self.delivered or 'not delivered'}")


class RepairOutput(BaseModel):
    summary: str = Field(..., description="What you changed and why.")
    believes_fixed: bool = Field(..., description="True if the verification command passed at the end.")


def fix_fingerprint(mappings: list[VulnMapping]) -> str:
    raw = "|".join(sorted(f"{m.package}@{m.target_version}" for m in mappings))
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def plan(mapping: MappingResult, cfg: FixConfig, registry: Registry | None) -> list[PlannedGroup]:
    groups: dict[tuple[str, str, str], PlannedGroup] = {}
    for m in mapping.fixable():
        g, n = m.graph, m.node
        assert g is not None and n is not None and m.target_version
        key = (g.manager, g.project_dir, g.manifest)
        grp = groups.setdefault(key, PlannedGroup(g, []))
        change: Change | None = None
        if n in g.direct:
            change = Change(n.name, n.version, m.target_version, "direct", m.ids)
            step("plan", "%s is a direct dependency: raise it from %s to %s (the smallest version that fixes %s)",
                 n.name, n.version, m.target_version, ", ".join(m.ids[:3]))
        elif cfg.strategy == "prefer-direct-upgrade" and registry is not None and m.paths:
            parents = {p[0] for p in m.paths if len(p) >= 2}
            bumps: list[Change] = []
            for parent in parents:
                v = registry.parent_upgrade(g.ecosystem, parent.name, parent.version, n.name, m.target_version,
                                            cfg.allow_major_upgrades)
                if not v:
                    bumps = []
                    break
                bumps.append(Change(parent.name, parent.version, v, "parent", m.ids, via=n.name))
            if bumps:
                for b in bumps:
                    _merge(grp.changes, b)
                    step("plan", "raise the direct dependency %s from %s to %s, which brings in a fixed %s",
                         b.package, b.from_version, b.to_version, n.name)
                continue
        if change is None:
            step("plan", "%s is transitive: pin it from %s to %s so the build resolves the fixed version",
                 n.name, n.version, m.target_version)
        change = change or Change(n.name, n.version, m.target_version, "pin", m.ids)
        _merge(grp.changes, change)
    return [g for g in groups.values() if g.changes]


def _merge(changes: list[Change], new: Change) -> None:
    for c in changes:
        if c.package == new.package:
            if Ver(new.to_version) > Ver(c.to_version):
                c.to_version = new.to_version
            c.ids = sorted(set(c.ids) | set(new.ids))
            if new.kind == "direct":
                c.kind = "direct"
            return
    changes.append(new)


def apply_group(root: Path, grp: PlannedGroup, env_keep: set[str]) -> list[str]:
    g = grp.graph
    project = root / g.project_dir
    if g.manager in ("npm", "yarn", "pnpm"):
        files = editors.edit_node(project, g.manager, grp.changes, env_keep)
    elif g.manager == "poetry":
        files = editors.edit_poetry(project, grp.changes, env_keep)
    elif g.manager == "uv":
        files = editors.edit_uv(project, grp.changes, env_keep)
    elif g.manager == "pip":
        files = editors.edit_requirements(project, Path(g.manifest).name, grp.changes)
    elif g.manager == "maven":
        files = editors.edit_maven_pom(root / g.manifest, grp.changes)
    elif g.manager == "gradle":
        files = editors.edit_gradle(root / g.manifest, grp.changes, root)
        files += [str(f) for f in editors.regenerate_gradle_locks(root, project, env_keep)]
    else:
        raise FixError(f"unsupported manager {g.manager}")
    return [str(Path(f).resolve().relative_to(root.resolve())) for f in files]


def verify(root: Path, scan: ScanResult, cfg: FixConfig, env_keep: set[str],
           targets: list[VulnMapping]) -> VerifyOutcome:
    graphs, notes = discover(root, env_keep=env_keep)
    remap = map_vulnerabilities(scan.app_vulns, graphs, allow_major=True)
    target_pkgs = {(m.ecosystem, m.package.lower()) for m in targets}
    remaining = sorted({f"{m.package} {m.installed}" for m in remap.mappings
                        if (m.ecosystem, m.package.lower()) in target_pkgs
                        and _still_vulnerable(m, allow_major=cfg.allow_major_upgrades)})
    failures: list[tuple[str, str, str]] = []
    step("verify", "re-reading the build files: %s", f"still vulnerable: {', '.join(remaining)}" if remaining
         else "every targeted package now resolves to a fixed version")
    managers = {(g.manager, g.project_dir) for g in graphs}
    for manager, pdir in sorted(managers):
        cmd = cfg.verify.get(manager) or (cfg.verify.get("node") if manager in ("npm", "yarn", "pnpm") else None) \
            or (cfg.verify.get("python") if manager in ("poetry", "uv", "pip") else None)
        if not cmd:
            continue
        step("verify", "running the project's check: `%s` (in %s)", cmd, pdir or ".")
        p = editors.run(shlex.split(cmd), root / pdir, env_keep, timeout=cfg.verify_timeout_s)
        step("verify", "`%s` %s", cmd, "passed" if p.returncode == 0 else f"FAILED (exit {p.returncode})")
        if p.returncode != 0:
            failures.append((cmd, pdir, (p.stdout + p.stderr)[-6000:]))
    if not any(cfg.verify.get(m) or cfg.verify.get("node") or cfg.verify.get("python") for m, _ in managers):
        step("verify", "no build or test command is configured (fix.verify), so only the dependency versions "
             "were checked")
    return VerifyOutcome(ok=not remaining and not failures, remaining=remaining, command_failures=failures)


def _still_vulnerable(m: VulnMapping, allow_major: bool = True) -> bool:
    """Installed version is safe if it is >= a fixed version on its own major line, or >= the highest fix.

    Without `allow_major`, a fix that exists only on a higher major is not expected of this run (it is listed as
    not fixed in the MR), so it does not count as a failed verification."""
    from ..deps.versions import candidates

    cur = Ver(m.installed)
    for v in m.vulns:
        fixes = [Ver(c) for c in candidates(v.fixed_version)]
        if not allow_major:
            fixes = [f for f in fixes if f.major == cur.major]
        if not fixes:
            continue
        if not any(cur >= f and (cur.major == f.major or cur >= max(fixes)) for f in fixes):
            return True
    return False


def repair_sandbox(root: Path, cfg: FixConfig, outcome: VerifyOutcome) -> tuple[Sandbox, bool]:
    """The repair agent's sandbox, and whether it may have a shell at all.

    Layers: (1) exact-command mode, so the model picks no command line; (2) bubblewrap isolation when available
    (no network, no $HOME, checkout-only writes); (3) protected CI/config paths. With sandbox=bwrap and no working
    bubblewrap the shell is withheld rather than run unisolated."""
    sb = Sandbox(root, max_output_chars=20_000, timeout_s=30, shell_timeout_s=cfg.verify_timeout_s,
                 shell_allowlist=cfg.shell_allowlist, protected=tuple(cfg.protected_paths))
    if cfg.shell_mode == "verify-only":
        cmds: dict[str, list[str]] = {}
        for cmd, pdir, _ in outcome.command_failures:
            try:
                key = shlex.join(shlex.split(cmd))
            except ValueError:
                continue
            if pdir not in cmds.setdefault(key, []):
                cmds[key].append(pdir)
        sb.shell_commands = cmds
    if cfg.sandbox == "off":
        return sb, True
    if isolation.available():
        iso = isolation.Isolation(root, network=cfg.sandbox_network, ro_binds=tuple(cfg.sandbox_ro_binds),
                                  rw_binds=tuple(cfg.sandbox_rw_binds))
        sb.wrap = iso.argv
        return sb, True
    if cfg.sandbox == "bwrap":
        log.warning("fix.sandbox=bwrap but bubblewrap is not usable here: the repair agent gets no shell")
        return sb, False
    log.warning("bubblewrap is not available: the repair agent runs commands without OS isolation (limited by "
                "fix.shell_mode=%s only)", cfg.shell_mode)
    return sb, True


def repair(root: Path, llm: LLM, cfg: FixConfig, outcome: VerifyOutcome, changes: list[Change],
           env_keep: set[str]) -> tuple[bool, str, set[str]]:
    sb, shell_ok = repair_sandbox(root, cfg, outcome)
    tools = build_tools(sb, {"read", "write", "shell"} if shell_ok else {"read", "write"})
    change_list = "\n".join(f"- {c.package}: {c.from_version} -> {c.to_version} ({c.kind}; {c.because()})"
                            for c in changes)
    def render(fs: list[tuple[str, str, str]]) -> str:
        return "\n\n".join(f"$ {cmd}   (in {pdir or '.'})\n{out}" for cmd, pdir, out in fs)

    failures = render(outcome.command_failures)
    summary = ""
    for i in range(cfg.max_repair_iterations):
        rerun = ("Re-run the failing command with run_shell to confirm." if shell_ok else
                 "run_shell is unavailable; verification is re-run for you when you finish.")
        step("repair", "attempt %d/%d: asking the LLM to repair the failing build; it may read files and edit code "
             "inside the checkout (every tool call is logged below)", i + 1, cfg.max_repair_iterations)
        user = (f"Dependency upgrades applied:\n{change_list}\n\nVerification failed (attempt {i + 1}/"
                f"{cfg.max_repair_iterations}):\n{failures[-12000:]}\n\nFix the code so verification passes. "
                f"{rerun}")
        try:
            out = llm.structured("fix_repair", [{"role": "system", "content": REPAIR_SYSTEM},
                                                {"role": "user", "content": user}], RepairOutput,
                                 tool_name="submit_repair", tools=tools, max_steps=30)
        except LLMError as e:
            return False, f"LLM repair failed: {e}", sb.changed
        summary = out.summary
        still = []
        for cmd, pdir, _ in outcome.command_failures:
            p = editors.run(shlex.split(cmd), root / pdir, env_keep, timeout=cfg.verify_timeout_s)
            if p.returncode != 0:
                still.append((cmd, pdir, (p.stdout + p.stderr)[-6000:]))
        if not still:
            return True, summary, sb.changed
        outcome.command_failures = still
        failures = render(still)
    return False, summary, sb.changed


def run_fix(root: Path, scan: ScanResult, s: Settings, llm: LLM | None) -> FixResult:
    """Apply fixes in the working tree at `root` (caller handles git branch/commit/push)."""
    cfg = s.fix
    res = FixResult(mode=cfg.mode)
    mapping = scan.mapping
    if mapping is None:
        graphs, notes = discover(root, env_keep=set(cfg.build_env_passthrough))
        mapping = map_vulnerabilities(scan.app_vulns, graphs, allow_major=cfg.allow_major_upgrades)
        mapping.notes += notes
        scan.mapping = mapping
    fixable = mapping.fixable()
    res.skipped = [f"{m.package} {m.installed}: {m.note}" for m in mapping.mappings if not m.target_version] + \
                  [f"{m.package} {m.installed}: {m.note}" for m in mapping.unmapped]
    if not fixable:
        res.nothing_to_do = True
        return res
    res.fingerprint = fix_fingerprint(fixable)
    env_keep = set(cfg.build_env_passthrough)
    registry = Registry(cfg.registry_mirrors) if cfg.strategy == "prefer-direct-upgrade" else None
    try:
        groups = plan(mapping, cfg, registry)
    finally:
        if registry:
            registry.close()
    for grp in groups:
        try:
            step("edit", "editing %s: %s", grp.graph.manifest,
                 "; ".join(f"{c.package} {c.from_version} -> {c.to_version}" for c in grp.changes))
            files = apply_group(root, grp, env_keep)
            step("edit", "changed files: %s", ", ".join(files))
            res.applied.append((grp, files))
            res.changed_files += [f for f in files if f not in res.changed_files]
        except FixError as e:
            res.skipped.append(f"{grp.graph.manifest}: {e}")
    if not res.applied:
        raise FixError("no fix could be applied: " + "; ".join(res.skipped[:5]))

    outcome = verify(root, scan, cfg, env_keep, fixable)
    # Parent bumps that did not pull the fixed child -> fall back to pinning the child.
    if outcome.remaining:
        fallback: list[PlannedGroup] = []
        for grp, _ in res.applied:
            pins = [Change(c.via, "", next(m.target_version for m in fixable if m.package == c.via) or "", "pin",
                           c.ids) for c in grp.changes if c.kind == "parent" and
                    any(r.startswith(c.via + " ") for r in outcome.remaining)]
            if pins:
                fallback.append(PlannedGroup(grp.graph, pins))
        for grp in fallback:
            try:
                files = apply_group(root, grp, env_keep)
                res.applied.append((grp, files))
                res.changed_files += [f for f in files if f not in res.changed_files]
            except FixError as e:
                res.skipped.append(f"{grp.graph.manifest}: fallback pin failed: {e}")
        if fallback:
            outcome = verify(root, scan, cfg, env_keep, fixable)
    res.verify = outcome
    if outcome.command_failures and cfg.allow_llm_repair and llm is not None:
        ok, summary, changed = repair(root, llm, cfg, outcome, res.changes, env_keep)
        res.repaired, res.repair_summary = ok, summary
        res.changed_files += [f for f in sorted(changed) if f not in res.changed_files]
        if ok:
            res.verify = verify(root, scan, cfg, env_keep, fixable)
    return res
