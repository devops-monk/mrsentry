"""mrsentry command-line interface."""

from __future__ import annotations

import json
import logging
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import typer
import yaml

from . import __version__
from .config import (
    Settings,
    config_reference_markdown,
    load_settings,
    redacted_dump,
)
from .errors import ConfigError, ExitCode, MrsentryError

app = typer.Typer(add_completion=False, no_args_is_help=True, rich_markup_mode=None,
                  help="AI merge-request review for GitLab + AWS ECR vulnerability auto-fix.")
config_app = typer.Typer(no_args_is_help=True, help="Inspect and document configuration.")
run_app = typer.Typer(no_args_is_help=True, help="Orchestrated pipeline flows.")
ecr_app = typer.Typer(no_args_is_help=True, help="ECR helpers.")
tools_app = typer.Typer(no_args_is_help=True, help="Install scanners that mrsentry can use.")
guidelines_app = typer.Typer(no_args_is_help=True, help="Team guideline packs.")
hook_app = typer.Typer(no_args_is_help=True, help="Git hooks that run a local review before you push or commit.")
app.add_typer(config_app, name="config")
app.add_typer(run_app, name="run")
app.add_typer(ecr_app, name="ecr")
app.add_typer(tools_app, name="tools")
app.add_typer(guidelines_app, name="guidelines")
app.add_typer(hook_app, name="hook")

log = logging.getLogger("mrsentry")

# ---- shared options -----------------------------------------------------------------------------------------
ConfigOpt = typer.Option(None, "--config", "-c", help="Org/CI config YAML (env: MRSENTRY_CONFIG).")
MrUrlOpt = typer.Option(None, "--mr-url", help="Full MR URL (sets gitlab url, project and MR).")
ProjectOpt = typer.Option(None, "--project", "-p", help="Project id or path (env: CI_PROJECT_ID).")
MrOpt = typer.Option(None, "--mr", "-m", help="MR IID (env: CI_MERGE_REQUEST_IID).")
GitlabUrlOpt = typer.Option(None, "--gitlab-url", help="GitLab base URL (env: CI_SERVER_URL).")
RepoPathOpt = typer.Option(None, "--repo-path", help="Use this local checkout instead of cloning.")
SourceScanOpt = typer.Option(False, "--source-scan", help="Scan the checked-out repository with OSV-Scanner "
                             "(lockfiles and manifests) instead of querying ECR. Installs a pinned, checksum-verified "
                             "OSV-Scanner on first use.")
ScanReportOpt = typer.Option(None, "--scan-report", envvar="MRSENTRY_SCAN_REPORT",
                             help="Read findings from a JSON report instead of querying ECR: OSV-Scanner, Trivy, "
                                  "Grype, or a previous mrsentry-report.json (format is auto-detected).")
DryRunOpt = typer.Option(None, "--dry-run/--no-dry-run", help="Do not write to GitLab or push.")
OutDirOpt = typer.Option(None, "--output-dir", "-o", help="Artifacts directory (default mrsentry-out).")
FailOnOpt = typer.Option(None, "--fail-on", help="Exit 1 if a finding/vuln >= severity "
                         "(critical|high|medium|low|info).")
ModelOpt = typer.Option(None, "--model", help="Override llm.profiles.default.model (LiteLLM model string; "
                        "env: MRSENTRY_MODEL).")
VerboseOpt = typer.Option(False, "--verbose", "-v", help="Debug logging.")


class _Fmt(logging.Formatter):
    """Step lines ("[scan] ...") are printed as they are; other lines keep the level and logger name."""

    def format(self, record: logging.LogRecord) -> str:
        if record.name == "mrsentry.steps":
            return "-> " + record.getMessage()
        return super().format(record)


def _setup_logging(level: str, verbose: bool) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else getattr(logging, level.upper(), logging.INFO),
                        format="%(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    for h in logging.getLogger().handlers:
        h.setFormatter(_Fmt("%(levelname)s %(name)s: %(message)s"))
    for noisy in ("httpx", "httpcore", "LiteLLM", "litellm", "botocore", "urllib3", "boto3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _overrides(*, mr_url: str | None = None, project: str | None = None, mr: int | None = None,
               gitlab_url: str | None = None, dry_run: bool | None = None, out_dir: str | None = None,
               fail_on: str | None = None, model: str | None = None, extra: dict | None = None) -> dict:
    o: dict[str, Any] = {"gitlab": {}, "output": {}, "llm": {}}
    if mr_url:
        from .context import parse_mr_url

        base, path, iid = parse_mr_url(mr_url, gitlab_url or os.environ.get("CI_SERVER_URL", ""))
        o["gitlab"].update({"url": gitlab_url or base, "project": path, "mr_iid": iid})
    if project:
        o["gitlab"]["project"] = project
    if mr:
        o["gitlab"]["mr_iid"] = mr
    if gitlab_url:
        o["gitlab"]["url"] = gitlab_url
    if dry_run is not None:
        o["dry_run"] = dry_run
    if out_dir:
        o["output"]["dir"] = out_dir
    if fail_on:
        o["output"]["fail_on"] = fail_on
    for k, v in (extra or {}).items():
        node = o
        parts = k.split(".")
        for p in parts[:-1]:
            node = node.setdefault(p, {})
        if v is not None:
            node[parts[-1]] = v
    return o


def _with_instructions(s: Settings, path: str | None) -> Settings:
    """Append the contents of an instructions file to review.extra_instructions."""
    if not path:
        return s
    f = Path(path).expanduser()
    if not f.is_file():
        raise typer.BadParameter(f"instructions file not found: {path}", param_hint="--instructions-file")
    text = f.read_text(errors="replace").strip()
    if text:
        s.review.extra_instructions = f"{s.review.extra_instructions.strip()}\n\n{text}".strip()
    return s


InstructionsOpt = typer.Option(None, "--instructions-file", envvar="MRSENTRY_INSTRUCTIONS_FILE",
                               help="File with review instructions, appended to review.extra_instructions.")


def _settings(config: str | None, overrides: dict, verbose: bool, model: str | None = None,
              repo_dir: str | None = None) -> Settings:
    s, warns = load_settings(config, repo_dir=repo_dir, cli_overrides=overrides, explicit_model=bool(model))
    if model:
        prof = s.llm.profiles.get("default")
        data = s.model_dump()
        data["llm"]["profiles"]["default"] = {**(prof.model_dump() if prof else {}), "model": model}
        s = Settings.model_validate(data)
    _setup_logging(s.log_level, verbose)
    for w in warns:
        log.warning(w)
    return s


def _run(fn, *args, **kw) -> None:
    try:
        code = fn(*args, **kw)
    except MrsentryError as e:
        log.error("%s", e)
        raise typer.Exit(e.exit_code) from e
    except KeyboardInterrupt:
        raise typer.Exit(130) from None
    raise typer.Exit(code or 0)


def _print_flow(res) -> int:
    for m in res.messages:
        typer.echo(f"• {m}", err=True)
    if res.review is not None:
        c = res.review.counts()
        typer.echo(f"review: {len(res.review.findings)} finding(s) "
                   f"({', '.join(f'{k}={v}' for k, v in c.items() if v)}) verdict={res.review.verdict}")
    if res.publish is not None:
        p = res.publish
        typer.echo(f"published: {len(p.posted)} new, {len(p.skipped_existing)} already posted, "
                   f"{len(p.resolved)} resolved, {len(p.overview_only)} overview-only")
        for e in p.errors:
            typer.echo(f"  error: {e}", err=True)
    if res.threads is not None:
        open_ = [c for c in res.threads if c.status != "addressed"]
        typer.echo(f"reviewer threads: {len(res.threads)} checked, {len(open_)} not addressed")
        for c in res.threads:
            mark = {"addressed": "✓", "open": "✗", "unchecked": "?"}[c.status]
            typer.echo(f"  {mark} {c.path}:{c.line} @{c.author}: {c.explanation}")
    if res.scan is not None:
        typer.echo(res.scan.summary_line())
    if res.fix is not None:
        typer.echo(res.fix.summary_line())
    for a in res.artifacts:
        typer.echo(f"artifact: {a}")
    return res.exit_code


# ---- commands ------------------------------------------------------------------------------------------------
@app.command()
def version() -> None:
    """Print version."""
    typer.echo(__version__)


@app.command()
def review(config: str | None = ConfigOpt, mr_url: str | None = MrUrlOpt, project: str | None = ProjectOpt,
           mr: int | None = MrOpt, gitlab_url: str | None = GitlabUrlOpt, repo_path: str | None = RepoPathOpt,
           dry_run: bool | None = DryRunOpt, output_dir: str | None = OutDirOpt, fail_on: str | None = FailOnOpt,
           model: str | None = ModelOpt, instructions_file: str | None = InstructionsOpt,
           full: bool = typer.Option(False, "--full", help="Re-review every file (ignore incremental cache)."),
           local: bool = typer.Option(False, "--local", help="Review your local branch (commits, uncommitted and "
                                      "new files) against the base branch and print the result. No GitLab needed."),
           base: str = typer.Option("", "--base", help="With --local: compare against this ref (default "
                                    "origin/HEAD, then main/master)."),
           source_scan: bool = typer.Option(False, "--source-scan", envvar="MRSENTRY_SOURCE_SCAN",
                                            help="Also scan the whole repository's dependencies with OSV-Scanner "
                                            "and add a separate vulnerability report to the overview note."),
           staged: bool = typer.Option(False, "--staged", help="With --local: review only staged changes."),
           fmt: str = typer.Option("pretty", "--format", help="With --local: pretty | json | markdown."),
           verbose: bool = VerboseOpt) -> None:
    """Review a GitLab merge request with full-repo context and post inline comments + overview.

    With --local, review your changes before pushing instead.
    """
    def go_local() -> int:
        s = _with_instructions(_settings(config, _overrides(fail_on=fail_on), verbose, model), instructions_file)
        from .flows import local_review_flow
        from .local import render_terminal
        from .report import review_json

        res, changes = local_review_flow(s, repo_path=repo_path, base=base, staged=staged)
        for m in res.messages:
            typer.echo(f"• {m}", err=True)
        if res.review is None:
            return 0
        if fmt == "json":
            typer.echo(json.dumps({"base": changes.base, "base_sha": changes.base_sha, "branch": changes.branch,
                                   **review_json(res.review), "llm_usage": res.usage}, indent=2))
        elif fmt == "markdown":
            from .report import render_overview

            typer.echo(render_overview(review=res.review, publish=None, head_sha=changes.head_sha,
                                       usage=res.usage))
        else:
            typer.echo(render_terminal(res.review, changes, usage=res.usage))
        return res.exit_code

    def go() -> int:
        if local:
            return go_local()
        extra = {"review.incremental": False} if full else None
        s = _with_instructions(
            _settings(config, _overrides(mr_url=mr_url, project=project, mr=mr, gitlab_url=gitlab_url,
                                         dry_run=dry_run, out_dir=output_dir, fail_on=fail_on, extra=extra),
                      verbose, model), instructions_file)
        from .flows import review_flow

        return _print_flow(review_flow(s, repo_path=repo_path, source_scan_repo=source_scan))
    _run(go)


@app.command()
def threads(config: str | None = ConfigOpt, mr_url: str | None = MrUrlOpt, project: str | None = ProjectOpt,
            mr: int | None = MrOpt, gitlab_url: str | None = GitlabUrlOpt, repo_path: str | None = RepoPathOpt,
            model: str | None = ModelOpt, verbose: bool = VerboseOpt) -> None:
    """Check that open reviewer threads are addressed in the current code; exit 1 if any are not.

    Use it as a merge gate. It only reads the MR: nothing is posted or resolved.
    """
    def go() -> int:
        s = _settings(config, _overrides(mr_url=mr_url, project=project, mr=mr, gitlab_url=gitlab_url),
                      verbose, model)
        from .flows import threads_flow

        return _print_flow(threads_flow(s, repo_path=repo_path))
    _run(go)


@app.command()
def clear(config: str | None = ConfigOpt, mr_url: str | None = MrUrlOpt, project: str | None = ProjectOpt,
          mr: int | None = MrOpt, gitlab_url: str | None = GitlabUrlOpt, dry_run: bool | None = DryRunOpt,
          verbose: bool = VerboseOpt) -> None:
    """Delete all mrsentry notes and drafts from an MR."""
    def go() -> int:
        s = _settings(config, _overrides(mr_url=mr_url, project=project, mr=mr, gitlab_url=gitlab_url,
                                         dry_run=dry_run), verbose)
        from .context import gitlab_client, require_mr, require_project
        from .review.publisher import Publisher

        gl = gitlab_client(s)
        proj = gl.project(require_project(s))
        pub = Publisher(gl, proj["id"], require_mr(s), {}, bot_user_id=gl.current_user().get("id"),
                        dry_run=s.dry_run)
        n = pub.clear()
        typer.echo(f"{'would delete' if s.dry_run else 'deleted'} {n} note(s)")
        return 0
    _run(go)


@app.command()
def doctor(config: str | None = ConfigOpt, offline: bool = typer.Option(False, help="Skip network checks."),
           llm_check: bool = typer.Option(True, "--llm/--no-llm", help="Send a tiny prompt to the LLM."),
           verbose: bool = VerboseOpt) -> None:
    """Check configuration, credentials, permissions and toolchains."""
    def go() -> int:
        from .doctor import run_doctor

        s = _settings(config, {}, verbose)
        ok = run_doctor(s, offline=offline, llm_check=llm_check, echo=typer.echo)
        return 0 if ok else ExitCode.CONFIG
    _run(go)


ImageOpt = typer.Option(None, "--image", "-i", help="ECR image: repo[:tag|@digest] or full ECR URI (env: "
                        "MRSENTRY_ECR__IMAGE). Without tag, ecr.tag_strategy picks one.")
RegionOpt = typer.Option(None, "--region", help="AWS region (default chain otherwise).")
MinSevOpt = typer.Option(None, "--min-severity", help="Lowest vulnerability severity to act on (default high).")
OnStaleOpt = typer.Option(None, "--on-stale", help="rescan|local|warn|fail when ECR findings are stale.")
MaxAgeOpt = typer.Option(None, "--freshness-max-age", help="e.g. 24h, 3d.")


def _ecr_extra(image, region, min_severity, on_stale, max_age) -> dict:
    return {"ecr.image": image, "ecr.region": region, "ecr.min_severity": min_severity, "ecr.on_stale": on_stale,
            "ecr.freshness_max_age": max_age}


@app.command()
def scan(config: str | None = ConfigOpt, image: str | None = ImageOpt, region: str | None = RegionOpt,
         min_severity: str | None = MinSevOpt, on_stale: str | None = OnStaleOpt,
         freshness_max_age: str | None = MaxAgeOpt, repo_path: str | None = RepoPathOpt,
         scan_report: str | None = ScanReportOpt, source_scan: bool = SourceScanOpt,
         output_dir: str | None = OutDirOpt, fail_on: str | None = FailOnOpt, verbose: bool = VerboseOpt) -> None:
    """Pull High/Critical ECR findings (scan-mode aware), or read a report file, and map them to code dependencies."""
    def go() -> int:
        s = _settings(config, _overrides(out_dir=output_dir, fail_on=fail_on,
                                         extra=_ecr_extra(image, region, min_severity, on_stale, freshness_max_age)),
                      verbose)
        from .flows import scan_flow

        res = scan_flow(s, repo_path=repo_path or ".", scan_report=scan_report, source_scan=source_scan)
        typer.echo(res.scan.to_markdown())
        return _print_flow(res)
    _run(go)


@app.command()
def fix(config: str | None = ConfigOpt, image: str | None = ImageOpt,
        mode: str | None = typer.Option(None, "--mode", help="new-mr | existing-mr (default fix.mode)."),
        mr_url: str | None = MrUrlOpt, project: str | None = ProjectOpt, mr: int | None = MrOpt,
        gitlab_url: str | None = GitlabUrlOpt, target_branch: str | None = typer.Option(None, "--target-branch"),
        region: str | None = RegionOpt, min_severity: str | None = MinSevOpt, on_stale: str | None = OnStaleOpt,
        allow_major: bool | None = typer.Option(None, "--allow-major/--no-allow-major"),
        llm_repair: bool | None = typer.Option(None, "--llm-repair/--no-llm-repair"),
        draft: bool | None = typer.Option(None, "--draft/--no-draft"),
        scan_report: str | None = ScanReportOpt, source_scan: bool = SourceScanOpt,
        repo_path: str | None = RepoPathOpt, dry_run: bool | None = DryRunOpt, output_dir: str | None = OutDirOpt,
        model: str | None = ModelOpt, verbose: bool = VerboseOpt) -> None:
    """Fix vulnerable dependencies: open a new MR or push into an existing MR."""
    def go() -> int:
        extra = {**_ecr_extra(image, region, min_severity, on_stale, None), "fix.mode": mode,
                 "fix.target_branch": target_branch, "fix.allow_major_upgrades": allow_major,
                 "fix.allow_llm_repair": llm_repair, "fix.draft_mr": draft}
        s = _settings(config, _overrides(mr_url=mr_url, project=project, mr=mr, gitlab_url=gitlab_url,
                                         dry_run=dry_run, out_dir=output_dir, extra=extra), verbose, model)
        from .flows import fix_flow

        return _print_flow(fix_flow(s, repo_path=repo_path, scan_report=scan_report, source_scan=source_scan))
    _run(go)


@run_app.command("mr")
def run_mr(config: str | None = ConfigOpt, image: str | None = ImageOpt, mr_url: str | None = MrUrlOpt,
           project: str | None = ProjectOpt, mr: int | None = MrOpt, gitlab_url: str | None = GitlabUrlOpt,
           repo_path: str | None = RepoPathOpt, dry_run: bool | None = DryRunOpt, output_dir: str | None = OutDirOpt,
           fail_on: str | None = FailOnOpt, model: str | None = ModelOpt,
           instructions_file: str | None = InstructionsOpt,
           fix_when: str = typer.Option("on_success", "--fix-when", envvar="MRSENTRY_FIX_WHEN",
                                        help="on_success | manual: how the generated child fix job runs."),
           source_scan: bool = typer.Option(False, "--source-scan", envvar="MRSENTRY_SOURCE_SCAN",
                                            help="Scan the whole repository's dependencies with OSV-Scanner."),
           child_image: str = typer.Option("", "--child-image", envvar="MRSENTRY_IMAGE",
                                           help="Docker image for the generated fix job."),
           verbose: bool = VerboseOpt) -> None:
    """MR pipeline: AI review + ECR scan, overview note, and a generated child pipeline for the fix job."""
    def go() -> int:
        s = _with_instructions(
            _settings(config, _overrides(mr_url=mr_url, project=project, mr=mr, gitlab_url=gitlab_url,
                                         dry_run=dry_run, out_dir=output_dir, fail_on=fail_on,
                                         extra={"ecr.image": image}), verbose, model), instructions_file)
        from .flows import run_mr_flow

        return _print_flow(run_mr_flow(s, repo_path=repo_path, child_image=child_image, fix_when=fix_when,
                                       source_scan=source_scan))
    _run(go)


@run_app.command("scheduled")
def run_scheduled(config: str | None = ConfigOpt, image: str | None = ImageOpt, project: str | None = ProjectOpt,
                  gitlab_url: str | None = GitlabUrlOpt, target_branch: str | None = typer.Option(None,
                                                                                                 "--target-branch"),
                  repo_path: str | None = RepoPathOpt, dry_run: bool | None = DryRunOpt,
                  output_dir: str | None = OutDirOpt, model: str | None = ModelOpt,
                  verbose: bool = VerboseOpt) -> None:
    """Scheduled pipeline: scan the latest image and open (or refresh) a fix MR. No code review."""
    def go() -> int:
        s = _settings(config, _overrides(project=project, gitlab_url=gitlab_url, dry_run=dry_run, out_dir=output_dir,
                                         extra={"ecr.image": image, "fix.target_branch": target_branch}),
                      verbose, model)
        from .flows import run_scheduled_flow

        return _print_flow(run_scheduled_flow(s, repo_path=repo_path))
    _run(go)


@tools_app.command("install")
def tools_install(tool: str = typer.Argument("osv-scanner", help="Currently: osv-scanner."),
                  force: bool = typer.Option(False, "--force", help="Re-download even if already installed."),
                  verbose: bool = VerboseOpt) -> None:
    """Download a pinned, checksum-verified scanner into ~/.cache/mrsentry/bin ($MRSENTRY_BIN_DIR)."""
    def go() -> int:
        from .errors import ConfigError
        from .scanners import OSV_VERSION, install_osv

        if tool != "osv-scanner":
            raise ConfigError(f"unknown tool {tool!r}; available: osv-scanner")
        path = install_osv(force=force)
        typer.echo(f"osv-scanner {OSV_VERSION} installed at {path}")
        return 0
    _run(go)


@ecr_app.command("status")
def ecr_status(config: str | None = ConfigOpt, image: str | None = ImageOpt, region: str | None = RegionOpt,
               verbose: bool = VerboseOpt) -> None:
    """Show the effective ECR scan configuration (basic/enhanced, on-push/continuous) and finding freshness."""
    def go() -> int:
        s = _settings(config, _overrides(extra=_ecr_extra(image, region, None, "warn", None)), verbose)
        from .flows import ecr_scanner

        sc = ecr_scanner(s)
        r = sc.scan(s.ecr.image)
        typer.echo(f"image:       {r.repository}:{r.tag} ({r.digest})")
        typer.echo(f"scanning:    {r.profile.describe()}  [source: {r.profile.source}]")
        typer.echo(f"status:      {r.status}")
        typer.echo(f"last scan:   {r.scan_completed_at}")
        typer.echo(f"vuln db:     {r.db_updated_at}")
        typer.echo(f"freshness:   {'STALE - ' + r.stale_reason if r.stale else 'fresh'}")
        typer.echo(f"findings:    {r.counts()} (>= {s.ecr.min_severity.value})")
        return 0
    _run(go)


# ---- config -------------------------------------------------------------------------------------------------
@config_app.command("show")
def config_show(config: str | None = ConfigOpt, repo_dir: str | None = typer.Option(None, "--repo-dir"),
                fmt: str = typer.Option("yaml", "--format", help="yaml|json")) -> None:
    """Print the effective configuration (secrets redacted)."""
    def go() -> int:
        s, warns = load_settings(config, repo_dir=repo_dir)
        for w in warns:
            typer.echo(f"warning: {w}", err=True)
        data = redacted_dump(s)
        typer.echo(json.dumps(data, indent=2) if fmt == "json" else yaml.safe_dump(data, sort_keys=False))
        return 0
    _run(go)


HookKindOpt = typer.Option("pre-push", "--type", help="pre-push (review the branch) or pre-commit (staged only).")


@hook_app.command("install")
def hook_install(kind: str = HookKindOpt,
                 fail_on: str = typer.Option("high", "--fail-on", help="Block on findings at or above this."),
                 force: bool = typer.Option(False, "--force", help="Replace a hook not written by mrsentry."),
                 repo_dir: str = typer.Option(".", "--repo-dir", help="Repository to install into.")) -> None:
    """Install a git hook that runs `mrsentry review --local`. It only blocks on findings, never on errors."""
    def go() -> int:
        from .config import Severity
        from .local import install_hook, toplevel

        if kind not in ("pre-push", "pre-commit"):
            raise ConfigError("--type must be pre-push or pre-commit")
        path = install_hook(toplevel(repo_dir), kind, fail_on=Severity.parse(fail_on).value, force=force)
        typer.echo(f"installed {path}")
        return 0
    _run(go)


@hook_app.command("uninstall")
def hook_uninstall(kind: str = HookKindOpt,
                   repo_dir: str = typer.Option(".", "--repo-dir", help="Repository to remove it from.")) -> None:
    """Remove a hook installed by mrsentry (other hooks are left alone)."""
    def go() -> int:
        from .local import toplevel, uninstall_hook

        typer.echo("removed" if uninstall_hook(toplevel(repo_dir), kind) else "no mrsentry hook found")
        return 0
    _run(go)


@guidelines_app.command("list")
def guidelines_list(config: str | None = ConfigOpt,
                    repo_dir: str = typer.Option(".", "--repo-dir", help="Repository whose packs to list.")) -> None:
    """List the active rules with their owner, version, tags and keyword triggers."""
    def go() -> int:
        from .guidelines import load_guidelines

        s, _ = load_settings(config, repo_dir=repo_dir)
        for g in load_guidelines(s.review.guidelines, Path(repo_dir).resolve()):
            kind = "pattern" if g.pattern else "model"
            meta = " ".join(x for x in [f"owner={g.owner}" if g.owner else "", f"v{g.version}" if g.version else "",
                                        f"tags={','.join(g.tags)}" if g.tags else "",
                                        f"keywords={','.join(g.keywords)}" if g.keywords else ""] if x)
            typer.echo(f"{g.id:<14} {g.severity:<8} {kind:<8} {g.title}" + (f"  [{meta}]" if meta else ""))
        return 0
    _run(go)


@guidelines_app.command("test")
def guidelines_test(config: str | None = ConfigOpt,
                    repo_dir: str = typer.Option(".", "--repo-dir", help="Repository to test.")) -> None:
    """Check pattern rules against their own `bad`/`good` examples (no LLM). Exit 1 on any problem."""
    def go() -> int:
        from pathlib import Path

        from .guidelines import check_guidelines, load_guidelines

        s, _ = load_settings(config, repo_dir=repo_dir)
        rules = load_guidelines(s.review.guidelines, Path(repo_dir).resolve())
        problems = check_guidelines(rules)
        for g, msg in problems:
            typer.echo(f"✗ {g.id}: {msg}")
        n = sum(1 for g in rules if g.pattern)
        typer.echo(f"{len(rules)} rule(s), {n} with a pattern, {len(problems)} problem(s)")
        return 1 if problems else 0
    _run(go)


@app.command("eval")
def eval_cmd(path: str = typer.Argument(".mrsentry/evals", help="A case file or a directory of them."),
             config: str | None = ConfigOpt,
             no_ai: bool = typer.Option(False, "--no-ai", help="Only run cases a rule or the secret scan can decide "
                                        "(`via: rule|secret`). No model, no cost; every one must pass."),
             min_recall: float | None = typer.Option(None, "--min-recall", help="Fail below this share of positive "
                                                     "cases caught (0-1). Default: report only (1.0 with --no-ai)."),
             min_clean: float | None = typer.Option(None, "--min-clean", help="Fail below this share of clean cases "
                                                    "left alone (0-1). Default: report only (1.0 with --no-ai)."),
             agent: bool = typer.Option(False, "--agent/--no-agent", help="Let the reviewer use repo tools "
                                        "(slower; cases are single files, so rarely useful)."),
             json_out: str | None = typer.Option(None, "--json", help="Also write the results as JSON here."),
             model: str | None = ModelOpt, verbose: bool = VerboseOpt) -> None:
    """Score the reviewer against hand-written cases (code + what a good review must or must not flag)."""
    def go() -> int:
        import json as _json

        from .context import make_llm
        from .evals import load_cases, run_cases, summarize, to_markdown
        from .review.engine import ReviewEngine

        s = _settings(config, _overrides(model=model), verbose, model)
        cases = load_cases(path)
        cfg = s.review.model_copy(update={"concurrency": 1, "guide": False})
        cfg.agent = cfg.agent.model_copy(update={"enabled": agent})
        llm = None if no_ai else make_llm(s)

        def make_engine(root):
            return ReviewEngine(cfg, llm, root)  # type: ignore[arg-type]

        results = run_cases(cases, make_engine, no_ai=no_ai)
        summary = summarize(results)
        typer.echo(to_markdown(results, summary))
        if llm is not None:
            summary["usage"] = llm.usage.as_dict()
            typer.echo(f"model usage: {llm.usage.input_tokens:,} in / {llm.usage.output_tokens:,} out tokens, "
                       f"${llm.usage.cost_usd:.4f}")
        if json_out:
            Path(json_out).write_text(_json.dumps({"summary": summary, "cases": [
                {"name": r.case.name, "source": r.case.source, "passed": r.passed, "skipped": r.skipped,
                 "reason": r.reason, "findings": r.findings, "seconds": round(r.seconds, 2)} for r in results]},
                indent=2))
        floor_r = min_recall if min_recall is not None else (1.0 if no_ai else 0.0)
        floor_c = min_clean if min_clean is not None else (1.0 if no_ai else 0.0)
        bad = (summary["recall"] is not None and summary["recall"] < floor_r) or \
              (summary["clean"] is not None and summary["clean"] < floor_c)
        return 1 if bad else 0
    _run(go)


@app.command("mcp")
def mcp_cmd(config: str | None = ConfigOpt, model: str | None = ModelOpt, verbose: bool = VerboseOpt) -> None:
    """Run a stdio MCP server exposing `review` and `rules`, so an IDE agent can review your branch.

    Register it in your client, e.g. Claude Code: `claude mcp add mrsentry -- mrsentry mcp`.
    """
    def go() -> int:
        from .mcp_server import serve

        serve(_settings(config, _overrides(model=model), verbose, model))
        return 0
    _run(go)


@app.command("metrics")
def metrics_cmd(paths: list[str] = typer.Argument(..., help="mrsentry-metrics.json files or directories of them "
                                                  "(e.g. downloaded CI artifacts)."),
                as_json: bool = typer.Option(False, "--json", help="Print the roll-up as JSON.")) -> None:
    """Summarise runs: time, tokens, cost, findings by severity and origin, and the rules that fire most."""
    def go() -> int:
        import json as _json

        from .metrics import aggregate, load_runs, to_markdown

        agg = aggregate(load_runs(paths))
        typer.echo(_json.dumps(agg, indent=2) if as_json else to_markdown(agg))
        return 0 if agg["runs"] else 1
    _run(go)


@config_app.command("validate")
def config_validate(config: str | None = ConfigOpt,
                    repo_dir: str | None = typer.Option(None, "--repo-dir")) -> None:
    """Validate configuration files and environment."""
    def go() -> int:
        _, warns = load_settings(config, repo_dir=repo_dir)
        for w in warns:
            typer.echo(f"warning: {w}")
        typer.echo("configuration OK")
        return 0
    _run(go)


@config_app.command("docs")
def config_docs(readme: str | None = typer.Option(None, help="Rewrite the reference block in this README."),
                check: bool = typer.Option(False, help="Exit 1 if README is out of date.")) -> None:
    """Print (or update in README) the full configuration reference table."""
    table = config_reference_markdown()
    if not readme:
        typer.echo(table)
        raise typer.Exit(0)
    p = Path(readme)
    text = p.read_text()
    start, end = "<!-- config-reference:start -->", "<!-- config-reference:end -->"
    if start not in text or end not in text:
        typer.echo(f"markers {start} / {end} not found in {readme}", err=True)
        raise typer.Exit(ExitCode.CONFIG)
    new = text.split(start)[0] + start + "\n" + table + end + text.split(end, 1)[1]
    if check:
        raise typer.Exit(0 if new == text else 1)
    p.write_text(new)
    typer.echo(f"updated {readme}")


@config_app.command("init")
def config_init(path: str = typer.Argument("mrsentry.yml"),
                force: bool = typer.Option(False, help="Overwrite an existing file.")) -> None:
    """Write a starter config file."""
    p = Path(path)
    if p.exists() and not force:
        typer.echo(f"{p} exists (use --force)", err=True)
        raise typer.Exit(ExitCode.CONFIG)
    src = Path(__file__).parent / "templates" / "mrsentry.example.yml"
    shutil.copyfile(src, p)
    typer.echo(f"wrote {p}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
