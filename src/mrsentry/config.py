"""Configuration models and layered loader.

Precedence (highest first): CLI overrides > environment > repo `.mrsentry.yml` (trusted keys only)
> org config (`MRSENTRY_CONFIG` file) > defaults.

Environment variables use the `MRSENTRY_` prefix with `__` as the nesting delimiter, e.g.
`MRSENTRY_REVIEW__MAX_INLINE_COMMENTS=10` or `MRSENTRY_LLM__PROFILES__DEFAULT__MODEL=azure/gpt-4o`.
Values are parsed as YAML scalars/lists, so `MRSENTRY_REVIEW__EXCLUDE='["**/*.lock"]'` works.
"""

from __future__ import annotations

import copy
import json
import os
import re
from datetime import timedelta
from enum import Enum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from pydantic_core import to_jsonable_python

from .errors import ConfigError

ENV_PREFIX = "MRSENTRY_"
REPO_CONFIG_NAMES = (".mrsentry.yml", ".mrsentry.yaml")


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]

    @classmethod
    def parse(cls, value: str) -> Severity:
        v = value.strip().lower()
        aliases = {"informational": "info", "untriaged": "info", "undefined": "info", "moderate": "medium"}
        return cls(aliases.get(v, v))


def parse_duration(value: str | int | float | timedelta) -> timedelta:
    if isinstance(value, timedelta):
        return value
    if isinstance(value, int | float):
        return timedelta(seconds=value)
    m = re.fullmatch(r"\s*(\d+)\s*([smhdw]?)\s*", str(value))
    if not m:
        raise ValueError(f"invalid duration {value!r} (use e.g. 30m, 24h, 7d)")
    n, unit = int(m.group(1)), m.group(2) or "s"
    return timedelta(seconds=n * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit])


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True)


class GitLabConfig(_Model):
    url: str = Field("", description="GitLab base URL, e.g. https://gitlab.example.com. Defaults to $CI_SERVER_URL.")
    token: str = Field("", description="Bot token (project/group access token or PAT) with `api` + "
                       "`write_repository`. Prefer env MRSENTRY_GITLAB_TOKEN. CI_JOB_TOKEN cannot post notes.")
    token_env: str = Field("", description="Name of the env var holding the token, if your CI already uses its own "
                           "(e.g. `COMPANY_GITLAB_TOKEN`). Default lookup: MRSENTRY_GITLAB_TOKEN, then GITLAB_TOKEN.")
    verify_ssl: bool = Field(True, description="Verify TLS certificates.")
    ca_bundle: str = Field("", description="Path to a custom CA bundle for self-managed GitLab.")
    timeout_s: float = Field(30.0, description="HTTP timeout in seconds.")
    max_retries: int = Field(4, description="Retries on 429/5xx with exponential backoff.")
    project: str = Field("", description="Project id or path (group/name). Defaults to $CI_PROJECT_ID.")
    mr_iid: int = Field(0, description="Merge request IID. Defaults to $CI_MERGE_REQUEST_IID.")


class LLMProfile(_Model):
    model: str = Field(..., description="LiteLLM model string: `bedrock/<model-id>`, `azure/<deployment>`, "
                       "`anthropic/<model>`, `openai/<model>`, `litellm_proxy/<model>`, ...")
    api_base: str = Field("", description="Endpoint override (Azure endpoint, LiteLLM proxy, vLLM, Ollama ...).")
    api_key_env: str = Field("", description="Name of the env var holding the API key (never put keys in files).")
    api_version: str = Field("", description="Azure OpenAI API version.")
    aws_region: str = Field("", description="Bedrock region (falls back to AWS_REGION / default chain).")
    temperature: float = Field(0.1, description="Sampling temperature.")
    max_tokens: int = Field(16384, description="Max output tokens per call.")
    timeout_s: float = Field(180.0, description="Per-request timeout.")
    extra: dict[str, Any] = Field(default_factory=dict, description="Extra kwargs passed to litellm.completion.")


class LLMRoles(_Model):
    review: str = Field("default", description="Profile used for the main review pass.")
    summarize: str = Field("default", description="Profile used for the critic pass, the reviewer guide and MR "
                           "description, replies in mrsentry threads, and reviewer-thread checks.")
    fix_repair: str = Field("default", description="Profile used for repairing builds broken by dependency bumps.")


class LLMConfig(_Model):
    profiles: dict[str, LLMProfile] = Field(
        default_factory=lambda: {"default": LLMProfile(model="anthropic/claude-sonnet-4-5")},
        description="Named model profiles.")
    roles: LLMRoles = Field(default_factory=LLMRoles, description="Which profile each task uses.")
    fallbacks: list[str] = Field(default_factory=list, description="Profiles tried in order when a call fails.")
    max_retries: int = Field(3, description="Retries per call (rate limits, transient errors).")
    progress_interval_s: float = Field(
        30.0, description="While one model call is in flight, log a 'still waiting' line this often so a slow call "
        "does not look like a hang. 0 turns it off.")
    max_cost_usd_per_run: float = Field(5.0, description="Abort further LLM calls once estimated cost exceeds this.")
    input_token_budget: int = Field(600_000, description="Total input-token budget for one review run.")


class FeedbackConfig(_Model):
    enabled: bool = Field(True, description="Learn from 👍/👎 on mrsentry comments in recent MRs: drop kinds of "
                          "comments the team keeps rejecting (below high severity) and tell the reviewer about them.")
    lookback_days: int = Field(90, description="Read MRs updated in the last N days.")
    max_mrs: int = Field(20, description="Most recent MRs read per run.")
    max_comments: int = Field(200, description="Most mrsentry comments whose reactions are read per run.")
    min_votes: int = Field(3, description="People who must reject a kind of comment before it is dropped.")
    reject_ratio: float = Field(0.7, description="Share of votes that must be 👎 before it is dropped.")


class AgentConfig(_Model):
    enabled: bool = Field(True, description="Let the model call read-only repo tools to verify findings.")
    max_steps: int = Field(12, description="Max tool-calling rounds per review unit.")
    tool_timeout_s: int = Field(20, description="Timeout for a single tool call.")
    max_tool_output_chars: int = Field(20_000, description="Truncate tool output beyond this many characters.")


class McpServerConfig(_Model):
    name: str = Field(..., description="Short name; its tools are shown to the model as <name>__<tool>.")
    command: str = Field(..., description="Program that starts the MCP server on stdio, for example npx or uvx.")
    args: list[str] = Field(default_factory=list, description="Arguments for the command.")
    env: list[str] = Field(default_factory=list, description="Names of environment variables to pass to the server "
                           "(values are read from the job's environment, never written in the config). GitLab and "
                           "AWS credentials can never be passed.")
    tools: list[str] = Field(default_factory=list, description="Tools the model may call, exact names or patterns "
                             "such as get_*. Empty means none: nothing is exposed until you list it.")
    timeout_s: int = Field(30, description="Timeout for one tool call.")


class McpConfig(_Model):
    internal: list[Literal["versions", "vulnerabilities", "tickets"]] = Field(
        default_factory=lambda: ["versions", "vulnerabilities", "tickets"],  # type: ignore[arg-type]
        description="Built-in online tools the reviewing model can call: versions = newest release of a package on "
        "Maven Central, npm or PyPI; vulnerabilities = known CVEs for one package version (OSV); tickets = read a "
        "Jira ticket. They send only package names, versions or a ticket key. Empty list turns them off.")
    servers: list[McpServerConfig] = Field(default_factory=list, description="External MCP servers whose listed "
                                           "tools the review can use. Org or pipeline config only, never read from "
                                           "the repository, because a server is a program that runs in your job.")


class ReviewConfig(_Model):
    enabled: bool = Field(True, description="Run the AI code review step.")
    categories: list[str] = Field(
        default_factory=lambda: ["bug", "security", "performance", "reliability", "maintainability", "testing"],
        description="Review categories the model may report.")
    min_severity: Severity = Field(Severity.medium, description="Lowest severity posted as an inline comment.")
    min_confidence: float = Field(0.6, description="Drop findings with model confidence below this (0-1).")
    max_inline_comments: int = Field(25, description="Cap on inline comments per run (highest severity first).")
    include: list[str] = Field(default_factory=lambda: ["**"], description="Glob patterns of files to review.")
    exclude: list[str] = Field(
        default_factory=lambda: ["**/*.lock", "**/package-lock.json", "**/pnpm-lock.yaml", "**/yarn.lock",
                                 "**/*.min.js", "**/*.map", "**/dist/**", "**/build/**", "**/generated/**",
                                 "**/vendor/**", "**/*.snap", "**/*.svg", "**/*.png", "**/*.jpg"],
        description="Glob patterns of files to skip.")
    max_file_diff_lines: int = Field(1500, description="Files with larger diffs are reviewed hunk-group by hunk-group.")
    unit_token_target: int = Field(8_000, description="Approximate input tokens per review unit (chunk size).")
    concurrency: int = Field(4, description="Parallel review units.")
    agent: AgentConfig = Field(default_factory=AgentConfig, description="Agentic tool-use settings.")
    summarizer: bool = Field(True, description="Run a critic pass that removes noise and duplicates.")
    incremental: bool = Field(True, description="Skip files whose diff is identical to the last reviewed one.")
    suggestions: bool = Field(True, description="Emit GitLab ```suggestion``` blocks when safe.")
    comment_style: Literal["bullets", "prose"] = Field(
        "bullets", description="How review comments and the summary are written: bullets (short points: problem, "
        "impact, fix) or prose (paragraphs).")
    guidelines: list[str] = Field(
        default_factory=lambda: ["bundled:general", "bundled:java", "bundled:python", "bundled:typescript",
                                 "repo:.mrsentry/guidelines.yml"],
        description="Guideline packs: `bundled:<name>`, `repo:<path>` or an absolute path.")
    extra_instructions: str = Field("", description="Free-text team instructions appended to the prompt.")
    language: str = Field("English", description="Language used for comments.")
    skip_draft_mr: bool = Field(False, description="Skip MRs marked Draft.")
    resolve_fixed: bool = Field(True, description="Resolve bot threads whose finding no longer reproduces.")
    post_lgtm: bool = Field(True, description="Post an overview note even when there are no findings.")
    human_threads: Literal["off", "report", "fail"] = Field(
        "off", description="Check open reviewer threads against the current code: report lists the unaddressed "
        "ones in the overview; fail also exits 1. Never resolves them.")
    max_human_threads: int = Field(30, description="Most reviewer threads checked per run (one LLM call each).")
    secrets: bool = Field(True, description="Flag secrets on added lines as critical findings (no LLM). Secrets are "
                          "always redacted from text sent to the model.")
    replies: bool = Field(True, description="Answer people's replies in mrsentry threads on the next run, and "
                          "concede (and resolve) when the reply shows the comment was wrong.")
    max_replies: int = Field(10, description="Most replies answered per run (one LLM call each).")
    feedback: FeedbackConfig = Field(default_factory=FeedbackConfig, description="Learning from reactions.")
    guide: bool = Field(True, description="Add a reviewer guide (key changes, where to look) to the overview.")
    describe: Literal["off", "suggest", "fill"] = Field(
        "off", description="When the MR description is empty: off (default), suggest one in the overview, or fill it "
        "in (never replaces text the author wrote).")
    describe_min_chars: int = Field(30, description="Descriptions shorter than this count as empty.")
    guide_diagram_min_files: int = Field(6, description="Add a Mermaid diagram to the guide when the MR touches at "
                                         "least this many files (0 = never).")


class LabelsConfig(_Model):
    enabled: bool = Field(True, description="Label the MR with the verdict (`<prefix>::looks-good`, "
                          "`::minor-issues`, `::changes-requested`) and `<prefix>-security` for serious security "
                          "findings or image CVEs.")
    prefix: str = Field("mrsentry", description="Label prefix.")
    security: bool = Field(True, description="Manage the `<prefix>-security` label.")


class NotifyConfig(_Model):
    webhook_env: str = Field("MRSENTRY_NOTIFY_WEBHOOK", description="Env var holding a Slack, Microsoft Teams "
                             "(Workflows or connector) or generic JSON webhook URL. Unset = no notifications.")
    min_severity: Severity = Field(Severity.critical, description="Notify about findings and CVEs at or above this.")
    review: bool = Field(True, description="Notify from MR reviews, once per new finding or CVE.")
    scheduled: bool = Field(True, description="Send a digest from scheduled scans when such CVEs exist.")
    fix: bool = Field(True, description="Send a message when a fix run opens or updates a fix MR (or finds "
                      "vulnerabilities it cannot fix): what the MR fixes, what stays, and the MR link.")
    timeout_s: float = Field(10.0, description="Webhook timeout.")


class IssuesConfig(_Model):
    enabled: bool = Field(True, description="Give the reviewer the issues this MR implements, so it can check the "
                          "change against them.")
    gitlab: bool = Field(True, description="Use GitLab issues the MR closes (`Closes #12`) or names in its branch "
                         "(`12-add-login`).")
    jira_url: str = Field("", description="Jira base URL, e.g. https://jira.example.com. Defaults to $JIRA_URL. "
                          "Empty = Jira off.")
    jira_user_env: str = Field("JIRA_USER", description="Env var with the Jira user (Jira Cloud: email). If unset, "
                               "the token is sent as a Bearer personal access token (Jira Server/Data Center).")
    jira_token_env: str = Field("JIRA_API_TOKEN", description="Env var with the Jira API token or PAT.")
    jira_projects: list[str] = Field(default_factory=list, description="Only look up keys of these Jira projects, "
                                     "e.g. [PAY, CORE]. Empty = any KEY-123 found in the title, branch or description.")
    jira_fields: list[str] = Field(default_factory=list, description="Extra Jira fields to include, e.g. an "
                                   "acceptance-criteria custom field `customfield_10100`.")
    max_issues: int = Field(3, description="Most linked issues fetched per MR.")
    max_chars: int = Field(3000, description="Characters kept from each issue description.")


class OnStale(str, Enum):
    rescan = "rescan"
    local = "local"
    warn = "warn"
    fail = "fail"


class IgnoreEntry(_Model):
    id: str = Field(..., description="CVE / GHSA id to ignore.")
    reason: str = Field(..., description="Why it is accepted.")
    expires: str = Field("", description="ISO date after which the ignore stops applying.")
    package: str = Field("", description="Limit the ignore to one package name.")


class ECRConfig(_Model):
    enabled: bool = Field(True, description="Run the ECR vulnerability step when an image is given.")
    image: str = Field("", description="ECR repository[:tag|@digest] or full URI "
                       "<acct>.dkr.ecr.<region>.amazonaws.com/<repo>:<tag>.")
    region: str = Field("", description="AWS region (falls back to AWS_REGION / default chain).")
    registry_id: str = Field("", description="AWS account id of the registry (default: caller account).")
    tag_strategy: Literal["explicit", "latest-pushed", "semver"] = Field(
        "latest-pushed", description="How to pick the image when no tag/digest is given.")
    tag_filter: str = Field("", description="Regex limiting candidate tags for latest-pushed/semver.")
    min_severity: Severity = Field(Severity.high, description="Lowest vulnerability severity to act on.")
    lookup_latest: bool = Field(True, description="Look up the newest release of each vulnerable package on its "
                                "public registry (Maven Central, npm, PyPI) and show it in the report. A plain HTTP "
                                "request per package: no model, no tokens. Failures are ignored.")
    freshness_max_age: str = Field("24h", description="Findings older than this are considered stale.")
    on_stale: OnStale = Field(OnStale.rescan, description="rescan (BASIC only, then local), local (Trivy/Grype), "
                              "warn, or fail when findings are stale or missing.")
    local_scanner: Literal["trivy", "grype"] = Field("trivy", description="Scanner used for local fallback.")
    rescan_wait_s: int = Field(600, description="Max seconds to wait for a triggered StartImageScan.")
    include_os_packages: Literal["report", "ignore"] = Field(
        "report", description="OS/base-image packages are reported (with base image hint) or ignored.")
    ignore: list[IgnoreEntry] = Field(default_factory=list, description="Accepted vulnerabilities.")

    @field_validator("freshness_max_age")
    @classmethod
    def _dur(cls, v: str) -> str:
        parse_duration(v)
        return v


def _default_ro_binds() -> list[str]:
    from .tools.isolation import DEFAULT_RO_BINDS  # lazy, like the other .tools imports in this module

    return list(DEFAULT_RO_BINDS)


class FixConfig(_Model):
    enabled: bool = Field(True, description="Allow the fix step.")
    mode: Literal["new-mr", "existing-mr"] = Field("new-mr", description="Open a new MR or push into the MR.")
    target_branch: str = Field("", description="Base branch for new fix MRs (default: project default branch).")
    branch_prefix: str = Field("mrsentry/vuln-fix", description="Prefix for fix branches.")
    strategy: Literal["prefer-direct-upgrade", "pin-transitive"] = Field(
        "prefer-direct-upgrade", description="For transitive deps: try bumping the direct parent first, or pin.")
    allow_major_upgrades: bool = Field(False, description="Allow fixes that cross a major version.")
    verify: dict[str, str] = Field(default_factory=dict, description="Verification command per ecosystem "
                                   "(maven, gradle, npm, yarn, pnpm, poetry, uv, pip). Empty = skip build.")
    verify_timeout_s: int = Field(1800, description="Timeout for each verify command.")
    allow_llm_repair: bool = Field(True, description="Let the LLM edit code when a bump breaks verification.")
    update_images: bool = Field(True, description="Also bump container image tags named in Dockerfiles, compose files, "
                                "CI files and Gradle/Maven Jib settings to the newest tag of the same flavour and "
                                "major version, in the same fix MR. Needs ecr.lookup_latest.")
    max_repair_iterations: int = Field(3, description="Max LLM repair rounds.")
    shell_mode: Literal["verify-only", "allowlist"] = Field(
        "verify-only", description="What the repair agent's run_shell may run. verify-only: exactly the failing "
        "verify commands, nothing else. allowlist: any command whose executable is in shell_allowlist (looser: "
        "arguments are not checked).")
    shell_allowlist: list[str] = Field(
        default_factory=lambda: ["mvn", "./mvnw", "gradle", "./gradlew", "npm", "pnpm", "yarn", "poetry", "uv",
                                 "pytest", "tsc"],
        description="Executables the repair agent may run when shell_mode is allowlist. Interpreters (python, node, "
        "java, npx, pip) are left out on purpose: `python -c` runs anything.")
    sandbox: Literal["auto", "bwrap", "off"] = Field(
        "auto", description="OS-level isolation (bubblewrap, Linux) for commands the repair agent runs. auto: use "
        "it when available, otherwise warn and rely on shell_mode alone. bwrap: require it; without it the agent "
        "gets no shell. off: never.")
    sandbox_network: bool = Field(False, description="Allow network inside the sandbox. Off by default: the verify "
                                  "step has already fetched dependencies, so re-running the build works offline.")
    sandbox_ro_binds: list[str] = Field(
        default_factory=_default_ro_binds, description="Paths visible read-only inside the sandbox "
        "(dependency caches, toolchains installed under $HOME). The rest of $HOME is hidden.")
    sandbox_rw_binds: list[str] = Field(
        default_factory=list, description="Paths writable inside the sandbox, for tools that must write to a "
        "cache (e.g. ~/.gradle). A build can then alter that cache, so add only what you need.")
    protected_paths: list[str] = Field(
        default_factory=lambda: [".gitlab-ci.yml", ".gitlab", ".github", ".circleci", "Jenkinsfile", ".mrsentry.yml",
                                 ".mrsentry"],
        description="Files and directories the repair agent may not write, so it can't change CI that later "
        "runs with secrets.")
    build_env_passthrough: list[str] = Field(
        default_factory=list, description="Env var names passed to build tools despite secret scrubbing (e.g. "
        "NEXUS_USER, NEXUS_PASSWORD, NPM_TOKEN used by settings.xml/.npmrc). GitLab/AWS/LLM creds never pass.")
    draft_mr: bool = Field(False, description="Open fix MRs as Draft.")
    labels: list[str] = Field(default_factory=lambda: ["security", "mrsentry"], description="Labels on fix MRs.")
    commit_author_name: str = Field("mrsentry-bot", description="Git author name for fix commits.")
    commit_author_email: str = Field("mrsentry-bot@noreply.local", description="Git author email.")
    registry_mirrors: dict[str, str] = Field(default_factory=dict, description="Registry base URLs per ecosystem "
                                             "(maven, npm, pypi) for upgrade lookups, e.g. Nexus/Artifactory.")


class OutputConfig(_Model):
    dir: str = Field("mrsentry-out", description="Directory for JSON/SARIF/CodeQuality/dotenv artifacts.")
    formats: list[str] = Field(default_factory=lambda: ["json", "codequality", "dotenv", "markdown"],
                               description="Artifacts to write: json, markdown, sarif, codequality, dotenv.")
    save_llm_transcripts: bool = Field(False, description="Store every prompt/response for audit (may hold code).")
    save_tool_audit: bool = Field(True, description="Write every tool call the AI makes (tool, arguments clipped to "
                                  "300 characters, time, exit code; secrets redacted) to <dir>/tool-audit/, one JSON "
                                  "file per AI session.")
    fail_on: Severity | None = Field(None, description="Exit 1 if any finding/vuln >= this severity.")


class Settings(_Model):
    gitlab: GitLabConfig = Field(default_factory=GitLabConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    review: ReviewConfig = Field(default_factory=ReviewConfig)
    ecr: ECRConfig = Field(default_factory=ECRConfig)
    fix: FixConfig = Field(default_factory=FixConfig)
    issues: IssuesConfig = Field(default_factory=IssuesConfig)
    mcp: McpConfig = Field(default_factory=McpConfig)
    labels: LabelsConfig = Field(default_factory=LabelsConfig)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    output: OutputConfig = Field(default_factory=OutputConfig)
    dry_run: bool = Field(False, description="Do everything except write to GitLab / push.")
    log_level: str = Field("INFO", description="DEBUG, INFO, WARNING, ERROR.")


# Keys a repository's own .mrsentry.yml may set. Anything that could redirect secrets/code (LLM endpoints,
# tokens, shell commands, cost limits) must come from org config / CI variables.
REPO_TRUSTED_KEYS: dict[str, set[str] | None] = {
    "review": {"categories", "min_severity", "min_confidence", "max_inline_comments", "include", "exclude",
               "guidelines", "extra_instructions", "language", "suggestions", "skip_draft_mr", "post_lgtm",
               "comment_style"},
    "ecr": {"min_severity", "ignore", "include_os_packages"},
    "fix": {"strategy", "allow_major_upgrades", "labels", "draft_mr"},
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def filter_repo_config(data: dict) -> tuple[dict, list[str]]:
    kept: dict = {}
    dropped: list[str] = []
    for section, val in (data or {}).items():
        allowed = REPO_TRUSTED_KEYS.get(section)
        if allowed is None or not isinstance(val, dict):
            dropped.append(section)
            continue
        for k, v in val.items():
            if k in allowed:
                kept.setdefault(section, {})[k] = v
            else:
                dropped.append(f"{section}.{k}")
    return kept, dropped


def _is_str_field(path: list[str]) -> bool:
    """True when the settings field at `path` is a plain string (dict-of-model levels, like profile names, skipped)."""
    model: Any = Settings
    i = 0
    while i < len(path):
        field = getattr(model, "model_fields", {}).get(path[i])
        if field is None:
            return False
        ann = field.annotation
        if isinstance(ann, type) and issubclass(ann, BaseModel):
            model = ann
        elif getattr(ann, "__origin__", None) is dict and isinstance(ann.__args__[1], type) \
                and issubclass(ann.__args__[1], BaseModel):
            model, i = ann.__args__[1], i + 1  # skip the dict key, e.g. llm.profiles.<name>
        else:
            return i == len(path) - 1 and ann is str
        i += 1
    return False


def env_overrides(environ: dict[str, str] | None = None) -> dict:
    environ = dict(os.environ if environ is None else environ)
    out: dict = {}
    for key, raw in environ.items():
        if not key.startswith(ENV_PREFIX) or "__" not in key:
            continue
        path = [p.lower() for p in key[len(ENV_PREFIX):].split("__")]
        try:
            value = yaml.safe_load(raw) if raw.strip() else ""
        except yaml.YAMLError:
            value = raw
        if path[-1] in ("token", "model", "api_base", "url", "image", "project", "api_version") or (
                not isinstance(value, str) and _is_str_field(path)):
            value = raw  # keep strings verbatim (tokens that look like numbers, "- bullet" instructions)
        node = out
        for p in path[:-1]:
            node = node.setdefault(p, {})
        node[path[-1]] = value
    # Convenience / CI-native variables.
    conv: dict[str, Any] = {}
    if environ.get("MRSENTRY_GITLAB_TOKEN"):
        conv.setdefault("gitlab", {})["token"] = environ["MRSENTRY_GITLAB_TOKEN"]
    if environ.get("MRSENTRY_CONFIG_DRY_RUN"):
        conv["dry_run"] = environ["MRSENTRY_CONFIG_DRY_RUN"].lower() in ("1", "true", "yes")
    return _deep_merge(conv, out)


def ci_defaults(environ: dict[str, str] | None = None) -> dict:
    env = os.environ if environ is None else environ
    gl: dict[str, Any] = {}
    if env.get("CI_SERVER_URL"):
        gl["url"] = env["CI_SERVER_URL"]
    if env.get("CI_PROJECT_ID"):
        gl["project"] = env["CI_PROJECT_ID"]
    if env.get("CI_MERGE_REQUEST_IID"):
        gl["mr_iid"] = int(env["CI_MERGE_REQUEST_IID"])
    if env.get("GITLAB_TOKEN") and not env.get("MRSENTRY_GITLAB_TOKEN"):
        gl["token"] = env["GITLAB_TOKEN"]
    return {"gitlab": gl} if gl else {}


AZURE_API_VERSION = "2024-10-21"


def azure_openai_profile(env: dict[str, str]) -> dict | None:
    """A default LLM profile built from the Azure OpenAI variables teams often already have in CI."""
    base = env.get("AZURE_OPENAI_ENDPOINT") or env.get("AZURE_OPENAI_API_ENDPOINT")
    deployment = (env.get("AZURE_OPENAI_DEPLOYMENT") or env.get("AZURE_OPENAI_DEPLOYMENT_NAME")
                  or env.get("AZURE_OPENAI_API_DEPLOYMENT_NAME"))
    if not (base and deployment and env.get("AZURE_OPENAI_API_KEY")):
        return None
    return {"model": f"azure/{deployment}", "api_base": base, "api_key_env": "AZURE_OPENAI_API_KEY",
            "api_version": env.get("AZURE_OPENAI_API_VERSION") or AZURE_API_VERSION}


def _read_yaml(path: Path) -> dict:
    try:
        data = yaml.safe_load(path.read_text()) or {}
    except (OSError, yaml.YAMLError) as e:
        raise ConfigError(f"cannot read config {path}: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"config {path} must be a mapping")
    return data


def find_repo_config(repo_dir: Path) -> Path | None:
    for name in REPO_CONFIG_NAMES:
        p = repo_dir / name
        if p.is_file():
            return p
    return None


def load_settings(
    config_file: str | Path | None = None,
    repo_dir: str | Path | None = None,
    cli_overrides: dict | None = None,
    environ: dict[str, str] | None = None,
    explicit_model: bool = False,
) -> tuple[Settings, list[str]]:
    """Return (settings, warnings). `explicit_model` means the caller will set the model (`--model`)."""
    env = dict(os.environ if environ is None else environ)
    warnings: list[str] = []
    data: dict = ci_defaults(env)

    org_path = config_file or env.get("MRSENTRY_CONFIG")
    if org_path:
        p = Path(org_path)
        if not p.is_file():
            raise ConfigError(f"config file not found: {p}")
        data = _deep_merge(data, _read_yaml(p))

    if repo_dir:
        rp = find_repo_config(Path(repo_dir))
        if rp and (not org_path or Path(org_path).resolve() != rp.resolve()):
            kept, dropped = filter_repo_config(_read_yaml(rp))
            if dropped:
                warnings.append(f"{rp.name}: ignored untrusted keys {', '.join(sorted(dropped))} "
                                "(set them in org config or CI variables)")
            data = _deep_merge(data, kept)

    data = _deep_merge(data, env_overrides(env))
    if env.get("MRSENTRY_MODEL"):
        data = _deep_merge(data, {"llm": {"profiles": {"default": {"model": env["MRSENTRY_MODEL"]}}}})
    default_profile = data.get("llm", {}).get("profiles", {}).get("default", {})
    if not default_profile.get("model") and not explicit_model:
        azure = azure_openai_profile(env)  # only when nothing else names a model, so it never mixes providers
        if azure:
            data = _deep_merge(data, {"llm": {"profiles": {"default": {**azure, **default_profile}}}})
    if cli_overrides:
        data = _deep_merge(data, _prune_none(cli_overrides))
    try:
        settings = Settings.model_validate(data)
    except ValidationError as e:
        raise ConfigError(f"invalid configuration:\n{e}") from e
    name = settings.gitlab.token_env
    if name:
        from .tools import deny_env

        deny_env(name)  # never hand the token to build subprocesses, even via build_env_passthrough
        if not env.get("MRSENTRY_GITLAB_TOKEN") and not (cli_overrides or {}).get("gitlab", {}).get("token"):
            if not env.get(name):
                warnings.append(f"gitlab.token_env={name} but ${name} is not set")
            else:
                settings.gitlab.token = env[name]
    from .tools import deny_env

    for secret_env in (settings.notify.webhook_env, settings.issues.jira_token_env):
        if secret_env:
            deny_env(secret_env)  # webhook URLs and Jira tokens are credentials too
    return settings, warnings


def apply_repo_config(settings: Settings, repo_dir: str | Path) -> tuple[Settings, list[str]]:
    """Layer a repo's trusted `.mrsentry.yml` keys under already-resolved settings.

    A repo value is applied only where the resolved value is still the built-in default, so org config,
    env vars and CLI flags keep precedence over the (MR-author-controlled) repo file.
    """
    rp = find_repo_config(Path(repo_dir))
    if not rp:
        return settings, []
    kept, dropped = filter_repo_config(_read_yaml(rp))
    warnings = []
    if dropped:
        warnings.append(f"{rp.name}: ignored untrusted keys {', '.join(sorted(dropped))} "
                        "(set them in org config or CI variables)")
    data = settings.model_dump(mode="json")
    default = Settings().model_dump(mode="json")
    for section, values in kept.items():
        for k, v in values.items():
            if data[section][k] == default[section][k]:
                data[section][k] = v
    try:
        return Settings.model_validate(data), warnings
    except ValidationError as e:
        raise ConfigError(f"invalid {rp.name}:\n{e}") from e


def _prune_none(d: dict) -> dict:
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            sub = _prune_none(v)
            if sub:
                out[k] = sub
        elif v is not None:
            out[k] = v
    return out


def redacted_dump(settings: Settings) -> dict:
    data = settings.model_dump(mode="json")
    if data["gitlab"].get("token"):
        data["gitlab"]["token"] = "***"
    return data


def config_reference_markdown() -> str:
    """Render a Markdown table of every config key (used for README generation)."""
    rows = ["| Key | Env var | Type | Default | Description |", "|---|---|---|---|---|"]

    def walk(model: type[BaseModel], prefix: list[str]) -> None:
        for name, field in model.model_fields.items():
            ann = field.annotation
            path = [*prefix, name]
            if isinstance(ann, type) and issubclass(ann, BaseModel):
                walk(ann, path)
                continue
            default = to_jsonable_python(field.get_default(call_default_factory=True))
            tname = getattr(ann, "__name__", None) or str(ann).replace("typing.", "")
            dflt = "" if default in ("", None, [], {}) else f"`{json.dumps(default)}`"
            dflt = dflt.replace("|", "\\|")
            env = ENV_PREFIX + "__".join(p.upper() for p in path)
            desc = (field.description or "").replace("|", "\\|").replace("\n", " ")
            rows.append(f"| `{'.'.join(path)}` | `{env}` | {tname.replace('|', ' or ')} | {dflt} | {desc} |")

    walk(Settings, [])
    return "\n".join(rows) + "\n"
