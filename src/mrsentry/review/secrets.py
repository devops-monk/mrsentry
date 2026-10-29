"""Deterministic secret detection on added lines, and redaction of secrets in everything sent to the LLM.

Findings never contain the secret: the evidence (which feeds the fingerprint and the saved state) is the line with
the value masked. Redaction scans the outgoing text itself, so it also covers unchanged code and tool output.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass

from ..diff import FileDiff

ALLOW_PRAGMAS = ("gitleaks:allow", "mrsentry:allow-secret")
SKIP_FILES = re.compile(r"(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|uv\.lock|Cargo\.lock|"
                        r"go\.sum|gradle\.lockfile|.*\.min\.js|.*\.map)$")

# (kind, pattern, group holding the secret). Specific token formats first; they need no entropy check.
SPECIFIC: list[tuple[str, re.Pattern[str], int]] = [
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----"), 0),
    ("AWS access key id", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    ("AWS secret access key", re.compile(
        r"(?i)aws.{0,20}secret.{0,20}?[\"'=:\s]+([A-Za-z0-9/+]{40})(?![A-Za-z0-9/+])"), 1),
    ("GitLab token", re.compile(r"\b(gl(?:pat|dt|rt|ptt|cbt|oas)-[0-9A-Za-z_\-]{20,})"), 1),
    ("GitHub token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})"), 1),
    ("Slack token", re.compile(r"\b(xox[abprs]-[0-9A-Za-z\-]{10,})"), 1),
    ("Slack webhook", re.compile(r"(https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+)"), 1),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    ("Stripe secret key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})"), 1),
    ("OpenAI API key", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{32,})"), 1),
    ("Anthropic API key", re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{32,})"), 1),
    ("Azure storage key", re.compile(r"(?i)AccountKey=([A-Za-z0-9+/=]{60,})"), 1),
    ("JSON web token", re.compile(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})"), 1),
    ("credentials in URL", re.compile(r"[a-z][a-z0-9+.\-]*://[^\s:/@\"']+:([^\s:/@\"'$<{]{6,})@[^\s/\"']+"), 1),
]
GENERIC = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|client[_\-]?secret)"
    r"[\w\-]*[\"']?\s*(?:[:=]|=>|:=)\s*[\"']([^\"'\s]{8,})[\"']")
PLACEHOLDER = re.compile(r"(?i)(\$\{|\{\{|<[a-z_\-]+>|%\(|example|changeme|change_me|dummy|placeholder|"
                         r"your[_\-]|xxxx|\*\*\*|redacted|sample|test|fake|todo|secret_here|env\(|getenv|"
                         r"process\.env|os\.environ)")


@dataclass
class SecretHit:
    path: str
    line: int
    kind: str
    value: str
    masked_line: str


def placeholder(value: str) -> str:
    """Stable replacement used in prompts, e.g. [REDACTED-SECRET-1a2b3c]."""
    return f"[REDACTED-SECRET-{hashlib.sha1(value.encode()).hexdigest()[:6]}]"


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


def scan_line(text: str, *, honor_pragmas: bool = True) -> list[tuple[str, str]]:
    """(kind, secret value) pairs found in one line."""
    if honor_pragmas and any(p in text for p in ALLOW_PRAGMAS):
        return []
    hits: list[tuple[str, str]] = []
    for kind, rx, grp in SPECIFIC:
        for m in rx.finditer(text):
            value = m.group(grp)
            if "EXAMPLE" in value or kind == "credentials in URL" and PLACEHOLDER.search(value):
                continue
            hits.append((kind, value))
    if not hits:
        for m in GENERIC.finditer(text):
            value = m.group(1)
            if not PLACEHOLDER.search(value) and entropy(value) >= 3.0 and not value.isalpha():
                hits.append(("hard-coded credential", value))
    return hits


def scan_diff(files: list[FileDiff]) -> list[SecretHit]:
    out: list[SecretHit] = []
    for fd in files:
        if fd.binary or fd.deleted_file or SKIP_FILES.search(fd.path):
            continue
        for ln in fd.iter_lines():
            if ln.kind != "add" or ln.new is None:
                continue
            found = scan_line(ln.text)
            if not found:
                continue
            masked = ln.text
            for _, value in found:
                masked = masked.replace(value, mask(value))
            for kind, value in found:
                out.append(SecretHit(fd.path, ln.new, kind, value, masked.strip()[:200]))
    return out


def mask(value: str) -> str:
    return (value[:4] + "****") if len(value) > 12 else "****"


def redact(text: str) -> str:
    """Replace every secret-looking value in `text` (pragmas are ignored: nothing secret goes to the model)."""
    if not text:
        return text
    values: set[str] = set()
    for line in text.splitlines():
        values.update(v for _, v in scan_line(line, honor_pragmas=False))
    for value in sorted(values, key=len, reverse=True):  # longest first, so a value containing another goes whole
        text = text.replace(value, placeholder(value))
    return text


class RedactingTools:
    """Wraps a ToolRegistry so the agent's read_file/grep output is redacted too."""

    def __init__(self, inner):
        self.inner = inner

    def schemas(self) -> list[dict]:
        return self.inner.schemas()

    def call(self, name: str, args: dict) -> str:
        return redact(self.inner.call(name, args))

    def audit_log(self) -> list[dict]:
        return self.inner.audit_log()
