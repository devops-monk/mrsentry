"""MR labels from the review: `<prefix>::<verdict>` and `<prefix>-security`."""

from __future__ import annotations

from typing import Any

from .config import LabelsConfig, Severity
from .gitlab import GitLabClient

VERDICT_LABEL = {"approve": "looks-good", "comment": "minor-issues", "request_changes": "changes-requested"}


def label_changes(cfg: LabelsConfig, *, review: Any, scan: Any, current: list[str]) -> tuple[list[str], list[str]]:
    """(labels to add, labels to remove), given the MR's current labels."""
    want: set[str] = set()
    managed: set[str] = set()
    if review is not None:
        managed |= {f"{cfg.prefix}::{v}" for v in VERDICT_LABEL.values()}
        want.add(f"{cfg.prefix}::{VERDICT_LABEL.get(review.verdict, 'minor-issues')}")
    if cfg.security:
        sec = f"{cfg.prefix}-security"
        managed.add(sec)
        serious = review is not None and any(a.finding.category == "security"
                                             and a.finding.severity.rank >= Severity.high.rank
                                             for a in review.findings)
        if serious or (scan is not None and scan.vulnerabilities):
            want.add(sec)
    have = set(current)
    return sorted(want - have), sorted((managed & have) - want)


def apply_labels(gl: GitLabClient, project: int | str, mr: dict, cfg: LabelsConfig, *, review: Any, scan: Any,
                 dry_run: bool = False) -> str:
    if not cfg.enabled:
        return ""
    add, remove = label_changes(cfg, review=review, scan=scan, current=list(mr.get("labels") or []))
    if not add and not remove:
        return ""
    if not dry_run:
        payload: dict[str, str] = {}
        if add:
            payload["add_labels"] = ",".join(add)
        if remove:
            payload["remove_labels"] = ",".join(remove)
        gl.update_mr(project, mr["iid"], **payload)
    parts = ([f"added {', '.join(add)}"] if add else []) + ([f"removed {', '.join(remove)}"] if remove else [])
    return "labels: " + "; ".join(parts)
