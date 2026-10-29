"""Chat notifications (Slack, Microsoft Teams, or any JSON webhook) for serious findings and image CVEs.

MR reviews notify once per new finding or CVE: what was already sent is kept in the overview note's state.
Messages carry titles, locations and CVE ids only, never code or secret values.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from typing import Any

import httpx

from .config import NotifyConfig, Severity

log = logging.getLogger(__name__)

SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
MAX_LINES = 8


@dataclass
class Alert:
    title: str
    lines: list[str] = field(default_factory=list)
    url: str = ""
    link_text: str = "Open merge request"


def webhook_url(cfg: NotifyConfig, env: dict[str, str] | None = None) -> str:
    env = dict(os.environ) if env is None else env
    return env.get(cfg.webhook_env, "") if cfg.webhook_env else ""


def kind_of(url: str) -> str:
    u = url.lower()
    if "hooks.slack.com" in u:
        return "slack"
    if any(h in u for h in ("webhook.office.com", "logic.azure.com", "powerautomate", "powerplatform.com",
                            "environment.api.powerplatform")):
        return "teams"
    return "generic"


def payload(kind: str, a: Alert) -> dict[str, Any]:
    lines = a.lines[:MAX_LINES] + ([f"… and {len(a.lines) - MAX_LINES} more"] if len(a.lines) > MAX_LINES else [])
    if kind == "slack":
        text = f"*{a.title}*\n" + "\n".join(f"• {ln}" for ln in lines)
        if a.url:
            text += f"\n<{a.url}|{a.link_text}>"
        return {"text": text}
    if kind == "teams":
        body: list[dict[str, Any]] = [{"type": "TextBlock", "text": a.title, "weight": "Bolder", "wrap": True}]
        body += [{"type": "TextBlock", "text": f"- {ln}", "wrap": True, "spacing": "Small"} for ln in lines]
        card: dict[str, Any] = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                                "type": "AdaptiveCard", "version": "1.4", "body": body}
        if a.url:
            card["actions"] = [{"type": "Action.OpenUrl", "title": a.link_text, "url": a.url}]
        return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                     "contentUrl": None, "content": card}]}
    return {"title": a.title, "text": "\n".join(lines), "lines": lines, "url": a.url}


def send(url: str, a: Alert, *, timeout: float = 10.0, transport: httpx.BaseTransport | None = None) -> None:
    with httpx.Client(timeout=timeout, transport=transport) as c:
        r = c.post(url, json=payload(kind_of(url), a))
    if r.status_code >= 400:
        # never echo the URL: for Slack/Teams it is the credential
        raise RuntimeError(f"notification webhook answered {r.status_code}")


def _sev_ok(sev: Severity, cfg: NotifyConfig) -> bool:
    return sev.rank >= cfg.min_severity.rank


def mr_alert(cfg: NotifyConfig, *, mr: dict, project: str, review: Any, scan: Any,
             already: set[str]) -> tuple[Alert | None, set[str]]:
    """The alert for findings/CVEs not notified before, and the full set of keys now notified."""
    items: list[tuple[str, int, str]] = []  # (key, severity rank, line)
    if review is not None:
        for a in review.findings:
            f = a.finding
            if _sev_ok(f.severity, cfg):
                items.append((a.fingerprint, f.severity.rank,
                              f"{SEV_EMOJI[f.severity.value]} {f.severity.value} · {f.category} — {f.title} "
                              f"(`{f.file}:{a.line or f.start_line}`)"))
    if scan is not None:
        for v in scan.vulnerabilities:
            if _sev_ok(v.severity, cfg):
                fix = f" → {v.fixed_version}" if v.fixed_version else ""
                items.append((f"cve:{v.id}:{v.package}", v.severity.rank,
                              f"{SEV_EMOJI[v.severity.value]} {v.id} ({v.severity.value}) in {v.package} "
                              f"{v.version}{fix}"))
    keys = {k for k, _, _ in items}
    new = [(r, line) for k, r, line in items if k not in already]
    if not new:
        return None, keys | already
    new.sort(key=lambda x: -x[0])
    title = (f"mrsentry: {len(new)} new {cfg.min_severity.value}+ issue(s) in {project} "
             f"!{mr.get('iid')} {mr.get('title', '')}").strip()
    return Alert(title, [line for _, line in new], mr.get("web_url", "")), keys | already


def scheduled_alert(cfg: NotifyConfig, *, project: str, scan: Any, delivered: str) -> Alert | None:
    vulns = [v for v in getattr(scan, "vulnerabilities", []) if _sev_ok(v.severity, cfg)]
    if not vulns:
        return None
    vulns.sort(key=lambda v: -v.severity.rank)
    lines = [f"{SEV_EMOJI[v.severity.value]} {v.id} ({v.severity.value}) in {v.package} {v.version}"
             + (f" → {v.fixed_version}" if v.fixed_version else " (no fix yet)") for v in vulns]
    url = delivered if delivered.startswith("http") else ""
    return Alert(f"mrsentry: {len(vulns)} {cfg.min_severity.value}+ CVE(s) in the image for {project}", lines, url,
                 "Open fix merge request")


def notify(cfg: NotifyConfig, alert: Alert | None, *, transport: httpx.BaseTransport | None = None) -> str:
    """Send if configured. Returns a note for the run details ('' when nothing was sent)."""
    url = webhook_url(cfg)
    if not alert or not url:
        return ""
    try:
        send(url, alert, timeout=cfg.timeout_s, transport=transport)
        return f"sent a {kind_of(url)} notification ({len(alert.lines)} item(s))"
    except httpx.HTTPError as e:  # the message may contain the URL, which is the credential
        log.warning("notification failed: %s", type(e).__name__)
        return f"notification failed: could not reach the webhook ({type(e).__name__})"
    except RuntimeError as e:
        log.warning("notification failed: %s", e)
        return f"notification failed: {e}"
