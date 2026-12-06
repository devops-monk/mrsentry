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
from .steps import step

log = logging.getLogger(__name__)

SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}
MAX_LINES = 8
MAX_SECTION_LINES = 12


@dataclass
class Alert:
    title: str
    lines: list[str] = field(default_factory=list)
    url: str = ""
    link_text: str = "Open merge request"
    sections: list[tuple[str, list[str]]] = field(default_factory=list)   # (heading, lines), shown in order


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


def _clip(text: str, n: int) -> str:
    return text if len(text) <= n else text[:n - 1] + "…"


def _slack_blocks(a: Alert) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = [{"type": "header", "text": {"type": "plain_text", "text": _clip(a.title, 150)}}]
    for heading, lines in a.sections:
        body = "\n".join(f"• {ln}" for ln in lines[:MAX_SECTION_LINES])
        if len(lines) > MAX_SECTION_LINES:
            body += f"\n_… and {len(lines) - MAX_SECTION_LINES} more, see the merge request_"
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": _clip(f"*{heading}*\n{body}", 2900)}})
    if a.url:
        blocks.append({"type": "actions", "elements": [{"type": "button", "style": "primary",
                       "text": {"type": "plain_text", "text": _clip(a.link_text, 70)}, "url": a.url}]})
    return blocks


def payload(kind: str, a: Alert) -> dict[str, Any]:
    if a.sections and kind == "slack":
        return {"text": a.title, "blocks": _slack_blocks(a)}   # `text` is the notification preview
    if a.sections:
        lines = [x for h, ls in a.sections for x in [f"**{h}**", *[f"- {ln}" for ln in ls[:MAX_SECTION_LINES]]]]
        a = Alert(a.title, lines, a.url, a.link_text)
        a.lines = lines
    cap = 40 if a.sections else MAX_LINES
    lines = a.lines[:cap] + ([f"… and {len(a.lines) - cap} more"] if len(a.lines) > cap else [])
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
        step("notify", "sent the message to your %s webhook", kind_of(url))
        n = len(alert.lines) or sum(len(ls) for _, ls in alert.sections)
        return f"sent a {kind_of(url)} notification ({n} item(s))"
    except httpx.HTTPError as e:  # the message may contain the URL, which is the credential
        log.warning("notification failed: %s", type(e).__name__)
        return f"notification failed: could not reach the webhook ({type(e).__name__})"
    except RuntimeError as e:
        log.warning("notification failed: %s", e)
        return f"notification failed: {e}"


def fix_alert(cfg: NotifyConfig, *, project: str, outcome: Any, mr_url: str, verified: bool | None,
              needs_human: bool = False, images: list[Any] | None = None) -> Alert | None:
    """The message for a fix run: what the MR fixes, what it cannot, and the MR link."""
    def line(it: Any, fixed: bool) -> str:
        e = SEV_EMOJI.get(it.severity, "⚪")
        ids = ", ".join(it.ids[:3]) + (f" +{len(it.ids) - 3}" if len(it.ids) > 3 else "")
        if fixed:
            return f"{e} `{it.package}` {it.installed} → *{it.target}* ({ids})"
        return f"{e} `{it.package}` {it.installed} ({ids}): {it.note}"

    fixed = [i for i in outcome.fixed if Severity.parse(i.severity).rank >= cfg.min_severity.rank]
    left = [i for i in outcome.remaining if Severity.parse(i.severity).rank >= cfg.min_severity.rank]
    images = images or []
    if not fixed and not left and not images:
        return None
    if mr_url and (fixed or images):
        state = "✅ verified, ready to review" if verified else "⚠️ needs a human: verification failed or not run"
        title = f"🛡️ mrsentry: fix MR for {project}"
        sections = [("Status", [state + (" (draft)" if needs_human and verified else "")])]
    else:
        title = f"🛡️ mrsentry: no automatic fix for {project}"
        sections = []
    if fixed:
        sections.append((f"Fixed by this MR: {len(fixed)} package(s), "
                         f"{len({c for i in fixed for c in i.ids})} CVE(s)", [line(i, True) for i in fixed]))
    if images:
        sections.append((f"Container image tags updated: {len(images)}",
                         [f"🐳 `{i.repo}` {i.tag} → *{i.newer}* (`{i.file}`)" for i in images]))
    if left:
        sections.append((f"Not fixed: {len(left)} package(s), {len({c for i in left for c in i.ids})} CVE(s)",
                         [line(i, False) for i in left]))
    return Alert(title, [], mr_url, "Open fix merge request" if mr_url else "", sections)
