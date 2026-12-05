#!/usr/bin/env python3
"""Build the mrsentry website (static HTML) into website/dist.

The configuration and CLI reference pages are generated from the code itself (pydantic config models and the
Typer/Click command tree), so the website can never document a parameter that does not exist.

    python website/build.py            # -> website/dist
    python website/build.py --serve    # build, then serve on http://localhost:8000
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path

import jinja2
import typer
from pydantic import BaseModel
from pydantic_core import to_jsonable_python

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from mrsentry import __version__  # noqa: E402
from mrsentry.cli import app  # noqa: E402
from mrsentry.config import ENV_PREFIX, REPO_TRUSTED_KEYS, Settings  # noqa: E402

DIST = HERE / "dist"
SITE_URL = "https://mrsentry.devops-monk.com"
REPO_URL = "https://github.com/devops-monk/mrsentry"

# Documentation pages in reading order (sidebar, pager): (file, title, short description)
DOCS = [
    ("docs/index.html", "Getting started", "Install with one command, first review, first pipeline."),
    ("docs/local.html", "Use it locally", "Review your branch before you push: command, git hook, IDE agent."),
    ("docs/features.html", "All features", "Every feature on one map: what it does, how to switch it on."),
    ("docs/use-cases.html", "Use cases", "Ten ways teams use it, each with a pipeline, command and settings."),
    ("docs/installation.html", "Installation", "Installer, uv/pipx, Docker images, Linux distros."),
    ("docs/how-it-works.html", "How it works", "The review and fix pipelines, step by step."),
    ("docs/architecture.html", "Architecture", "C4 diagrams and a sequence diagram for each use case."),
    ("docs/review.html", "AI code review", "Context, agent tools, verification, guidelines."),
    ("docs/custom-instructions.html", "Your review instructions",
     "REVIEW.md, checklists, rule packs and how to test them."),
    ("docs/vulnerability-scanning.html", "Vulnerability scanning",
     "ECR, OSV-Scanner or an imported report, then a verified fix MR."),
    ("docs/llm.html", "LLM providers", "Configure Anthropic, OpenAI, Azure, Bedrock, Z.ai, LiteLLM, local."),
    ("docs/tools.html", "Tools it uses", "What the AI can call, what runs on your machine, what it talks to."),
    ("docs/gitlab-ci.html", "GitLab pipelines", "MR and scheduled pipelines, tokens, OIDC."),
    ("docs/ecr.html", "ECR scanning", "Scan modes, freshness, rescans, Trivy fallback."),
    ("docs/fixing.html", "Vulnerability fixing", "Upgrade strategy per ecosystem, verify, repair."),
    ("docs/configuration.html", "Configuration reference", "Every parameter, with env var and default."),
    ("docs/cli.html", "CLI reference", "Every command and flag."),
    ("docs/security.html", "Security model", "Sandboxing, secret scrubbing, untrusted config."),
    ("docs/troubleshooting.html", "Troubleshooting", "doctor, exit codes, outputs, common errors."),
]

SECTION_INFO = {
    "gitlab": ("GitLab", "Where your GitLab is and how mrsentry authenticates to it."),
    "llm": ("LLM", "Model profiles, which profile each task uses, fallbacks and spending limits."),
    "review": ("Review", "What gets reviewed, how strict the reviewer is and how comments are posted."),
    "ecr": ("ECR", "Which image to scan, which severities matter and what to do with stale results."),
    "fix": ("Fix", "How vulnerabilities are fixed, verified and delivered."),
    "output": ("Output", "Artifacts written for GitLab and for humans."),
    "issues": ("Linked issues", "GitLab issues and Jira tickets given to the reviewer."),
    "labels": ("Labels", "Verdict and security labels on the merge request."),
    "notify": ("Notifications", "Slack, Microsoft Teams or JSON webhook alerts."),
    "": ("General", "Top-level switches."),
}


# ---- feature map ----------------------------------------------------------------------------------------------
# One list drives the feature-map diagram and the "every feature" table. `key` must be a real config key (the build
# fails otherwise); its CI variable is derived from it. on: True = on by default, False = opt-in / needs setup.
LANES = {
    "laptop": ("1", "On your laptop", "before you push", "i-gray"),
    "understand": ("2a", "Understand the change", "MR pipeline · review job", "i-blue"),
    "review": ("2b", "Review it", "MR pipeline · review job", "i-purple"),
    "publish": ("2c", "Report back", "MR pipeline · review job", "i-green"),
    "secure": ("2d", "Secure the image", "MR pipeline · when an ECR image is set", "i-orange"),
    "nightly": ("3", "Every night", "scheduled pipeline", "i-pink"),
}
FEATURES = [
    # lane, name, what it does, on by default, config key, command / variable, docs link
    ("laptop", "Local review", "Your commits, uncommitted edits and new files against origin/main, in the terminal.",
     True, "", "mrsentry review --local", "docs/review.html#local"),
    ("laptop", "Git hooks", "Pre-push or pre-commit hook that blocks only on serious findings.", False, "",
     "mrsentry hook install", "docs/review.html#local"),
    ("understand", "Full-repo context", "Clones the MR head: enclosing code, imports, related symbols, repo docs.",
     True, "", "always on", "docs/review.html#context"),
    ("understand", "Linked issues & Jira", "Issues the MR closes and Jira tickets, so the change is checked "
     "against the ask.", True, "issues.enabled", "JIRA_URL + JIRA_API_TOKEN", "docs/review.html#context"),
    ("understand", "Guidelines & pattern rules", "Your team rules; regex rules hit without an LLM call.", True,
     "review.guidelines", "mrsentry guidelines test", "docs/review.html#guidelines"),
    ("understand", "Secret detection", "Keys and tokens become critical findings; secrets never reach the LLM.",
     True, "review.secrets", "", "docs/review.html#secrets"),
    ("review", "Any LLM", "Azure OpenAI, Bedrock, Anthropic, OpenAI, LiteLLM proxy or a local model.", True, "",
     "MRSENTRY_MODEL or AZURE_OPENAI_*", "docs/llm.html"),
    ("review", "Agent tools", "The model reads files and greps the repo to check its claims.", True,
     "review.agent.enabled", "", "docs/review.html#tools"),
    ("review", "Evidence check & critic", "Each finding must quote the real line; a critic pass removes noise.",
     True, "review.summarizer", "", "docs/review.html#verification"),
    ("review", "Learns from 👍/👎", "Kinds of comments your team keeps rejecting stop being posted.", True,
     "review.feedback.enabled", "", "docs/review.html#feedback"),
    ("publish", "Inline comments", "On the exact line, with one-click suggestions; never duplicated.", True,
     "review.suggestions", "", "docs/review.html#suggestions"),
    ("publish", "Overview & reviewer guide", "One note, edited in place: verdict, key changes, where to look.",
     True, "review.guide", "", "docs/review.html#guide"),
    ("publish", "Answers replies", "Replies to developers in its threads; concedes and resolves when wrong.",
     True, "review.replies", "", "docs/review.html#replies"),
    ("publish", "Labels", "mrsentry::<verdict> and mrsentry-security on the MR.", True, "labels.enabled", "",
     "docs/review.html#labels"),
    ("publish", "MR descriptions", "Suggests (or fills) a description when the author left it empty.", True,
     "review.describe", "", "docs/review.html#labels"),
    ("publish", "Slack / Teams alerts", "One message per new critical finding or CVE.", False, "notify.min_severity",
     "MRSENTRY_NOTIFY_WEBHOOK", "docs/review.html#labels"),
    ("publish", "Reviewer-thread gate", "Checks people's open threads against the code; can block the merge.",
     False, "review.human_threads", "mrsentry threads", "docs/review.html#reviewer-threads"),
    ("secure", "ECR scan, freshness-aware", "Basic or enhanced, on-push or continuous; rescans stale results.",
     False, "ecr.on_stale", "MRSENTRY_ECR_IMAGE", "docs/ecr.html"),
    ("secure", "CVE → dependency path", "Finds the direct or transitive dependency behind each CVE.", False, "",
     "Maven · Gradle · npm · pnpm · yarn · Poetry · uv · pip", "docs/fixing.html#mapping"),
    ("secure", "Fix pushed into the MR", "A generated child pipeline commits the upgrade to the MR branch.", False,
     "fix.enabled", "MRSENTRY_FIX_WHEN", "docs/fixing.html#delivery"),
    ("nightly", "One fix MR", "Scans the newest image and keeps one fix MR open and up to date.", False, "",
     "mrsentry run scheduled", "docs/gitlab-ci.html#setup"),
    ("nightly", "Verify & AI repair", "Builds with your tools; the AI repairs code a bump breaks.", True,
     "fix.allow_llm_repair", "", "docs/fixing.html#verify"),
    ("nightly", "CVE digest", "Sends the open critical CVEs to Slack or Teams.", False, "notify.scheduled",
     "MRSENTRY_NOTIFY_WEBHOOK", "docs/review.html#labels"),
]


def env_var(key: str) -> str:
    return ENV_PREFIX + "__".join(p.upper() for p in key.split("."))


def feature_lanes(config: list[dict]) -> list[dict]:
    keys = {r["key"] for s in config for r in s["rows"]}
    lanes: dict[str, dict] = {k: {"id": k, "n": n, "title": t, "sub": sub, "color": c, "items": []}
                              for k, (n, t, sub, c) in LANES.items()}
    for lane, name, what, on, key, how, href in FEATURES:
        if key and key not in keys:
            raise SystemExit(f"feature {name!r}: unknown config key {key!r}")
        lanes[lane]["items"].append({"name": name, "what": what, "on": on, "key": key,
                                     "env": env_var(key) if key else "", "how": how, "href": href})
    return list(lanes.values())


# ---- generated reference data ---------------------------------------------------------------------------------
def _type_name(ann) -> str:
    name = getattr(ann, "__name__", None) or str(ann).replace("typing.", "")
    return name.replace("NoneType", "none").replace(" | ", " or ")


def config_sections() -> list[dict]:
    """Every leaf config key, grouped by top-level section."""
    sections: dict[str, list[dict]] = {}

    def walk(model: type[BaseModel], prefix: list[str]) -> None:
        for name, field in model.model_fields.items():
            ann = field.annotation
            path = [*prefix, name]
            if isinstance(ann, type) and issubclass(ann, BaseModel):
                walk(ann, path)
                continue
            default = to_jsonable_python(field.get_default(call_default_factory=True))
            top = path[0] if len(path) > 1 else ""
            trusted = REPO_TRUSTED_KEYS.get(top)
            sections.setdefault(top, []).append({
                "key": ".".join(path),
                "env": ENV_PREFIX + "__".join(p.upper() for p in path),
                "type": _type_name(ann),
                "default": "" if default in ("", None, [], {}) else json.dumps(default),
                "description": field.description or "",
                "repo": bool(trusted and len(path) == 2 and path[1] in trusted),
            })

    walk(Settings, [])
    order = ["gitlab", "llm", "review", "issues", "labels", "notify", "ecr", "fix", "output", ""]
    order += [k for k in sections if k not in order]  # a new section can never be silently left off the page
    return [{"id": k or "general", "title": SECTION_INFO.get(k, (k.title(), ""))[0],
             "intro": SECTION_INFO.get(k, ("", ""))[1], "rows": sections[k]} for k in order if k in sections]


def cli_commands() -> list[dict]:
    root = typer.main.get_command(app)
    out: list[dict] = []

    # Typer may vendor its own Click, so inspect by attribute rather than isinstance against `click`.
    def walk(cmd, path: list[str]) -> None:
        if getattr(cmd, "commands", None):
            for name in sorted(cmd.commands):
                walk(cmd.commands[name], [*path, name])
            return
        opts = []
        for p in cmd.params:
            if getattr(p, "param_type_name", "") != "option" or p.name == "help":
                continue
            flags = " / ".join([", ".join(p.opts), ", ".join(p.secondary_opts)]) if p.secondary_opts \
                else ", ".join(p.opts)
            default = p.default if p.default not in (None, "", False) and not callable(p.default) else ""
            opts.append({"flags": flags, "help": (p.help or "").strip(), "default": str(default),
                         "env": p.envvar if isinstance(p.envvar, str) else ""})
        args = [p.name for p in cmd.params if getattr(p, "param_type_name", "") == "argument"]
        out.append({"name": " ".join(path), "help": (cmd.help or "").strip().split("\n\n")[0],
                    "args": args, "options": opts, "id": "-".join(path)})

    walk(root, ["mrsentry"])
    return out


# Sidebar groups. Every page in DOCS must be in exactly one group, in the same order.
DOC_GROUPS = [
    ("Start", ["docs/index.html", "docs/local.html", "docs/features.html", "docs/use-cases.html",
               "docs/installation.html"]),
    ("Guides", ["docs/how-it-works.html", "docs/architecture.html", "docs/review.html",
                "docs/custom-instructions.html", "docs/vulnerability-scanning.html", "docs/llm.html",
                "docs/tools.html", "docs/gitlab-ci.html", "docs/ecr.html", "docs/fixing.html"]),
    ("Reference", ["docs/configuration.html", "docs/cli.html", "docs/security.html", "docs/troubleshooting.html"]),
]


def doc_groups() -> list[dict]:
    by_file = {d[0]: d for d in DOCS}
    grouped = [f for _, files in DOC_GROUPS for f in files]
    if grouped != [d[0] for d in DOCS]:
        raise SystemExit("DOC_GROUPS must list every DOCS page once, in DOCS order")
    return [{"title": g, "pages": [by_file[f] for f in files]} for g, files in DOC_GROUPS]


class _SectionText(HTMLParser):
    """Splits a rendered doc page into (heading id, heading text, body text) sections for the search index."""
    SKIP = {"pre", "script", "style", "svg", "nav"}

    def __init__(self, skip_tables: bool) -> None:
        super().__init__(convert_charrefs=True)
        self.skip = self.SKIP | ({"table"} if skip_tables else set())
        self.in_main = 0
        self.depth_skip = 0
        self.heading: str | None = None        # tag name while inside h1/h2/h3
        self.title = ""
        self.sections: list[dict] = [{"id": "", "h": "", "text": []}]

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "main" and "doc" in (a.get("class") or ""):
            self.in_main = 1
            return
        if not self.in_main:
            return
        if tag in self.skip:
            self.depth_skip += 1
        elif tag in ("h1", "h2", "h3") and not self.depth_skip:
            self.heading = tag
            if tag != "h1" and a.get("id"):
                self.sections.append({"id": a["id"], "h": "", "text": []})
            elif tag != "h1":
                self.heading = "h-noid"        # an h2/h3 without an id: keep its text in the current section

    def handle_endtag(self, tag):
        if tag == "main":
            self.in_main = 0
        elif self.in_main and tag in self.skip and self.depth_skip:
            self.depth_skip -= 1
        elif tag in ("h1", "h2", "h3"):
            self.heading = None

    def handle_data(self, data):
        if not self.in_main or self.depth_skip:
            return
        if self.heading == "h1":
            self.title += data
        elif self.heading in ("h2", "h3"):
            self.sections[-1]["h"] += data
        else:
            self.sections[-1]["text"].append(data)


def search_index(rendered: dict[str, str], config: list[dict], commands: list[dict]) -> list[dict]:
    """Entries: t = page, s = section, u = url from the site root, x = text to match and show."""
    out: list[dict] = []
    for page, html in rendered.items():
        if not page.startswith("docs/"):
            continue
        p = _SectionText(skip_tables=page in ("docs/configuration.html", "docs/cli.html"))
        p.feed(html)
        title = " ".join(p.title.split())
        for sec in p.sections:
            text = " ".join(" ".join(sec["text"]).split())
            text = re.sub(r"([(\[]) | (?=[.,;:!?)\]])", r"\1", text)   # "( TOKEN , X )" -> "(TOKEN, X)"
            if not sec["id"] and not text:
                continue
            out.append({"t": title, "s": " ".join(sec["h"].split()), "u": page + (f"#{sec['id']}" if sec["id"] else ""),
                        "x": text[:600]})
    for s in config:
        for r in s["rows"]:
            out.append({"t": "Configuration", "s": r["key"], "u": f"docs/configuration.html#{r['key']}",
                        "x": f"{r['env']} {r['description']}".replace("`", ""), "k": "setting"})
    for c in commands:
        out.append({"t": "CLI", "s": c["name"], "u": f"docs/cli.html#{c['id']}", "x": c["help"], "k": "command"})
    return out


def reference_lookups(config: list[dict], commands: list[dict]) -> dict:
    """Template helpers that fail the build when a page names a config key or command that doesn't exist."""
    defaults = {r["key"]: r["default"] for s in config for r in s["rows"]}
    ids = {c["name"]: c["id"] for c in commands}

    def cfg(key: str) -> dict:
        if key not in defaults:
            raise SystemExit(f"template names unknown config key {key!r}")
        return {"key": key, "env": env_var(key), "default": json.loads(defaults[key]) if defaults[key] else None}

    def cmd(name: str) -> dict:
        full = name if name.startswith("mrsentry ") else f"mrsentry {name}"
        if full not in ids:
            raise SystemExit(f"template names unknown command {full!r}")
        return {"name": full, "id": ids[full]}

    return {"cfg": cfg, "cmd": cmd}


def check_links(pages: list[str]) -> None:
    """Every relative link and #anchor in the built site must resolve."""
    import re
    from posixpath import dirname, join, normpath
    ids = {p: set(re.findall(r'\bid="([^"]+)"', (DIST / p).read_text())) for p in pages}
    bad = []
    for p in pages:
        for href in re.findall(r'\bhref="([^"]+)"', (DIST / p).read_text()):
            if re.match(r"[a-z]+:|//|/", href) or href.startswith("static/") or "/static/" in href:
                continue
            path, _, frag = href.partition("#")
            target = normpath(join(dirname(p), path)) if path else p
            if target.endswith("/") or target == ".":
                target = (target.rstrip("/") + "/index.html").lstrip("./") if target != "." else "index.html"
            if target not in ids:
                bad.append(f"{p}: {href} (no page {target})")
            elif frag and frag not in ids[target]:
                bad.append(f"{p}: {href} (no #{frag} in {target})")
    if bad:
        raise SystemExit("broken links:\n  " + "\n  ".join(sorted(set(bad))))


# ---- build ----------------------------------------------------------------------------------------------------
def build() -> None:
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(HERE / "templates"), autoescape=True,
                             trim_blocks=True, lstrip_blocks=True, undefined=jinja2.StrictUndefined)
    ctx = {"version": __version__, "docs": DOCS, "site_url": SITE_URL, "repo_url": REPO_URL,
           "config": config_sections(), "commands": cli_commands(),
           "ci_template": (HERE.parent / "templates/ci/mrsentry.gitlab-ci.yml").read_text(),
           "example_config": (HERE.parent / "src/mrsentry/templates/mrsentry.example.yml").read_text()}
    ctx["lanes"] = feature_lanes(ctx["config"])
    ctx["repo_trusted"] = {sec: sorted(keys or []) for sec, keys in REPO_TRUSTED_KEYS.items()}
    env.globals.update(reference_lookups(ctx["config"], ctx["commands"]))
    ctx["doc_groups"] = doc_groups()
    ctx["group_of"] = {d[0]: g["title"] for g in ctx["doc_groups"] for d in g["pages"]}
    if DIST.exists():
        shutil.rmtree(DIST)
    shutil.copytree(HERE / "static", DIST / "static")
    shutil.copy2(HERE.parent / "install.sh", DIST / "install.sh")   # served as /install.sh
    pages = ["index.html", *[d[0] for d in DOCS]]
    rendered: dict[str, str] = {}
    for page in pages:
        out = DIST / page
        out.parent.mkdir(parents=True, exist_ok=True)
        depth = page.count("/")
        html = env.get_template(page).render(**ctx, page=page, root="../" * depth)
        out.write_text(html)
        rendered[page] = html
    (DIST / "404.html").write_text(env.get_template("404.html").render(**ctx, page="404.html", root="/"))
    check_links(pages)
    index = search_index(rendered, ctx["config"], ctx["commands"])
    (DIST / "static" / "search-index.js").write_text(   # a script, not JSON, so search also works from file://
        "window.MRSENTRY_SEARCH=" + json.dumps(index, ensure_ascii=False, separators=(",", ":")) + ";\n")
    urls = "\n".join(f"  <url><loc>{SITE_URL}/{p.replace('index.html', '')}</loc></url>" for p in pages)
    (DIST / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n'
                                      f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}\n'
                                      "</urlset>\n")
    (DIST / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}/sitemap.xml\n")
    n_keys = sum(len(s["rows"]) for s in ctx["config"])
    print(f"built {len(pages) + 1} pages ({n_keys} config keys, {len(ctx['commands'])} commands, "
          f"{len(index)} search entries) -> {DIST}")


if __name__ == "__main__":
    build()
    if "--serve" in sys.argv:
        import http.server
        import os

        os.chdir(DIST)
        http.server.ThreadingHTTPServer(("127.0.0.1", 8000), http.server.SimpleHTTPRequestHandler).serve_forever()
