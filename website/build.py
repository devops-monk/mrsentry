#!/usr/bin/env python3
"""Build the mrsentry website (static HTML) into website/dist.

The configuration and CLI reference pages are generated from the code itself (pydantic config models and the
Typer/Click command tree), so the website can never document a parameter that does not exist.

    python website/build.py            # -> website/dist
    python website/build.py --serve    # build, then serve on http://localhost:8000
"""

from __future__ import annotations

import json
import shutil
import sys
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

# Sidebar order for the documentation pages: (file, title, short description)
DOCS = [
    ("docs/index.html", "Getting started", "Install, first review, first pipeline."),
    ("docs/installation.html", "Installation", "Installer, uv/pipx, Docker images, Linux distros."),
    ("docs/how-it-works.html", "How it works", "The review and fix pipelines, step by step."),
    ("docs/review.html", "AI code review", "Context, agent tools, verification, guidelines."),
    ("docs/llm.html", "LLM providers", "Bedrock, Azure OpenAI, Anthropic, OpenAI, LiteLLM, local."),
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
    "": ("General", "Top-level switches."),
}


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
    order = ["gitlab", "llm", "review", "ecr", "fix", "output", ""]
    return [{"id": k or "general", "title": SECTION_INFO[k][0], "intro": SECTION_INFO[k][1], "rows": sections[k]}
            for k in order if k in sections]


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


# ---- build ----------------------------------------------------------------------------------------------------
def build() -> None:
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(HERE / "templates"), autoescape=True,
                             trim_blocks=True, lstrip_blocks=True, undefined=jinja2.StrictUndefined)
    ctx = {"version": __version__, "docs": DOCS, "site_url": SITE_URL, "repo_url": REPO_URL,
           "config": config_sections(), "commands": cli_commands(),
           "ci_template": (HERE.parent / "templates/ci/mrsentry.gitlab-ci.yml").read_text(),
           "example_config": (HERE.parent / "src/mrsentry/templates/mrsentry.example.yml").read_text()}
    if DIST.exists():
        shutil.rmtree(DIST)
    shutil.copytree(HERE / "static", DIST / "static")
    pages = ["index.html", *[d[0] for d in DOCS]]
    for page in pages:
        out = DIST / page
        out.parent.mkdir(parents=True, exist_ok=True)
        depth = page.count("/")
        html = env.get_template(page).render(**ctx, page=page, root="../" * depth)
        out.write_text(html)
    (DIST / "404.html").write_text(env.get_template("404.html").render(**ctx, page="404.html", root="/"))
    urls = "\n".join(f"  <url><loc>{SITE_URL}/{p.replace('index.html', '')}</loc></url>" for p in pages)
    (DIST / "sitemap.xml").write_text('<?xml version="1.0" encoding="UTF-8"?>\n'
                                      f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}\n'
                                      "</urlset>\n")
    (DIST / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {SITE_URL}/sitemap.xml\n")
    n_keys = sum(len(s["rows"]) for s in ctx["config"])
    print(f"built {len(pages) + 1} pages ({n_keys} config keys, {len(ctx['commands'])} commands) -> {DIST}")


if __name__ == "__main__":
    build()
    if "--serve" in sys.argv:
        import http.server
        import os

        os.chdir(DIST)
        http.server.ThreadingHTTPServer(("127.0.0.1", 8000), http.server.SimpleHTTPRequestHandler).serve_forever()
