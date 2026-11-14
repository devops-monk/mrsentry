# mrsentry product review: how it compares, and what's missing

*Reviewed 2026-11-14 against mrsentry 0.1.2 (126 tests pass; 7 real-toolchain e2e tests skipped without `MRSENTRY_E2E_REAL_TOOLS=1`) and the ten other AI code-review projects in this workspace.*

## TL;DR

- **mrsentry is the most complete GitLab-focused tool in the set**, and the only one that connects code review with **container CVEs → dependency path → verified fix → MR**. No other project here does vulnerability remediation.
- **Its engineering is well above the others on precision and safety:** evidence-checked findings, a critic pass, idempotent publishing, a repo-config trust filter, a sandboxed agent, scrubbed build environments and typed exit codes.
- **Where it lags:** interactivity (no webhook or `/commands`, so replies wait for the next pipeline), scanning without an ECR image, base-image (OS) fixes, and measuring review quality (no eval harness). *Prompt caching and the P0 repo-hygiene items have since been done (see §4).*

---

## 1. The other projects at a glance

| Project | Stack | Delivery | What it's best at |
|---|---|---|---|
| **ai-review** (Nikita-Filonov) | Python, ~33k LOC | CLI / CI / GitHub Action | Broadest platform support (GitLab, GitHub, Bitbucket Cloud/Server, Azure DevOps, Gitea), 7 LLM families, ReAct agent mode, reply mode, hooks |
| **merlin-ai-code-review** | Rust, ~21k LOC | CLI / CI / webhook bot / VS Code / UI | 22 slash commands (`/describe`, `/ask`, `/test`, `/security`, `/diagram`, `/snyk`…), RAG index, 👍/👎 learning, reflect pass, 5 platforms |
| **lgtm-ai** (Elements Interactive) | Python, ~9k LOC | CLI / Docker / GitHub Action / MCP | Clean UX: scored reviews (LGTM → Abandon), reviewer guide, Jira/GitHub/GitLab issue context, MCP server, AI self-assessments |
| **open-pr** (Tomosia) | Agent-plugin (Claude Code, Cursor, Codex, Gemini CLI) | Runs inside your coding agent | Review **and fix** loop on PR comments, weighs whether a comment is right before fixing, repo memory, watch mode |
| **code-review** (monto-fe) | Go backend + React console + MySQL + RAG service | Self-hosted web app, webhooks | Web console for models, tokens and history; WeCom bot; RAG; org-wide view |
| **AI-code-review** (LangChain) | Python, ~3k LOC | CLI + FastAPI webhook | Standards as "skills" (Markdown + `.tests.yml`), hard + semantic rule matching, LangSmith tracing |
| **gitlab-ai-code-review** ("Niteni") | TypeScript, ~1.5k LOC | CI job | Gemini structured output, severity emojis, suggestion blocks, cleans old comments |
| **code-review-js** | Node, ~2.5k LOC | CI job | Babel/Vue **AST** context extraction for JS/TS/Vue, report or inline mode (Alibaba DashScope) |
| **ai-code-review-gitlab-plugin** | TypeScript, ~0.7k LOC | npm CLI | Simple Bedrock/Gemini inline reviews, prompts loaded from S3 |
| **ai-gitlab-code-review** | TypeScript (Fastify), ~1.1k LOC | Webhook server | Webhook on MR/push events, promptfoo prompt tests (2024, unmaintained) |

---

## 2. Feature comparison

✅ = yes · ◐ = partial · — = no. Based on each project's README and source layout.

| Capability | **mrsentry** | ai-review | merlin | lgtm-ai | open-pr | code-review (monto) | AI-code-review | Niteni / others |
|---|---|---|---|---|---|---|---|---|
| GitLab MR inline comments | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| GitHub / Bitbucket / Azure DevOps | — | ✅ | ✅ | GitHub | GitHub, Bitbucket | — | — | — |
| Full-repo checkout as context | ✅ | ✅ (agent) | ◐ (RAG) | — | ✅ | ◐ (RAG) | — | — |
| Agent explores the repo with tools | ✅ read-only, sandboxed | ✅ shell | ✅ | — | ✅ (host agent) | — | — | — |
| Enclosing-function / AST context | ✅ (tree-sitter optional) | — | — | — | — | — | — | code-review-js ✅ |
| **Evidence check against real lines (anti-hallucination)** | ✅ | — | — | — | — | — | — | — |
| Second critic / reflect pass | ✅ | — | ✅ | — | — | — | — | — |
| Idempotent re-runs (no duplicates, resolve fixed) | ✅ | ◐ | ◐ | — | ◐ | — | ◐ dedupe | Niteni deletes and reposts |
| Incremental (skip unchanged files) | ✅ | — | — | — | — | — | — | — |
| Answers replies in its threads | ✅ (+ concedes) | ✅ | ✅ (bot) | — | ✅ | — | — | — |
| Learns from 👍/👎 | ✅ (stateless) | — | ✅ | — | ◐ memory | — | — | — |
| Team rules with deterministic regex | ✅ + `guidelines test` | — | ✅ | — | ◐ | — | ✅ + tests | — |
| Secret detection without an LLM | ✅ | — | ✅ `/security` | — | — | — | — | — |
| Linked issues / Jira | ✅ | — | ✅ | ✅ | — | — | — | — |
| Reviewer guide / diagram | ✅ | ◐ summary | ✅ | ✅ | — | — | — | — |
| MR description generation | ✅ suggest/fill | — | ✅ | — | — | — | — | — |
| Labels from verdict | ✅ | — | ✅ | — | — | — | — | — |
| Human-thread check / merge gate | ✅ | — | — | — | ◐ | — | — | — |
| Local review + git hooks | ✅ | ◐ | ✅ | ✅ | ✅ | — | ✅ file | — |
| **Container CVE scan (ECR / Inspector, freshness-aware)** | ✅ | — | — | — | — | — | — | — |
| **CVE → transitive dependency path** | ✅ 8 ecosystems | — | — | — | — | — | — | — |
| **Auto-fix: bump, verify build, LLM repair, MR** | ✅ | — | ◐ `/snyk` report only | — | ◐ fixes review comments | — | — | — |
| Interactive `/commands` or webhook bot | — | — | ✅ | — | ✅ watch | ✅ | ✅ | ai-gitlab ✅ |
| Web dashboard / org analytics | — | — | ✅ | — | ◐ menubar | ✅ | ◐ LangSmith | — |
| RAG / code index | — | — | ✅ | — | — | ✅ | ✅ semantic | — |
| MCP server / IDE extension | — | — | VS Code | MCP | is a plugin | — | — | — |
| Any LLM (LiteLLM), role-based models, fallbacks, cost cap | ✅ | ✅ (no roles) | ✅ | ✅ | host agent | ✅ | OpenAI-compatible | single provider |
| Prompt caching | ✅ (agent loops) | ? | ? | ? | host | — | — | — |
| Review-quality evals | — | — | — | ✅ ai_assessments | — | — | ✅ skill tests | ai-gitlab: promptfoo |
| CI outputs: Code Quality, SARIF, dotenv | ✅ | ◐ | — | — | — | — | — | — |
| Typed exit codes for gating | ✅ 0–8 | ◐ | ◐ | ◐ | — | — | — | ◐ fail on critical |
| Standalone binary, Amazon Linux 2 support | ✅ | PyPI | ✅ Rust binary | PyPI/Docker | — | Docker | pip | npm |

**How mrsentry looks against them:** it is the deepest *GitLab-native, CI-native* tool, and the only one combining review with supply-chain remediation. merlin and ai-review are broader (platforms, commands); merlin and monto's code-review are more interactive and visual. lgtm-ai has the most polished, opinionated *reviewer-facing* output. open-pr has the best "review → fix comments" loop for developers.

---

## 3. Is the design good?

**Yes. The architecture is sound and deliberate.** Specifically:

| Area | Assessment |
|---|---|
| Layering | Clean: `cli → flows → domain (review, ecr, deps, fix) → infra (gitlab, repo, llm, tools)`. `ReviewEngine` is GitLab-agnostic, which is why `--local` was cheap to add, and why adding GitHub later would be cheap too. |
| Statelessness | "GitLab is the database" (hidden markers and state in the overview note) removes a whole class of ops work. It is the right call for a CI tool. |
| Precision | Evidence matching, confidence threshold, critic pass, deterministic rules, 👍/👎 suppression and reply concessions form a layered defence against noise that none of the alternatives match. |
| Safety | Trust filter on repo config, sandboxed tools, scrubbed env with hard-denied credentials, no force-push to human branches, head-SHA checks, loop guard. This is production-grade. |
| CI integration | The dynamic child pipeline correctly works around GitLab evaluating `rules:` at creation time. Reusing the parent's scan report so the child needs no AWS credentials is a nice touch. |
| Operability | `doctor`, typed exit codes, dropped-candidate reasons in the report, tool audit, generated config reference. Unusually good. |
| Tests | Flow tests with a fake GitLab, scripted LLM and real git; fixtures for 8 ecosystems; install smoke tests on 4 distros. |

**Design risks to watch:**

1. **`flows.review_flow` is a ~190-line orchestrator** doing ten optional steps inline. As features grow, move to a list of small *steps* (each with `enabled(settings)`, `run(ctx)`, error policy). This keeps "optional steps never fail the review" enforced in one place.
2. **State in one overview note** is capped (100 findings, 500 alerts) and base64 in a comment. That's fine now. If state grows (per-file summaries, caches), consider several state notes or GitLab's MR `custom attributes`/project variables.
3. **Two products in one binary.** "AI reviewer" and "CVE auto-fixer" have different buyers (dev teams vs security or platform). The code handles it well, but the *positioning* should present them as two modules (see section 5).
4. **Scheduled fix depends on build tools in the image.** The `full` image grows with every ecosystem. Per-language images (as `docs/gitlab-ci/` already does) should become the default story.

---

## 4. What's missing: prioritised roadmap

### P0: fix before promoting it more widely ✅ done (see CHANGELOG, Unreleased)

| Item | Why |
|---|---|
| ✅ **Remove internal details from `docs/gitlab-ci/`** — done in the working tree; still in git history (see note below) | It names an internal Git host, internal group paths and real AWS account IDs. If this repo is mirrored to a public GitHub (the docs mention `github.com/devops-monk/mrsentry`), that is an information leak. Move the company variant to a private repo and keep a generic example here. |
| ✅ **Add `LICENSE`** | `pyproject.toml` says MIT, but there's no license file; companies' legal reviews will stop at that. |
| ✅ **Track `uv.lock`; add `CHANGELOG.md` and `SECURITY.md`** | Reproducible builds, upgrade notes for users pinning `ref: vX`, and a disclosure channel for a tool that holds write tokens. |

> **Note on git history:** the internal details were pushed to `origin/main` in commit `33ebd6e` and later commits. Removing them from the public history needs a history rewrite (e.g. `git filter-repo`) and a force push, and anyone who has cloned keeps a copy. Treat the internal hostnames and account IDs as disclosed.

### P1: high value, fits the current architecture

| # | Feature | Why it matters | Sketch |
|---|---|---|---|
| 1 | ~~**Prompt caching**~~ ✅ done | The system prompt, guidelines and conventions repeat for every unit and every agent step. Caching typically cuts input cost 50–80% on Anthropic/Bedrock and speeds up agent loops. | Put stable content first; add `cache_control` breakpoints via LiteLLM for Anthropic, Bedrock and Azure; report cache hits in usage. |
| 2 | **MR-introduced dependency check** | Today CVEs come from the *deployed image*. An MR that *adds* `lodash@4.17.20` isn't flagged until it ships. | Diff the dependency graphs at base vs head (already built by `deps.discover`), query OSV for new or changed packages, and post an inline finding on the manifest line. |
| 3 | **Scan without an image** | Libraries, Lambdas and non-container services get no CVE coverage. | `mrsentry scan --source repo` using OSV/`trivy fs` on lockfiles; same mapping and fix pipeline. |
| 4 | **Base-image (OS package) fixes** | OS CVEs are often the majority of image findings, and are only *reported* today. | Bump the `FROM` tag to the newest patch of the same family (digest-pinned), or propose a slimmer base; verify with a rebuild and rescan. |
| 5 | **Review-quality evals** | Users swap models freely, and nothing measures whether precision drops. | `evals/`: seeded-bug MRs per language with expected findings; track precision, recall and cost per model in CI; publish a table per release. |
| 6 | **Interactive mode** | Replies are answered only on the next pipeline, because GitLab doesn't run pipelines on comments. This is the most visible UX gap against merlin and open-pr. | A small `mrsentry serve` webhook for *note events* that triggers a pipeline (`/mrsentry review`, `ask`, `fix`, `explain`) via the pipeline-trigger API, so all work still runs in CI. |

### P2: product growth

| # | Feature | Why |
|---|---|---|
| 7 | **Org dashboard** | Leaders ask "is it helping?". Aggregate `mrsentry-report.json` (findings, 👍/👎 acceptance rate, cost per project, CVE time-to-fix) into a static page, or export OpenTelemetry metrics. |
| 8 | **GitHub support** | Needed for a public product (the website targets a wide audience). The engine is already platform-agnostic, so implement `gitlab.client` + `publisher` behind an interface. |
| 9 | **MCP server / IDE** | `review --local` exposed as an MCP tool lets Claude Code or Cursor users call it while coding (lgtm-ai and open-pr do this). |
| 10 | **More ecosystems** | Go modules, .NET (NuGet), Ruby (Bundler) for adoption beyond Java, Python and Node. |
| 11 | **Policy-as-code for fixes** | e.g. "auto-merge verified patch bumps of dev dependencies", "never touch `spring-boot` parent". |
| 12 | **Test suggestions** | When `testing` findings say coverage is missing, offer a generated test as a suggestion or follow-up commit. |

---

## 5. Product positioning: making it feel systematic

The features are strong, but the README presents ~20 bullets with equal weight. Products that feel systematic group features into a few **pillars** with one promise each:

| Pillar | Promise | Features |
|---|---|---|
| **Review** | "A senior engineer's first pass on every MR, with no noise." | Full-repo agent, evidence check, critic, guidelines, secrets, tickets, reviewer guide, descriptions |
| **Learn** | "It adapts to your team, not the other way round." | 👍/👎 learning, replies and concessions, team rules, conventions files |
| **Secure** | "Know which line of your code ships each CVE." | ECR/Inspector scan, freshness, dependency paths, release gate |
| **Fix** | "Verified dependency fixes, delivered as MRs." | Parent bump/pin, lockfiles, build verify, LLM repair, in-MR or nightly MR |
| **Govern** | "Safe to run with write access." | Trust filter, sandbox, scrubbed env, no force-push, audit, exit codes, gates |

The website and README should lead with these five, then link to details. The website changes made alongside this review do that.
