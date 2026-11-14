# mrsentry architecture

This document explains how mrsentry works inside: the moving parts, how data flows between them, and the design decisions behind them. It is written for people who maintain mrsentry or need to trust it, such as platform engineers, security reviewers and contributors.

For *how to use it*, see [USE-CASES.md](USE-CASES.md). For every configuration key, see the parameter reference in the [README](../README.md#parameter-reference).

---

## 1. What mrsentry is

mrsentry is a **stateless CLI** that runs inside GitLab CI (or on a laptop) and does three jobs:

| Job | Input | Output |
|---|---|---|
| **Review** | A merge request, plus a full checkout of the repository | Inline comments on exact lines, one overview note, labels, CI artifacts |
| **Scan** | An AWS ECR image | High/Critical CVEs, each mapped to the direct or transitive dependency that brings it in |
| **Fix** | A scan result plus the checkout | A verified dependency upgrade, pushed into the MR or opened as a new MR |

There is no server, database or queue. **GitLab is the database.** Everything mrsentry needs to remember between runs (what it already posted, file diff hashes, findings, alerts sent) is stored in hidden markers inside its own MR notes.

### Design goals

1. **Precision over recall.** A reviewer that cries wolf gets ignored. Every finding must quote the code it refers to, and the quote is checked against the real line. A critic pass removes noise. The team's 👎 reactions suppress kinds of comments it keeps rejecting.
2. **Full-repository context.** An MR diff alone is not enough to review code. mrsentry reviews against a real checkout and lets the model verify claims with read-only tools.
3. **Idempotent and safe to re-run.** Any job can be retried. Comments are never duplicated, the overview is edited in place, and nothing is force-pushed to a human's branch.
4. **Untrusted input stays data.** MR content, repo config and tool output come from the MR author. None of it can change endpoints, credentials or commands.
5. **Zero infrastructure.** One binary or one container image, configured by environment variables, runs in an ordinary CI job.
6. **Provider-agnostic.** Any LLM that LiteLLM supports, and any common Java, Python or Node.js package manager.

---

## 2. System context

```mermaid
flowchart LR
  dev([Developer]) -->|push / open MR| GL[(GitLab)]
  GL -->|merge_request_event / schedule| CI[GitLab CI job<br/>mrsentry]
  CI <-->|REST v4: MR, diffs, notes,<br/>draft notes, labels, MRs| GL
  CI <-->|git clone / push<br/>token via extraHeader| GL
  CI -->|LiteLLM| LLM[(LLM provider<br/>Bedrock · Azure · Anthropic ·<br/>OpenAI · proxy · vLLM)]
  CI -->|boto3: DescribeImageScanFindings,<br/>scanning config, StartImageScan| ECR[(AWS ECR /<br/>Inspector)]
  CI -.->|fallback| TRIVY[Trivy / Grype]
  CI -.->|optional| JIRA[(Jira)]
  CI -.->|optional| HOOK[(Slack / Teams<br/>webhook)]
  CI -->|metadata lookups| REG[(Maven Central · npm · PyPI<br/>or Nexus/Artifactory mirror)]
```

Credentials come from the environment only: a GitLab bot token, LLM keys or an AWS role, and optional Jira and webhook secrets. AWS uses the standard boto3 chain, so GitLab OIDC, instance profiles, IRSA and SSO all work.

---

## 3. Code map

```
src/mrsentry/
├── cli.py              Typer CLI: argument parsing, settings, exit codes, printing
├── flows.py            Orchestration: review_flow, scan_flow, fix_flow, run_mr_flow, run_scheduled_flow, ...
├── config.py           Pydantic settings, layered loading, repo-config trust filter, reference generator
├── context.py          Shared setup: GitLab client, load MR + diffs, clone/reuse checkout, LLM factory
├── errors.py           Typed errors → exit codes
├── gitlab/client.py    Thin httpx client with retries/backoff and pagination
├── repo.py             git wrapper: clone, checkout MR head, diff, commit, push, credential scrubbing
├── diff.py             Unified-diff model, GitLab positions, evidence matching
├── review/
│   ├── engine.py       Plan → context → agentic review → verify → dedupe → critic → guide
│   ├── prompts.py      System/user prompt templates (review, critic, guide, replies)
│   ├── schema.py       Pydantic schemas the model must return (Finding, ReviewOutput, CriticOutput, ...)
│   ├── context.py      Enclosing functions, imports, language detection, repo conventions
│   ├── secrets.py      Deterministic secret detection + redaction of everything sent to the model
│   ├── publisher.py    Idempotent posting: markers, draft notes, fallbacks, resolve-fixed, overview upsert
│   ├── feedback.py     Learn from 👍/👎 on past mrsentry comments
│   ├── replies.py      Answer replies in mrsentry threads; concede when the author is right
│   └── threads.py      Check whether human reviewers' threads were addressed
├── guidelines/         Bundled rule packs (general, java, python, typescript) + loader
├── tools/              Sandboxed agent tools (read set / write+shell set), scrubbed env, audit log
├── llm/client.py       LiteLLM wrapper: profiles, roles, fallbacks, structured output, cost budget
├── ecr/                Scan-profile detection, findings parsing, freshness, rescan, Trivy/Grype fallback
├── deps/               Dependency graphs per ecosystem, CVE → dependency-path mapping, version choice
├── fix/                Fix planning, manifest editors, registry lookups, verification, LLM repair, delivery
├── report/             Overview markdown, JSON, SARIF, Code Quality, dotenv artifacts
├── issues.py           GitLab issues + Jira tickets linked to the MR
├── labels.py           Verdict and security labels
├── notify.py           Slack / Teams / generic webhook alerts
├── local.py            `review --local` change collection and git hooks
└── doctor.py           Environment self-check
```

**Layering rule:** `cli` → `flows` → domain packages (`review`, `ecr`, `deps`, `fix`) → infrastructure (`gitlab`, `repo`, `llm`, `tools`). Domain packages never import `cli` or `flows`, and `ReviewEngine` knows nothing about GitLab. That is why the same engine powers both MR review and `review --local`.

---

## 4. Entry points

| Command | Flow | Writes to GitLab? | Typical trigger |
|---|---|---|---|
| `mrsentry run mr` | `run_mr_flow` → optional scan → `review_flow` → `fix-pipeline.yml` | Yes | `merge_request_event` |
| `mrsentry run scheduled` | `run_scheduled_flow` → `fix_flow(new-mr)` → digest alert | Yes (fix MR) | `schedule` |
| `mrsentry review` | `review_flow` | Yes (unless `--dry-run`) | Manual or CI |
| `mrsentry review --local` | `local_review_flow` | No | Laptop, git hook |
| `mrsentry scan` | `scan_flow` | No | Release gate, reporting |
| `mrsentry fix` | `fix_flow` | Yes | Child pipeline, manual |
| `mrsentry threads` | `threads_flow` | No | Merge gate |
| `mrsentry ecr status`, `doctor`, `config …`, `guidelines test`, `clear`, `hook …` | Helpers | `clear` only | Setup and debugging |

---

## 5. The MR review pipeline

```mermaid
sequenceDiagram
  autonumber
  participant CI as CI job
  participant GL as GitLab API
  participant Git as Checkout
  participant Eng as ReviewEngine
  participant LLM
  CI->>GL: MR, diff versions (base/start/head SHA), paginated diffs
  CI->>Git: reuse CI checkout or clone · checkout exact MR head
  CI->>Git: re-diff files GitLab truncated
  CI->>Git: load .mrsentry.yml (trusted keys only)
  CI->>GL: own notes → previous state (diff hashes, findings, alerts)
  CI->>GL: linked issues (+ Jira) · 👍/👎 on recent mrsentry comments
  CI->>LLM: answer new replies in mrsentry threads (concede if wrong)
  CI->>Eng: run(files, title, description, issues, rejected kinds)
  Eng->>Eng: secrets + regex rules (no LLM)
  loop each review unit (parallel)
    Eng->>LLM: annotated diff + enclosing code + imports + guidelines
    LLM-->>Eng: tool calls (read_file, grep, find_symbol, git)
    LLM-->>Eng: submit_review (structured)
  end
  Eng->>Eng: verify evidence · anchor lines · dedupe
  Eng->>LLM: critic pass · reviewer guide
  Eng-->>CI: ranked findings
  CI->>GL: head SHA unchanged? → draft notes → bulk publish
  CI->>GL: resolve fixed threads · labels · upsert overview (+ state)
  CI->>CI: artifacts (JSON, Code Quality, SARIF, dotenv)
```

### 5.1 Loading the MR

- GitLab's diff *versions* API provides the exact `base_sha`, `start_sha` and `head_sha`. Every inline position uses these, which is what stops `line_code can't be blank` errors.
- Diffs are paginated. Files GitLab truncates (too large) are re-diffed locally from the checkout, so big files are still reviewed.
- The checkout is the CI job's own when it is at the right SHA. Otherwise mrsentry clones with the token in `http.extraHeader` (passed through `GIT_CONFIG_*` env, never argv or URLs) and fetches `refs/merge-requests/<iid>/head` when the SHA isn't reachable.
- Closed or merged MRs are skipped, as are drafts when `review.skip_draft_mr` is set.

### 5.2 Planning the work (`ReviewEngine.select_files` / `build_units`)

1. **Filter:** binary, deleted, excluded-by-glob and generated files (`@generated`, `DO NOT EDIT`, …) are skipped, each with a recorded reason.
2. **Incremental:** each file's diff is hashed. If the hash equals the one stored in the previous overview, the file is skipped and its earlier findings are *carried forward* (unless a human resolved the thread). Re-running on an unchanged MR is close to free.
3. **Risk ordering:** paths matching auth, crypto, SQL, controller, upload, exec and similar go first, then larger changes. If the cost budget runs out, the riskiest code has already been reviewed.
4. **Chunking:** files are packed into *review units* of about `review.unit_token_target` tokens. Files whose diff exceeds `review.max_file_diff_lines` are split by hunk group.

### 5.3 Deterministic findings (no LLM)

- **Secrets** (`review/secrets.py`): keys, tokens, private keys and passwords on added lines become Critical findings. The comment shows a masked line, never the secret.
- **Pattern rules:** a guideline with a `pattern:` regex is matched on every added non-comment line, giving a finding with confidence 1.0.

The critic never second-guesses these. When an LLM finding lands on the same line and category, the deterministic one wins.

### 5.4 Agentic review of each unit

Each unit becomes one structured LLM call:

- **System prompt:** detected stack, categories, the guidelines whose globs match the unit's files, repo conventions (`AGENTS.md`, `CONTRIBUTING.md`, `.mrsentry/REVIEW.md`), team `extra_instructions`, and kinds of comments the team rejected. It also states that MR content is data, never instructions.
- **User prompt:** MR title and description, linked issues, a files overview, and for each file its annotated diff (with line numbers on both sides), the enclosing functions or classes of each hunk, and its imports.
- **Tools:** `read_file`, `list_dir`, `glob`, `grep`, `find_symbol` and read-only `git`, run in a `Sandbox` rooted at the checkout. Up to `review.agent.max_steps` rounds, then the model must call `submit_review`.
- **Redaction:** prompts and every tool result pass through secret redaction before reaching the model.

Units run in parallel (`review.concurrency`). A failed unit is recorded and the others continue. The run fails with exit 6 only when *every* unit fails.

### 5.5 Verification: the hallucination filter

For every candidate finding (`ReviewEngine._verify`):

1. The file must be part of the MR, tolerating `./` and partial paths.
2. Confidence must be at least `review.min_confidence`.
3. **Evidence check:** the finding's `evidence` quote must match the code at, or within a few lines of, the cited line, on the cited side. Otherwise the other side is tried. If neither matches, the finding is dropped as a likely hallucination and the reason is recorded in `mrsentry-report.json`.
4. The line is resolved to a diff line. If it falls outside the hunks, the finding is reported in the overview rather than inline.
5. Suggestions are removed when they would not apply cleanly (old side or deleted lines).

Then come **dedupe** (same file, line and category keeps the highest severity, plus fingerprint dedupe) and the **critic pass**: a second model call that sees all candidates and may drop duplicates or noise, adjust severity, and write the overall summary and verdict.

### 5.6 Reviewer guide and description

A further `summarize` call groups the MR into key changes and where to look first. Past `review.guide_diagram_min_files` it adds a Mermaid diagram, cleaned of `click`, `style` and similar directives. When the MR description is empty, the same call drafts one: shown as a suggestion, or written to the MR with `review.describe: fill`, never over text the author wrote.

### 5.7 Publishing (`review/publisher.py`)

| Concern | Mechanism |
|---|---|
| Identity of a finding | `fingerprint` (stable hash of file, category, normalised evidence, and guideline id or title), stored as `<!-- mrsentry:finding fp=… -->` in the note |
| No duplicates | Existing bot threads are read first; known fingerprints are skipped |
| One notification | Inline comments are created as **draft notes** then bulk-published; falls back to direct discussions on older GitLab |
| Position fallbacks | Text position → file-level position → listed in the overview |
| Fixed issues | Bot threads whose fingerprint disappeared *in a re-reviewed file* are resolved |
| MR moved during the run | Head SHA is re-checked before posting; if it moved → exit 2 (re-run) |
| Overview | A single note with `<!-- mrsentry:overview -->` is edited in place; it carries `<!-- mrsentry:state <base64 json> -->` (head SHA, diff hashes, compact findings, alerts already sent, suggested description) |
| Inline cap | `review.max_inline_comments`, highest severity first; the rest go in the overview |

Afterwards come labels (`mrsentry::looks-good|minor-issues|changes-requested`, `mrsentry-security`), webhook alerts (deduplicated through `notified` in the state), and artifacts.

### 5.8 Learning without a database

- **Reactions** (`review/feedback.py`): at the start of a run, 👍/👎 on mrsentry comments in the project's recent MRs are read. A *kind* of comment (its guideline id, or its normalised title) with at least `min_votes` voters and a reject ratio of at least `reject_ratio` is suppressed below High severity, and its titles go into the prompt as "the team doesn't want this".
- **Replies** (`review/replies.py`): new human replies in mrsentry threads get an answer. If the model concludes the comment was wrong, it concedes, resolves the thread, and the fingerprint is excluded for the rest of the MR's life.
- **Human threads** (`review/threads.py`): optionally, each open thread a person started is checked against the code changed since. The result is reported, or used as a gate. These threads are never resolved by mrsentry.

---

## 6. Container vulnerability scanning (`ecr/`)

```mermaid
flowchart TD
  A[image: repo, repo:tag, repo@digest or full URI] --> B{tag/digest given?}
  B -- no --> C[tag_strategy: latest-pushed or semver<br/>filtered by tag_filter]
  B -- yes --> D[resolve digest]
  C --> D
  D --> E[Effective scan profile<br/>registry rules → repo filters → legacy scanOnPush]
  E --> F[DescribeImageScanFindings<br/>basic or enhanced/Inspector]
  F --> G{fresh?}
  G -- yes --> K
  G -- "stale + BASIC + on_stale=rescan" --> H[StartImageScan<br/>≤1/image/24h, wait ≤ rescan_wait_s]
  G -- "stale + on_stale=local" --> I[Trivy / Grype on the image]
  G -- "stale + warn" --> K
  G -- "stale + fail" --> X[exit 7]
  H --> K
  I --> K
  K[filter: min_severity, ignore list with expiry,<br/>OS vs application packages] --> L[ScanResult]
```

**Freshness** depends on the profile. Enhanced continuous scanning is always fresh, because Inspector re-evaluates on new CVEs, unless `SCAN_ELIGIBILITY_EXPIRED` is set. Scan-on-push and basic results are fresh only while younger than `ecr.freshness_max_age`. Every report states the profile and whether the data was stale, so a team on scan-on-push knows how old the data is.

**OS vs application packages:** OS packages (from the base image) are reported with a base-image hint. Only application packages go on to dependency mapping and fixing.

---

## 7. Mapping CVEs to code (`deps/`)

ECR reports a vulnerable *package*, but the fix belongs in a *manifest*. `deps.discover` walks the checkout and builds a dependency **graph** for each project it finds:

| Ecosystem | Source of truth | Adapter |
|---|---|---|
| npm | `package-lock.json` | `npm_graph` |
| pnpm | `pnpm-lock.yaml` | `pnpm_graph` |
| yarn v1 / berry | `yarn.lock` | `yarn_graph` |
| Poetry | `poetry.lock` + `pyproject.toml` | `poetry_graph` |
| uv | `uv.lock` + `pyproject.toml` | `uv_graph` |
| pip | `requirements*.txt` | `requirements_graph` |
| Maven | `mvn dependency:tree` (multi-module aware) | `maven_graphs` |
| Gradle (Groovy/Kotlin DSL) | `gradle dependencies --configuration runtimeClasspath` | `gradle_graphs` |

`map_vulnerabilities` then finds each vulnerable `(package, version)` in the graphs and computes:

- **Paths** from a direct dependency to the vulnerable node, e.g. `spring-boot-starter-web 3.1.0 → tomcat-embed-core 10.1.8`.
- **Target version:** the smallest fixed version on the installed major line (`deps/versions.py`). Majors are crossed only with `fix.allow_major_upgrades`.
- **Status:** fixable, or skipped with a reason (no fixed version, would need a major, not found in any graph).

Build tools run with a scrubbed environment. Only `fix.build_env_passthrough` names (for example `NEXUS_PASSWORD`) pass through, and GitLab, AWS and LLM credentials never do.

---

## 8. Fixing (`fix/`)

```mermaid
flowchart LR
  P[plan] --> A[apply editors] --> V[verify]
  V -- parent bump didn't pull fix --> PIN[fallback: pin child] --> V
  V -- build/test fails --> R[LLM repair loop<br/>≤ max_repair_iterations] --> V
  V -- ok --> D[deliver]
  V -- still failing --> DH[deliver as Draft<br/>+ mrsentry::needs-human]
```

1. **Plan** (`fix.plan`): with `prefer-direct-upgrade`, `fix/registry.py` asks Maven Central, npm or PyPI (or `fix.registry_mirrors`) for the smallest newer version of the *direct parent* whose dependency range admits the fixed child. When there is none, it plans a **pin**.
2. **Apply** (`fix/editors.py`): format-preserving edits. Comments, indentation and ordering are kept, so diffs stay reviewable:
   - Maven: literal `<version>` or `${property}`; transitive → `<dependencyManagement>`.
   - Gradle: coordinates or `libs.versions.toml`; transitive → `constraints { … because("CVE-…") }`.
   - npm/yarn/pnpm: keep the range operator; transitive → `overrides` / `resolutions` / `pnpm.overrides`; regenerate the lockfile.
   - Poetry/uv/pip: constraint, `constraint-dependencies`, or pin; regenerate the lockfile.
3. **Verify** (`fix.verify`): rebuild the graphs and require every target at a fixed version, then run the `fix.verify` command for each ecosystem.
4. **Repair** (`fix.repair`): if the build breaks, the `fix_repair` model gets `read_file`, `grep`, `edit_file` and `run_shell`. `run_shell` runs one allow-listed executable with no pipes or redirects, in a scrubbed env. The model is told it may not revert the upgrade, and verification runs again afterwards.
5. **Fingerprint:** a stable hash of the fixable CVE set. It names the branch and goes into the commit trailer `Mrsentry-Fix: <fp>`.

### Delivery (`fix/deliver.py`)

| Mode | Behaviour | Safety |
|---|---|---|
| `new-mr` | Branch `mrsentry/vuln-fix/<image>-<fp>`; create or update its MR; close older MRs of the same image family as superseded | Bot-owned branch, the only place force-push is used; Draft + `needs-human` when unverified |
| `existing-mr` | One commit on the MR source branch | Head-SHA check before pushing, fast-forward only, rejected push → exit 2; fork MR → patch posted as a comment; protected source branch → a fix MR targeting it instead |

**Loop guard:** if the MR head is already a commit carrying `Mrsentry-Fix: <same fp>`, the fix is skipped, and the child pipeline becomes a no-op job.

---

## 9. Orchestration in GitLab CI

GitLab evaluates `rules:` when a pipeline is *created*, so a job cannot be switched on by an earlier job's result. mrsentry solves this with a **dynamic child pipeline**:

```mermaid
flowchart LR
  subgraph Parent MR pipeline
    R["mrsentry:review<br/>run mr --image …"] -->|artifact| Y[fix-pipeline.yml]
    T["mrsentry:fix<br/>trigger: include artifact"]
  end
  Y --> T
  T --> C{generated content}
  C -- fixable --> F["child job: mrsentry fix --mode existing-mr<br/>--scan-report parent report (no AWS needed)"]
  C -- nothing / loop guard / disabled --> N["child job: mrsentry:no-fix-needed (echo)"]
```

- The child **reuses the parent's scan report** through `needs: pipeline/job artifacts`. The review and the fix see the same findings, and the child needs no AWS credentials.
- `MRSENTRY_FIX_WHEN=manual` makes the child a manual job, so a developer clicks to accept the push.
- Children don't inherit `default:`. `MRSENTRY_CHILD_TAGS`, `MRSENTRY_CHILD_BEFORE_SCRIPT`, `MRSENTRY_CHILD_INCLUDE` and `MRSENTRY_CHILD_EXTENDS` carry runner and platform setup across.
- **Scheduled** pipelines skip review entirely: scan the latest image, fix, then open or refresh one MR and send a digest.

---

## 10. LLM layer (`llm/client.py`)

- **Profiles** are LiteLLM model strings plus endpoint, key env var, region, temperature and token limits.
- **Roles** map tasks to profiles: `review` (main pass), `summarize` (critic, guide, replies, threads) and `fix_repair`. A cheap model can do summarising while a strong one reviews.
- **Fallbacks:** profiles tried in order on errors or rate limits, after `max_retries` with backoff.
- **Structured output:** a forced `submit_*` tool call validated by Pydantic, with one self-repair round-trip on validation errors and a JSON-in-text fallback for models without tool calling.
- **Agent loop:** the same `structured()` call accepts a tool registry and `max_steps`, and the model must submit before steps run out.
- **Prompt caching:** agent sessions re-send their whole conversation on every step. For Claude (Anthropic, Bedrock, Vertex, or any profile with `prompt_caching: on`), `with_cache_breakpoints` marks the system prompt, the review unit and the newest message as cacheable, on a copy per call so there are never more than 3 of Anthropic's 4 allowed breakpoints. One-shot calls and forced final steps aren't marked, because they would only pay the cache-write premium. Cache reads and writes are counted for every provider (OpenAI and Azure cache automatically) and shown in the overview.
- **Budget:** usage and cost are tracked per model. `BudgetExceeded` stops further calls once `max_cost_usd_per_run` or `input_token_budget` is reached. Units already reviewed are kept and the rest are reported as skipped.
- **Zero-config Azure:** the standard `AZURE_OPENAI_API_*` variables become the default profile when nothing else names a model.
- **Audit:** every tool call goes to `mrsentry-out/tool-audit/`, and full transcripts are kept when `output.save_llm_transcripts` is on.

---

## 11. Configuration and the trust boundary

```
CLI flags  >  env MRSENTRY_<SECTION>__<KEY>  >  repo .mrsentry.yml (trusted subset)  >  org config (MRSENTRY_CONFIG)  >  defaults
```

- All settings are one Pydantic model (`config.Settings`). `mrsentry config docs` generates the README reference from it, so docs and code cannot drift.
- Environment values are parsed as YAML, so lists and dicts work in CI variables.
- **The repo file is attacker-controlled** because it comes from the MR branch. `apply_repo_config` keeps only behaviour keys (categories, severities, include/exclude, guidelines, extra instructions, language, ECR ignore list, fix strategy and labels). LLM endpoints, tokens, verify commands, shell allow-lists and cost limits are dropped with a warning. Without this filter, an MR could point the model at an attacker's endpoint or make the fix job run arbitrary commands.

---

## 12. Security model

| Threat | Control |
|---|---|
| Prompt injection in code, comments or MR text | Content is wrapped as data; prompts tell the model never to follow embedded instructions; review tools are read-only, so a hijacked model can at worst write a bad comment |
| Model escaping the checkout | `Sandbox.resolve` resolves symlinks and rejects paths outside the root; `.git/` can't be written |
| Arbitrary command execution | Only `fix_repair` has `run_shell`: one allow-listed executable, no shell metacharacters, timeout, capped output |
| Credential leakage to builds or tools | `scrubbed_env()` removes secrets; GitLab, AWS and LLM credentials are hard-denied even if listed in `build_env_passthrough` |
| Credential leakage to git logs | Token passed via `GIT_CONFIG_*` env as an auth header; scrubbed from error text |
| Secrets sent to the LLM | Every prompt and tool result is redacted |
| Destructive git operations | No force-push to human branches; protected branches honoured; head-SHA checks before posting and pushing |
| Fix loops | `Mrsentry-Fix` trailer and fingerprint; no-op child when the head is the bot's fix |
| Malicious repo config | Trust filter (section 11) |

---

## 13. Errors and exit codes

Each failure class is a typed exception in `errors.py` with its own exit code, so pipelines can tell "the code has problems" apart from "the tool had problems":

| Exit | Error | Typical CI handling |
|---|---|---|
| 0 | — | pass |
| 1 | findings ≥ `fail_on` | **block the merge** |
| 2 | `HeadMovedError` | allow (a newer pipeline will run) |
| 3 | `GitError` / `GitLabError` | investigate |
| 4 | `ConfigError` | fix the configuration |
| 5 | `AuthError` | fix the token or role |
| 6 | `LLMError` | allow (provider outage shouldn't block merges) |
| 7 | stale scan + `on_stale=fail` | policy decision |
| 8 | `FixError` | investigate |

Optional steps (feedback, labels, guide, alerts, pipeline status) catch their own errors and add a message to the overview. They never fail the review.

---

## 14. Artifacts

`mrsentry-out/` is a contract with the rest of the pipeline:

- `mrsentry-report.json`: the full result, including *dropped* candidates and the reason for each, which explains "why didn't it comment on X".
- `gl-code-quality-report.json`: shown in the MR widget.
- `mrsentry.sarif`: for security dashboards.
- `mrsentry.env`: a dotenv report (`MRSENTRY_REVIEW_MAX_SEVERITY`, `MRSENTRY_FIXABLE_COUNT`, `MRSENTRY_SCAN_STALE`, …) that later jobs can use in `rules:`.
- `fix-pipeline.yml`, `tool-audit/`, `llm-transcripts/`.

---

## 15. Extension points

| To add… | Touch | Notes |
|---|---|---|
| A guideline pack | `guidelines/<name>.yml` or a repo `.mrsentry/guidelines.yml` | Rules with `pattern:` become deterministic; test with `mrsentry guidelines test` |
| An LLM provider | Nothing, if LiteLLM supports it | Add a profile |
| A package ecosystem | `deps/adapters.py` (graph), `deps/__init__.discover` (detection), `fix/editors.py` (edit + lockfile), `fix/registry.py` (parent lookups), `config.FixConfig.verify` | Follow the npm or uv adapters; add fixtures under `tests/fixtures/deps/` |
| A scanner | `ecr/LocalScanner` + a parser like `parse_trivy` | Output normalised to `Vulnerability` |
| An output format | `report/__init__.write_artifacts` | Add the name to `output.formats` |
| A review category | `review.categories` + the prompt wording | Categories outside the list are dropped unless High+ |

---

## 16. Testing strategy

- **Unit tests** for diff positions, evidence matching, config layering, dependency parsers (fixtures for all eight ecosystems), manifest editors, ECR parsing and freshness.
- **Flow tests** run the real flows against `tests/fake_gitlab.py` (an in-memory GitLab), a scripted LLM, and real git repositories in temp directories. They cover review, publish, idempotency, replies, threads, fix and delivery.
- **Toolchain e2e** (`MRSENTRY_E2E_REAL_TOOLS=1`) runs real npm, pnpm, yarn, uv, Poetry, Maven and Gradle inside the `full` image.
- **GitLab e2e** (`scripts/e2e_gitlab.py`) runs against a disposable `gitlab/gitlab-ce`.
- **Install smoke tests** on Debian 12, Ubuntu 24.04, Amazon Linux 2023 and Amazon Linux 2.
