# mrsentry

**AI merge-request reviewer for GitLab with full-repository context, plus AWS ECR vulnerability auto-fix.**

- 🧠 **Reviews MRs like a senior engineer.** It clones the repo, reads the code around every change, and uses read-only tools (`read_file`, `grep`, `find_symbol`, `git`) to check claims about other files. Then it posts inline comments on the exact lines and one overview note.
- 🎯 **Precision first.**
  - Every finding must quote the code it refers to, and quotes are checked against the actual line, so hallucinated issues are dropped.
  - A second critic pass removes noise and duplicates.
  - Context lines get correct GitLab positions, so there are no `line_code can't be blank` errors.
- ♻️ **Idempotent.** Re-runs never duplicate comments. Fixed issues get their threads resolved, and the single overview note is updated in place. Files whose diff didn't change are skipped.
- 🔑 **Secret detection.** Keys, tokens, private keys and passwords on added lines become Critical findings with no LLM call, and the comment never repeats the secret. Every prompt and tool result is redacted before it reaches the model.
- 🎫 **Checks the change against the ticket.** GitLab issues the MR closes and Jira tickets named in its title, branch or description go to the reviewer, so it can flag where the change misses what was asked for.
- 🧭 **Reviewer guide.** The overview groups the MR into its key changes and says where a human reviewer should look first, with a Mermaid diagram for larger MRs.
- 💬 **Answers replies.** When someone replies in an mrsentry thread ("why?", "this is intended because…"), the next run answers it. If the reply shows the comment was wrong, mrsentry says so, resolves the thread and doesn't raise it again on that MR.
- 👎 **Learns from reactions.** 👍/👎 on mrsentry comments in the project's recent MRs are read at the start of each run. Kinds of comments the team keeps rejecting stop being posted (below high severity only), and the reviewer is told what the team doesn't want. Nothing is stored: the MR threads are the memory.
- 🏷️ **Labels.** The MR gets `mrsentry::looks-good`, `mrsentry::minor-issues` or `mrsentry::changes-requested`, plus `mrsentry-security` while serious security findings or image CVEs remain, so boards and filters can use them.
- 📣 **Slack / Teams alerts.** Set `MRSENTRY_NOTIFY_WEBHOOK` to a Slack, Teams or generic JSON webhook and you're told about new critical findings and CVEs, once per issue. Scheduled scans send a digest.
- ✍️ **Descriptions for empty MRs (opt-in).** Off by default. With `review.describe: suggest` mrsentry drafts one in the overview (What, Why, How to test), and with `fill` it writes it into the MR, but never replaces what the author wrote.
- 💻 **Local review.** `mrsentry review --local` runs the same review on your branch before you push: your commits, uncommitted edits and new files against the base branch, printed in the terminal (or as JSON/Markdown). `mrsentry hook install` adds a pre-push or pre-commit hook that blocks only on findings, never because the review couldn't run.
- 🧵 **Reviewer-thread check.** Optionally checks each open thread a person started against the code changed since the comment, and lists the ones that still look unaddressed. As a merge gate (`mrsentry threads`), it fails the job until they are fixed. It never resolves people's threads.
- 🔐 **ECR-aware security.**
  - Pulls High/Critical findings and detects how each repository is scanned: basic or enhanced (Amazon Inspector), and scan-on-push or continuous.
  - Detects stale results and re-scans, or falls back to Trivy/Grype.
  - Maps every CVE to the direct or transitive dependency that brings it in (Maven, Gradle, npm, pnpm, yarn, Poetry, uv, pip).
- 🛠️ **Auto-fix.**
  - Prefers bumping the direct parent, otherwise pins the transitive dependency (`dependencyManagement`, Gradle `constraints`, npm `overrides`/yarn `resolutions`/pnpm overrides, Poetry/uv constraints, requirements pins).
  - Regenerates lockfiles and confirms the vulnerable version is gone.
  - Runs your build/tests. If the upgrade breaks the build, the AI repairs the code.
  - Opens a new MR or pushes into the existing MR.
- 🔌 **Any LLM.** Amazon Bedrock, Azure OpenAI, Anthropic, OpenAI, a LiteLLM proxy, or any OpenAI-compatible server (vLLM, Ollama, LM Studio), through [LiteLLM](https://docs.litellm.ai/). Named profiles, per-task models, fallbacks and cost limits.
- 📦 **Easy to install.** A standalone binary you unpack and put on your `PATH` (Linux and macOS, no Python needed), an installer that works from your own copy of this repo, `uv`/`pipx` straight from git, or the `slim` and `full` Docker images.

---

## Contents

1. [Quick start](#quick-start)
2. [Use cases](#use-cases)
3. [Installation](#installation)
4. [How it works](#how-it-works)
5. [GitLab CI setup](#gitlab-ci-setup)
6. [LLM providers](#llm-providers)
7. [ECR scanning modes & freshness](#ecr-scanning-modes--freshness)
8. [Vulnerability fixing](#vulnerability-fixing)
9. [Commands](#commands)
10. [Configuration](#configuration) and the [full parameter reference](#parameter-reference)
11. [Security model](#security-model)
12. [Outputs & exit codes](#outputs--exit-codes)
13. [Troubleshooting](#troubleshooting)
14. [Development](#development)

---

## Quick start

```bash
git clone https://gitlab.example.com/platform/mrsentry.git
sh mrsentry/install.sh                      # or your own mirror of this repo

export GITLAB_TOKEN=glpat-xxxx                   # bot token: api + write_repository
export ANTHROPIC_API_KEY=sk-ant-xxxx             # or any provider, see below
mrsentry review --mr-url https://gitlab.example.com/group/app/-/merge_requests/42 --dry-run
```

Drop `--dry-run` to post. Add `--image <ecr-repo>` to `mrsentry run mr` to include container vulnerabilities.

**Before you push**, review your own branch locally (no GitLab token needed, only the LLM):

```bash
mrsentry review --local                  # commits + uncommitted + new files vs origin/main, printed in the terminal
mrsentry review --local --staged         # only what you're about to commit
mrsentry hook install                    # pre-push hook: blocks on high+ findings (git push --no-verify skips)
```

## Use cases

Each one has a diagram, the pipeline code, the command and its settings on the [Use cases page](https://mrsentry.devops-monk.com/docs/use-cases.html).

| Use case | Turn it on with |
|---|---|
| [Review every merge request](https://mrsentry.devops-monk.com/docs/use-cases.html#review) | `include:` the CI template |
| [Block merges on serious findings](https://mrsentry.devops-monk.com/docs/use-cases.html#gate) | `MRSENTRY_OUTPUT__FAIL_ON: high` + `allow_failure: {exit_codes: [2, 6]}` |
| [Review before you push](https://mrsentry.devops-monk.com/docs/use-cases.html#local) | `mrsentry review --local`, `mrsentry hook install` |
| [Fix image CVEs inside the MR](https://mrsentry.devops-monk.com/docs/use-cases.html#mr-fix) | `MRSENTRY_ECR_IMAGE` (+ `MRSENTRY_AWS_ROLE_ARN`) |
| [Nightly fix merge request](https://mrsentry.devops-monk.com/docs/use-cases.html#nightly) | a pipeline schedule |
| [Report CVEs without changing code](https://mrsentry.devops-monk.com/docs/use-cases.html#cve-report) | `mrsentry ecr status`, `mrsentry scan --fail-on critical` |
| [Make sure reviewer comments are addressed](https://mrsentry.devops-monk.com/docs/use-cases.html#threads) | `MRSENTRY_REVIEW__HUMAN_THREADS: report`, or a `mrsentry threads` job |
| [Check the change against its ticket](https://mrsentry.devops-monk.com/docs/use-cases.html#tickets) | on for GitLab issues; `JIRA_URL` + `JIRA_API_TOKEN` for Jira |
| [Enforce your team's rules](https://mrsentry.devops-monk.com/docs/use-cases.html#guidelines) | `.mrsentry/guidelines.yml`, `mrsentry guidelines test` |
| [Alert Slack or Teams](https://mrsentry.devops-monk.com/docs/use-cases.html#alerts) | `MRSENTRY_NOTIFY_WEBHOOK` |

## Installation

| Method | Command |
|---|---|
| Standalone binary, no Python needed (Linux amd64/arm64 with glibc 2.26+, macOS arm64/amd64) | `tar -xzf mrsentry-0.1.2-linux-amd64.tar.gz -C /opt && ln -sf /opt/mrsentry/mrsentry /usr/local/bin/mrsentry` |
| Clone + installer (Debian/Ubuntu/AL2/AL2023/RHEL/macOS) | `git clone https://gitlab.example.com/platform/mrsentry.git && sh mrsentry/install.sh` |
| uv, from git | `uv tool install git+https://gitlab.example.com/platform/mrsentry.git@v0.1.2` |
| pipx, from git | `pipx install git+https://gitlab.example.com/platform/mrsentry.git@v0.1.2` |
| Installer without a clone | `curl -fsSL https://mrsentry.devops-monk.com/install.sh \| MRSENTRY_REPO=<git url> MRSENTRY_VERSION=v0.1.2 sh` |
| Docker (review + scan) | `docker build -f docker/Dockerfile --target slim -t mrsentry:slim .` |
| Docker (everything: JDK17, Maven, Gradle, Node 20 + pnpm/yarn, Poetry, uv, Trivy) | `docker build -f docker/Dockerfile --target full -t mrsentry:full .` |

**Installer variables:**

| Variable | Default | Meaning |
|---|---|---|
| `MRSENTRY_BINARY` | — | Prebuilt bundle (URL or path; `{os}`/`{arch}` filled in) to unpack instead of building from source. |
| `MRSENTRY_BINARY_HEADER` | — | Header for a private download, e.g. `PRIVATE-TOKEN: …`. Never printed. |
| `MRSENTRY_LIB_DIR` | `/opt/mrsentry` (root) or `~/.local/share/mrsentry` | Where the bundle is unpacked. |
| `MRSENTRY_REPO` | — | Git repository to install from when not run from a clone (https, or `ssh://` for private repos). |
| `MRSENTRY_VERSION` | default branch | Tag or branch of `MRSENTRY_REPO`, e.g. `v0.1.2`. |
| `MRSENTRY_SOURCE` | the clone, or `MRSENTRY_REPO` | Anything uv can install instead: a source directory, a wheel URL/path, or `mrsentry==0.1.2` with an internal index. |
| `MRSENTRY_INDEX_URL` | — | Extra index: internal PyPI, Nexus, Artifactory or the GitLab PyPI registry. |
| `MRSENTRY_SHA256` | — | Expected checksum of a wheel source, verified before install. |
| `MRSENTRY_EXTRAS` | — | E.g. `treesitter` for AST-accurate context extraction. |
| `MRSENTRY_PYTHON` | `3.12` | Python that uv provisions. The distro Python version doesn't matter: AL2 ships 3.7, AL2023 ships 3.9. |
| `MRSENTRY_INSTALL_DIR` | `/usr/local/bin` (root) or `~/.local/bin` | Where the `mrsentry` command is linked. |

Build the binary with `sh packaging/build-binary.sh`, or in Docker on Amazon Linux 2 so it runs on glibc 2.26+. The project CI builds it and, on tags, uploads it to the GitLab package registry.

On glibc older than 2.28 (Amazon Linux 2), the installer automatically resolves dependencies to versions that ship binary wheels, so no Rust or C toolchain is needed.

Verify with `mrsentry doctor`. It checks tools, GitLab token scopes and project access, LLM reachability, and AWS identity plus ECR scanning configuration.

## How it works

```
MR pipeline ─▶ mrsentry run mr
   │  1. load MR (diff version SHAs, paginated diffs; GitLab-truncated files re-diffed locally)
   │  2. reuse CI checkout or clone (token via http.extraHeader, never in URLs) at the exact MR head
   │  3. ECR: detect scan profile → fetch findings → freshness check → rescan / local Trivy if stale
   │  4. map CVEs to dependency paths (lockfiles + mvn/gradle trees)
   │  5. review: risky files first → chunk to token budget → annotated diffs + enclosing functions +
   │     imports + repo guidelines → agent verifies with tools → evidence check → critic pass
   │  6. publish: draft notes + bulk publish (single notification), fallbacks text→file→overview,
   │     resolve fixed threads, upsert overview (review + security), write artifacts
   └─ 7. write fix-pipeline.yml ─▶ child pipeline: mrsentry fix --mode existing-mr (only if fixable)

Scheduled pipeline ─▶ mrsentry run scheduled   (no review)
      scan latest image → map → fix → verify → open/refresh ONE fix MR per CVE set, close superseded ones
```

## GitLab CI setup

1. **Create a bot token.** Use a project or group access token, or a bot user's personal access token. Scopes: `api` and `write_repository`; role Developer or higher. `CI_JOB_TOKEN` cannot post notes or push.
2. **Add CI/CD variables (masked):**
   - The GitLab token. An existing `GITLAB_TOKEN` variable works as-is. `MRSENTRY_GITLAB_TOKEN` wins if both are set. If your company uses a different name, set `gitlab.token_env: YOUR_VAR` (or the `MRSENTRY_GITLAB__TOKEN_ENV` variable).
   - LLM credentials, e.g. `ANTHROPIC_API_KEY` or `AZURE_OPENAI_API_KEY`, or use Bedrock through the AWS role
   - Optionally `MRSENTRY_CONFIG` as a *file* variable holding your org config
   - Optionally `MRSENTRY_AWS_ROLE_ARN` for GitLab OIDC → AWS
3. **Include the template:**

```yaml
include:
  - project: platform/mrsentry
    ref: v0.1.2                          # a release tag
    file: templates/ci/mrsentry.gitlab-ci.yml

variables:
  MRSENTRY_IMAGE: registry.example.com/platform/mrsentry:full
  MRSENTRY_ECR_IMAGE: 123456789012.dkr.ecr.eu-west-1.amazonaws.com/orders-service   # enables scan + fix
  MRSENTRY_FIX_WHEN: on_success        # or manual: a human clicks before the fix is pushed
```

   To block merges on findings, set `MRSENTRY_OUTPUT__FAIL_ON: high` and override `mrsentry:review` with `allow_failure: {exit_codes: [2, 6]}`, so a moved MR head or an LLM outage doesn't block anyone. Then enable *Pipelines must succeed*.

   If the generated child fix job needs your runner setup, set `MRSENTRY_CHILD_TAGS`, `MRSENTRY_CHILD_BEFORE_SCRIPT`, `MRSENTRY_CHILD_INCLUDE` (an `include:` entry) or `MRSENTRY_CHILD_EXTENDS` (a hidden job to extend).

   The jobs run in the `test` stage. To use another stage, override it in your `.gitlab-ci.yml` (`.mrsentry:base: { stage: security }` and `mrsentry:fix: { stage: security }`).

4. **For periodic auto-fix MRs**, create a pipeline schedule (CI/CD → Schedules), e.g. nightly. Set `MRSENTRY_SCHEDULED_FIX=true` (the default).

**What runs where:**

| Pipeline | Job | Does |
|---|---|---|
| `merge_request_event` | `mrsentry:review` | AI review, ECR scan, overview note, Code Quality report, `fix-pipeline.yml`. |
| `merge_request_event` | `mrsentry:fix` (child) | Pushes a dependency-fix commit into the MR. It reuses the parent's scan report, so the child needs no AWS credentials. It is skipped when nothing is fixable or the head is already the bot's fix (loop guard). |
| `schedule` | `mrsentry:scheduled-fix` | No review. Scans the latest image and opens or refreshes one fix MR. |

**Why a child pipeline?** GitLab evaluates `rules:` when the pipeline is created, so a job can't be enabled by a previous job's result. mrsentry writes the fix job into a dynamic child pipeline only when there is something to fix.

**AWS credentials.** The standard boto3 chain is used: GitLab OIDC (`id_tokens` + `MRSENTRY_AWS_ROLE_ARN`), runner instance profile, IRSA, SSO, or `AWS_*` variables. Least-privilege IAM:

```json
{"Effect": "Allow", "Resource": "*", "Action": [
  "ecr:DescribeImages", "ecr:DescribeImageScanFindings", "ecr:DescribeRepositories",
  "ecr:GetRegistryScanningConfiguration", "ecr:BatchGetRepositoryScanningConfiguration",
  "ecr:StartImageScan",
  "ecr:GetAuthorizationToken", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer",
  "bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]}
```

The last two `ecr:` lines are needed only for local Trivy/Grype fallback scans. The `bedrock:` actions are needed only if you use Bedrock.

## LLM providers

Profiles are LiteLLM model strings. Keys are always read from environment variables named by `api_key_env`; they are never written to files.

```yaml
llm:
  profiles:
    default:   { model: "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0", aws_region: us-east-1 }
    azure:     { model: "azure/my-gpt4o-deployment", api_base: "https://my-res.openai.azure.com",
                 api_version: "2024-10-21", api_key_env: AZURE_OPENAI_API_KEY }
    anthropic: { model: "anthropic/claude-sonnet-4-5", api_key_env: ANTHROPIC_API_KEY }
    openai:    { model: "openai/gpt-4.1", api_key_env: OPENAI_API_KEY }
    proxy:     { model: "litellm_proxy/claude-sonnet", api_base: "https://litellm.internal", api_key_env: LITELLM_KEY }
    local:     { model: "openai/qwen2.5-coder-32b", api_base: "http://vllm:8000/v1", api_key_env: VLLM_KEY }
    glm:       { model: "zai/glm-4.6", api_key_env: ZAI_API_KEY }
  roles: { review: default, summarize: azure, fix_repair: default }   # per-task model
  fallbacks: [proxy]                                                  # tried on errors/rate limits
  max_cost_usd_per_run: 5
```

- **Quick override:** `--model azure/my-deployment`, or set `MRSENTRY_MODEL`.
- **Azure with no config:** when `AZURE_OPENAI_API_ENDPOINT`, `AZURE_OPENAI_API_KEY` and `AZURE_OPENAI_API_DEPLOYMENT_NAME` are set and nothing else names a model, they become the default profile (`AZURE_OPENAI_API_VERSION` optional).
- **GLM (Z.ai):** use the `zai/` provider as in the `glm` profile above (`--model zai/glm-4.6`). For a self-hosted or gateway GLM, use the OpenAI-compatible form: `{ model: "openai/glm-4.6", api_base: "https://<endpoint>/v1", api_key_env: GLM_KEY }`. Check model IDs against Z.ai's current catalogue. The model must support function calling, because the reviewer uses tools.
- **Structured output:** uses forced tool calls, with a JSON fallback for models without tool support. Results are validated with pydantic and get one self-repair round-trip.
- **Cost and tokens:** reported in every overview note.

## ECR scanning modes & freshness

Teams configure ECR differently, so mrsentry reads the **effective** configuration for each repository. It checks the registry scanning rules, then the per-repository applied filters, then the legacy `scanOnPush` setting. It then decides how far to trust the findings:

| Scan type | Frequency | Fresh when | If stale |
|---|---|---|---|
| Enhanced (Inspector) | Continuous | Always (Inspector re-evaluates on new CVEs), unless `SCAN_ELIGIBILITY_EXPIRED` | `local` scan |
| Enhanced (Inspector) | On push | Last scan is younger than `ecr.freshness_max_age` | Can't be re-triggered → `local` (Trivy/Grype), `warn` or `fail` |
| Basic | On push / manual | Last scan is younger than `ecr.freshness_max_age` | `StartImageScan` (at most once per image per 24h), then `local` if that isn't possible |

- Control the behaviour with `ecr.on_stale: rescan | local | warn | fail`.
- **Basic scanning** mostly covers OS packages. Use enhanced scanning (or the local fallback) for application dependencies.
- `mrsentry ecr status --image <repo>` prints the scan type, frequency, matched filter, last scan time and a freshness verdict.
- Every report states the scan profile and whether the data was stale, so teams on scan-on-push always know how old the data is.
- **Choosing the image:** pass `repo:tag`, `repo@sha256:…` or a full ECR URI. Without a tag, `ecr.tag_strategy` decides: `latest-pushed` (default) or `semver`, optionally filtered by `ecr.tag_filter`.
- **Accepted risks:** list them in `ecr.ignore` with a `reason` and optional `expires`.

## Vulnerability fixing

| Ecosystem | Direct dependency | Transitive dependency | Lockfile regenerated with |
|---|---|---|---|
| Maven | literal `<version>` or `${property}` | `<dependencyManagement>` entry (overrides parent/BOM) | — (resolved by `mvn dependency:tree` during verification) |
| Gradle | literal coordinates or `libs.versions.toml` | `dependencies { constraints { … because("CVE…") } }` | `gradle dependencies --write-locks` when the project has a `gradle.lockfile` |
| npm | `package.json` range, keeping the operator | `overrides` | `npm install --package-lock-only` |
| yarn | ″ | `resolutions` | `yarn install` (v1) / `--mode update-lockfile` (berry) |
| pnpm | ″ | `pnpm.overrides` | `pnpm install --lockfile-only` |
| Poetry | constraint in `pyproject.toml` | explicit lower bound | `poetry lock` |
| uv | `project.dependencies` | `tool.uv.constraint-dependencies` | `uv lock --upgrade-package` |
| pip | `==` pin in requirements | added pin | — |

1. **Strategy** `prefer-direct-upgrade` (default): checks registry metadata (Maven Central/npm/PyPI, or `fix.registry_mirrors`) for the smallest newer version of the *direct parent* that pulls in a fixed version. If none exists, or verification shows the parent bump didn't help, it pins.
2. **Version choice:** the smallest fixed version on the installed major line. Major upgrades only happen with `fix.allow_major_upgrades: true`.
3. **Verification:** dependency graphs are re-resolved and every target must be at a fixed version. Then the commands in `fix.verify` run per ecosystem.
4. **LLM repair:** if verification commands fail, the `fix_repair` model gets `read_file`/`grep`/`edit_file`/`run_shell` tools. `run_shell` re-runs only the failing verify commands (`fix.shell_mode`), with a scrubbed env and, where bubblewrap works, inside an offline sandbox (`fix.sandbox`). The model may not revert the upgrade, and the loop is bounded by `fix.max_repair_iterations`.
5. **Delivery:**
   - `new-mr`: branch `mrsentry/vuln-fix/<image>-<fingerprint>`, one MR per CVE set; re-runs refresh it and supersede older ones. Unverified MRs open as Draft with the `mrsentry::needs-human` label.
   - `existing-mr`: a fast-forward commit on the MR source branch (no force push), after a head-SHA check. Fork MRs get the patch as a comment. If the source branch is protected, a fix MR targeting it is opened instead.
   - Commits carry a `Mrsentry-Fix: <fingerprint>` trailer, which is the loop guard.

## Scanning source dependencies with OSV-Scanner (built in)

```bash
mrsentry tools install osv-scanner        # optional: --source-scan installs it on first use
mrsentry scan --source-scan --repo-path .
mrsentry fix  --source-scan --mode new-mr
```

`--source-scan` runs [OSV-Scanner](https://google.github.io/osv-scanner/) over the checkout (lockfiles, manifests, SBOMs)
and feeds the findings to the same fixer as ECR findings. No ECR image or AWS access is needed. The download is a pinned
release whose sha256 is hard-coded in mrsentry, so a swapped asset is rejected; it lands in `~/.cache/mrsentry/bin`
(`MRSENTRY_BIN_DIR`). A system `osv-scanner` on `PATH` is used first. Set `MRSENTRY_NO_AUTO_INSTALL=1` to forbid the
download (the `full` Docker image already contains it). OSV-Scanner sends package names and versions, not source code,
to api.osv.dev. Gradle projects need a `gradle.lockfile` (turn on dependency locking).

## Using a report from another scanner (OSV-Scanner, Trivy, Grype)

`mrsentry scan` and `mrsentry fix` accept `--scan-report <file>` (or `MRSENTRY_SCAN_REPORT`) instead of querying ECR. The
format is detected from the JSON. Supported: **OSV-Scanner** (`osv-scanner scan --format json`), **Trivy**
(`--format json`), **Grype** (`-o json`) and mrsentry's own `mrsentry-report.json`. SARIF is rejected on purpose: it has
no package, version or fixed-version fields, so a fix cannot be derived from it.

```bash
osv-scanner scan --format json --output osv.json -L gradle.lockfile -L package-lock.json
mrsentry fix --mode new-mr --scan-report osv.json
```

The same `ecr.min_severity`, `ecr.include_os_packages` and `ecr.ignore` rules apply to imported reports. OSV severity is
the advisory group's score when present, otherwise its label, otherwise `medium`. Gradle projects need a
`gradle.lockfile` (turn on dependency locking) or OSV-Scanner has nothing to read.

## Measuring and tuning reviews

**Eval cases.** Write what a good review must (or must not) say, then score the reviewer against it. A case is a code
snippet plus expectations; see [`docs/examples/evals/design.yml`](docs/examples/evals/design.yml).

```yaml
cases:
  - name: type-string if-chain should be flagged
    file_path: src/main/java/Pricing.java
    code: |
      ...
    expect: {find: true, min_severity: low, keywords: [strategy, polymorph], rule: ""}
  - name: clean code is left alone
    file_path: src/main/java/Money.java
    code: |
      ...
    expect: {find: false, min_severity: high}
```

`mrsentry eval .mrsentry/evals` runs them through the real reviewer and prints **recall** (positive cases caught) and
**clean** (clean cases left alone), plus token cost. Use `--min-recall` / `--min-clean` as a CI gate when you change a
prompt, rule pack or model. `--no-ai` runs only cases marked `via: rule` or `via: secret` (decided by a pattern rule or
the secret scan, no model call, no cost) and requires all of them to pass, so it is a free gate for your rule packs.

**Rule metadata and triggers.** Rules can carry `owner`, `version`, `tags` and `keywords`. A rule with `keywords` is
sent to the model only for files whose added lines contain one of them, so prompts stay small as packs grow. Keywords
never switch off a deterministic `pattern`. `mrsentry guidelines list` shows what is active.

**Shared rule packs.** `review.guidelines` accepts `https://host/pack.yml#sha256=<hex>`. The pin is mandatory and
checked, and plain `http://` is refused, because the pack's text goes into the model's prompt. A changed file fails the
run until someone reviews it and updates the pin; an unreachable one is skipped with a warning.

**Review order.** Files are reviewed riskiest first: a sensitive path (auth, crypto, SQL, handlers...) and risky added
code (command execution, deserialisation, string-built SQL, secrets, crypto, unsafe HTML) both raise a file's rank. The
order is logged, so under a token budget the files that matter are reviewed.

**Metrics.** Every review run writes `mrsentry-metrics.json` next to the other artifacts (duration, files, findings by
severity, origin and rule, dropped findings, tokens, cost). `mrsentry metrics <dir-or-files>` rolls many runs up.

**IDE agents.** `mrsentry mcp` serves `review` and `rules` over stdio. In Claude Code:
`claude mcp add mrsentry -- mrsentry mcp`.

## Commands

```
mrsentry review     --mr-url URL | --project P --mr N   [--dry-run] [--full] [--fail-on high] [--model M] [--instructions-file F]
mrsentry scan       --image REPO[:TAG|@DIGEST] [--repo-path .] [--min-severity high] [--on-stale rescan]
mrsentry fix        --image ... | --scan-report FILE   --mode new-mr|existing-mr [--mr N] [--target-branch B]
                    [--allow-major] [--no-llm-repair] [--draft] [--dry-run]
mrsentry run mr          [--image ...] [--fix-when on_success|manual] [--child-image IMG]
mrsentry run scheduled   --image ... [--target-branch B]
mrsentry ecr status      --image ...
mrsentry doctor          [--offline] [--no-llm]
mrsentry review --local  [--base origin/main] [--staged] [--format pretty|json|markdown] [--fail-on high]
mrsentry hook install    [--type pre-push|pre-commit] [--fail-on high] [--force]   # and: mrsentry hook uninstall
mrsentry threads         --mr-url URL            # exit 1 if open reviewer threads look unaddressed (merge gate)
mrsentry clear           --mr-url URL            # remove all mrsentry notes/drafts from an MR
mrsentry guidelines test [--repo-dir .]        # check pattern rules against their bad/good examples (no LLM)
mrsentry guidelines list [--repo-dir .]        # active rules with owner, version, tags and keyword triggers
mrsentry eval  [PATH] [--no-ai] [--min-recall 0.8] [--min-clean 0.9]   # score the reviewer against hand-written cases
mrsentry metrics PATH...  [--json]              # roll up mrsentry-metrics.json files: time, tokens, cost, findings
mrsentry mcp                                    # stdio MCP server (tools: review, rules) for IDE agents
mrsentry tools install osv-scanner
mrsentry scan|fix --source-scan | --scan-report FILE   # OSV-Scanner on the checkout, or a Trivy/Grype/OSV report
mrsentry config show | validate | init | docs [--readme README.md [--check]]
```

In CI, `CI_SERVER_URL`, `CI_PROJECT_ID` and `CI_MERGE_REQUEST_IID` are picked up automatically.

## Configuration

**Precedence:** CLI flags > environment (`MRSENTRY_<SECTION>__<KEY>`) > repo `.mrsentry.yml` (trusted keys only) > org config (`--config` / `MRSENTRY_CONFIG`) > defaults.

- **Environment values** are parsed as YAML, e.g. `MRSENTRY_REVIEW__EXCLUDE='["**/gen/**"]'` or `MRSENTRY_REVIEW__MAX_INLINE_COMMENTS=10`.
- **GitLab token lookup:** `MRSENTRY_GITLAB_TOKEN`, then `gitlab.token_env` (any variable name you choose), then `GITLAB_TOKEN`. Whichever variable holds it is always hidden from build/test subprocesses.
- **Linked issues:** GitLab issues come from the MR's `closes_issues` and a branch named like `12-add-login`. For Jira, set `JIRA_URL` and `JIRA_API_TOKEN` (and `JIRA_USER` with an email on Jira Cloud; without it the token is sent as a Server/Data Center personal access token). Limit lookups with `issues.jira_projects`, and add acceptance-criteria fields with `issues.jira_fields`.
- **Starter file:** `mrsentry config init` writes an annotated example (`mrsentry.yml`).
- **Repo-level `.mrsentry.yml`:** this file comes from the MR branch, so the MR author controls it. It may only set review/fix *behaviour*: `review.{categories, min_severity, min_confidence, max_inline_comments, include, exclude, guidelines, extra_instructions, language, suggestions, skip_draft_mr, post_lgtm}`, `ecr.{min_severity, ignore, include_os_packages}` and `fix.{strategy, allow_major_upgrades, labels, draft_mr}`. LLM endpoints, tokens, verify commands and cost limits are ignored there, with a warning.
- **Team guidelines:** add `.mrsentry/guidelines.yml`. Rules have an id, severity, category, file globs, description and bad/good examples, and findings cite the rule id. Bundled packs: `general`, `java`, `python`, `typescript`. Same-id rules override them, and `disabled: true` turns a rule off. A rule with a `pattern:` (regex) is also matched on every added line, so a hit is reported with certainty and without an LLM call; `mrsentry guidelines test` checks each pattern against the rule's own `bad` and `good` examples. Conventions in `AGENTS.md`, `CONTRIBUTING.md` and `.mrsentry/REVIEW.md` are also read.
- **Instructions file:** `mrsentry review` and `mrsentry run mr` take `--instructions-file <path>` (or `MRSENTRY_INSTRUCTIONS_FILE`). Its contents are appended to `review.extra_instructions`, so one file applies to every review the command runs. A file inside the repo comes from the MR branch, so the author can edit it; keep it in a separate CI repo or a CI file variable if the rules must be fixed.

### Parameter reference

<!-- config-reference:start -->
| Key | Env var | Type | Default | Description |
|---|---|---|---|---|
| `gitlab.url` | `MRSENTRY_GITLAB__URL` | str |  | GitLab base URL, e.g. https://gitlab.example.com. Defaults to $CI_SERVER_URL. |
| `gitlab.token` | `MRSENTRY_GITLAB__TOKEN` | str |  | Bot token (project/group access token or PAT) with `api` + `write_repository`. Prefer env MRSENTRY_GITLAB_TOKEN. CI_JOB_TOKEN cannot post notes. |
| `gitlab.token_env` | `MRSENTRY_GITLAB__TOKEN_ENV` | str |  | Name of the env var holding the token, if your CI already uses its own (e.g. `COMPANY_GITLAB_TOKEN`). Default lookup: MRSENTRY_GITLAB_TOKEN, then GITLAB_TOKEN. |
| `gitlab.verify_ssl` | `MRSENTRY_GITLAB__VERIFY_SSL` | bool | `true` | Verify TLS certificates. |
| `gitlab.ca_bundle` | `MRSENTRY_GITLAB__CA_BUNDLE` | str |  | Path to a custom CA bundle for self-managed GitLab. |
| `gitlab.timeout_s` | `MRSENTRY_GITLAB__TIMEOUT_S` | float | `30.0` | HTTP timeout in seconds. |
| `gitlab.max_retries` | `MRSENTRY_GITLAB__MAX_RETRIES` | int | `4` | Retries on 429/5xx with exponential backoff. |
| `gitlab.project` | `MRSENTRY_GITLAB__PROJECT` | str |  | Project id or path (group/name). Defaults to $CI_PROJECT_ID. |
| `gitlab.mr_iid` | `MRSENTRY_GITLAB__MR_IID` | int | `0` | Merge request IID. Defaults to $CI_MERGE_REQUEST_IID. |
| `llm.profiles` | `MRSENTRY_LLM__PROFILES` | dict | `{"default": {"model": "anthropic/claude-sonnet-4-5", "api_base": "", "api_key_env": "", "api_version": "", "aws_region": "", "temperature": 0.1, "max_tokens": 16384, "timeout_s": 180.0, "extra": {}}}` | Named model profiles. |
| `llm.roles.review` | `MRSENTRY_LLM__ROLES__REVIEW` | str | `"default"` | Profile used for the main review pass. |
| `llm.roles.summarize` | `MRSENTRY_LLM__ROLES__SUMMARIZE` | str | `"default"` | Profile used for the critic pass, the reviewer guide and MR description, replies in mrsentry threads, and reviewer-thread checks. |
| `llm.roles.fix_repair` | `MRSENTRY_LLM__ROLES__FIX_REPAIR` | str | `"default"` | Profile used for repairing builds broken by dependency bumps. |
| `llm.fallbacks` | `MRSENTRY_LLM__FALLBACKS` | list |  | Profiles tried in order when a call fails. |
| `llm.max_retries` | `MRSENTRY_LLM__MAX_RETRIES` | int | `3` | Retries per call (rate limits, transient errors). |
| `llm.progress_interval_s` | `MRSENTRY_LLM__PROGRESS_INTERVAL_S` | float | `30.0` | While one model call is in flight, log a 'still waiting' line this often so a slow call does not look like a hang. 0 turns it off. |
| `llm.max_cost_usd_per_run` | `MRSENTRY_LLM__MAX_COST_USD_PER_RUN` | float | `5.0` | Abort further LLM calls once estimated cost exceeds this. |
| `llm.input_token_budget` | `MRSENTRY_LLM__INPUT_TOKEN_BUDGET` | int | `600000` | Total input-token budget for one review run. |
| `review.enabled` | `MRSENTRY_REVIEW__ENABLED` | bool | `true` | Run the AI code review step. |
| `review.categories` | `MRSENTRY_REVIEW__CATEGORIES` | list | `["bug", "security", "performance", "reliability", "maintainability", "testing"]` | Review categories the model may report. |
| `review.min_severity` | `MRSENTRY_REVIEW__MIN_SEVERITY` | Severity | `"medium"` | Lowest severity posted as an inline comment. |
| `review.min_confidence` | `MRSENTRY_REVIEW__MIN_CONFIDENCE` | float | `0.6` | Drop findings with model confidence below this (0-1). |
| `review.max_inline_comments` | `MRSENTRY_REVIEW__MAX_INLINE_COMMENTS` | int | `25` | Cap on inline comments per run (highest severity first). |
| `review.include` | `MRSENTRY_REVIEW__INCLUDE` | list | `["**"]` | Glob patterns of files to review. |
| `review.exclude` | `MRSENTRY_REVIEW__EXCLUDE` | list | `["**/*.lock", "**/package-lock.json", "**/pnpm-lock.yaml", "**/yarn.lock", "**/*.min.js", "**/*.map", "**/dist/**", "**/build/**", "**/generated/**", "**/vendor/**", "**/*.snap", "**/*.svg", "**/*.png", "**/*.jpg"]` | Glob patterns of files to skip. |
| `review.max_file_diff_lines` | `MRSENTRY_REVIEW__MAX_FILE_DIFF_LINES` | int | `1500` | Files with larger diffs are reviewed hunk-group by hunk-group. |
| `review.unit_token_target` | `MRSENTRY_REVIEW__UNIT_TOKEN_TARGET` | int | `8000` | Approximate input tokens per review unit (chunk size). |
| `review.concurrency` | `MRSENTRY_REVIEW__CONCURRENCY` | int | `4` | Parallel review units. |
| `review.agent.enabled` | `MRSENTRY_REVIEW__AGENT__ENABLED` | bool | `true` | Let the model call read-only repo tools to verify findings. |
| `review.agent.max_steps` | `MRSENTRY_REVIEW__AGENT__MAX_STEPS` | int | `12` | Max tool-calling rounds per review unit. |
| `review.agent.tool_timeout_s` | `MRSENTRY_REVIEW__AGENT__TOOL_TIMEOUT_S` | int | `20` | Timeout for a single tool call. |
| `review.agent.max_tool_output_chars` | `MRSENTRY_REVIEW__AGENT__MAX_TOOL_OUTPUT_CHARS` | int | `20000` | Truncate tool output beyond this many characters. |
| `review.summarizer` | `MRSENTRY_REVIEW__SUMMARIZER` | bool | `true` | Run a critic pass that removes noise and duplicates. |
| `review.incremental` | `MRSENTRY_REVIEW__INCREMENTAL` | bool | `true` | Skip files whose diff is identical to the last reviewed one. |
| `review.suggestions` | `MRSENTRY_REVIEW__SUGGESTIONS` | bool | `true` | Emit GitLab ```suggestion``` blocks when safe. |
| `review.comment_style` | `MRSENTRY_REVIEW__COMMENT_STYLE` | Literal | `"bullets"` | How review comments and the summary are written: bullets (short points: problem, impact, fix) or prose (paragraphs). |
| `review.guidelines` | `MRSENTRY_REVIEW__GUIDELINES` | list | `["bundled:general", "bundled:java", "bundled:python", "bundled:typescript", "repo:.mrsentry/guidelines.yml"]` | Guideline packs: `bundled:<name>`, `repo:<path>` or an absolute path. |
| `review.extra_instructions` | `MRSENTRY_REVIEW__EXTRA_INSTRUCTIONS` | str |  | Free-text team instructions appended to the prompt. |
| `review.language` | `MRSENTRY_REVIEW__LANGUAGE` | str | `"English"` | Language used for comments. |
| `review.skip_draft_mr` | `MRSENTRY_REVIEW__SKIP_DRAFT_MR` | bool | `false` | Skip MRs marked Draft. |
| `review.resolve_fixed` | `MRSENTRY_REVIEW__RESOLVE_FIXED` | bool | `true` | Resolve bot threads whose finding no longer reproduces. |
| `review.post_lgtm` | `MRSENTRY_REVIEW__POST_LGTM` | bool | `true` | Post an overview note even when there are no findings. |
| `review.human_threads` | `MRSENTRY_REVIEW__HUMAN_THREADS` | Literal | `"off"` | Check open reviewer threads against the current code: report lists the unaddressed ones in the overview; fail also exits 1. Never resolves them. |
| `review.max_human_threads` | `MRSENTRY_REVIEW__MAX_HUMAN_THREADS` | int | `30` | Most reviewer threads checked per run (one LLM call each). |
| `review.secrets` | `MRSENTRY_REVIEW__SECRETS` | bool | `true` | Flag secrets on added lines as critical findings (no LLM). Secrets are always redacted from text sent to the model. |
| `review.replies` | `MRSENTRY_REVIEW__REPLIES` | bool | `true` | Answer people's replies in mrsentry threads on the next run, and concede (and resolve) when the reply shows the comment was wrong. |
| `review.max_replies` | `MRSENTRY_REVIEW__MAX_REPLIES` | int | `10` | Most replies answered per run (one LLM call each). |
| `review.feedback.enabled` | `MRSENTRY_REVIEW__FEEDBACK__ENABLED` | bool | `true` | Learn from 👍/👎 on mrsentry comments in recent MRs: drop kinds of comments the team keeps rejecting (below high severity) and tell the reviewer about them. |
| `review.feedback.lookback_days` | `MRSENTRY_REVIEW__FEEDBACK__LOOKBACK_DAYS` | int | `90` | Read MRs updated in the last N days. |
| `review.feedback.max_mrs` | `MRSENTRY_REVIEW__FEEDBACK__MAX_MRS` | int | `20` | Most recent MRs read per run. |
| `review.feedback.max_comments` | `MRSENTRY_REVIEW__FEEDBACK__MAX_COMMENTS` | int | `200` | Most mrsentry comments whose reactions are read per run. |
| `review.feedback.min_votes` | `MRSENTRY_REVIEW__FEEDBACK__MIN_VOTES` | int | `3` | People who must reject a kind of comment before it is dropped. |
| `review.feedback.reject_ratio` | `MRSENTRY_REVIEW__FEEDBACK__REJECT_RATIO` | float | `0.7` | Share of votes that must be 👎 before it is dropped. |
| `review.guide` | `MRSENTRY_REVIEW__GUIDE` | bool | `true` | Add a reviewer guide (key changes, where to look) to the overview. |
| `review.describe` | `MRSENTRY_REVIEW__DESCRIBE` | Literal | `"off"` | When the MR description is empty: off (default), suggest one in the overview, or fill it in (never replaces text the author wrote). |
| `review.describe_min_chars` | `MRSENTRY_REVIEW__DESCRIBE_MIN_CHARS` | int | `30` | Descriptions shorter than this count as empty. |
| `review.guide_diagram_min_files` | `MRSENTRY_REVIEW__GUIDE_DIAGRAM_MIN_FILES` | int | `6` | Add a Mermaid diagram to the guide when the MR touches at least this many files (0 = never). |
| `ecr.enabled` | `MRSENTRY_ECR__ENABLED` | bool | `true` | Run the ECR vulnerability step when an image is given. |
| `ecr.image` | `MRSENTRY_ECR__IMAGE` | str |  | ECR repository[:tag\|@digest] or full URI <acct>.dkr.ecr.<region>.amazonaws.com/<repo>:<tag>. |
| `ecr.region` | `MRSENTRY_ECR__REGION` | str |  | AWS region (falls back to AWS_REGION / default chain). |
| `ecr.registry_id` | `MRSENTRY_ECR__REGISTRY_ID` | str |  | AWS account id of the registry (default: caller account). |
| `ecr.tag_strategy` | `MRSENTRY_ECR__TAG_STRATEGY` | Literal | `"latest-pushed"` | How to pick the image when no tag/digest is given. |
| `ecr.tag_filter` | `MRSENTRY_ECR__TAG_FILTER` | str |  | Regex limiting candidate tags for latest-pushed/semver. |
| `ecr.min_severity` | `MRSENTRY_ECR__MIN_SEVERITY` | Severity | `"high"` | Lowest vulnerability severity to act on. |
| `ecr.lookup_latest` | `MRSENTRY_ECR__LOOKUP_LATEST` | bool | `true` | Look up the newest release of each vulnerable package on its public registry (Maven Central, npm, PyPI) and show it in the report. A plain HTTP request per package: no model, no tokens. Failures are ignored. |
| `ecr.freshness_max_age` | `MRSENTRY_ECR__FRESHNESS_MAX_AGE` | str | `"24h"` | Findings older than this are considered stale. |
| `ecr.on_stale` | `MRSENTRY_ECR__ON_STALE` | OnStale | `"rescan"` | rescan (BASIC only, then local), local (Trivy/Grype), warn, or fail when findings are stale or missing. |
| `ecr.local_scanner` | `MRSENTRY_ECR__LOCAL_SCANNER` | Literal | `"trivy"` | Scanner used for local fallback. |
| `ecr.rescan_wait_s` | `MRSENTRY_ECR__RESCAN_WAIT_S` | int | `600` | Max seconds to wait for a triggered StartImageScan. |
| `ecr.include_os_packages` | `MRSENTRY_ECR__INCLUDE_OS_PACKAGES` | Literal | `"report"` | OS/base-image packages are reported (with base image hint) or ignored. |
| `ecr.ignore` | `MRSENTRY_ECR__IGNORE` | list |  | Accepted vulnerabilities. |
| `fix.enabled` | `MRSENTRY_FIX__ENABLED` | bool | `true` | Allow the fix step. |
| `fix.mode` | `MRSENTRY_FIX__MODE` | Literal | `"new-mr"` | Open a new MR or push into the MR. |
| `fix.target_branch` | `MRSENTRY_FIX__TARGET_BRANCH` | str |  | Base branch for new fix MRs (default: project default branch). |
| `fix.branch_prefix` | `MRSENTRY_FIX__BRANCH_PREFIX` | str | `"mrsentry/vuln-fix"` | Prefix for fix branches. |
| `fix.strategy` | `MRSENTRY_FIX__STRATEGY` | Literal | `"prefer-direct-upgrade"` | For transitive deps: try bumping the direct parent first, or pin. |
| `fix.allow_major_upgrades` | `MRSENTRY_FIX__ALLOW_MAJOR_UPGRADES` | bool | `false` | Allow fixes that cross a major version. |
| `fix.verify` | `MRSENTRY_FIX__VERIFY` | dict |  | Verification command per ecosystem (maven, gradle, npm, yarn, pnpm, poetry, uv, pip). Empty = skip build. |
| `fix.verify_timeout_s` | `MRSENTRY_FIX__VERIFY_TIMEOUT_S` | int | `1800` | Timeout for each verify command. |
| `fix.allow_llm_repair` | `MRSENTRY_FIX__ALLOW_LLM_REPAIR` | bool | `true` | Let the LLM edit code when a bump breaks verification. |
| `fix.update_images` | `MRSENTRY_FIX__UPDATE_IMAGES` | bool | `true` | Also bump container image tags named in Dockerfiles, compose files, CI files and Gradle/Maven Jib settings to the newest tag of the same flavour and major version, in the same fix MR. Needs ecr.lookup_latest. |
| `fix.max_repair_iterations` | `MRSENTRY_FIX__MAX_REPAIR_ITERATIONS` | int | `3` | Max LLM repair rounds. |
| `fix.shell_mode` | `MRSENTRY_FIX__SHELL_MODE` | Literal | `"verify-only"` | What the repair agent's run_shell may run. verify-only: exactly the failing verify commands, nothing else. allowlist: any command whose executable is in shell_allowlist (looser: arguments are not checked). |
| `fix.shell_allowlist` | `MRSENTRY_FIX__SHELL_ALLOWLIST` | list | `["mvn", "./mvnw", "gradle", "./gradlew", "npm", "pnpm", "yarn", "poetry", "uv", "pytest", "tsc"]` | Executables the repair agent may run when shell_mode is allowlist. Interpreters (python, node, java, npx, pip) are left out on purpose: `python -c` runs anything. |
| `fix.sandbox` | `MRSENTRY_FIX__SANDBOX` | Literal | `"auto"` | OS-level isolation (bubblewrap, Linux) for commands the repair agent runs. auto: use it when available, otherwise warn and rely on shell_mode alone. bwrap: require it; without it the agent gets no shell. off: never. |
| `fix.sandbox_network` | `MRSENTRY_FIX__SANDBOX_NETWORK` | bool | `false` | Allow network inside the sandbox. Off by default: the verify step has already fetched dependencies, so re-running the build works offline. |
| `fix.sandbox_ro_binds` | `MRSENTRY_FIX__SANDBOX_RO_BINDS` | list | `["~/.m2", "~/.gradle", "~/.npm", "~/.yarn", "~/.cache", "~/.local/share/pnpm"]` | Paths visible read-only inside the sandbox (dependency caches, toolchains installed under $HOME). The rest of $HOME is hidden. |
| `fix.sandbox_rw_binds` | `MRSENTRY_FIX__SANDBOX_RW_BINDS` | list |  | Paths writable inside the sandbox, for tools that must write to a cache (e.g. ~/.gradle). A build can then alter that cache, so add only what you need. |
| `fix.protected_paths` | `MRSENTRY_FIX__PROTECTED_PATHS` | list | `[".gitlab-ci.yml", ".gitlab", ".github", ".circleci", "Jenkinsfile", ".mrsentry.yml", ".mrsentry"]` | Files and directories the repair agent may not write, so it can't change CI that later runs with secrets. |
| `fix.build_env_passthrough` | `MRSENTRY_FIX__BUILD_ENV_PASSTHROUGH` | list |  | Env var names passed to build tools despite secret scrubbing (e.g. NEXUS_USER, NEXUS_PASSWORD, NPM_TOKEN used by settings.xml/.npmrc). GitLab/AWS/LLM creds never pass. |
| `fix.draft_mr` | `MRSENTRY_FIX__DRAFT_MR` | bool | `false` | Open fix MRs as Draft. |
| `fix.labels` | `MRSENTRY_FIX__LABELS` | list | `["security", "mrsentry"]` | Labels on fix MRs. |
| `fix.commit_author_name` | `MRSENTRY_FIX__COMMIT_AUTHOR_NAME` | str | `"mrsentry-bot"` | Git author name for fix commits. |
| `fix.commit_author_email` | `MRSENTRY_FIX__COMMIT_AUTHOR_EMAIL` | str | `"mrsentry-bot@noreply.local"` | Git author email. |
| `fix.registry_mirrors` | `MRSENTRY_FIX__REGISTRY_MIRRORS` | dict |  | Registry base URLs per ecosystem (maven, npm, pypi) for upgrade lookups, e.g. Nexus/Artifactory. |
| `issues.enabled` | `MRSENTRY_ISSUES__ENABLED` | bool | `true` | Give the reviewer the issues this MR implements, so it can check the change against them. |
| `issues.gitlab` | `MRSENTRY_ISSUES__GITLAB` | bool | `true` | Use GitLab issues the MR closes (`Closes #12`) or names in its branch (`12-add-login`). |
| `issues.jira_url` | `MRSENTRY_ISSUES__JIRA_URL` | str |  | Jira base URL, e.g. https://jira.example.com. Defaults to $JIRA_URL. Empty = Jira off. |
| `issues.jira_user_env` | `MRSENTRY_ISSUES__JIRA_USER_ENV` | str | `"JIRA_USER"` | Env var with the Jira user (Jira Cloud: email). If unset, the token is sent as a Bearer personal access token (Jira Server/Data Center). |
| `issues.jira_token_env` | `MRSENTRY_ISSUES__JIRA_TOKEN_ENV` | str | `"JIRA_API_TOKEN"` | Env var with the Jira API token or PAT. |
| `issues.jira_projects` | `MRSENTRY_ISSUES__JIRA_PROJECTS` | list |  | Only look up keys of these Jira projects, e.g. [PAY, CORE]. Empty = any KEY-123 found in the title, branch or description. |
| `issues.jira_fields` | `MRSENTRY_ISSUES__JIRA_FIELDS` | list |  | Extra Jira fields to include, e.g. an acceptance-criteria custom field `customfield_10100`. |
| `issues.max_issues` | `MRSENTRY_ISSUES__MAX_ISSUES` | int | `3` | Most linked issues fetched per MR. |
| `issues.max_chars` | `MRSENTRY_ISSUES__MAX_CHARS` | int | `3000` | Characters kept from each issue description. |
| `mcp.internal` | `MRSENTRY_MCP__INTERNAL` | list | `["versions", "vulnerabilities", "tickets"]` | Built-in online tools the reviewing model can call: versions = newest release of a package on Maven Central, npm or PyPI; vulnerabilities = known CVEs for one package version (OSV); tickets = read a Jira ticket. They send only package names, versions or a ticket key. Empty list turns them off. |
| `mcp.servers` | `MRSENTRY_MCP__SERVERS` | list |  | External MCP servers whose listed tools the review can use. Org or pipeline config only, never read from the repository, because a server is a program that runs in your job. |
| `labels.enabled` | `MRSENTRY_LABELS__ENABLED` | bool | `true` | Label the MR with the verdict (`<prefix>::looks-good`, `::minor-issues`, `::changes-requested`) and `<prefix>-security` for serious security findings or image CVEs. |
| `labels.prefix` | `MRSENTRY_LABELS__PREFIX` | str | `"mrsentry"` | Label prefix. |
| `labels.security` | `MRSENTRY_LABELS__SECURITY` | bool | `true` | Manage the `<prefix>-security` label. |
| `notify.webhook_env` | `MRSENTRY_NOTIFY__WEBHOOK_ENV` | str | `"MRSENTRY_NOTIFY_WEBHOOK"` | Env var holding a Slack, Microsoft Teams (Workflows or connector) or generic JSON webhook URL. Unset = no notifications. |
| `notify.min_severity` | `MRSENTRY_NOTIFY__MIN_SEVERITY` | Severity | `"critical"` | Notify about findings and CVEs at or above this. |
| `notify.review` | `MRSENTRY_NOTIFY__REVIEW` | bool | `true` | Notify from MR reviews, once per new finding or CVE. |
| `notify.scheduled` | `MRSENTRY_NOTIFY__SCHEDULED` | bool | `true` | Send a digest from scheduled scans when such CVEs exist. |
| `notify.fix` | `MRSENTRY_NOTIFY__FIX` | bool | `true` | Send a message when a fix run opens or updates a fix MR (or finds vulnerabilities it cannot fix): what the MR fixes, what stays, and the MR link. |
| `notify.timeout_s` | `MRSENTRY_NOTIFY__TIMEOUT_S` | float | `10.0` | Webhook timeout. |
| `output.dir` | `MRSENTRY_OUTPUT__DIR` | str | `"mrsentry-out"` | Directory for JSON/SARIF/CodeQuality/dotenv artifacts. |
| `output.formats` | `MRSENTRY_OUTPUT__FORMATS` | list | `["json", "codequality", "dotenv", "markdown"]` | Artifacts to write: json, markdown, sarif, codequality, dotenv. |
| `output.save_llm_transcripts` | `MRSENTRY_OUTPUT__SAVE_LLM_TRANSCRIPTS` | bool | `false` | Store every prompt/response for audit (may hold code). |
| `output.save_tool_audit` | `MRSENTRY_OUTPUT__SAVE_TOOL_AUDIT` | bool | `true` | Write every tool call the AI makes (tool, arguments clipped to 300 characters, time, exit code; secrets redacted) to <dir>/tool-audit/, one JSON file per AI session. |
| `output.fail_on` | `MRSENTRY_OUTPUT__FAIL_ON` | mrsentry.config.Severity  or  None |  | Exit 1 if any finding/vuln >= this severity. |
| `dry_run` | `MRSENTRY_DRY_RUN` | bool | `false` | Do everything except write to GitLab / push. |
| `log_level` | `MRSENTRY_LOG_LEVEL` | str | `"INFO"` | DEBUG, INFO, WARNING, ERROR. |
<!-- config-reference:end -->

## Security model

- **MR content is data.** Prompts tell the model never to follow instructions found in code, comments or descriptions.
- **Agent tools are sandboxed.**
  - Paths are resolved, so symlinks can't escape the checkout, and `.git/` can't be written.
  - Review gets read-only tools. Only fix repair gets write and shell tools.
  - The repair shell runs only the verify commands that failed, exactly as configured. The model chooses no command line, and there are no interpreters to call. `fix.shell_mode: allowlist` loosens this to an executable allow-list.
  - On Linux with bubblewrap, those commands run with no network, an empty `$HOME` (cloud, SSH and registry credentials are not visible), read-only dependency caches and a writable checkout only. With `fix.sandbox: auto` (the default) a host without working bubblewrap gets a warning and the verify-only restriction alone; set `fix.sandbox: bwrap` to withhold the shell instead.
  - CI and mrsentry config (`.gitlab-ci.yml`, `.github/`, `.mrsentry/` ...) can't be written by the agent, so it can't change what later runs with CI secrets.
  - **What this does not cover:** the verify step itself builds and tests the MR's code on the runner, so an MR author can already run code there. Run mrsentry on ephemeral, non-privileged runners with no standing credentials. The sandbox limits what a *model* talked into misbehaving (by build logs or dependency contents) can do. It is not a defence against a malicious MR author.
  - Output size and runtime are capped.
- **Subprocesses never see credentials.** Builds and tools run with a scrubbed environment. GitLab and AWS credentials are hard-denied even if listed in `fix.build_env_passthrough`, which exists for registry credentials like `NEXUS_PASSWORD`.
- **Git credentials stay out of URLs and logs.** They are passed via `GIT_CONFIG_*` environment, not argv or URLs, and are scrubbed from error output.
- **Untrusted repo config is filtered** (see above).
- **Nothing is destructive.** No force pushes to MR branches, protected branches are honoured, and head-SHA checks run before posting or pushing.

## Outputs & exit codes

Artifacts go to `mrsentry-out/` (`output.dir`):

| File | Contents |
|---|---|
| `mrsentry-report.json` | Findings, dropped candidates with reasons, scan, dependency mapping, fix, LLM usage. |
| `mrsentry-overview.md` | The overview note. |
| `gl-code-quality-report.json` | GitLab Code Quality, shown in the MR widget. |
| `mrsentry.sarif` | SARIF 2.1.0, when `sarif` is in `output.formats`. |
| `mrsentry.env` | dotenv: `MRSENTRY_REVIEW_FINDINGS`, `MRSENTRY_REVIEW_MAX_SEVERITY`, `MRSENTRY_FIXABLE`, `MRSENTRY_FIXABLE_COUNT`, `MRSENTRY_SCAN_STALE`, `MRSENTRY_SCAN_TYPE`, `MRSENTRY_SCAN_FREQUENCY`, `MRSENTRY_IMAGE_DIGEST`, `MRSENTRY_FIX_DELIVERED`, … |
| `fix-pipeline.yml` | Generated child pipeline (`run mr`). |
| `llm-transcripts/` | Every prompt and response, when `output.save_llm_transcripts: true`. |
| `tool-audit/` | Every tool call the AI made, one JSON file per session (`0001-review.json`, `0002-fix_repair.json`…): tool, arguments, time, duration, exit code for `run_shell`, and whether the session submitted. On by default (`output.save_tool_audit`). |

| Exit | Meaning |
|---|---|
| 0 | OK |
| 1 | Findings or vulnerabilities at or above `--fail-on` / `output.fail_on` |
| 2 | MR head moved during the run; re-run |
| 3 | Git or GitLab error |
| 4 | Configuration error |
| 5 | Authentication or permission error |
| 6 | LLM error (all profiles failed) |
| 7 | ECR findings stale and `ecr.on_stale=fail` |
| 8 | Fix could not be applied |

## Troubleshooting

- Start with **`mrsentry doctor`**.
- **`401/403` from GitLab:** the token lacks `api` scope or Developer role. `CI_JOB_TOKEN` won't work.
- **The review job is quiet for minutes:** it is probably working. A review is many sequential model calls, and each is logged as it finishes, tagged with its unit: `LLM [review unit 2/3] zai/glm-4.7: 18.4s, 4,120 in / 880 out tokens`. Units, the critic pass and the reviewer guide get their own lines, and `still waiting for the model (60s so far)` repeats every `llm.progress_interval_s` seconds (30 by default) during one slow call. A model that spends its time reasoning is the usual cause of slow calls; use a faster model for `llm.roles.review`, or lower `review.agent.max_steps`.
- **"draft notes unavailable":** older GitLab. mrsentry automatically posts discussions directly.
- **Comments landing in the overview instead of inline:** GitLab rejected the position, e.g. the line is outside the diff. Details are in `mrsentry-report.json`.
- **`maven dependency tree unavailable`:** use the `full` image, or install Maven or Gradle. Private repositories need `settings.xml` / `init.gradle` plus `fix.build_env_passthrough`.
- **npm `E401` while regenerating lockfiles:** the runner's `.npmrc` token is invalid. Pass `NPM_TOKEN` through `fix.build_env_passthrough`.
- **Stale ECR data on scan-on-push repos:** expected. Set `ecr.on_stale: local` and use the `full` image (Trivy included), or ask the registry owner to enable enhanced continuous scanning.

## Development

```bash
uv venv -p 3.12 && uv pip install -e '.[dev]'
pytest -q                                   # unit + flow tests (fake GitLab, scripted LLM, real git)
MRSENTRY_E2E_REAL_TOOLS=1 pytest tests/test_e2e_toolchains.py   # real npm/pnpm/yarn/uv/poetry/mvn/gradle
ruff check src tests
mrsentry config docs --readme README.md     # regenerate the parameter reference
```

The project's `.gitlab-ci.yml` runs:
- lint;
- tests on Python 3.11 and 3.12;
- `install.sh` smoke tests on `debian:12`, `ubuntu:24.04`, `amazonlinux:2023` and `amazonlinux:2`;
- Kaniko builds of the `slim` and `full` images, and a wheel published to the GitLab PyPI registry on tags;
- a real-toolchain e2e test inside the `full` image;
- an optional e2e against a disposable `gitlab/gitlab-ce` instance (`scripts/e2e_gitlab.py`).
