# mrsentry use cases and pipeline examples

Each section covers one use case: **when to use it**, a **pipeline you can copy**, and **what you get**. They build on each other. Most teams start with [1](#1-review-every-merge-request), add [4](#4-fix-image-cves-inside-the-merge-request) and [5](#5-nightly-vulnerability-fix-mr), and tighten with [2](#2-block-merges-on-serious-findings) later.

To see how it works inside, read [ARCHITECTURE.md](ARCHITECTURE.md). Every setting is listed in the [README parameter reference](../README.md#parameter-reference).

| # | Use case | Who it's for | Writes to GitLab |
|---|---|---|---|
| 1 | [Review every merge request](#1-review-every-merge-request) | Every team | Comments, overview, labels |
| 2 | [Block merges on serious findings](#2-block-merges-on-serious-findings) | Regulated or critical services | Same as 1 |
| 3 | [Review before you push](#3-review-before-you-push-local--git-hooks) | Individual developers | Nothing |
| 4 | [Fix image CVEs inside the MR](#4-fix-image-cves-inside-the-merge-request) | Services shipped as ECR images | Fix commit in the MR |
| 5 | [Nightly vulnerability-fix MR](#5-nightly-vulnerability-fix-mr) | Services that change rarely | One fix MR |
| 6 | [Report CVEs without changing code](#6-report-cves-without-changing-code-release-gate) | Release managers, security | Nothing |
| 7 | [Several images in one repository](#7-several-images-in-one-repository) | Monorepos, multi-service repos | Fix MR per image |
| 8 | [Monorepo: review only your part](#8-monorepo-review-only-your-part) | Monorepos | Comments |
| 9 | [Make sure reviewer comments are addressed](#9-make-sure-reviewer-comments-are-addressed) | Teams with mandatory review | Nothing (gate) |
| 10 | [Check the change against its ticket](#10-check-the-change-against-its-ticket) | Teams using GitLab issues or Jira | Comments |
| 11 | [Enforce your team's rules](#11-enforce-your-teams-rules) | Platform or architecture teams | Comments |
| 12 | [Alert Slack or Teams](#12-alert-slack-or-teams) | Security on-call | Chat message |
| 13 | [Choose your LLM: Bedrock, Azure, self-hosted](#13-choose-your-llm-bedrock-azure-self-hosted) | Any | — |
| 14 | [Fix a release or hotfix branch](#14-fix-a-release-or-hotfix-branch) | Teams supporting old versions | Fix MR |
| 15 | [Without the template (binary on your runner)](#15-without-the-template-binary-on-your-runner) | Locked-down runners | — |
| 16 | [Keep cost and noise under control](#16-keep-cost-and-noise-under-control) | Large orgs | — |

---

## One-time setup (all use cases)

1. **Bot token:** a project or group access token (or a bot user's PAT) with scopes `api` and `write_repository`, role Developer or higher. Store it as a masked CI/CD variable named `GITLAB_TOKEN`. `CI_JOB_TOKEN` cannot post notes or push.
2. **LLM credentials:** for example `ANTHROPIC_API_KEY`, or `AZURE_OPENAI_API_ENDPOINT` + `AZURE_OPENAI_API_KEY` + `AZURE_OPENAI_API_DEPLOYMENT_NAME`, or Bedrock through an AWS role (see [13](#13-choose-your-llm-bedrock-azure-self-hosted)).
3. **AWS (only for ECR use cases):** an IAM role trusted by GitLab OIDC, with the ECR read actions from the README. Set `MRSENTRY_AWS_ROLE_ARN`.
4. **Image:** mirror `mrsentry:full` (JDK, Maven, Gradle, Node, pnpm, yarn, Poetry, uv, Trivy) or `mrsentry:slim` (review and scan only) into your registry.
5. Run `mrsentry doctor` once in a job to check the token scopes, LLM, AWS identity and build tools.

The examples below include the template like this. Pin `ref:` to a release tag:

```yaml
include:
  - project: platform/mrsentry
    ref: v0.1.2
    file: templates/ci/mrsentry.gitlab-ci.yml

variables:
  MRSENTRY_IMAGE: registry.example.com/platform/mrsentry:full
```

---

## 1. Review every merge request

**When:** you want a senior-engineer first pass on every MR: bugs, security, performance, reliability, missing tests.

```yaml
# .gitlab-ci.yml
include:
  - project: platform/mrsentry
    ref: v0.1.2
    file: templates/ci/mrsentry.gitlab-ci.yml

variables:
  MRSENTRY_IMAGE: registry.example.com/platform/mrsentry:slim   # review only: slim is enough
  MRSENTRY_REVIEW__MIN_SEVERITY: medium
  MRSENTRY_REVIEW__MAX_INLINE_COMMENTS: "15"
```

**You get:**
- Inline comments on exact lines, with GitLab `suggestion` blocks where a fix is safe to apply.
- One overview note, edited in place: summary, verdict, reviewer guide (where to look first), findings outside the diff, cost and tokens used.
- Labels `mrsentry::looks-good`, `mrsentry::minor-issues` or `mrsentry::changes-requested`.
- The Code Quality widget in the MR, from `gl-code-quality-report.json`.
- On every new push: unchanged files are skipped, fixed issues have their threads resolved, and nothing is posted twice.

**Tip:** to try it without posting anything, run `mrsentry review --mr-url <url> --dry-run` from your laptop.

---

## 2. Block merges on serious findings

**When:** High/Critical issues must be fixed (or the comment answered) before merging.

```yaml
include:
  - project: platform/mrsentry
    ref: v0.1.2
    file: templates/ci/mrsentry.gitlab-ci.yml

variables:
  MRSENTRY_OUTPUT__FAIL_ON: high          # exit 1 when any finding (or image CVE) is High or worse

mrsentry:review:
  allow_failure:
    exit_codes: [2, 6]                    # 2 = MR head moved (a newer pipeline runs), 6 = LLM outage
```

Then enable **Settings › Merge requests › Pipelines must succeed**.

**How developers get unblocked:**
- Fix the code. The next pipeline resolves the thread and the job passes.
- Or reply in the thread explaining why it's fine. If the reply shows the comment was wrong, the next run concedes, resolves the thread and stops raising it on that MR.

**Why `allow_failure: exit_codes`:** the gate fails only for *findings*, never because the LLM provider was down or someone pushed mid-run.

---

## 3. Review before you push (local + git hooks)

**When:** developers want feedback before reviewers see the code. No GitLab token is needed, only LLM credentials.

```bash
# install once (pick one)
uv tool install git+https://gitlab.example.com/platform/mrsentry.git@v0.1.2
# or: tar -xzf mrsentry-0.1.2-linux-amd64.tar.gz -C /opt && ln -sf /opt/mrsentry/mrsentry /usr/local/bin/

export ANTHROPIC_API_KEY=...          # or AZURE_OPENAI_* / MRSENTRY_MODEL=...

mrsentry review --local                     # commits + uncommitted + new files vs origin/main
mrsentry review --local --staged            # only what you're about to commit
mrsentry review --local --base origin/develop --format markdown > review.md

mrsentry hook install                       # pre-push hook, blocks on High+ findings
mrsentry hook install --type pre-commit --fail-on critical
mrsentry hook uninstall
```

The hook blocks **only on findings**, never because the review couldn't run (offline, no key). `git push --no-verify` skips it.

---

## 4. Fix image CVEs inside the merge request

**When:** your service ships as an ECR image and you want each MR to show the image's High/Critical CVEs, which dependency brings each one in, and a one-click fix pushed into the same MR.

```yaml
include:
  - project: platform/mrsentry
    ref: v0.1.2
    file: templates/ci/mrsentry.gitlab-ci.yml

variables:
  MRSENTRY_IMAGE: registry.example.com/platform/mrsentry:full      # fix needs the build tools
  MRSENTRY_ECR_IMAGE: 123456789012.dkr.ecr.eu-west-1.amazonaws.com/orders-service
  MRSENTRY_FIX_WHEN: manual          # a developer clicks ▶ to push the fix; or on_success
  # MRSENTRY_AWS_ROLE_ARN: set as a CI/CD variable (GitLab OIDC → AWS)

  # Build/test command run after the bump; the LLM repairs code if it breaks.
  MRSENTRY_FIX__VERIFY: '{"maven": "mvn -B -q verify -DskipITs", "gradle": "./gradlew build -x integrationTest"}'
  # Private registries used by settings.xml / .npmrc during the verify build:
  MRSENTRY_FIX__BUILD_ENV_PASSTHROUGH: '["NEXUS_USER", "NEXUS_PASSWORD"]'
```

**What runs:**

```
MR pipeline
 ├─ mrsentry:review   review + ECR scan + map CVEs → overview "Security" section → fix-pipeline.yml
 └─ mrsentry:fix      child pipeline
      ├─ fixable   → mrsentry fix --mode existing-mr   (▶ manual) → commit "Mrsentry-Fix: <fp>" on the MR branch
      └─ otherwise → mrsentry:no-fix-needed (echo)
```

**Behaviour you can rely on:**
- The child reuses the parent's scan report, so it needs no AWS credentials and sees the same findings.
- It prefers bumping the direct parent (for example `spring-boot-starter-web`) over pinning the transitive library. Majors are crossed only with `MRSENTRY_FIX__ALLOW_MAJOR_UPGRADES: "true"`.
- Fast-forward commit only. If the branch moved, the job exits 2 and you re-run it. Protected source branch → a fix MR targeting it. Fork MR → the patch is posted as a comment.
- After the fix is pushed, the next pipeline's child sees `Mrsentry-Fix` on the head commit and does nothing (loop guard).

**Runner needs tags or setup?** The child pipeline doesn't inherit `default:`:

```yaml
variables:
  MRSENTRY_CHILD_TAGS: "docker,aws"
  MRSENTRY_CHILD_BEFORE_SCRIPT: |
    echo "$NEXUS_SETTINGS_XML" > ~/.m2/settings.xml
  # or reuse a hidden job from your CI library:
  # MRSENTRY_CHILD_INCLUDE: '{"project": "platform/ci-lib", "ref": "v3", "file": "/java.yml"}'
  # MRSENTRY_CHILD_EXTENDS: .java_build_base
```

**Report CVEs in the MR but never push a fix:** set `MRSENTRY_FIX__ENABLED: "false"`.

---

## 5. Nightly vulnerability-fix MR

**When:** new CVEs are published against code nobody is touching. You want one fix MR to show up on its own, with no review step.

```yaml
include:
  - project: platform/mrsentry
    ref: v0.1.2
    file: templates/ci/mrsentry.gitlab-ci.yml

variables:
  MRSENTRY_IMAGE: registry.example.com/platform/mrsentry:full
  MRSENTRY_ECR_IMAGE: 123456789012.dkr.ecr.eu-west-1.amazonaws.com/orders-service
  MRSENTRY_SCHEDULED_FIX: "true"
  MRSENTRY_FIX__LABELS: '["security", "mrsentry", "dependencies"]'
  MRSENTRY_ECR__ON_STALE: local          # scan-on-push data goes stale; rescan locally with Trivy
```

Then **CI/CD › Schedules › New schedule**, for example `0 2 * * 1-5` on the default branch.

**You get:**
- `mrsentry:scheduled-fix` runs `mrsentry run scheduled`: scan the newest image (`ecr.tag_strategy: latest-pushed` or `semver`), map, fix, verify.
- **One MR per CVE set** on `mrsentry/vuln-fix/<image>-<fingerprint>`. The next night refreshes it if nothing changed. A new CVE set opens a new MR and closes the old one as superseded.
- An MR whose build failed to verify opens as Draft with `mrsentry::needs-human`.
- A digest to Slack or Teams when `MRSENTRY_NOTIFY_WEBHOOK` is set.

**Complement, not replacement:** Renovate/Dependabot keep *everything* current. mrsentry fixes *what the deployed image is actually vulnerable to*, including transitive dependencies those bots pin poorly.

---

## 6. Report CVEs without changing code (release gate)

**When:** you need a CVE report or a pass/fail gate before deploying, without any code changes or AI review.

```yaml
stages: [build, scan, deploy]

cve-gate:
  stage: scan
  image: registry.example.com/platform/mrsentry:full
  id_tokens:
    AWS_ID_TOKEN: { aud: sts.amazonaws.com }
  variables:
    AWS_ROLE_ARN: arn:aws:iam::123456789012:role/mrsentry-ecr-read
    AWS_WEB_IDENTITY_TOKEN_FILE: /tmp/web-identity
    MRSENTRY_ECR__ON_STALE: fail          # exit 7 if findings are older than freshness_max_age
  before_script:
    - printf '%s' "$AWS_ID_TOKEN" > /tmp/web-identity
  script:
    - mrsentry ecr status --image "orders-service:$CI_COMMIT_TAG"     # scan type, frequency, last scan, verdict
    - mrsentry scan --image "orders-service:$CI_COMMIT_TAG" --repo-path . --fail-on critical
  artifacts:
    when: always
    paths: [mrsentry-out/]
    reports:
      dotenv: mrsentry-out/mrsentry.env
  rules:
    - if: $CI_COMMIT_TAG
```

`--repo-path .` adds the dependency path of each CVE to the report. Without it you still get the CVE list. Later jobs can branch on `MRSENTRY_SCAN_STALE`, `MRSENTRY_FIXABLE_COUNT`, and other values from the dotenv report.

**Accepted risks:** list them in the org config or the repo `.mrsentry.yml`, with an expiry so they come back:

```yaml
ecr:
  ignore:
    - id: CVE-2024-12345
      reason: "Not reachable: we never parse untrusted XML"
      expires: 2027-03-31
```

---

## 7. Several images in one repository

**When:** one repository builds several images (for example `api`, `worker`, `scheduler`).

```yaml
include:
  - project: platform/mrsentry
    ref: v0.1.2
    file: templates/ci/mrsentry.gitlab-ci.yml

mrsentry:scheduled-fix:
  parallel:
    matrix:
      - MRSENTRY_ECR_IMAGE:
          - 123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop-api
          - 123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop-worker
          - 123456789012.dkr.ecr.eu-west-1.amazonaws.com/shop-scheduler
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule"
```

Fix branches are named per image (`mrsentry/vuln-fix/<image>-…`), so each image keeps its own fix MR and superseding happens only within that image.

For MR pipelines, keep `MRSENTRY_ECR_IMAGE` on the image that matches the changed code, or skip the scan for MRs that don't touch it (see 8).

---

## 8. Monorepo: review only your part

**When:** many teams share one repository and each pipeline should review only its own folder.

```yaml
# services/orders/.gitlab-ci.yml (included from the root with rules:changes)
include:
  - project: platform/mrsentry
    ref: v0.1.2
    file: templates/ci/mrsentry.gitlab-ci.yml

mrsentry:review:
  variables:
    MRSENTRY_REVIEW__INCLUDE: '["services/orders/**", "libs/common/**"]'
    MRSENTRY_REVIEW__EXCLUDE: '["**/generated/**", "**/*.snap"]'
    MRSENTRY_ECR_IMAGE: 123456789012.dkr.ecr.eu-west-1.amazonaws.com/orders-service
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
      changes: ["services/orders/**/*", "libs/common/**/*"]
```

Dependency discovery finds every `package.json`, `pom.xml`, `pyproject.toml`, … below the root, so each CVE is mapped to the right sub-project's manifest.

---

## 9. Make sure reviewer comments are addressed

**When:** "resolved" gets clicked without a real fix, or threads get forgotten.

**Report only** (open threads that still look unaddressed are listed in the overview):

```yaml
variables:
  MRSENTRY_REVIEW__HUMAN_THREADS: report
```

**As a merge gate** (separate job, fails while threads look unaddressed):

```yaml
mrsentry:threads:
  extends: .mrsentry:base
  script:
    - mrsentry threads            # exit 1 while open reviewer threads look unaddressed
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  allow_failure: false
```

mrsentry compares each thread with the code changed since the comment, using one LLM call per thread, capped by `review.max_human_threads`. It never resolves people's threads; it only reports them.

---

## 10. Check the change against its ticket

**When:** you want "does this MR actually do what the ticket asked?"

- **GitLab issues:** on by default. Issues the MR closes (`Closes #12`) and branches like `12-add-login` are read.
- **Jira:** set these CI/CD variables:

```yaml
variables:
  JIRA_URL: https://jira.example.com
  # JIRA_API_TOKEN (masked)        Server/DC: a personal access token; Cloud: an API token
  # JIRA_USER                      Cloud only: the email that owns the token
  MRSENTRY_ISSUES__JIRA_PROJECTS: '["PAY", "CORE"]'               # only look up these keys
  MRSENTRY_ISSUES__JIRA_FIELDS: '["customfield_10100"]'           # e.g. acceptance criteria
```

Keys like `PAY-123` in the title, branch or description are looked up. The reviewer flags missing acceptance criteria as findings, and the overview lists the linked tickets.

---

## 11. Enforce your team's rules

**When:** the platform team has rules ("no `@Transactional` on private methods", "no `print` in services") that should be checked on every MR.

`.mrsentry/guidelines.yml` in the repository:

```yaml
rules:
  - id: ORD-001
    title: Use the shared HTTP client
    severity: medium
    category: maintainability
    files: ["services/**/*.py"]
    description: Use `common.http.client()`, which sets timeouts, retries and tracing.
    pattern: '\brequests\.(get|post|put|delete)\('      # deterministic: no LLM, always reported
    bad: |
      resp = requests.get(url)
    good: |
      resp = http.client().get(url)

  - id: ORD-002
    title: Money is Decimal, never float
    severity: high
    category: bug
    files: ["**/*.py"]
    description: Amounts must use decimal.Decimal; float rounding loses cents.
    # no pattern: the LLM applies this rule with judgement

  - id: PY-LOG-003          # override a bundled rule
    disabled: true
```

Keep rules honest with a CI job that needs no LLM:

```yaml
guidelines:test:
  image: registry.example.com/platform/mrsentry:slim
  script:
    - mrsentry guidelines test --repo-dir .    # each pattern must match its `bad` and not its `good`
  rules:
    - changes: [".mrsentry/guidelines.yml"]
```

Free-text conventions also count: `AGENTS.md`, `CONTRIBUTING.md` and `.mrsentry/REVIEW.md` are read on every review. Org-wide rules go in `MRSENTRY_REVIEW__EXTRA_INSTRUCTIONS` or in a guideline pack referenced from the org config.

---

## 12. Alert Slack or Teams

```yaml
variables:
  # MRSENTRY_NOTIFY_WEBHOOK (masked CI/CD variable): Slack incoming webhook, Teams Workflows/connector, or generic JSON
  MRSENTRY_NOTIFY__MIN_SEVERITY: critical
```

- MR reviews alert **once per new** critical finding or CVE. Alerts already sent are stored in the overview state, so re-runs don't spam.
- Scheduled scans send one **digest** per run, with a link to the fix MR.

---

## 13. Choose your LLM: Bedrock, Azure, self-hosted

**Azure OpenAI, zero config:** set `AZURE_OPENAI_API_ENDPOINT`, `AZURE_OPENAI_API_KEY` and `AZURE_OPENAI_API_DEPLOYMENT_NAME` (optionally `AZURE_OPENAI_API_VERSION`) as CI/CD variables. Nothing else is needed.

**Amazon Bedrock through GitLab OIDC** (no static keys; the same role can read ECR):

```yaml
variables:
  MRSENTRY_MODEL: "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0"
  AWS_REGION: us-east-1
  # MRSENTRY_AWS_ROLE_ARN: role with bedrock:InvokeModel (+ ECR read)
```

**Org config with per-task models, fallbacks and a cost cap.** Store it as a *file*-type CI/CD variable `MRSENTRY_CONFIG`, at group level so every project inherits it:

```yaml
llm:
  profiles:
    strong:  { model: "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0", aws_region: us-east-1 }
    cheap:   { model: "azure/gpt-4o-mini", api_base: "https://my-res.openai.azure.com",
               api_version: "2024-10-21", api_key_env: AZURE_OPENAI_API_KEY }
    backup:  { model: "litellm_proxy/claude-sonnet", api_base: "https://litellm.internal", api_key_env: LITELLM_KEY }
  roles: { review: strong, summarize: cheap, fix_repair: strong }
  fallbacks: [backup]
  max_cost_usd_per_run: 3
```

**Code must not leave your network:** point a profile at vLLM, Ollama or LM Studio:

```yaml
llm:
  profiles:
    default: { model: "openai/qwen2.5-coder-32b-instruct", api_base: "http://vllm.internal:8000/v1", api_key_env: VLLM_KEY }
```

Use a model with reliable tool calling for agent mode. Otherwise set `MRSENTRY_REVIEW__AGENT__ENABLED: "false"`, and mrsentry falls back to JSON output.

---

## 14. Fix a release or hotfix branch

**When:** you maintain `release/2.x` and its deployed image needs CVE fixes without merging `main`.

```yaml
mrsentry:scheduled-fix-release-2x:
  extends: .mrsentry:base
  variables:
    MRSENTRY_FIX__ALLOW_MAJOR_UPGRADES: "false"        # stay on the 2.x dependency lines
    MRSENTRY_ECR__TAG_STRATEGY: semver                 # newest semver tag...
    MRSENTRY_ECR__TAG_FILTER: '^v?2\.'                 # ...among 2.x tags
  script:
    - mrsentry run scheduled --image orders-service --target-branch release/2.x
  rules:
    - if: $CI_PIPELINE_SOURCE == "schedule" && $FIX_RELEASE == "2.x"
```

With no tag in `--image`, the tag strategy and filter pick the newest 2.x image. The fix MR targets `release/2.x`.

---

## 15. Without the template (binary on your runner)

**When:** you can't pull the mrsentry image, or you want to reuse your own build image (it already has the JDK and Nexus settings).

```yaml
mrsentry-review:
  stage: test
  image: registry.example.com/java21-build:latest
  variables:
    GIT_DEPTH: "0"
  before_script:
    - curl -fsSL --header "PRIVATE-TOKEN: $PKG_READ_TOKEN"
        "$CI_API_V4_URL/projects/platform%2Fmrsentry/packages/generic/mrsentry/0.1.2/mrsentry-0.1.2-linux-amd64.tar.gz"
        | tar -xz -C /opt
    - export PATH=/opt/mrsentry:$PATH
  script:
    - mrsentry run mr --image "$MRSENTRY_ECR_IMAGE" --child-image registry.example.com/java21-build:latest
  artifacts:
    when: always
    paths: [mrsentry-out/]
    reports:
      codequality: mrsentry-out/gl-code-quality-report.json
      dotenv: mrsentry-out/mrsentry.env
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
  allow_failure: true
```

The standalone binary needs no Python (glibc 2.26+, so Amazon Linux 2 works). An example of wiring mrsentry into a company CI library, with variants for Java, Python and Node.js, is in [`gitlab-ci/`](gitlab-ci/README.md).

---

## 16. Keep cost and noise under control

| Lever | Setting | Effect |
|---|---|---|
| Hard cost cap | `llm.max_cost_usd_per_run`, `llm.input_token_budget` | Stops LLM calls; riskiest files were reviewed first |
| Cheap model for secondary passes | `llm.roles.summarize: cheap` | Critic, guide, replies and threads on a smaller model |
| Skip drafts | `MRSENTRY_REVIEW__SKIP_DRAFT_MR: "true"` | Review only when the MR is marked ready |
| Fewer comments | `MRSENTRY_REVIEW__MIN_SEVERITY: high`, `MAX_INLINE_COMMENTS` | Only what matters |
| Fewer false positives | `MRSENTRY_REVIEW__MIN_CONFIDENCE: "0.75"` | Drops low-confidence findings |
| Skip generated or vendored code | `MRSENTRY_REVIEW__EXCLUDE` | Fewer tokens |
| Team taste | 👍/👎 on mrsentry comments | Rejected kinds stop being posted (below High) |
| Re-runs | `review.incremental: true` (default) | Unchanged files cost nothing |

Every overview shows calls, tokens and cost per model. `mrsentry-report.json` lists each dropped candidate and the reason, which helps when tuning.

---

## Choosing a combination

| Team profile | Recommended setup |
|---|---|
| Small team, no containers | 1 + 3 |
| Service team on ECR | 1 + 4 (manual fix) + 5 + 12 |
| Regulated or payments service | 1 + 2 + 4 + 5 + 6 (release gate) + 9 + 10 + 11 |
| Monorepo platform | 8 + 7 + 11 + 16 |
| Air-gapped or strict data policy | 13 (self-hosted model) + 15 + `ecr.on_stale: local` |
