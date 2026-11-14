# Example: mrsentry in a company CI library

The [CI template](../../templates/ci/mrsentry.gitlab-ci.yml) is the quickest way to start. This folder shows the next step: wiring mrsentry into **your own CI library**, with per-language jobs that reuse your platform setup (AWS access, private package registries, build images). Copy it into your CI library and adapt the setup jobs.

Each language file gives a project three jobs:

- **`mrsentry-review`**: runs on every merge request. It posts inline comments on the exact lines, plus one overview note that is edited in place. It never blocks the merge.
- **`mrsentry-fix`**: if the ECR image has fixable High or Critical CVEs, it pushes the dependency upgrade into the MR. By default someone has to click to start it.
- **`mrsentry-scheduled-fix`**: runs on a pipeline schedule. It scans the newest image and keeps one fix MR open.

| Language | File | Default fix image |
|---|---|---|
| Java (Gradle / Maven) | `docs/gitlab-ci/java.gitlab-ci.yml` | mrsentry `full` (JDK 17, Maven, Gradle) |
| Python (pip / Poetry / uv) | `docs/gitlab-ci/python.gitlab-ci.yml` | `python:3.13` |
| Node.js / TypeScript (npm / pnpm / yarn) | `docs/gitlab-ci/nodejs.gitlab-ci.yml` | mrsentry `full` (Node 20, pnpm, yarn) |

They all share `mrsentry-base.gitlab-ci.yml`, which provides:

- **AWS access:** GitLab OIDC (`id_tokens`) assuming `MRSENTRY_AWS_ROLE_ARN`, for ECR and optionally Bedrock.
- **Packages (optional):** AWS CodeArtifact login for pip, npm, Gradle and Maven when the `CODEARTIFACT_*` variables are set. Tokens are written only to user-level config, never into the repository.
- **Install:** mrsentry installed from your GitLab mirror with `CI_JOB_TOKEN`, or used as-is when the image already contains it.

If your platform already has hidden jobs for AWS or registry login, replace `.mrsentry_aws` and `.mrsentry_lang_setup` with `!reference`s to them.

## Use it in a project

Add this to the project's `.gitlab-ci.yml`. Pick the file for your language, and add `review` to `stages:` if you list stages yourself.

```yaml
include:
  - project: 'platform/mrsentry'
    ref: v0.1.2
    file: '/docs/gitlab-ci/java.gitlab-ci.yml'            # or python.gitlab-ci.yml / nodejs.gitlab-ci.yml

stages:
  - test
  - review
```

That's enough for reviews. To add vulnerability scanning and fixes:

```yaml
variables:
  MRSENTRY_AWS_ROLE_ARN: arn:aws:iam::123456789012:role/mrsentry      # ECR read (+ bedrock:InvokeModel if used)
  MRSENTRY_ECR_IMAGE: 123456789012.dkr.ecr.eu-west-1.amazonaws.com/my-service
```

For the nightly fix MR, also create a pipeline schedule on the default branch (CI/CD › Schedules).

### CI/CD variables the project needs

Set these once at group level so every project inherits them.

| Variable | What |
|---|---|
| `GITLAB_PROJECT_TOKEN` | Project or group access token with scopes `api` and `write_repository` and role Developer. Masked. (Another name? Set `MRSENTRY_GITLAB__TOKEN_ENV`.) |
| `AZURE_OPENAI_API_ENDPOINT` | e.g. `https://<resource>.openai.azure.com` |
| `AZURE_OPENAI_API_KEY` | Masked. |
| `AZURE_OPENAI_API_DEPLOYMENT_NAME` | e.g. `gpt-4o` |
| `AZURE_OPENAI_API_VERSION` | Optional. Default `2024-10-21`. |
| `MRSENTRY_NOTIFY_WEBHOOK` | Optional, masked. A Teams Workflows or Slack incoming-webhook URL for alerts on new critical findings and CVEs. |
| `JIRA_URL` | Optional. Your Jira base URL. With it, Jira tickets named in the MR title, branch or description are given to the reviewer. |
| `JIRA_API_TOKEN` | Optional, masked. A Jira personal access token (Server/Data Center), or an API token on Jira Cloud. |
| `JIRA_USER` | Optional. Only for Jira Cloud: the email that owns the API token. |

Using a different LLM? Set `MRSENTRY_MODEL` (any LiteLLM model string) and its key instead of the Azure variables.

## Options

Set any of these under `variables:` in the project. Project variables win over the file's defaults.

| Variable | Default | Purpose |
|---|---|---|
| `MRSENTRY_REVIEW__EXTRA_INSTRUCTIONS` | per-language team rules | What the reviewer should focus on. |
| `MRSENTRY_REVIEW__MIN_SEVERITY` | `medium` | Lowest severity posted inline. |
| `MRSENTRY_REVIEW__MAX_INLINE_COMMENTS` | `15` | Cap on inline comments. The rest go into the overview. |
| `MRSENTRY_MODEL` | the Azure deployment | Any LiteLLM model, e.g. `litellm_proxy/<model>` or `bedrock/<model id>`. |
| `MRSENTRY_AWS_ROLE_ARN` | empty | IAM role assumed through GitLab OIDC, for ECR (and Bedrock if you use it). |
| `CODEARTIFACT_DOMAIN`, `CODEARTIFACT_DOMAIN_OWNER`, `CODEARTIFACT_PYPI_REPO`, `CODEARTIFACT_NPM_REPO` | empty | Optional CodeArtifact login for package installs and fix builds. |
| `MRSENTRY_ECR_IMAGE` | empty | Image to scan. Empty means review only. |
| `MRSENTRY_MR_FIX` | `true` | `false` lists fixes in the overview but doesn't push them. |
| `MRSENTRY_FIX_WHEN` | `manual` | `on_success` pushes the fix without a click. |
| `MRSENTRY_FIX_IMAGE` | per language | Image for fix jobs. It needs your build tool and python3. |
| `MRSENTRY_REVIEW__HUMAN_THREADS` | `off` | `report` adds the open reviewer threads that still look unaddressed to the overview. `fail` also fails the review job (which never blocks the merge). |
| `MRSENTRY_THREADS_GATE` | `false` | `true` adds `mrsentry-threads`, a job that fails while reviewer threads look unaddressed. |
| `MRSENTRY_REVIEW__DESCRIBE` | `suggest` | For MRs with no description: `suggest` one in the overview, `fill` it in (never over text the author wrote), or `off`. |
| `MRSENTRY_NOTIFY__MIN_SEVERITY` | `critical` | Lowest severity that triggers a chat alert. |
| `MRSENTRY_LABELS__ENABLED` | `true` | `false` stops mrsentry adding `mrsentry::<verdict>` and `mrsentry-security` labels. |
| `MRSENTRY_DISABLED` | `false` | `true` switches all mrsentry jobs off. |
| `MRSENTRY_CI_REF` | `v0.1.2` | Keep it equal to the `ref:` in your include. The MR-fix child pipeline loads this file at that ref. |

A repo can also commit `.mrsentry.yml` to tune review behaviour: categories, excludes, guidelines. It can't change the token, the model or any endpoint. Every key is documented in the mrsentry configuration reference.

## One-time setup

1. **Mirror the repo.** Mirror mrsentry into your GitLab, for example to `platform/mrsentry`, and tag a release. If you use another path, change `MRSENTRY_CI_PROJECT` and `MRSENTRY_SOURCE_REPO` in `mrsentry-base.gitlab-ci.yml`.
2. **Allow other projects to install it.** In the mirror, go to Settings › CI/CD › Job token permissions and allow the groups that use it. Jobs install mrsentry from the mirror with `CI_JOB_TOKEN`.
3. **Create the IAM role** (for ECR scanning and fixes): trust your GitLab as an OIDC provider with audience `sts.amazonaws.com`, and grant the ECR read actions listed in the main README.

## How the fix jobs get registry access

- **Same setup in the MR fix:** the MR fix runs in a child pipeline that GitLab generates. That child loads the same variant file (`MRSENTRY_CHILD_INCLUDE`), and its job extends `.mrsentry_fix_base`. So it gets the same OIDC token, registry login and build tool as the nightly job.
- **Tokens stay out of the repo:** registry tokens are written only to user-level config: `~/.npmrc`, `~/.gradle/gradle.properties` and pip config. A fix commit therefore can't include them.
- **Maven:** the build sees `CODEARTIFACT_AUTH_TOKEN`, which is what `settings.xml` files usually read.

## Review on your laptop before pushing

```bash
pip install "mrsentry @ git+https://gitlab.example.com/platform/mrsentry.git@v0.1.2"
export AZURE_OPENAI_API_ENDPOINT=... AZURE_OPENAI_API_KEY=... AZURE_OPENAI_API_DEPLOYMENT_NAME=...
mrsentry review --local            # your branch vs origin/main, printed in the terminal
mrsentry hook install              # optional: pre-push hook, blocks only on high+ findings
```

## Replies and reactions

- **Replies:** when someone replies in an mrsentry thread, the next `mrsentry-review` run answers it. GitLab doesn't start pipelines for comments, so push again or re-run the job to get the answer straight away.
- **Reactions:** 👍/👎 on mrsentry comments teach it what your team wants. Kinds of comments that keep getting 👎 from at least 3 people stop being posted, apart from high and critical ones.

## Troubleshooting

- **Check the setup:** set `CI_PIPELINE_DEBUG=true` to run `mrsentry doctor` before the job. It checks the token scopes, the LLM, AWS access and the build tools.
- **`aws: command not found`:** CodeArtifact login needs the AWS CLI in the job image. Use an image that has it, or leave the `CODEARTIFACT_*` variables empty.
- **Install fails with 403:** the mirror's job token allowlist doesn't include this project.
- **No Python 3.11+ in the fix image:** the install falls back to `uv`, which downloads Python 3.12. If downloads are blocked, set `UV_PYTHON_INSTALL_MIRROR`, or use an image that already has mrsentry (the `full` image).
- **MR fix job can't reach AWS or your registry:** the child pipeline doesn't inherit `default:`. Put your platform setup in the variant file (it is loaded again through `MRSENTRY_CHILD_INCLUDE`), or add your own defaults file to `MRSENTRY_CHILD_INCLUDE`, written as a YAML list.
