# mrsentry roadmap: lessons from the sibling review projects

Source: a read of ten open-source review tools (AI-code-review, ai-gitlab-code-review, ai-review, merlin, code-review,
lgtm-ai, open-pr, the Bedrock plugin, code-review-js, gitlab-ai-code-review) and a gap analysis against mrsentry.
Ideas only; no code is copied.

## Phases

| # | Phase | Why | Done when | Status |
|---|---|---|---|---|
| 1 | **Eval harness** (`mrsentry eval`) | Nothing today says whether a prompt, model or rule change made reviews better or worse. Two siblings ship one. | Case files with expectations; `--no-ai` zero-cost mode; precision/recall report; threshold flags for CI. | done |
| 2 | **Rule metadata and keyword triggers** | Prompts grow with every rule pack. Siblings load only rules relevant to the change. | Rules carry owner/version/tags/keywords; a rule with keywords is sent only when its keywords appear in the diff. | done |
| 3 | **Security-first file ordering** | Under a token budget the riskiest files should be reviewed first (Merlin). | Files ranked by sensitivity before unit building; ranking logged. | done (extends the existing path ranking with content signals) |
| 4 | **Run metrics** | No visibility into cost, time or finding mix. | `mrsentry-metrics.json` per run; `mrsentry metrics` summarises many runs. | done |
| 5 | **Central rule source** | One team should own shared rules (Bedrock plugin loads prompts from S3). | `review.guidelines` accepts an `https://...#sha256=<hex>` pack; unpinned or non-https sources are refused. | done |
| 6 | **MCP server** (`mrsentry mcp`) | IDE agents can call a review (lgtm-ai). | stdio MCP server with a local-review tool. | done |
| 7 | **Design cleanup** | Source scans reuse an image-shaped type and branch on `status == "imported"`. | `ScanResult.kind` (`image` or `source`) replaces the string check. | done |

## Deferred, with the reason

| Item | Why not now |
|---|---|
| **Source-host port + GitHub (and Bitbucket, Azure DevOps)** | The largest item. A port designed from one implementation is usually wrong, and it cannot be verified without a GitHub repository and token to test on. Needs its own project: extract the roughly 30 distinct GitLab client calls into a protocol, build the GitHub adapter against a real repo, then add hosts. |
| **Webhook / bot mode and slash commands** | Needs a hosted service, a webhook secret and authorization design. The CI-only model is simpler and safer; keep it optional and separate. |
| **Prompt caching and cheap-triage model routing** | Needs an Anthropic/Bedrock key to measure real savings; it cannot be validated on the GLM plan used for the demos. |
| **Semantic (embedding) rule selection** | Needs an embedding provider and a cache; keyword triggers (phase 2) capture most of the value first. |
| **Dashboard and database** | A hosted service again; phase 4's artifact is the lightweight step. |
| **`ecr` package split into a neutral `vulns` package** | Pure refactor with wide import churn; do it after phase 7 when the type is cleaner. |
| **Claude Code CLI as an LLM provider** | Different trust and billing model; not requested. |
