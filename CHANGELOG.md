# Changelog

All notable changes to mrsentry. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/). Pin the CI template to a tag (`ref: v0.1.2`) and read this file before moving to a newer one.

## [Unreleased]

### Added
- **Prompt caching** for AI tool-use sessions (review units, build repair). For Claude via `anthropic/`, `bedrock/` and `vertex_ai/`, the system prompt, the review unit and the newest turn are marked cacheable. Each agent step then reads the earlier conversation from the provider's cache instead of paying full price for it again. Control it per profile with `llm.profiles.<name>.prompt_caching: auto | on | off` (`on` for a LiteLLM proxy in front of Claude).
- Prompt-cache reads and writes are counted for every provider (OpenAI and Azure OpenAI cache automatically). They appear in `llm_usage` in `mrsentry-report.json` and in the overview note's run details.
- `LICENSE`, `SECURITY.md` and this changelog.
- `docs/ARCHITECTURE.md`, `docs/USE-CASES.md` and `docs/PRODUCT-REVIEW.md`.
- Website: "What you get", "Who it's for", "Where it runs", comparison and FAQ sections on the home page.

### Changed
- `docs/gitlab-ci/` is now a generic example of a company CI library: GitLab OIDC through `MRSENTRY_AWS_ROLE_ARN`, optional CodeArtifact through `CODEARTIFACT_*` variables, public or mrsentry images. The install step skips installing when the image already has mrsentry, and falls back to `uv` when `python3 -m venv` is unavailable.
- `uv.lock` is now part of the repository, for reproducible builds.

## [0.1.2] - 2026-10-30

### Added
- Every tool call the AI makes is saved to `mrsentry-out/tool-audit/` as a job artifact (`output.save_tool_audit`, on by default).
- Docs: search, grouped sidebar, on-this-page navigation and a settings filter; pages on where fixed versions come from and what the AI may do during a fix.

### Fixed
- `packaging/build-binary.sh` picks the Python for the target CPU and verifies the result.

## [0.1.1] - 2026-10-29

### Added
- Use cases page in the docs, and a pass over every docs page.

## [0.1.0] - 2026-10-29

First release.

### Added
- **AI review** of GitLab merge requests with full-repository context: read-only agent tools, evidence-checked findings, critic pass, idempotent publishing through draft notes, resolution of fixed threads, one overview note edited in place, and incremental re-runs.
- Secret detection and regex guideline rules without an LLM; bundled guideline packs for general, Java, Python and TypeScript code; `mrsentry guidelines test`.
- Linked GitLab issues and Jira tickets, reviewer guide with a Mermaid diagram, and MR descriptions drafted for empty MRs.
- Answers replies in mrsentry threads and concedes when the author is right; learns from 👍/👎 reactions.
- Reviewer-thread check (`review.human_threads`, `mrsentry threads`).
- MR labels and Slack / Microsoft Teams / generic webhook alerts.
- Local review (`mrsentry review --local`) and git hooks (`mrsentry hook install`).
- **ECR scanning** that understands basic and enhanced (Inspector) scanning, scan-on-push and continuous scanning, judges freshness, rescans, and falls back to Trivy or Grype.
- **Dependency mapping** of each CVE to its direct or transitive path for Maven, Gradle, npm, pnpm, yarn, Poetry, uv and pip.
- **Fixes**: parent bump or pin, format-preserving manifest editors, lockfile regeneration, verification, LLM build repair, and delivery as a new MR or into the existing MR.
- Any LLM through LiteLLM: profiles, per-task roles, fallbacks and cost limits; zero-config Azure OpenAI.
- GitLab CI template with a dynamic child pipeline for fixes; `slim` and `full` Docker images; `install.sh` for Debian, Ubuntu, Amazon Linux 2/2023 and RHEL; standalone binaries for Linux and macOS.
- `mrsentry doctor`, typed exit codes, and JSON, Markdown, SARIF, Code Quality and dotenv artifacts.

[Unreleased]: https://github.com/devops-monk/mrsentry/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/devops-monk/mrsentry/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/devops-monk/mrsentry/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/devops-monk/mrsentry/releases/tag/v0.1.0
