# Security policy

mrsentry runs in CI with a GitLab token that can post comments and push commits, and often with AWS credentials. Please treat any weakness in it as serious.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (latest tag) | ✅ |
| older | ❌ upgrade to the latest tag |

## Reporting a vulnerability

**Please don't open a public issue.** Report privately through GitHub's [private vulnerability reporting](https://github.com/devops-monk/mrsentry/security/advisories/new) for this repository.

Include:

- what an attacker can do, and who the attacker is (for example "the author of a merge request", "anyone who can comment");
- the version or commit, and your configuration (redact tokens);
- steps to reproduce, or a proof of concept against a test project.

You'll get an acknowledgement within 3 working days and an assessment within 10. Fixes are released as a new tag and noted in [CHANGELOG.md](CHANGELOG.md). We'll credit you unless you prefer otherwise.

## What's in scope

mrsentry treats merge request content as **untrusted**: code, comments, descriptions, `.mrsentry.yml` and anything the AI reads through its tools. These are especially in scope:

- **Prompt injection** that makes mrsentry act outside its role: escape the checkout, run commands during review, change endpoints or credentials, or leak secrets to the model, comments or logs.
- **Sandbox escapes** from the agent tools (path traversal, symlinks, writing `.git/`, getting past the shell allow-list).
- **Credential exposure:** GitLab, AWS or LLM credentials reaching build subprocesses, git command lines, logs, artifacts or MR notes.
- **Repo-config bypass:** an MR's `.mrsentry.yml` changing keys outside the trusted subset.
- **Destructive git behaviour:** force pushes to human branches, pushes to protected branches, or fix loops.

The design behind these protections is described under "Security model" in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#12-security-model) and the [README](README.md#security-model).

## Out of scope

- Vulnerabilities in your LLM provider, GitLab, AWS, or the build tools mrsentry runs (report those upstream).
- Review quality: a missed bug or a wrong comment is a bug report, not a vulnerability.
- Running mrsentry with deliberately unsafe settings (for example adding a shell to `fix.shell_allowlist`).
