"""Typed errors mapped to stable process exit codes (documented in README)."""

from __future__ import annotations


class ExitCode:
    OK = 0
    FINDINGS = 1
    HEAD_MOVED = 2
    GIT = 3
    CONFIG = 4
    AUTH = 5
    LLM = 6
    SCAN_STALE = 7
    FIX_FAILED = 8


class MrsentryError(Exception):
    exit_code = 1


class ConfigError(MrsentryError):
    exit_code = ExitCode.CONFIG


class GitError(MrsentryError):
    exit_code = ExitCode.GIT


class AuthError(MrsentryError):
    exit_code = ExitCode.AUTH


class GitLabError(MrsentryError):
    exit_code = ExitCode.GIT

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class HeadMovedError(MrsentryError):
    exit_code = ExitCode.HEAD_MOVED


class LLMError(MrsentryError):
    exit_code = ExitCode.LLM


class ScanStaleError(MrsentryError):
    exit_code = ExitCode.SCAN_STALE


class FixError(MrsentryError):
    exit_code = ExitCode.FIX_FAILED
