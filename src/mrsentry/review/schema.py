from __future__ import annotations

import hashlib
import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ..config import Severity


class Suggestion(BaseModel):
    code: str = Field(..., description="Replacement code for lines start_line..end_line (exact, compilable).")
    ready_for_replacement: bool = Field(
        False, description="True only if `code` can directly replace the commented lines with no other edits.")


class Finding(BaseModel):
    file: str = Field(..., description="Path of the file in the NEW revision (or old path for deleted files).")
    side: Literal["new", "old"] = Field("new", description="'new' for added/context lines, 'old' for removed.")
    start_line: int = Field(..., description="First line (number from the annotated diff on `side`).")
    end_line: int = Field(0, description="Last line of the range (0 or same as start_line for one line).")
    severity: Severity = Field(..., description="critical|high|medium|low|info")
    category: str = Field(..., description="bug|security|performance|reliability|maintainability|testing")
    title: str = Field(..., description="One-line summary (<= 90 chars).")
    body: str = Field(..., description="Why this is a problem and how to fix it. Concrete; markdown allowed.")
    evidence: str = Field(..., description="Exact code copied from the line at start_line (used to verify).")
    confidence: float = Field(0.8, ge=0, le=1, description="0-1. How sure you are this is a real issue.")
    guideline_id: str = Field("", description="Id of the guideline this violates, if any.")
    cwe: str = Field("", description="CWE id for security issues, e.g. CWE-89.")
    suggestion: Suggestion | None = Field(None, description="Optional code fix.")
    verified_by_tools: bool = Field(False, description="True if you used tools to confirm cross-file claims.")

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v: object) -> object:
        return Severity.parse(v) if isinstance(v, str) else v

    @field_validator("category", mode="before")
    @classmethod
    def _cat(cls, v: object) -> object:
        return str(v).strip().lower() if v is not None else v

    def fingerprint(self) -> str:
        ev = re.sub(r"\s+", " ", self.evidence).strip().lower()
        raw = f"{self.file}|{self.category}|{ev}|{self.guideline_id or self.title.lower()[:40]}"
        return hashlib.sha1(raw.encode()).hexdigest()[:16]


class ReviewOutput(BaseModel):
    summary: str = Field("", description="2-4 sentence summary of what this change does and its risk.")
    findings: list[Finding] = Field(default_factory=list, description="Issues found. Empty if none.")


class CriticDecision(BaseModel):
    index: int = Field(..., description="Index of the candidate finding.")
    keep: bool = Field(..., description="Keep (true) or drop (false).")
    reason: str = Field("", description="Short reason, required when dropping.")
    severity: Severity | None = Field(None, description="Corrected severity, if it was wrong.")
    duplicate_of: int | None = Field(None, description="Index of the finding this duplicates, if any.")

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v: object) -> object:
        return Severity.parse(v) if isinstance(v, str) else v


class CriticOutput(BaseModel):
    decisions: list[CriticDecision] = Field(default_factory=list)
    overall_summary: str = Field("", description="3-5 sentence summary of the whole MR for the overview note.")
    verdict: Literal["approve", "comment", "request_changes"] = Field("comment")


class GuideChange(BaseModel):
    title: str = Field(..., description="What changed, in a few words (e.g. 'New refund endpoint').")
    files: list[str] = Field(default_factory=list, description="Main files for this change.")
    detail: str = Field("", description="One or two sentences: what it does and why it matters.")


class RequirementCheck(BaseModel):
    requirement: str = Field(..., description="One requirement or acceptance criterion from the linked ticket, in "
                             "your own short words.")
    status: Literal["met", "partial", "missing", "unclear"] = Field(
        ..., description="met = the change clearly does it; partial = only part of it; missing = nothing in the "
        "change does it; unclear = the summaries and file list do not show enough to say.")
    evidence: str = Field("", description="Where in the change (file or area), or why it is missing. One sentence.")


class RequirementList(BaseModel):
    requirements: list[RequirementCheck] = Field(
        default_factory=list, description="Every requirement or acceptance criterion in the ticket(s), at most 8, "
        "each with a status and evidence.")


class ReviewerGuide(BaseModel):
    key_changes: list[GuideChange] = Field(default_factory=list, description="2-6 logical changes, most important "
                                           "first. Group related files.")
    review_focus: list[str] = Field(default_factory=list, description="1-4 places a human reviewer should read "
                                    "most carefully, and why.")
    diagram: str = Field("", description="Mermaid `flowchart` of how the changed parts interact, or empty.")
    mr_description: str = Field("", description="Only when asked: a merge-request description in markdown.")
    requirements: list[RequirementCheck] = Field(
        default_factory=list, description="Only when linked tickets are given: each requirement of the ticket and "
        "whether this change delivers it. Empty otherwise.")
