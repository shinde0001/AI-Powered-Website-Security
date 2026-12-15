"""Pydantic schemas for API request/response validation."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


# --- Enums ---

class ScanScope(str, Enum):
    """Scan depth levels."""
    QUICK = "quick"
    STANDARD = "standard"
    DEEP = "deep"
    OSINT = "Email OSINT (Hidden)"
    PHONE_OSINT = "Phone OSINT (Hidden)"


class ScanStatus(str, Enum):
    """Scan lifecycle states."""
    SCANNING = "scanning"
    COMPLETED = "completed"
    FAILED = "failed"


# --- Request Schemas ---

class ScanRequest(BaseModel):
    """Request body for POST /api/scan."""
    url: str = Field(..., min_length=1, max_length=2048, description="Target website URL")
    scan_scope: ScanScope = Field(default=ScanScope.STANDARD, description="Scan depth")

    @field_validator("url")
    @classmethod
    def strip_url(cls, v: str) -> str:
        return v.strip()




# --- Response Schemas ---

class Finding(BaseModel):
    """A single security finding from a scanner."""
    scanner_name: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    category: str
    finding: str
    affected_url: str
    description: str
    potential_impact: str
    recommended_fix: str
    owasp_reference: str
    cwe_id: str | None = None
    evidence: str = ""
    confidence: Literal["High", "Medium", "Low", "N/A"] = "High"
    status: Literal["Confirmed", "Potential", "Needs Verification", "Informational", "Pass"] = "Needs Verification"
    raw_data: dict[str, Any] = Field(default_factory=dict)


class ScanResponse(BaseModel):
    """Response for POST /api/scan."""
    scan_id: str
    status: ScanStatus
    target_url: str
    scan_scope: ScanScope
    started_at: datetime


class ScanResultsResponse(BaseModel):
    """Response for GET /api/scan/{scan_id}/results."""
    scan_id: str
    status: ScanStatus
    target_url: str
    scan_scope: ScanScope
    started_at: datetime
    completed_at: datetime | None = None
    duration_seconds: float | None = None
    total_findings: int = 0
    security_score: int = 100
    score_breakdown: list[dict[str, Any]] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    scanners_completed: list[str] = Field(default_factory=list)
    scanners_failed: list[str] = Field(default_factory=list)
    scanners_skipped: list[str] = Field(default_factory=list)
    comparison: dict[str, Any] | None = None


class HistoryEntry(BaseModel):
    scan_id: str
    scope: str
    score: int
    total: int
    started_at: datetime


class VerifyRequest(BaseModel):
    url: str = Field(..., max_length=2048)


class VerifyInstructions(BaseModel):
    hostname: str
    token: str
    file_url: str
    file_content: str
    dns_name: str
    dns_value: str
    verified: bool = False


class VerifyResult(BaseModel):
    hostname: str
    verified: bool
    method: str | None = None


class SolutionResponse(BaseModel):
    """Response for POST /api/solution — AI-generated remediation."""
    explanation: str
    why_dangerous: str
    impact: str
    fix_steps: list[str]
    best_practices: list[str]
    references: list[str] = Field(default_factory=list)
    disclaimer: str = (
        "AI-generated recommendation — verify before applying to production. "
        "Cross-reference with official documentation (OWASP, MDN, vendor docs)."
    )


class AttackStep(BaseModel):
    """One finding's role in a chain."""
    finding: str
    role: str  # what this weakness contributes to the chain


class AttackPath(BaseModel):
    """A plausible chain of findings an attacker could combine."""
    title: str
    severity: Literal["critical", "high", "medium", "low"]
    steps: list[AttackStep] = Field(default_factory=list)
    narrative: str          # how the steps combine, in plain language
    impact: str             # what an attacker gains at the end
    priority_fix: str = ""  # the single finding to fix first to break the chain


class AttackPathsResponse(BaseModel):
    """Response for GET /api/scan/{id}/attack-paths."""
    paths: list[AttackPath] = Field(default_factory=list)
    generated_by: Literal["ai", "heuristic"] = "heuristic"
    summary: str = ""
    disclaimer: str = (
        "AI-identified attack paths are hypotheses based on scanner findings, not "
        "confirmed exploits. Verify each one before acting."
    )


class HealthResponse(BaseModel):
    """Response for GET /api/health."""
    status: str = "healthy"
    version: str = "1.0.0"
    scanners_available: int = 0
    gemini_configured: bool = False


class ErrorResponse(BaseModel):
    """Generic error response — never exposes internal details."""
    error: str
    detail: str
