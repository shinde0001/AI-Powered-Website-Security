"""Base scanner interface — all 32 scanners inherit from this."""

from abc import ABC, abstractmethod
from typing import Any

from api.schemas import Finding


class BaseScanner(ABC):
    """Abstract base class for all security scanners."""

    name: str = "Unnamed Scanner"
    description: str = ""

    @abstractmethod
    async def scan(self, url: str, hostname: str, ip: str) -> list[Finding]:
        """Run the scan and return a list of findings.

        Args:
            url: The validated target URL.
            hostname: Extracted hostname.
            ip: Pinned resolved IP address.

        Returns:
            List of Finding objects. Empty list if no issues found.
        """
        pass

    def _make_finding(
        self,
        severity: str,
        category: str,
        finding: str,
        affected_url: str,
        description: str,
        potential_impact: str,
        recommended_fix: str,
        owasp_reference: str,
        cwe_id: str | None = None,
        evidence: str = "",
        confidence: str = "High",
        status: str = "Needs Verification",
        raw_data: dict[str, Any] | None = None,
    ) -> Finding:
        """Helper to create a Finding with scanner name pre-filled."""
        return Finding(
            scanner_name=self.name,
            severity=severity,
            category=category,
            finding=finding,
            affected_url=affected_url,
            description=description,
            potential_impact=potential_impact,
            recommended_fix=recommended_fix,
            owasp_reference=owasp_reference,
            cwe_id=cwe_id,
            evidence=evidence,
            confidence=confidence,
            status=status,
            raw_data=raw_data or {},
        )
