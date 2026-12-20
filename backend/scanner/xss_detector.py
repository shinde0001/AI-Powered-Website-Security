"""Reflected-input / XSS detection across discovered parameters.

Sends a harmless marker (letters and digits only) plus a separate test of
whether the characters < > " survive un-encoded. It never injects an actual
script; it reports where the marker is reflected and whether HTML-special
characters are escaped, which is what decides real XSS risk.
"""

from typing import List

from api.schemas import Finding
from scanner.base import BaseScanner
from utils.attack_surface import UA, discover
from utils.safe_http import safe_session

MARKER = "parthaiprobe9137"
SPECIALS = {"<": "&lt;", ">": "&gt;", '"': "&quot;"}


def _context(body: str, marker: str) -> str:
    idx = body.find(marker)
    if idx == -1:
        return "none"
    before = body[max(0, idx - 80):idx].lower()
    if "<script" in before and "</script" not in before:
        return "script"
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "html"


class XSSDetectorScanner(BaseScanner):
    name = "Cross-Site Scripting (XSS) Detector"
    description = "Checks whether discovered parameters are reflected and whether HTML characters are escaped."
    timeout = 90

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings: List[Finding] = []
        surface = await discover(url)
        seen = set()

        async with safe_session(headers=UA) as session:
            for point in surface.points:
                if point.param in seen:
                    continue
                probe = f'{MARKER}<">'
                try:
                    async with session.get(point.build(probe), timeout=10) as resp:
                        if "text/html" not in resp.headers.get("Content-Type", ""):
                            continue
                        body = await resp.text(errors="ignore")
                except Exception as exc:
                    self.mark_incomplete(exc)
                    continue
                if MARKER not in body:
                    continue
                seen.add(point.param)

                window = body[body.find(MARKER):body.find(MARKER) + len(probe) + 5]
                raw_specials = [c for c in SPECIALS if c in window]
                context = _context(body, MARKER)

                if raw_specials:
                    findings.append(self._make_finding(
                        severity="high",
                        category="A03:2021 - Injection",
                        finding="Reflected XSS (Unescaped Characters)",
                        affected_url=point.build(probe),
                        description=(
                            f"The '{point.param}' parameter is reflected in the {context} context with the "
                            f"characters {' '.join(raw_specials)} left un-encoded, so injected markup can execute."
                        ),
                        potential_impact="An attacker could run JavaScript in a victim's browser via a crafted link.",
                        recommended_fix="Apply context-aware output encoding and a strict Content-Security-Policy.",
                        owasp_reference="A03:2021 - Injection",
                        cwe_id="CWE-79",
                        evidence=f"Parameter: {point.param}\nContext: {context}\nUnescaped: {' '.join(raw_specials)}",
                        confidence="High",
                        status="Confirmed",
                        raw_data={"param": point.param, "context": context, "unescaped": raw_specials},
                    ))
                else:
                    findings.append(self._make_finding(
                        severity="low",
                        category="A03:2021 - Injection",
                        finding="Reflected Input (Encoded)",
                        affected_url=point.build(probe),
                        description=(
                            f"The '{point.param}' parameter is reflected in the response, but HTML-special "
                            "characters are escaped. This is informational, not an exploitable XSS."
                        ),
                        potential_impact="Low on its own; worth confirming encoding stays correct in every context.",
                        recommended_fix="Keep context-aware output encoding in place.",
                        owasp_reference="A03:2021 - Injection",
                        cwe_id="CWE-79",
                        evidence=f"Parameter: {point.param}\nContext: {context} (escaped)",
                        confidence="Medium",
                        status="Needs Verification",
                        raw_data={"param": point.param, "context": context},
                    ))
        return findings
