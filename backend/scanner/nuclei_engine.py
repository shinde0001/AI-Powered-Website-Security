"""Deep active detection via nuclei (https://github.com/projectdiscovery/nuclei).

nuclei is an external, community-maintained engine. We only invoke its binary
and parse its JSONL output — no exploit payloads live in this repo. If nuclei is
not installed, the scanner degrades to an informational finding instead of failing.

Guards:
* only runs for ownership-verified hosts (deep scope),
* -rate-limit and -timeout cap the traffic sent,
* templates restricted to safe, non-intrusive tags,
* -restrict-local-network-access blocks private/internal addresses.
"""

import asyncio
import json
import os
import shutil
from typing import List

from api.schemas import Finding
from scanner.base import BaseScanner

NUCLEI_BIN = os.getenv("NUCLEI_BIN", "nuclei")
RATE_LIMIT = os.getenv("NUCLEI_RATE_LIMIT", "40")
TEMPLATE_TAGS = os.getenv("NUCLEI_TAGS", "cve,misconfiguration,exposure,tech,ssl")
MAX_FINDINGS = 60
RUN_TIMEOUT = 220

SEVERITY_MAP = {"critical": "critical", "high": "high", "medium": "medium",
                "low": "low", "info": "info", "unknown": "info"}


class NucleiEngineScanner(BaseScanner):
    name = "Nuclei Deep Scan"
    description = "Runs the nuclei engine with vetted community templates for CVEs and misconfigurations."
    timeout = RUN_TIMEOUT + 20

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        if shutil.which(NUCLEI_BIN) is None:
            self.mark_incomplete("nuclei is not installed")
            return [self._unavailable()]
        cmd = [
            NUCLEI_BIN, "-u", url, "-jsonl", "-silent", "-no-color",
            "-rate-limit", RATE_LIMIT, "-timeout", "8", "-retries", "1",
            "-tags", TEMPLATE_TAGS, "-exclude-tags", "intrusive,dos,fuzz,brute-force",
            "-disable-update-check", "-omit-raw",
            "-restrict-local-network-access",  # nuclei runs outside our SSRF-safe client
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
                limit=1024 * 1024,  # max size of one output line
            )
        except Exception as exc:
            self.mark_incomplete(exc)
            return [self._unavailable()]

        findings: List[Finding] = []

        async def collect():
            # read one JSON line at a time, so output is never held in memory all at once
            while len(findings) < MAX_FINDINGS:
                try:
                    line = await proc.stdout.readline()
                except ValueError:  # a single line over the limit: skip it
                    continue
                if not line:
                    break
                try:
                    findings.append(self._to_finding(json.loads(line)))
                except (json.JSONDecodeError, AttributeError):
                    continue

        try:
            await asyncio.wait_for(collect(), timeout=RUN_TIMEOUT)
        except asyncio.TimeoutError:
            self.mark_incomplete("stopped at the time limit")
        finally:
            if proc.returncode is None:
                proc.kill()
            await proc.wait()
        return findings

    def _to_finding(self, row: dict) -> Finding:
        info = row.get("info", {})
        name = info.get("name", row.get("template-id", "nuclei finding"))
        severity = SEVERITY_MAP.get(str(info.get("severity", "info")).lower(), "info")
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        classification = info.get("classification") or {}
        cwe_ids = classification.get("cwe-id") or []
        cwe = (cwe_ids[0] if isinstance(cwe_ids, list) and cwe_ids else None)
        if cwe:
            cwe = cwe.upper()
        return self._make_finding(
            severity=severity,
            category="Nuclei Template Match",
            finding=name,
            affected_url=row.get("matched-at") or row.get("host", ""),
            description=info.get("description") or f"nuclei template '{row.get('template-id')}' matched.",
            potential_impact=info.get("impact") or "See the referenced template for impact details.",
            recommended_fix=info.get("remediation") or "Review the referenced advisory and apply the vendor's fix.",
            owasp_reference="A06:2021 - Vulnerable and Outdated Components",
            cwe_id=cwe,
            evidence=f"Template: {row.get('template-id')}\nMatched: {row.get('matched-at', '')}",
            confidence="High" if severity in ("critical", "high") else "Medium",
            status="Confirmed" if severity in ("critical", "high", "medium") else "Informational",
            raw_data={"template_id": row.get("template-id"), "references": refs[:3]},
        )

    def _unavailable(self) -> Finding:
        return self._make_finding(
            severity="info",
            category="Scanner Status",
            finding="Nuclei engine not installed",
            affected_url="",
            description="The nuclei binary was not found, so deep CVE/template detection was skipped.",
            potential_impact="Deep scan ran without nuclei's template coverage.",
            recommended_fix="Install nuclei (https://github.com/projectdiscovery/nuclei) on the backend host to enable this.",
            owasp_reference="N/A",
            cwe_id=None,
            confidence="N/A",
            status="Informational",
            raw_data={},
        )
