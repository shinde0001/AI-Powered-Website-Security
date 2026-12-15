import aiohttp
from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class SQLiDetectorScanner(BaseScanner):
    name = "SQL Injection (SQLi) Detector"
    description = "Detects database error exposure from malformed inputs."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        payload = "'"
        test_url = f"{url.rstrip('/')}/?id=1{payload}&search=test{payload}"
        
        sql_errors = [
            "SQL syntax",
            "mysql_fetch",
            "ORA-01756",
            "PostgreSQL query failed",
            "SQLite3::",
            "unrecognized token:"
        ]
        
        try:
            async with safe_session() as session:
                async with session.get(test_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    text = await response.text()
                    
                    for error in sql_errors:
                        if error.lower() in text.lower():
                            findings.append(self._make_finding(
                                severity="critical",
                                category="A03:2021 - Injection",
                                finding="SQL Injection (Error-Based)",
                                affected_url=test_url,
                                description="The application returns database errors when special characters like quotes are injected into parameters.",
                                potential_impact="Attackers could potentially read, modify, or delete database contents.",
                                recommended_fix="Use parameterized queries (Prepared Statements) or ORMs. Never concatenate user input directly into SQL strings.",
                                owasp_reference="A03:2021 - Injection",
                                cwe_id="CWE-89",
                                raw_data={"error_matched": error}
                            ))
                            break
        except Exception:
            pass
        return findings
