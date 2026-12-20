"""Error-based SQL injection detection across discovered parameters.

Read-only check: appends a single quote to each parameter and looks for
database error messages leaking in the response. No data-modifying input is
ever sent. Deeper (blind/time-based) testing is delegated to the nuclei
engine, which uses vetted community templates instead of hand-written payloads.
"""

import re
from typing import List

from api.schemas import Finding
from scanner.base import BaseScanner
from utils.attack_surface import UA, discover
from utils.safe_http import safe_session

SQL_ERRORS = re.compile(
    r"SQL syntax|mysql_fetch|mysqli?_|MariaDB server version|ORA-\d{5}|PostgreSQL.*ERROR|"
    r"pg_query\(|SQLite3?::|SQLITE_ERROR|unrecognized token:|Unclosed quotation mark|"
    r"Microsoft OLE DB|ODBC SQL Server Driver|SQLSTATE\[|Incorrect syntax near|"
    r"quoted string not properly terminated|syntax error at or near",
    re.IGNORECASE,
)


class SQLiDetectorScanner(BaseScanner):
    name = "SQL Injection (SQLi) Detector"
    description = "Flags database errors exposed when a quote is injected into discovered parameters."
    timeout = 90

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings: List[Finding] = []
        surface = await discover(url)
        seen = set()

        async with safe_session(headers=UA) as session:
            for point in surface.points:
                if point.param in seen:
                    continue
                test_url = point.build(point.original_value() + "'")
                try:
                    async with session.get(test_url, timeout=10) as resp:
                        body = await resp.text(errors="ignore")
                except Exception as exc:
                    self.mark_incomplete(exc)
                    continue
                match = SQL_ERRORS.search(body)
                if not match:
                    continue
                seen.add(point.param)
                findings.append(self._make_finding(
                    severity="critical",
                    category="A03:2021 - Injection",
                    finding="SQL Injection (Error-Based)",
                    affected_url=test_url,
                    description=(
                        f"The '{point.param}' parameter returns a database error when a single quote is "
                        "added, which means user input reaches the SQL layer unsanitised."
                    ),
                    potential_impact="An attacker could read or alter database contents.",
                    recommended_fix=(
                        "Use parameterised queries or an ORM. Never build SQL by concatenating user input, "
                        "and disable detailed database errors in production."
                    ),
                    owasp_reference="A03:2021 - Injection",
                    cwe_id="CWE-89",
                    evidence=f"Parameter: {point.param}\nDatabase error matched: {match.group(0)}",
                    confidence="High",
                    status="Confirmed",
                    raw_data={"param": point.param, "error_matched": match.group(0)},
                ))
        return findings
