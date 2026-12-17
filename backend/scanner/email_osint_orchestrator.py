"""Comprehensive email OSINT orchestrator — runs all intelligence modules in parallel."""

import asyncio
import datetime
import hashlib
import shlex

from api.schemas import ScanResultsResponse, Finding
from scanner.osint.account_checker import check_accounts, AccountHit
from scanner.osint.breach_intel import check_breaches, BreachReport
from scanner.osint.email_intel import analyze_email, DnsIntel
from scanner.osint.pgp_lookup import check_pgp, PGPResult
from scanner.whois_analyzer import WHOISAnalyzerScanner
from utils.safe_http import safe_session

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "icloud.com", "aol.com", "protonmail.com", "proton.me", "zoho.com",
}


class EmailOSINTOrchestrator:
    def __init__(self, email: str):
        self.email = email.strip().lower()
        self.username = self.email.split("@")[0]
        self.domain = self.email.split("@")[-1]
        self.scan_id = "osint-" + self.email.replace("@", "-")
        self.started_at = datetime.datetime.now(datetime.timezone.utc)

    async def run_scan(self) -> ScanResultsResponse:
        scanners_completed = []
        scanners_failed = []
        findings: list[Finding] = []

        # Launch ALL checks in parallel for speed
        results = await asyncio.gather(
            self._gravatar(),
            check_accounts(self.username),
            self._holehe_accounts(),
            check_breaches(self.email),
            analyze_email(self.email),
            check_pgp(self.email),
            self._google_ecosystem(),
            self._corporate_infra(),
            return_exceptions=True,
        )

        gravatar, accounts, holehe_accounts, breaches, dns_intel, pgp, google, corp = results

        # --- 1. Gravatar ---
        if isinstance(gravatar, Finding):
            findings.append(gravatar)
            scanners_completed.append("Gravatar Profile Extractor")
        elif isinstance(gravatar, Exception):
            scanners_failed.append("Gravatar Profile Extractor")
        else:
            scanners_completed.append("Gravatar Profile Extractor")

        # --- 2. Username account hunt (25+ platforms) ---
        if isinstance(accounts, list):
            findings.extend(self._accounts_to_findings(accounts))
            scanners_completed.append("Username Cross-Platform Hunter (25+ sites)")
        else:
            scanners_failed.append("Username Cross-Platform Hunter")

        # --- 3. Holehe email-registration check ---
        holehe_sites: list[str] = []
        if isinstance(holehe_accounts, list):
            holehe_sites = holehe_accounts
            findings.extend(self._holehe_to_findings(holehe_sites))
            scanners_completed.append("Email Registration Scanner (holehe)")
        elif isinstance(holehe_accounts, Exception):
            scanners_failed.append("Email Registration Scanner")
        else:
            scanners_completed.append("Email Registration Scanner")

        # --- 4. Breach intelligence ---
        if isinstance(breaches, BreachReport):
            findings.extend(self._breach_to_findings(breaches))
            scanners_completed.append(f"Breach Intelligence ({', '.join(breaches.sources_checked)})")
        else:
            scanners_failed.append("Breach Intelligence")

        # --- 5. Email DNS intelligence ---
        if isinstance(dns_intel, DnsIntel):
            findings.extend(self._dns_to_findings(dns_intel))
            scanners_completed.append("Email DNS Intelligence")
        else:
            scanners_failed.append("Email DNS Intelligence")

        # --- 6. PGP key lookup ---
        if isinstance(pgp, PGPResult):
            findings.extend(self._pgp_to_findings(pgp))
            scanners_completed.append("PGP Key Lookup")
        else:
            scanners_failed.append("PGP Key Lookup")

        # --- 7. Google ecosystem ---
        if isinstance(google, Finding):
            findings.append(google)
            scanners_completed.append("Google Ecosystem Profiler")
        elif not isinstance(google, Exception):
            scanners_completed.append("Google Ecosystem Profiler")

        # --- 8. Corporate infrastructure ---
        if isinstance(corp, list):
            findings.extend(corp)
            if corp:
                scanners_completed.append("Corporate Infrastructure Discovery")
        elif isinstance(corp, Exception):
            scanners_failed.append("Corporate Infrastructure Discovery")

        # Calculate exposure score
        total_accounts = len([a for a in (accounts if isinstance(accounts, list) else [])]) + len(holehe_sites)
        total_breaches = len(breaches.breaches) if isinstance(breaches, BreachReport) else 0
        score = self._calculate_score(total_accounts, total_breaches, dns_intel, pgp)

        completed_at = datetime.datetime.now(datetime.timezone.utc)

        return ScanResultsResponse(
            scan_id=self.scan_id,
            status="completed",
            target_url=self.email,
            scan_scope="Email OSINT (Hidden)",
            started_at=self.started_at,
            completed_at=completed_at,
            duration_seconds=(completed_at - self.started_at).total_seconds(),
            total_findings=len(findings),
            security_score=max(0, score),
            findings=findings,
            scanners_completed=scanners_completed,
            scanners_failed=scanners_failed,
            scanners_skipped=[],
        )

    # ---- Individual check methods ----

    async def _gravatar(self) -> Finding | None:
        email_hash = hashlib.md5(self.email.encode("utf-8")).hexdigest()
        url = f"https://en.gravatar.com/{email_hash}.json"
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=5) as r:
                    if r.status == 200:
                        data = await r.json()
                        entry = data.get("entry", [{}])[0]
                        display_name = entry.get("displayName", "N/A")
                        name = entry.get("name", {}).get("formatted", "N/A")
                        location = entry.get("currentLocation", "N/A")
                        about = entry.get("aboutMe", "N/A")
                        profile_url = entry.get("profileUrl", "")
                        photo_url = entry.get("thumbnailUrl", "")

                        desc = (
                            f"**Real Name / Display Name:** {display_name} ({name})\n"
                            f"**Location:** {location}\n"
                            f"**Bio/About:** {about}\n"
                            f"**Profile URL:** {profile_url}\n"
                            f"**Avatar/Photo:** {photo_url}"
                        )
                        return Finding(
                            scanner_name="Gravatar Profile Extractor",
                            severity="high",
                            category="Identity Exposure",
                            finding="Public Profile & Identity Unmasked",
                            affected_url=self.email,
                            description=desc,
                            potential_impact="Real name, location, and photo can be used for spear-phishing or social engineering.",
                            recommended_fix="Log into Gravatar/WordPress and set your profile to private, or remove sensitive bio information.",
                            owasp_reference="OSINT Gathering",
                            cwe_id=None,
                        )
        except Exception:
            pass
        return None

    async def _holehe_accounts(self) -> list[str]:
        """Run holehe if installed — checks ~120 sites for email registration."""
        sites: list[str] = []
        try:
            safe_email = shlex.quote(self.email)
            proc = await asyncio.create_subprocess_shell(
                f"holehe --only-used {safe_email} --no-color",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            output = stdout.decode("utf-8", errors="ignore")
            for line in output.split("\n"):
                line = line.strip()
                if line.startswith("[+]"):
                    site = line.replace("[+]", "").strip()
                    if "Email used" not in site and "Email not used" not in site:
                        sites.append(site)
        except Exception:
            pass
        return sites

    async def _google_ecosystem(self) -> Finding | None:
        if not self.email.endswith("@gmail.com"):
            return None

        desc = (
            f"**Email:** {self.email}\n"
            f"**Provider:** Google / Gmail\n"
            f"**Google Services Exposure:**\n"
            f"- Google Maps Reviews & Visited Locations\n"
            f"- Public Google Calendar events\n"
            f"- Connected YouTube channel & subscriptions\n"
            f"- Google Photos public albums\n"
            f"- Google Play Store reviews\n\n"
            f"Tools like GHunt can extract the Google Gaia ID and passively map all connected services."
        )
        return Finding(
            scanner_name="Google Ecosystem Profiler",
            severity="medium",
            category="Ecosystem Exposure",
            finding="Google Ecosystem Profiling Risk",
            affected_url=self.email,
            description=desc,
            potential_impact="Physical locations (Maps), daily schedule (Calendar), and social connections can be mapped.",
            recommended_fix="In Google Account → Privacy, set Maps reviews, YouTube, Calendar, and Photos to private.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        )

    async def _corporate_infra(self) -> list[Finding]:
        if self.domain.lower() in FREE_PROVIDERS:
            return []
        whois_scanner = WHOISAnalyzerScanner()
        try:
            findings = await whois_scanner.scan(f"https://{self.domain}", self.domain, "")
            for f in findings:
                f.scanner_name = "Corporate Infrastructure Discovery"
                f.finding = f"Corporate Domain Intelligence ({self.domain})"
                f.category = "Corporate Exposure"
                f.description = f"Corporate email domain infrastructure mapped. {f.description}"
                f.potential_impact = "Registration details can be used to spoof IT department emails for spear-phishing."
            return findings
        except Exception:
            return []

    # ---- Finding builders ----

    def _accounts_to_findings(self, accounts: list[AccountHit]) -> list[Finding]:
        if not accounts:
            return [Finding(
                scanner_name="Username Cross-Platform Hunter",
                severity="info",
                category="Account Exposure",
                finding="Username Not Found on Major Platforms",
                affected_url=self.email,
                description=f"The username '{self.username}' was not found on any of the 25+ platforms checked.",
                potential_impact="Good operational security — the username is not widely reused.",
                recommended_fix="Maintain current practices.",
                owasp_reference="OSINT Gathering",
                cwe_id=None,
            )]

        by_category: dict[str, list[AccountHit]] = {}
        for a in accounts:
            by_category.setdefault(a.category, []).append(a)

        findings = []
        severity = "critical" if len(accounts) >= 10 else "high" if len(accounts) >= 5 else "medium"

        # Main summary finding
        lines = []
        for a in accounts:
            detail_parts = []
            for k, v in a.details.items():
                detail_parts.append(f"{k}: {v}")
            detail_str = f" ({', '.join(detail_parts)})" if detail_parts else ""
            lines.append(f"- **{a.platform}** [{a.category}]: {a.profile_url}{detail_str}")

        findings.append(Finding(
            scanner_name="Username Cross-Platform Hunter",
            severity=severity,
            category="Account Exposure",
            finding=f"Username '{self.username}' Found on {len(accounts)} Platforms",
            affected_url=self.email,
            description=(
                f"The username **{self.username}** (extracted from the email) was found on "
                f"**{len(accounts)}** platforms across {len(by_category)} categories:\n\n"
                + "\n".join(lines)
            ),
            potential_impact="Attackers can build a complete digital profile, read public activity, and use this for social engineering or credential stuffing.",
            recommended_fix="Use unique usernames per service. Enable 2FA on all accounts. Remove or deactivate unused accounts.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        ))

        return findings

    def _holehe_to_findings(self, sites: list[str]) -> list[Finding]:
        if not sites:
            return []

        severity = "critical" if len(sites) >= 15 else "high" if len(sites) >= 5 else "medium"
        return [Finding(
            scanner_name="Email Registration Scanner",
            severity=severity,
            category="Account Exposure",
            finding=f"Email Registered on {len(sites)} Services",
            affected_url=self.email,
            description=(
                f"This email address is **confirmed registered** on {len(sites)} services "
                f"(detected via password-recovery/signup endpoints):\n\n"
                + ", ".join(f"**{s}**" for s in sites)
            ),
            potential_impact="Each registered account is a potential credential-stuffing target. Attackers can craft targeted phishing for these specific services.",
            recommended_fix="Enable 2FA on all accounts. Use a password manager with unique passwords. Deactivate accounts you no longer use.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        )]

    def _breach_to_findings(self, report: BreachReport) -> list[Finding]:
        findings = []
        if report.breaches:
            lines = []
            for b in report.breaches[:30]:
                parts = [f"**{b.name}**"]
                if b.date:
                    parts.append(f"({b.date})")
                if b.data_types:
                    parts.append(f"— leaked: {', '.join(b.data_types[:5])}")
                lines.append("- " + " ".join(parts))

            extra = ""
            if len(report.breaches) > 30:
                extra = f"\n\n*...and {len(report.breaches) - 30} more breaches.*"

            findings.append(Finding(
                scanner_name="Breach Intelligence",
                severity="critical",
                category="Data Breaches",
                finding=f"Found in {len(report.breaches)} Data Breaches",
                affected_url=self.email,
                description=(
                    f"This email appears in **{len(report.breaches)}** known data breaches "
                    f"(sources: {', '.join(report.sources_checked)}):\n\n"
                    + "\n".join(lines) + extra
                ),
                potential_impact="Leaked credentials enable account takeover via credential stuffing. Personal data enables identity theft.",
                recommended_fix="Change passwords immediately on all breached services. Never reuse passwords. Enable 2FA everywhere. Consider a credit freeze if financial data was leaked.",
                owasp_reference="Data Breaches",
                cwe_id=None,
            ))

            if report.paste_count > 0:
                findings.append(Finding(
                    scanner_name="Breach Intelligence",
                    severity="high",
                    category="Data Breaches",
                    finding=f"Email Found in {report.paste_count} Paste Dumps",
                    affected_url=self.email,
                    description=f"This email was found in **{report.paste_count}** paste-site dumps (Pastebin, etc.), indicating the data has been publicly shared by attackers.",
                    potential_impact="Paste dumps are actively harvested by automated credential-stuffing bots.",
                    recommended_fix="Treat all credentials for this email as compromised. Rotate passwords immediately.",
                    owasp_reference="Data Breaches",
                    cwe_id=None,
                ))
        else:
            findings.append(Finding(
                scanner_name="Breach Intelligence",
                severity="info",
                category="Data Breaches",
                finding="No Data Breaches Found",
                affected_url=self.email,
                description=f"This email was not found in any known data breaches (checked: {', '.join(report.sources_checked)}).",
                potential_impact="Good security posture.",
                recommended_fix="Continue using strong, unique passwords and 2FA.",
                owasp_reference="Data Breaches",
                cwe_id=None,
            ))

        return findings

    def _dns_to_findings(self, intel: DnsIntel) -> list[Finding]:
        findings = []

        if intel.is_disposable:
            findings.append(Finding(
                scanner_name="Email DNS Intelligence",
                severity="high",
                category="Email Security",
                finding="Disposable/Temporary Email Detected",
                affected_url=self.email,
                description=f"The domain **{self.domain}** is a known disposable email provider. These addresses are temporary and commonly used to bypass registration.",
                potential_impact="Disposable emails indicate the user may be hiding their identity or using throwaway accounts.",
                recommended_fix="Use a permanent email address for important accounts.",
                owasp_reference="OSINT Gathering",
                cwe_id=None,
            ))

        # Domain email security posture
        issues = intel.issues
        if issues:
            severity = "high" if len(issues) >= 3 else "medium" if len(issues) >= 2 else "low"
            desc = f"**Domain:** {self.domain}\n\n"
            if intel.mx_records:
                desc += f"**Mail Servers (MX):** {', '.join(intel.mx_records[:3])}\n"
            if intel.spf_record:
                desc += f"**SPF:** ✅ {intel.spf_record[:100]}\n"
            else:
                desc += "**SPF:** ❌ Missing\n"
            if intel.dmarc_record:
                desc += f"**DMARC:** {'⚠️' if intel.dmarc_policy == 'none' else '✅'} Policy: {intel.dmarc_policy}\n"
            else:
                desc += "**DMARC:** ❌ Missing\n"
            desc += "\n**Issues:**\n" + "\n".join(f"- {i}" for i in issues)

            findings.append(Finding(
                scanner_name="Email DNS Intelligence",
                severity=severity,
                category="Email Security",
                finding=f"Email Domain Security Issues ({len(issues)} found)",
                affected_url=self.email,
                description=desc,
                potential_impact="Missing SPF/DMARC allows attackers to send emails that appear to come from this domain (email spoofing).",
                recommended_fix="Configure SPF, DKIM, and DMARC records. Set DMARC policy to 'reject' or 'quarantine'.",
                owasp_reference="Email Security",
                cwe_id=None,
            ))
        else:
            desc = f"**Domain:** {self.domain}\n"
            if intel.mx_records:
                desc += f"**Mail Servers:** {', '.join(intel.mx_records[:3])}\n"
            desc += f"**SPF:** ✅ Present\n**DMARC:** ✅ Policy: {intel.dmarc_policy}"
            findings.append(Finding(
                scanner_name="Email DNS Intelligence",
                severity="info",
                category="Email Security",
                finding="Email Domain Properly Secured",
                affected_url=self.email,
                description=desc,
                potential_impact="Good email security configuration.",
                recommended_fix="Maintain current DNS security records.",
                owasp_reference="Email Security",
                cwe_id=None,
            ))

        return findings

    def _pgp_to_findings(self, pgp: PGPResult) -> list[Finding]:
        if pgp.found:
            desc = f"A PGP/GPG public key was found for this email on **{pgp.server}**."
            if pgp.key_id:
                desc += f"\n**Key ID:** {pgp.key_id}"
            return [Finding(
                scanner_name="PGP Key Lookup",
                severity="medium",
                category="Cryptographic Exposure",
                finding="PGP Public Key Found",
                affected_url=self.email,
                description=desc,
                potential_impact="A published PGP key confirms this email is active and belongs to a real person. The key metadata may reveal name, creation date, and associated emails.",
                recommended_fix="If the key is old or compromised, revoke it on the keyserver. Review what metadata the key exposes.",
                owasp_reference="OSINT Gathering",
                cwe_id=None,
            )]
        return []

    def _calculate_score(self, total_accounts, total_breaches, dns_intel, pgp):
        score = 100
        score -= min(30, total_accounts * 2)
        score -= min(40, total_breaches * 5)
        if isinstance(dns_intel, DnsIntel):
            score -= len(dns_intel.issues) * 3
            if dns_intel.is_disposable:
                score -= 10
        if isinstance(pgp, PGPResult) and pgp.found:
            score -= 3
        return max(0, score)
