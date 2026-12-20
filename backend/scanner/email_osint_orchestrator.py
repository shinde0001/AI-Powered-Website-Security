"""Comprehensive email OSINT orchestrator — runs all intelligence modules in parallel."""

import asyncio
import datetime
import hashlib
import re
import shutil
import urllib.parse

from api.schemas import ScanResultsResponse, Finding
from scanner.osint.account_checker import check_accounts, AccountHit, AccountReport
from scanner.osint.breach_intel import check_breaches, BreachReport
from scanner.osint.email_intel import analyze_email, DnsIntel, FREE_PROVIDERS
from scanner.osint.pgp_lookup import check_pgp, PGPResult
from scanner.osint.emailrep import check_emailrep, EmailRepResult
from scanner.osint.cert_search import search_certs, CertSearchResult
from scanner.osint.github_email import search_github_email, GitHubEmailResult
from scanner.osint.web_archive import check_wayback, check_wayback_domain, ArchiveResult
from scanner.osint.common import CheckUnavailable, require_status
from scanner.whois_analyzer import WHOISAnalyzerScanner
from utils.safe_http import safe_session


class EmailOSINTOrchestrator:
    def __init__(self, email: str):
        self.email = email.strip().lower()
        self.username = self.email.split("@")[0]
        self.domain = self.email.split("@")[-1]
        self.scan_id = "osint-" + self.email.replace("@", "-")
        self.holehe_unchecked: list[str] = []
        self.started_at = datetime.datetime.now(datetime.timezone.utc)

    async def run_scan(self) -> ScanResultsResponse:
        corporate = self.domain not in FREE_PROVIDERS

        # name -> (check, function turning its result into findings).
        # A check that raises is listed as "could not check".
        checks = {
            "Gravatar Profile": (self._gravatar(), lambda f: [f] if f else []),
            "Username Search": (check_accounts(self.username), self._accounts_to_findings),
            "Email Registration (holehe)": (self._holehe_accounts(), self._holehe_to_findings),
            "Data Breaches": (check_breaches(self.email), self._breach_to_findings),
            "Email DNS Records": (self._dns_check(), self._dns_to_findings),
            "PGP Key Lookup": (check_pgp(self.email), self._pgp_to_findings),
            "Email Reputation (EmailRep.io)": (check_emailrep(self.email), self._emailrep_to_findings),
            "GitHub Commits": (search_github_email(self.email), self._github_to_findings),
            "Disposable Email Check (Kickbox)": (self._disposable_deep_check(), lambda f: [f] if f else []),
            "Wayback Machine": (self._wayback_check(), self._wayback_to_findings),
        }
        if corporate:  # for gmail.com and the like these would describe the provider, not the person
            checks["Domain Registration (WHOIS)"] = (self._corporate_infra(), lambda fs: fs)
            checks["Certificates (crt.sh)"] = (search_certs(self.domain), self._certs_to_findings)

        results = await asyncio.gather(*(c for c, _ in checks.values()), return_exceptions=True)

        data, findings, completed, failed = {}, [], [], []
        for (name, (_, to_findings)), result in zip(checks.items(), results):
            if isinstance(result, BaseException):
                failed.append(f"{name} ({str(result) or type(result).__name__})")
                continue
            data[name] = result
            completed.append(name)
            findings.extend(to_findings(result))

        # Parts of a check that did not answer
        accounts = data.get("Username Search")
        if accounts and accounts.unchecked:
            failed.append(f"Username on {len(accounts.unchecked)} sites: {', '.join(accounts.unchecked)}")
        if "Data Breaches" in data:
            failed.extend(f"{src} (breaches)" for src in data["Data Breaches"].sources_failed)
        if "Email DNS Records" in data:
            failed.extend(f"{record} record (DNS)" for record in data["Email DNS Records"].unchecked)
        if self.holehe_unchecked:
            failed.append(f"Email registration on {len(self.holehe_unchecked)} sites: {', '.join(self.holehe_unchecked)}")

        findings.append(self._email_format_intel())
        findings.append(self._search_links())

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
            security_score=self._calculate_score(data),
            findings=findings,
            scanners_completed=completed,
            scanners_failed=failed,
        )

    # ---- Individual check methods ----

    async def _gravatar(self) -> Finding | None:
        email_hash = hashlib.md5(self.email.encode("utf-8")).hexdigest()
        url = f"https://en.gravatar.com/{email_hash}.json"
        async with safe_session() as session:
            async with session.get(url, headers={"User-Agent": "Mozilla/5.0"}, timeout=5) as r:
                require_status(r, 200, 404)  # 404: no Gravatar profile
                if r.status == 200:
                    data = await r.json()
                    entry = data.get("entry", [{}])[0]
                    display_name = entry.get("displayName", "N/A")
                    name = entry.get("name", {}).get("formatted", "N/A")
                    location = entry.get("currentLocation", "N/A")
                    about = entry.get("aboutMe", "N/A")
                    profile_url = entry.get("profileUrl", "")
                    photo_url = entry.get("thumbnailUrl", "")
                    username = entry.get("preferredUsername", "N/A")

                    # Extract linked accounts
                    linked_accounts = []
                    for acct in entry.get("accounts", []):
                        if acct.get("url"):
                            linked_accounts.append(f"- [{acct.get('display', acct.get('shortname', 'Link'))}]({acct['url']})")

                    # Extract additional URLs
                    extra_urls = []
                    for u in entry.get("urls", []):
                        if u.get("value"):
                            extra_urls.append(f"- {u.get('title', 'Link')}: {u['value']}")

                    # Phone numbers
                    phones = [p.get("value", "") for p in entry.get("phoneNumbers", []) if p.get("value")]

                    # IMs
                    ims = [f"{im.get('type', '')}: {im['value']}" for im in entry.get("ims", []) if im.get("value")]

                    desc = (
                        f"**Real Name / Display Name:** {display_name} ({name})\n"
                        f"**Username:** {username}\n"
                        f"**Location:** {location}\n"
                        f"**Bio/About:** {about}\n"
                        f"**Profile URL:** {profile_url}\n"
                        f"**Avatar/Photo:** {photo_url}\n"
                    )
                    if phones:
                        desc += f"**Phone Numbers:** {', '.join(phones)}\n"
                    if ims:
                        desc += f"**Instant Messaging:** {', '.join(ims)}\n"
                    if linked_accounts:
                        desc += f"\n**Linked Accounts ({len(linked_accounts)}):**\n" + "\n".join(linked_accounts) + "\n"
                    if extra_urls:
                        desc += "\n**Other URLs:**\n" + "\n".join(extra_urls) + "\n"

                    return Finding(
                        scanner_name="Gravatar Profile Extractor",
                        severity="high",
                        category="Identity Exposure",
                        finding="Public Profile & Identity Unmasked",
                        affected_url=self.email,
                        description=desc,
                        potential_impact="Real name, location, photo, phone and linked accounts can be used for spear-phishing or social engineering.",
                        recommended_fix="Log into Gravatar/WordPress and set your profile to private, or remove sensitive bio information.",
                        owasp_reference="OSINT Gathering",
                        cwe_id=None,
                    )
        return None

    async def _holehe_accounts(self) -> list[str]:
        """Run holehe if installed: checks ~120 sites for email registration."""
        binary = shutil.which("holehe")
        if not binary:
            raise CheckUnavailable("holehe is not installed")
        proc = await asyncio.create_subprocess_exec(
            binary, "--no-color", "--no-clear", "--", self.email,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        try:
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=90)
        except asyncio.TimeoutError:
            raise CheckUnavailable("holehe took too long")
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
        if proc.returncode != 0:
            raise CheckUnavailable("holehe failed")
        # "[+] site" = registered, "[-] site" = not registered, "[x] site" = rate-limited
        rows = re.findall(r"^\[([+x])\] ([\w.-]+)", stdout.decode("utf-8", errors="ignore"), re.M)
        rows = [(mark, site) for mark, site in rows if "." in site]  # skips the legend line
        self.holehe_unchecked = [site for mark, site in rows if mark == "x"]
        return [site for mark, site in rows if mark == "+"]

    async def _dns_check(self) -> DnsIntel:
        intel = await analyze_email(self.email)
        if len(intel.unchecked) == 3:
            raise CheckUnavailable("DNS did not answer")
        return intel

    async def _corporate_infra(self) -> list[Finding]:
        whois_scanner = WHOISAnalyzerScanner()
        findings = await whois_scanner.scan(f"https://{self.domain}", self.domain, "")
        if whois_scanner.incomplete:
            raise CheckUnavailable(whois_scanner.incomplete)
        for f in findings:
            f.scanner_name = "Domain Registration (WHOIS)"
            f.category = "Corporate Exposure"
        return findings

    def _email_format_intel(self) -> Finding:
        """Analyze the email format for intelligence value."""
        username = self.username
        parts = []
        parts.append(f"**Email:** {self.email}")
        parts.append(f"**Username part:** `{username}`")
        parts.append(f"**Domain part:** `{self.domain}`")

        # Detect name patterns
        name_patterns = []
        if "." in username:
            segments = username.split(".")
            if len(segments) == 2 and all(s.isalpha() for s in segments):
                name_patterns.append(f"Possible name (guess from the address): **{segments[0].title()} {segments[1].title()}**")
        if "_" in username:
            segments = username.split("_")
            if len(segments) == 2 and all(s.isalpha() for s in segments):
                name_patterns.append(f"Possible name (guess from the address): **{segments[0].title()} {segments[1].title()}**")

        # Detect year patterns (birth year, graduation year)
        year_match = re.search(r'(19\d{2}|20[0-2]\d)$', username)
        if year_match:
            year = int(year_match.group())
            if 1950 <= year <= 2010:
                name_patterns.append(f"Contains the number **{year}**, which may be a year")

        num_match = re.search(r'(\d+)$', username)
        if num_match and not year_match:
            name_patterns.append(f"Ends with number `{num_match.group()}`")

        if name_patterns:
            parts.append("\n**Name/Identity Analysis:**\n" + "\n".join(f"- {p}" for p in name_patterns))

        # Domain analysis
        if self.domain in FREE_PROVIDERS:
            parts.append(f"\n**Domain:** Free email provider ({self.domain})")
        else:
            parts.append(f"\n**Domain:** Corporate/custom domain — `{self.domain}`")

        desc = "\n".join(parts)
        return Finding(
            scanner_name="Email Format Intelligence",
            severity="info",
            category="Identity Exposure",
            finding="Email Address Pattern Analysis",
            affected_url=self.email,
            description=desc,
            potential_impact="Email format patterns can reveal real names, age, and organizational affiliation.",
            recommended_fix="Use an email that doesn't contain your real name or birth year for anonymous accounts.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        )

    async def _disposable_deep_check(self) -> Finding | None:
        """Check if the email domain is disposable via an API."""
        async with safe_session() as session:
            url = f"https://open.kickbox.com/v1/disposable/{self.domain}"
            async with session.get(url, headers={"User-Agent": "ParthAI/1.0"}, timeout=8) as r:
                require_status(r, 200)
                data = await r.json()
                if data.get("disposable"):
                    return Finding(
                        scanner_name="Disposable Email Deep Check",
                        severity="high",
                        category="Email Security",
                        finding="Disposable/Temporary Email Confirmed",
                        affected_url=self.email,
                        description=f"The domain **{self.domain}** is confirmed as a disposable email provider by Kickbox API. These addresses are temporary and commonly used to bypass registration.",
                        potential_impact="Disposable emails indicate the user may be hiding their identity.",
                        recommended_fix="Use a permanent email address for important accounts.",
                        owasp_reference="OSINT Gathering",
                        cwe_id=None,
                    )
        return None

    async def _wayback_check(self) -> ArchiveResult:
        """Check Wayback Machine for archived pages related to this email's domain."""
        if self.domain.lower() in FREE_PROVIDERS:
            # For free providers, check archived profiles using the username
            profile_urls = [
                f"https://github.com/{self.username}",
                f"https://twitter.com/{self.username}",
                f"https://medium.com/@{self.username}",
                f"https://www.reddit.com/user/{self.username}",
            ]
            return await check_wayback(profile_urls)
        else:
            return await check_wayback_domain(self.domain)

    def _search_links(self) -> Finding:
        """Links the user can open. These are not results: nothing was looked up."""
        def google(query):
            return "https://www.google.com/search?q=" + urllib.parse.quote(query)

        email = f'"{self.email}"'
        return Finding(
            scanner_name="Search Links",
            severity="info",
            category="Investigation Tools",
            finding="Search Links (Not Checked Automatically)",
            affected_url=self.email,
            description=(
                "These sites need a person or a login, so the tool did **not** check them:\n\n"
                f"- [Google: this email]({google(email)})\n"
                f"- [Google: this username]({google(chr(34) + self.username + chr(34))})\n"
                f"- [Google: PDF and spreadsheet files]({google(email + ' filetype:pdf OR filetype:xlsx OR filetype:csv')})\n"
                f"- [Google: paste sites]({google(email + ' site:pastebin.com OR site:paste.ee OR site:justpaste.it')})\n"
                f"- [Intelligence X](https://intelx.io/?s={urllib.parse.quote(self.email)})\n"
                "- [Epieos](https://epieos.com/)"
            ),
            potential_impact="None",
            recommended_fix="",
            owasp_reference="OSINT Gathering",
        )

    # ---- Finding builders ----

    def _accounts_to_findings(self, report: AccountReport) -> list[Finding]:
        accounts = report.hits
        checked = len(accounts) + len(report.not_found)
        total = checked + len(report.unchecked)
        coverage = f"{checked} of {total} platforms gave a clear answer."
        if not accounts:
            return [Finding(
                scanner_name="Username Cross-Platform Hunter",
                severity="info",
                category="Account Exposure",
                finding=f"Username Not Found ({checked} of {total} Platforms Checked)",
                affected_url=self.email,
                description=f"The username **{self.username}** was not found. {coverage}",
                potential_impact="None",
                recommended_fix="",
                owasp_reference="OSINT Gathering",
                cwe_id=None,
            )]

        by_category: dict[str, list[AccountHit]] = {}
        for a in accounts:
            by_category.setdefault(a.category, []).append(a)

        findings = []
        # Same username does not prove same person, so this is never high or critical.
        severity = "medium" if len(accounts) >= 5 else "low"

        lines = []
        for a in accounts:
            detail_parts = []
            for k, v in a.details.items():
                if k == "avatar":
                    continue  # don't clutter the list with long URLs
                detail_parts.append(f"{k}: {v}")
            detail_str = f" ({', '.join(detail_parts)})" if detail_parts else ""
            lines.append(f"- **{a.platform}** [{a.category}]: {a.profile_url}{detail_str}")

        # Get any avatars found
        avatars = [a.details.get("avatar", "") for a in accounts if a.details.get("avatar")]

        avatar_text = ""
        if avatars:
            avatar_text = "\n\n**Profile photos found:**\n" + "\n".join(f"- {url}" for url in avatars[:5])

        findings.append(Finding(
            scanner_name="Username Cross-Platform Hunter",
            severity=severity,
            confidence="Low",
            category="Account Exposure",
            finding=f"Username '{self.username}' Found on {len(accounts)} Platforms",
            affected_url=self.email,
            description=(
                f"The username **{self.username}** (extracted from the email) was found on "
                f"**{len(accounts)}** platforms across {len(by_category)} categories. {coverage}\n\n"
                "The same username can belong to a different person, so check each profile.\n\n"
                + "\n".join(lines) + avatar_text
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
                + "\n".join(f"- **{s}**" for s in sites)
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
                potential_impact="None",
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

        if self.domain in FREE_PROVIDERS:
            return findings  # the provider's DNS says nothing about this person

        issues = intel.issues
        if not issues and intel.unchecked:
            return findings  # not enough answers to call the domain secure
        if issues:
            severity = "high" if len(issues) >= 3 else "medium" if len(issues) >= 2 else "low"
            desc = f"**Domain:** {self.domain}\n\n"
            if intel.mx_records:
                desc += f"**Mail Servers (MX):** {', '.join(intel.mx_records[:3])}\n"
            if intel.spf_record:
                desc += f"**SPF:** ✅ {intel.spf_record[:100]}\n"
            else:
                desc += "**SPF:** " + ("could not check" if "SPF" in intel.unchecked else "❌ Missing") + "\n"
            if intel.dmarc_record:
                desc += f"**DMARC:** {'⚠️' if intel.dmarc_policy == 'none' else '✅'} Policy: {intel.dmarc_policy}\n"
            else:
                desc += "**DMARC:** " + ("could not check" if "DMARC" in intel.unchecked else "❌ Missing") + "\n"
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

    def _emailrep_to_findings(self, rep: EmailRepResult) -> list[Finding]:
        findings = []
        severity = "info"
        if rep.malicious_activity or rep.suspicious:
            severity = "high"
        elif rep.credentials_leaked or rep.data_breach:
            severity = "medium"

        desc = f"**Reputation:** {rep.reputation}\n"
        if rep.suspicious:
            desc += "**⚠️ Flagged as suspicious**\n"
        if rep.malicious_activity:
            desc += "**🔴 Malicious activity detected**\n"
        if rep.credentials_leaked:
            desc += "**Credentials leaked:** Yes\n"
        if rep.data_breach:
            desc += "**Data breach:** Yes\n"
        if rep.profiles:
            desc += f"\n**Linked profiles detected:** {', '.join(rep.profiles)}\n"

        # Add details
        detail_lines = []
        for k, v in rep.details.items():
            label = k.replace("_", " ").title()
            detail_lines.append(f"- **{label}:** {v}")
        if detail_lines:
            desc += "\n**Email Details:**\n" + "\n".join(detail_lines)

        findings.append(Finding(
            scanner_name="Email Reputation (EmailRep.io)",
            severity=severity,
            category="Email Reputation",
            finding=f"Email Reputation: {rep.reputation.upper()}",
            affected_url=self.email,
            description=desc,
            potential_impact="Low-reputation or flagged emails may indicate a compromised or abused address.",
            recommended_fix="If flagged, investigate unauthorized use. Change passwords and enable 2FA.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        ))
        return findings

    def _certs_to_findings(self, certs: CertSearchResult) -> list[Finding]:
        if certs.total_certs == 0:
            return []

        desc = (
            f"**Domain:** {certs.domain}\n"
            f"**Total certificates found:** {certs.total_certs}\n"
            f"**Unique subdomains/names:** {len(certs.unique_subdomains)}\n"
            f"**Wildcard certificates:** {certs.wildcard_certs}\n\n"
        )
        if certs.unique_subdomains:
            desc += "**Discovered subdomains/hosts:**\n"
            for sub in certs.unique_subdomains[:30]:
                desc += f"- `{sub}`\n"
            if len(certs.unique_subdomains) > 30:
                desc += f"\n*...and {len(certs.unique_subdomains) - 30} more*\n"

        if certs.certs:
            desc += "\n**Recent certificates:**\n"
            for c in certs.certs[:10]:
                desc += f"- `{c.common_name}` — issued by {c.issuer} ({c.not_before} to {c.not_after})\n"

        severity = "medium" if len(certs.unique_subdomains) >= 10 else "low"

        return [Finding(
            scanner_name="Certificate Transparency (crt.sh)",
            severity=severity,
            category="Infrastructure Exposure",
            finding=f"SSL Certificate Intelligence — {len(certs.unique_subdomains)} Subdomains Found",
            affected_url=self.email,
            description=desc,
            potential_impact="Certificate transparency reveals all subdomains, internal service names, and infrastructure layout.",
            recommended_fix="Use wildcard certificates to hide individual subdomain names. Monitor crt.sh for unauthorized certificate issuance.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        )]

    def _github_to_findings(self, gh: GitHubEmailResult) -> list[Finding]:
        if not gh.found:
            return []

        desc = "**Email found in GitHub activity.**\n\n"
        if gh.profile_url:
            desc += f"**Profile:** {gh.profile_url}\n"
        if gh.avatar_url:
            desc += f"**Avatar/Photo:** {gh.avatar_url}\n"
        if gh.commit_names:
            desc += f"**Names used in commits:** {', '.join(gh.commit_names[:5])}\n"
        if gh.total_commits:
            desc += f"**Total commits found:** {gh.total_commits}\n"
        if gh.commit_repos:
            desc += "\n**Repositories with commits from this email:**\n"
            for repo in gh.commit_repos[:15]:
                desc += f"- [{repo}](https://github.com/{repo})\n"
            if len(gh.commit_repos) > 15:
                desc += f"\n*...and {len(gh.commit_repos) - 15} more repositories*\n"
        if gh.organizations:
            desc += f"\n**GitHub Organizations:** {', '.join(gh.organizations)}\n"

        return [Finding(
            scanner_name="GitHub Email Intelligence",
            severity="medium",
            category="Developer Exposure",
            finding=f"GitHub Activity — {gh.total_commits} Commits in {len(gh.commit_repos)} Repos",
            affected_url=self.email,
            description=desc,
            potential_impact="Git commit history reveals real names, project involvement, coding patterns, and organizational affiliation.",
            recommended_fix="Use a separate email for Git commits. Set git config to use a noreply email. Review commit history for sensitive data.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        )]

    def _wayback_to_findings(self, archive: ArchiveResult) -> list[Finding]:
        if not archive.hits:
            return []

        desc = f"**{archive.total_snapshots} archived snapshots found:**\n\n"
        for hit in archive.hits[:15]:
            ts = hit.timestamp
            if len(ts) >= 8:
                ts = f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"
            desc += f"- [{hit.url}]({hit.archive_url}) (archived: {ts})\n"
        if len(archive.hits) > 15:
            desc += f"\n*...and {len(archive.hits) - 15} more snapshots*\n"

        return [Finding(
            scanner_name="Wayback Machine Archive",
            severity="info",
            category="Historical Data",
            finding=f"Wayback Machine — {archive.total_snapshots} Archived Pages Found",
            affected_url=self.email,
            description=desc,
            potential_impact="Archived pages can reveal old profiles, deleted content, previous contact info, and site history.",
            recommended_fix="Request removal from Wayback Machine if sensitive content is archived. Submit exclusion via robots.txt.",
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        )]

    def _calculate_score(self, data: dict) -> int | None:
        """Exposure score from confirmed facts only (username matches are guesses)."""
        breaches = data.get("Data Breaches")
        if breaches is None:
            return None  # the main input is missing, so any score would mislead
        score = 100 - min(50, len(breaches.breaches) * 5)
        score -= min(30, len(data.get("Email Registration (holehe)", [])) * 2)
        if data.get("Gravatar Profile"):
            score -= 5
        github = data.get("GitHub Commits")
        if github and github.found:
            score -= 5
        rep = data.get("Email Reputation (EmailRep.io)")
        if rep and (rep.suspicious or rep.malicious_activity):
            score -= 10
        return max(0, score)
