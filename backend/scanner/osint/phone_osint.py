"""Phone number OSINT: number metadata, carrier data and links for a manual search.

There is no free, reliable way to ask WhatsApp or Telegram whether a number is
registered (their public pages look the same for every number), so this module
does not claim to know.
"""

import os
import urllib.parse

import phonenumbers
from phonenumbers import geocoder, carrier, timezone, phonenumberutil

from api.schemas import Finding
from scanner.osint.common import require_status
from utils.safe_http import safe_session

NUMVERIFY_KEY = os.environ.get("NUMVERIFY_API_KEY", "")


class PhoneOSINTScanner:
    def __init__(self, phone_number: str):
        self.raw_number = phone_number
        self.completed: list[str] = []
        self.failed: list[str] = []

    async def run(self) -> list[Finding]:
        findings: list[Finding] = []

        try:
            parsed = phonenumbers.parse(self.raw_number, None)
        except phonenumbers.NumberParseException:
            return [self._finding(
                "low", "Invalid Phone Number Format",
                "The provided phone number could not be parsed. Use E.164 format (e.g. +19876543210).",
                "None", "Ensure the number includes country code in E.164 format.",
            )]

        if not phonenumbers.is_valid_number(parsed):
            return [self._finding(
                "low", "Invalid Phone Number",
                f"The number {self.raw_number} does not appear to be a valid phone number for its country.",
                "None", "Verify the number is correct and includes the country code.",
            )]

        self.completed.append("Phone Number Metadata")

        # Basic metadata from phonenumbers library
        country = geocoder.description_for_number(parsed, "en") or "Unknown"
        country_full = geocoder.country_name_for_number(parsed, "en") or country
        network = carrier.name_for_number(parsed, "en") or "Unknown"
        tz_list = timezone.time_zones_for_number(parsed)
        num_type = phonenumberutil.number_type(parsed)
        region = phonenumbers.region_code_for_number(parsed) or ""

        type_map = {
            phonenumbers.PhoneNumberType.MOBILE: "Mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "Landline",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Landline or Mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "Toll-Free",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium Rate",
            phonenumbers.PhoneNumberType.VOIP: "VoIP",
            phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
            phonenumbers.PhoneNumberType.PAGER: "Pager",
            phonenumbers.PhoneNumberType.UAN: "Universal Access Number",
            phonenumbers.PhoneNumberType.SHARED_COST: "Shared Cost",
        }
        line_type = type_map.get(num_type, "Unknown")

        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        rfc3966 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966)
        country_code = f"+{parsed.country_code}"

        # All number formats
        digits_only = e164.replace("+", "")

        # ===== 1. Complete metadata =====
        desc = (
            f"**Number Formats:**\n"
            f"- E.164: `{e164}`\n"
            f"- International: `{international}`\n"
            f"- National: `{national}`\n"
            f"- RFC 3966: `{rfc3966}`\n"
            f"- Digits only: `{digits_only}`\n\n"
            f"**Country/Region:** {country_full} ({region})\n"
            f"**Local Area:** {country}\n"
            f"**Country Code:** {country_code}\n"
            f"**Carrier/Network:** {network}\n"
            f"**Line Type:** {line_type}\n"
            f"**Timezone(s):** {', '.join(tz_list)}\n"
            f"**Possible formats for search:** `{e164}`, `{international}`, `{national}`, `{digits_only}`\n"
        )

        risk_notes = []
        if line_type == "VoIP":
            risk_notes.append("VoIP numbers are often used for anonymous communications and are harder to trace")
        if line_type == "Mobile":
            risk_notes.append("Mobile numbers are vulnerable to SIM-swapping attacks")
        if line_type in ("Toll-Free", "Premium Rate"):
            risk_notes.append(f"{line_type} numbers may indicate a business or scam operation")
        if line_type == "Landline":
            risk_notes.append("Landline numbers often have a fixed physical location that can be mapped")

        if risk_notes:
            desc += "\n**Risk Notes:**\n" + "\n".join(f"- {r}" for r in risk_notes)

        findings.append(self._finding(
            "info",
            "Phone Number Metadata Extracted",
            desc,
            "Carrier, timezone and location data enables SIM-swapping, vishing (voice phishing), and physical tracking.",
            "Don't link primary mobile numbers to public accounts. Use VoIP or secondary numbers for online registration.",
        ))

        # ===== 2. SIM-swap risk =====
        if line_type == "Mobile":
            carrier_desc = f"**Carrier:** {network}\n**Type:** Mobile\n**Country:** {country_full}\n\n"
            carrier_desc += (
                "Mobile numbers are the #1 target for **SIM-swapping attacks**. "
                "Attackers call the carrier, impersonate the owner, and transfer the number to their SIM. "
                "This bypasses SMS-based 2FA on all linked accounts.\n\n"
                "**High-risk if this number is used for:**\n"
                "- Banking / financial services 2FA\n"
                "- Email account recovery (Gmail, Outlook)\n"
                "- Cryptocurrency exchange verification\n"
                "- Social media account recovery\n"
                "- Cloud services (AWS, Azure, GCP)"
            )
            findings.append(self._finding(
                "info",
                "SIM-Swap Attack Risk",
                carrier_desc,
                "Attacker takes over the phone number, intercepts all SMS 2FA codes, and gains access to linked accounts.",
                "1. Add a carrier PIN/password to your mobile account\n2. Switch to app-based 2FA (Google Authenticator, Authy) instead of SMS\n3. Remove phone number as recovery option where possible\n4. Use a separate prepaid number for sensitive accounts",
            ))

        # ===== 3. NumVerify enrichment (only with an API key) =====
        if NUMVERIFY_KEY:
            try:
                finding = await self._numverify_check(e164)
                self.completed.append("NumVerify")
                if finding:
                    findings.append(finding)
            except Exception as exc:
                self.failed.append(f"NumVerify ({type(exc).__name__})")

        # ===== 4. Links for a manual search =====
        findings.append(self._search_links(e164, international, national, digits_only, region))
        return findings

    # ---- Individual checks ----

    async def _numverify_check(self, e164: str) -> Finding | None:
        async with safe_session() as session:
            url = f"http://apilayer.net/api/validate?access_key={NUMVERIFY_KEY}&number={e164}"
            async with session.get(url, timeout=8) as r:
                require_status(r, 200)
                data = await r.json()
                if data.get("valid"):
                    desc = (
                        f"**Carrier:** {data.get('carrier', 'N/A')}\n"
                        f"**Line Type:** {data.get('line_type', 'N/A')}\n"
                        f"**Location:** {data.get('location', 'N/A')}\n"
                        f"**Country:** {data.get('country_name', 'N/A')}\n"
                        f"**Country Code:** {data.get('country_code', 'N/A')}\n"
                        f"**International Format:** {data.get('international_format', 'N/A')}\n"
                        f"**Local Format:** {data.get('local_format', 'N/A')}"
                    )
                    return self._finding(
                        "medium",
                        "Enhanced Carrier Intelligence (NumVerify)",
                        desc,
                        "Detailed carrier data can be used for targeted social engineering and SIM-swap attacks.",
                        "Consider using a VoIP number for public-facing registrations.",
                    )
        return None

    def _search_links(self, e164, international, national, digits, region) -> Finding:
        """Links the user can open. These are not results: nothing was looked up."""
        def google(query):
            return "https://www.google.com/search?q=" + urllib.parse.quote(query)

        any_format = f'"{e164}" OR "{international}" OR "{national}" OR "{digits}"'
        return self._finding(
            "info",
            "Search Links (Not Checked Automatically)",
            (
                "These sites need a person or a login, so the tool did **not** check them:\n\n"
                f"- [Google: all number formats]({google(any_format)})\n"
                f"- [Google: PDF and spreadsheet files]({google(any_format + ' filetype:pdf OR filetype:xlsx OR filetype:csv')})\n"
                f"- [Truecaller](https://www.truecaller.com/search/{region.lower()}/{digits})\n"
                f"- [Sync.me](https://sync.me/search/?number={digits})"
            ),
            "None", "",
        )

    def _finding(self, severity, title, description, impact, fix):
        return Finding(
            scanner_name="Phone Number Reconnaissance",
            severity=severity,
            category="Information Gathering",
            finding=title,
            affected_url=self.raw_number,
            description=description,
            potential_impact=impact,
            recommended_fix=fix,
            owasp_reference="OSINT Gathering",
            cwe_id=None,
        )
