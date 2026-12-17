"""Comprehensive phone number OSINT — metadata, carrier intelligence, and risk analysis."""

import os

import phonenumbers
from phonenumbers import geocoder, carrier, timezone, phonenumberutil

from api.schemas import Finding
from utils.safe_http import safe_session

NUMVERIFY_KEY = os.environ.get("NUMVERIFY_API_KEY", "")


class PhoneOSINTScanner:
    def __init__(self, phone_number: str):
        self.raw_number = phone_number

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

        # Basic metadata from phonenumbers library
        country = geocoder.description_for_number(parsed, "en") or "Unknown"
        network = carrier.name_for_number(parsed, "en") or "Unknown"
        tz_list = timezone.time_zones_for_number(parsed)
        num_type = phonenumberutil.number_type(parsed)

        type_map = {
            phonenumbers.PhoneNumberType.MOBILE: "Mobile",
            phonenumbers.PhoneNumberType.FIXED_LINE: "Landline",
            phonenumbers.PhoneNumberType.FIXED_LINE_OR_MOBILE: "Landline or Mobile",
            phonenumbers.PhoneNumberType.TOLL_FREE: "Toll-Free",
            phonenumbers.PhoneNumberType.PREMIUM_RATE: "Premium Rate",
            phonenumbers.PhoneNumberType.VOIP: "VoIP",
            phonenumbers.PhoneNumberType.PERSONAL_NUMBER: "Personal Number",
            phonenumbers.PhoneNumberType.PAGER: "Pager",
        }
        line_type = type_map.get(num_type, "Unknown")

        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        national = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL)
        international = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        country_code = f"+{parsed.country_code}"

        # Build detailed metadata finding
        desc = (
            f"**Number Formats:**\n"
            f"- E.164: `{e164}`\n"
            f"- International: `{international}`\n"
            f"- National: `{national}`\n\n"
            f"**Country/Region:** {country}\n"
            f"**Country Code:** {country_code}\n"
            f"**Carrier/Network:** {network}\n"
            f"**Line Type:** {line_type}\n"
            f"**Timezone(s):** {', '.join(tz_list)}\n"
        )

        # Risk analysis based on line type
        risk_notes = []
        if line_type == "VoIP":
            risk_notes.append("VoIP numbers are often used for anonymous communications and are harder to trace")
        if line_type == "Mobile":
            risk_notes.append("Mobile numbers are vulnerable to SIM-swapping attacks")
        if line_type == "Toll-Free" or line_type == "Premium Rate":
            risk_notes.append(f"{line_type} numbers may indicate a business or scam operation")

        if risk_notes:
            desc += "\n**Risk Notes:**\n" + "\n".join(f"- {r}" for r in risk_notes)

        findings.append(self._finding(
            "medium",
            "Phone Number Metadata Extracted",
            desc,
            "Carrier and timezone data enables SIM-swapping attacks and timed vishing (voice phishing) calls.",
            "Don't link primary mobile numbers to public accounts. Use VoIP or secondary numbers for online registration.",
        ))

        # SIM-swap risk assessment
        if line_type == "Mobile":
            carrier_desc = f"**Carrier:** {network}\n**Type:** Mobile\n\n"
            carrier_desc += (
                "Mobile numbers are the #1 target for **SIM-swapping attacks**. "
                "Attackers call the carrier, impersonate the owner, and transfer the number to their SIM. "
                "This bypasses SMS-based 2FA on all linked accounts.\n\n"
                "**High-risk if this number is used for:**\n"
                "- Banking / financial services 2FA\n"
                "- Email account recovery (Gmail, Outlook)\n"
                "- Cryptocurrency exchange verification\n"
                "- Social media account recovery"
            )
            findings.append(self._finding(
                "high",
                "SIM-Swap Attack Risk",
                carrier_desc,
                "Attacker takes over the phone number, intercepts all SMS 2FA codes, and gains access to linked accounts.",
                "1. Add a carrier PIN/password to your mobile account\n2. Switch to app-based 2FA (Google Authenticator, Authy) instead of SMS\n3. Remove phone number as recovery option where possible",
            ))

        # NumVerify enrichment (if API key is set)
        numverify_finding = await self._numverify_check(e164)
        if numverify_finding:
            findings.append(numverify_finding)

        # Caller ID / spam reputation check
        spam_finding = await self._spam_reputation_check(e164)
        if spam_finding:
            findings.append(spam_finding)

        return findings

    async def _numverify_check(self, e164: str) -> Finding | None:
        if not NUMVERIFY_KEY:
            return None
        try:
            async with safe_session() as session:
                url = f"http://apilayer.net/api/validate?access_key={NUMVERIFY_KEY}&number={e164}"
                async with session.get(url, timeout=8) as r:
                    if r.status == 200:
                        data = await r.json()
                        if data.get("valid"):
                            desc = (
                                f"**Carrier:** {data.get('carrier', 'N/A')}\n"
                                f"**Line Type:** {data.get('line_type', 'N/A')}\n"
                                f"**Location:** {data.get('location', 'N/A')}\n"
                                f"**Country:** {data.get('country_name', 'N/A')}"
                            )
                            return self._finding(
                                "medium",
                                "Enhanced Carrier Intelligence (NumVerify)",
                                desc,
                                "Detailed carrier data can be used for targeted social engineering.",
                                "Consider using a VoIP number for public-facing registrations.",
                            )
        except Exception:
            pass
        return None

    async def _spam_reputation_check(self, e164: str) -> Finding | None:
        """Check if the phone number appears in spam/scam databases."""
        try:
            async with safe_session() as session:
                # Check nomorobo-style endpoint (public data)
                url = f"https://www.ipqualityscore.com/api/json/phone/free/{e164}"
                async with session.get(url, headers={"User-Agent": "ParthAI/1.0"}, timeout=8) as r:
                    if r.status == 200:
                        data = await r.json()
                        if data.get("success") and data.get("fraud_score", 0) > 50:
                            return self._finding(
                                "high",
                                "Phone Number Flagged as Suspicious",
                                f"This number has a fraud score of **{data.get('fraud_score')}**/100.\n"
                                f"**Active:** {data.get('active', 'Unknown')}\n"
                                f"**Recent Abuse:** {data.get('recent_abuse', 'Unknown')}\n"
                                f"**VOIP:** {data.get('VOIP', 'Unknown')}",
                                "Numbers with high fraud scores are associated with spam, scams, or robocalls.",
                                "If this is your number and it's flagged, contact your carrier to investigate. Consider getting a new number.",
                            )
        except Exception:
            pass
        return None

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
