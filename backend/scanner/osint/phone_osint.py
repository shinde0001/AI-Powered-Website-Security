import phonenumbers
from phonenumbers import geocoder, carrier, timezone
from api.schemas import Finding

class PhoneOSINTScanner:
    def __init__(self, phone_number: str):
        self.raw_number = phone_number

    async def run(self) -> list[Finding]:
        findings = []
        try:
            # Parse the phone number
            parsed_number = phonenumbers.parse(self.raw_number, None)
            
            # Check if valid
            if not phonenumbers.is_valid_number(parsed_number):
                return [Finding(
                    scanner_name="Phone Number Reconnaissance",
                    severity="low",
                    category="Information Gathering",
                    finding="Invalid Phone Number Format",
                    affected_url=self.raw_number,
                    description="The provided phone number does not appear to be a valid international format.",
                    potential_impact="None",
                    recommended_fix="Ensure the number is in E.164 format (e.g. +19876543210).",
                    owasp_reference="OSINT Gathering",
                    cwe_id=None
                )]

            # Extract intelligence
            country = geocoder.description_for_number(parsed_number, "en")
            network = carrier.name_for_number(parsed_number, "en")
            timezones = timezone.time_zones_for_number(parsed_number)
            is_mobile = phonenumbers.phonenumberutil.number_type(parsed_number) == phonenumbers.PhoneNumberType.MOBILE

            # Format the output
            desc = f"**Country/Location:** {country if country else 'Unknown'}\n"
            desc += f"**Carrier/Network:** {network if network else 'Unknown/VoIP'}\n"
            desc += f"**Timezone(s):** {', '.join(timezones)}\n"
            desc += f"**Type:** {'Mobile' if is_mobile else 'Landline/Other'}"

            findings.append(Finding(
                scanner_name="Phone Number Reconnaissance",
                severity="medium",
                category="Information Gathering",
                finding="Phone Number Metadata Extracted",
                affected_url=self.raw_number,
                description=desc,
                potential_impact="Attackers use Carrier and Timezone data to launch SIM-swapping attacks or time their phishing calls (Vishing) when the target is most likely to answer.",
                recommended_fix="Avoid linking primary mobile numbers to public-facing accounts. Use VoIP or secondary numbers for registration.",
                owasp_reference="OSINT Gathering",
                cwe_id=None
            ))

            # TODO: Integrate Truecaller/Sync.me API here later for caller ID unmasking

        except Exception as e:
            findings.append(Finding(
                scanner_name="Phone Number Reconnaissance",
                severity="low",
                category="Error",
                finding="OSINT Scan Failed",
                affected_url=self.raw_number,
                description=str(e),
                potential_impact="None",
                recommended_fix="Check backend logs.",
                owasp_reference="Error",
                cwe_id=None
            ))
            
        return findings
