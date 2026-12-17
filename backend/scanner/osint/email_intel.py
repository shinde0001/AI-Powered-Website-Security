"""Email & domain DNS intelligence: MX, SPF, DMARC, disposable detection."""

import asyncio
from dataclasses import dataclass, field

import dns.resolver

DISPOSABLE_DOMAINS = frozenset({
    "10minutemail.com", "guerrillamail.com", "guerrillamail.info", "grr.la",
    "guerrillamail.net", "tempmail.com", "temp-mail.org", "throwaway.email",
    "mailinator.com", "yopmail.com", "sharklasers.com", "guerrillamailblock.com",
    "tempail.com", "dispostable.com", "trashmail.com", "trashmail.net",
    "trashmail.me", "mailnesia.com", "maildrop.cc", "discard.email",
    "mailsac.com", "mohmal.com", "emailondeck.com", "tempr.email",
    "fakeinbox.com", "getnada.com", "tmpmail.net", "tmpmail.org",
    "boun.cr", "getairmail.com", "mailcatch.com", "mytemp.email",
    "harakirimail.com", "jetable.org", "nospam.ze.tc", "throwam.com",
    "trash-mail.com", "trashmail.io", "wegwerfemail.de", "emailfake.com",
    "crazymailing.com", "tempinbox.com", "mintemail.com", "mailtemp.info",
    "mt2015.com", "inboxkitten.com", "burnermail.io", "tempmailaddress.com",
    "mailpoof.com", "tempmailo.com", "tempsky.com", "emltmp.com",
})

FREE_PROVIDERS = frozenset({
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "icloud.com", "aol.com", "protonmail.com", "proton.me", "zoho.com",
    "mail.com", "gmx.com", "gmx.net", "yandex.com", "tutanota.com",
    "fastmail.com", "hey.com",
})


@dataclass
class DnsIntel:
    mx_records: list[str] = field(default_factory=list)
    spf_record: str = ""
    spf_pass: bool = False
    dmarc_record: str = ""
    dmarc_policy: str = ""
    is_disposable: bool = False
    is_free_provider: bool = False
    is_corporate: bool = False
    domain_has_mail: bool = False
    issues: list[str] = field(default_factory=list)


async def analyze_email(email: str) -> DnsIntel:
    """Run DNS-based intelligence on the email's domain."""
    domain = email.split("@")[-1].strip().lower()
    intel = DnsIntel()

    intel.is_disposable = domain in DISPOSABLE_DOMAINS
    intel.is_free_provider = domain in FREE_PROVIDERS
    intel.is_corporate = not intel.is_free_provider and not intel.is_disposable

    # Run DNS lookups in parallel threads (dnspython is sync)
    mx_task = asyncio.to_thread(_resolve_mx, domain)
    spf_task = asyncio.to_thread(_resolve_spf, domain)
    dmarc_task = asyncio.to_thread(_resolve_dmarc, domain)

    mx_result, spf_result, dmarc_result = await asyncio.gather(
        mx_task, spf_task, dmarc_task, return_exceptions=True,
    )

    if not isinstance(mx_result, Exception) and mx_result:
        intel.mx_records = mx_result
        intel.domain_has_mail = True
    else:
        intel.issues.append("No MX records found — domain may not receive email")

    if not isinstance(spf_result, Exception) and spf_result:
        intel.spf_record = spf_result
        intel.spf_pass = True
    else:
        intel.issues.append("No SPF record — domain is vulnerable to email spoofing")

    if not isinstance(dmarc_result, Exception) and dmarc_result:
        intel.dmarc_record = dmarc_result[0]
        intel.dmarc_policy = dmarc_result[1]
        if intel.dmarc_policy == "none":
            intel.issues.append("DMARC policy is 'none' — spoofed emails will be delivered")
    else:
        intel.issues.append("No DMARC record — no protection against email impersonation")

    if intel.is_disposable:
        intel.issues.append("Disposable/temporary email address detected")

    return intel


def _resolve_mx(domain: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(domain, "MX")
        return sorted(
            [f"{r.preference} {r.exchange.to_text().rstrip('.')}" for r in answers],
            key=lambda x: int(x.split()[0]),
        )
    except Exception:
        return []


def _resolve_spf(domain: str) -> str:
    try:
        answers = dns.resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if txt.lower().startswith("v=spf1"):
                return txt
    except Exception:
        pass
    return ""


def _resolve_dmarc(domain: str) -> tuple[str, str]:
    try:
        answers = dns.resolver.resolve(f"_dmarc.{domain}", "TXT")
        for rdata in answers:
            txt = rdata.to_text().strip('"')
            if "v=dmarc1" in txt.lower():
                policy = "none"
                for part in txt.split(";"):
                    part = part.strip()
                    if part.lower().startswith("p="):
                        policy = part.split("=", 1)[1].strip().lower()
                return txt, policy
    except Exception:
        pass
    return "", ""
