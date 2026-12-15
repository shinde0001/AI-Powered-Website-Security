"""Attack-path analysis: chains individual findings into plausible attack stories.

This is defensive. It explains how weaknesses combine and which one to fix first
to break the chain. It never produces working exploits or step-by-step attack
instructions. When Gemini is unavailable it falls back to a small rule set so the
panel still works offline.
"""

import json

from google import genai
from google.genai import types

from config import GEMINI_API_KEY, GEMINI_CONFIGURED, GEMINI_MODEL
from api.schemas import AttackPath, AttackPathsResponse, AttackStep, Finding

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# findings that actually matter for chaining (passes and info notes do not)
_REAL = {"Confirmed", "Potential", "Needs Verification"}


def _relevant(findings: list[Finding]) -> list[Finding]:
    out = [f for f in findings if f.status in _REAL and f.severity != "info"]
    out.sort(key=lambda f: _SEV_RANK.get(f.severity, 9))
    return out[:40]  # cap the prompt size


# --- heuristic fallback ------------------------------------------------------

def _has(findings: list[Finding], *needles: str) -> Finding | None:
    for f in findings:
        hay = f"{f.finding} {f.category} {f.cwe_id or ''}".lower()
        if all(n.lower() in hay for n in needles):
            return f
    return None


def _heuristic(findings: list[Finding]) -> AttackPathsResponse:
    """A few well-known combinations, built only from findings that are present."""
    paths: list[AttackPath] = []

    xss = _has(findings, "xss") or _has(findings, "reflected")
    csp = _has(findings, "csp") or _has(findings, "content-security")
    cookie = _has(findings, "cookie")
    if xss and (cookie or csp):
        steps = [AttackStep(finding=xss.finding, role="lets an attacker run script in a victim's browser")]
        if csp:
            steps.append(AttackStep(finding=csp.finding, role="no Content-Security-Policy to contain the script"))
        if cookie:
            steps.append(AttackStep(finding=cookie.finding, role="session cookie is reachable from script"))
        paths.append(AttackPath(
            title="Reflected input to session theft",
            severity="high",
            steps=steps,
            narrative="Reflected input with no CSP lets injected script run, and a cookie reachable from script can then be read and sent away.",
            impact="Hijack of a logged-in user's session.",
            priority_fix=xss.finding,
        ))

    sqli = _has(findings, "sql")
    errors = _has(findings, "error") or _has(findings, "exposure")
    if sqli:
        steps = [AttackStep(finding=sqli.finding, role="user input reaches the database")]
        if errors:
            steps.append(AttackStep(finding=errors.finding, role="verbose errors reveal database structure"))
        paths.append(AttackPath(
            title="Database exposure through injection",
            severity="critical",
            steps=steps,
            narrative="Input reaching SQL, combined with detailed error messages, lets an attacker map and read the database.",
            impact="Disclosure or tampering of stored data.",
            priority_fix=sqli.finding,
        ))

    admin = _has(findings, "admin") or _has(findings, "directory listing") or _has(findings, "sensitive")
    auth = _has(findings, "auth") or _has(findings, "session") or _has(findings, "password")
    if admin and auth:
        paths.append(AttackPath(
            title="Exposed surface meets weak authentication",
            severity="high",
            steps=[
                AttackStep(finding=admin.finding, role="exposes an administrative or sensitive area"),
                AttackStep(finding=auth.finding, role="weak authentication guards it"),
            ],
            narrative="An exposed admin area protected by weak authentication is a direct route to privileged access.",
            impact="Unauthorised access to privileged functionality.",
            priority_fix=admin.finding,
        ))

    summary = (f"{len(paths)} attack path(s) from known combinations."
               if paths else "No multi-step attack paths found among these findings.")
    return AttackPathsResponse(paths=paths, generated_by="heuristic", summary=summary)


# --- AI analysis -------------------------------------------------------------

_PROMPT = """You are a defensive security analyst. You are given the findings from a
website security scan. Identify how DISTINCT findings could COMBINE into multi-step
attack paths (attack chains).

STRICT RULES:
1. Only chain findings that appear in the list below. Never invent weaknesses.
2. Explain how weaknesses combine and the impact. Do NOT give exploit code,
   payloads, or step-by-step attack instructions.
3. Prefer chains of 2+ findings. Ignore a finding that does not combine with others.
4. For each path name the single finding to fix first to break the chain.
5. Output ONLY JSON matching this schema, no markdown:
{
  "summary": "one sentence overview",
  "paths": [
    {
      "title": "short name",
      "severity": "critical|high|medium|low",
      "steps": [{"finding": "<exact finding name from the list>", "role": "what it contributes"}],
      "narrative": "how the steps combine, plain language, no exploit detail",
      "impact": "what the attacker gains",
      "priority_fix": "<exact finding name to fix first>"
    }
  ]
}
If no findings combine, return {"summary": "...", "paths": []}.

Findings:
"""


async def get_attack_paths(findings: list[Finding]) -> AttackPathsResponse:
    relevant = _relevant(findings)
    if len(relevant) < 2:
        return AttackPathsResponse(
            paths=[], generated_by="heuristic",
            summary="Need at least two real findings to look for attack paths.",
        )
    if not GEMINI_CONFIGURED:
        return _heuristic(relevant)

    listing = "\n".join(
        f"- {f.finding} | severity: {f.severity} | category: {f.category} | {f.description[:160]}"
        for f in relevant
    )
    try:
        client = genai.Client(api_key=GEMINI_API_KEY)
        response = await client.aio.models.generate_content(
            model=GEMINI_MODEL,
            contents=_PROMPT + listing,
            config=types.GenerateContentConfig(temperature=0.3, response_mime_type="application/json"),
        )
        data = json.loads(response.text)
    except Exception:
        return _heuristic(relevant)

    valid_names = {f.finding for f in relevant}
    paths: list[AttackPath] = []
    for raw in data.get("paths", []):
        steps = [
            AttackStep(finding=s.get("finding", ""), role=s.get("role", ""))
            for s in raw.get("steps", []) if s.get("finding") in valid_names
        ]
        if len(steps) < 2:  # drop hallucinated or single-step chains
            continue
        sev = raw.get("severity", "medium")
        paths.append(AttackPath(
            title=raw.get("title", "Attack path"),
            severity=sev if sev in _SEV_RANK else "medium",
            steps=steps,
            narrative=raw.get("narrative", ""),
            impact=raw.get("impact", ""),
            priority_fix=raw.get("priority_fix", "") if raw.get("priority_fix") in valid_names else "",
        ))
    paths.sort(key=lambda p: _SEV_RANK.get(p.severity, 9))
    if not paths:
        return _heuristic(relevant)
    return AttackPathsResponse(
        paths=paths, generated_by="ai",
        summary=data.get("summary", f"{len(paths)} attack path(s) identified."),
    )
