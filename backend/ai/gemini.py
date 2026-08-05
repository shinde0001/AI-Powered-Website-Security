import json
from google import genai
from google.genai import types

from config import GEMINI_API_KEY, GEMINI_MODEL
from api.schemas import SolutionResponse, Finding

# Pre-validate the API key at module load
_KEY_VALID = bool(
    GEMINI_API_KEY
    and GEMINI_API_KEY != "your-gemini-api-key-here"
)

if not _KEY_VALID:
    print("[WARNING] GEMINI_API_KEY not set. AI solutions will use fallback mode.")
    print("[WARNING] Get one at: https://aistudio.google.com/app/apikey")


def _fallback_response(finding: Finding, reason: str) -> SolutionResponse:
    """Generate a helpful offline response when AI is unavailable."""
    return SolutionResponse(
        explanation=f"This vulnerability ({finding.finding}) was detected by our scanner.",
        why_dangerous=finding.potential_impact or "See the description for details.",
        impact=finding.potential_impact or "Varies depending on the context.",
        fix_steps=[
            finding.recommended_fix,
            f"Refer to OWASP {finding.owasp_reference} for detailed guidance.",
            f"Look up {finding.cwe_id} on cwe.mitre.org for technical details." if finding.cwe_id else "Research this vulnerability type online."
        ],
        best_practices=[
            "Always test security fixes in a staging environment first.",
            "Follow the principle of least privilege.",
            "Keep all software and dependencies up to date."
        ],
        references=[
            "https://owasp.org/Top10/",
            f"https://cwe.mitre.org/data/definitions/{finding.cwe_id.split('-')[1]}.html" if finding.cwe_id and '-' in finding.cwe_id else "https://cwe.mitre.org/"
        ],
        disclaimer=f"AI unavailable ({reason}). Showing scanner-generated guidance — verify before applying to production."
    )


async def get_remediation_guidance(finding: Finding) -> SolutionResponse:
    """Uses Gemini to generate educational remediation advice for a vulnerability."""
    if not _KEY_VALID:
        reason = "No API key configured" if not GEMINI_API_KEY else "Invalid API key format (needs AIzaSy...)"
        return _fallback_response(finding, reason)

    client = genai.Client(api_key=GEMINI_API_KEY)

    prompt = f"""
    You are an expert cybersecurity advisor. Your task is to provide clear, actionable, and educational remediation guidance for a specific security vulnerability found during a passive website scan.
    
    IMPORTANT RULES:
    1. NEVER provide exploiting instructions.
    2. ALWAYS focus strictly on defensive measures, mitigation, and remediation.
    3. Output your response ONLY as a JSON object matching the exact schema below, with no markdown formatting.
    
    JSON Schema:
    {{
        "explanation": "A clear, concise (1-2 sentences) explanation of what this vulnerability is.",
        "why_dangerous": "Explain why this is a security risk in simple terms.",
        "impact": "A short statement about the potential impact if exploited.",
        "fix_steps": ["Step 1...", "Step 2...", "Step 3..."],
        "best_practices": ["Best practice 1...", "Best practice 2..."],
        "references": ["https://url1...", "https://url2..."]
    }}
    
    Finding Details:
    - Vulnerability Name: {finding.finding}
    - Category / OWASP: {finding.category}
    - CWE: {finding.cwe_id}
    - Scanner Description: {finding.description}
    - Scanner Recommendation: {finding.recommended_fix}
    - Severity: {finding.severity}
    """

    try:
        response = await client.aio.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(
                temperature=0.2,
                response_mime_type="application/json",
            )
        )
        
        data = json.loads(response.text)
        
        return SolutionResponse(
            explanation=data.get("explanation", ""),
            why_dangerous=data.get("why_dangerous", ""),
            impact=data.get("impact", ""),
            fix_steps=data.get("fix_steps", []),
            best_practices=data.get("best_practices", []),
            references=data.get("references", []),
            disclaimer="AI-generated recommendation — verify before applying to production."
        )
    except Exception:
        return _fallback_response(finding, "API call failed")
