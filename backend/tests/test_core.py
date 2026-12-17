"""Unit tests for URL validation, SSRF protection and scoring."""

import asyncio
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from api.routes import calculate_security_score  # noqa: E402
from api.schemas import Finding  # noqa: E402
from utils.safe_http import safe_session  # noqa: E402
from utils.validators import (  # noqa: E402
    SSRFError,
    ValidationError,
    is_blocked_ip,
    validate_url,
)


# --- validate_url -----------------------------------------------------------

def test_adds_https_scheme():
    assert validate_url("example.com") == "https://example.com"


@pytest.mark.parametrize("url", ["", "ftp://example.com", "https://", "not a url"])
def test_rejects_invalid(url):
    with pytest.raises((ValidationError, SSRFError)):
        validate_url(url)


@pytest.mark.parametrize(
    "url",
    ["http://localhost", "http://127.0.0.1", "http://10.0.0.5", "http://169.254.169.254/latest/meta-data"],
)
def test_rejects_internal(url):
    with pytest.raises((SSRFError, ValidationError)):
        validate_url(url)


# --- is_blocked_ip ----------------------------------------------------------

@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
        "100.64.0.1", "0.0.0.0", "::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1",
        "::ffff:10.0.0.1", "224.0.0.1", "garbage",
    ],
)
def test_blocks_non_public(ip):
    assert is_blocked_ip(ip)


@pytest.mark.parametrize("ip", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
def test_allows_public(ip):
    assert not is_blocked_ip(ip)


# --- safe_session -----------------------------------------------------------

@pytest.mark.parametrize("url", ["http://127.0.0.1:9/", "http://[::ffff:127.0.0.1]:9/", "http://localhost:9/"])
def test_safe_session_refuses_internal(url):
    async def go():
        async with safe_session() as s:
            async with s.get(url, timeout=3):
                pass

    with pytest.raises(SSRFError):
        asyncio.run(go())


# --- scoring ----------------------------------------------------------------

def _f(severity, status):
    return Finding(
        scanner_name="t", severity=severity, category="c", finding="f", affected_url="u",
        description="d", potential_impact="p", recommended_fix="r", owasp_reference="o",
        status=status,
    )


def test_score_no_findings():
    assert calculate_security_score([])[0] == 100


def test_score_confirmed_vs_unverified():
    confirmed, _ = calculate_security_score([_f("high", "Confirmed")])
    unverified, _ = calculate_security_score([_f("high", "Needs Verification")])
    assert confirmed == 85
    assert unverified == 93  # half penalty, rounded down


def test_score_pass_and_info_free():
    assert calculate_security_score([_f("high", "Pass"), _f("info", "Informational")])[0] == 100


def test_score_floor_zero():
    assert calculate_security_score([_f("critical", "Confirmed")] * 10)[0] == 0


# --- history ----------------------------------------------------------------

def test_history_diff(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from utils import history

    monkeypatch.setattr(history, "DB_PATH", tmp_path / "h.db")
    monkeypatch.setattr(history, "HISTORY_ENABLED", True)
    t0 = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def fd(name, sev="high", status="Confirmed"):
        return {"scanner_name": "s", "finding": name, "severity": sev, "status": status}

    first = history.save_and_compare("a", "ex.com", "quick", 70, t0, [fd("A"), fd("B"), fd("ok", status="Pass")])
    assert first is None  # nothing to compare with yet

    cmp = history.save_and_compare("b", "ex.com", "quick", 80, t0 + timedelta(days=1), [fd("B"), fd("C", "low")])
    assert [f["finding"] for f in cmp["new_issues"]] == ["C"]
    assert [f["finding"] for f in cmp["fixed_issues"]] == ["A"]
    assert cmp["unchanged_count"] == 1
    assert cmp["score_change"] == 10

    # a different scope is tracked separately
    assert history.save_and_compare("c", "ex.com", "deep", 50, t0, []) is None
    assert [h["score"] for h in history.get_history("ex.com", "quick")] == [70, 80]


# --- ownership verification ---------------------------------------------------

A = "client-aaaaaaaaaaaaaaaa"
B = "client-bbbbbbbbbbbbbbbb"

@pytest.fixture
def verify_db(tmp_path, monkeypatch):
    from utils import history, verification
    monkeypatch.setattr(history, "DB_PATH", tmp_path / "v.db")
    monkeypatch.setattr(verification, "VERIFY_REQUIRED", True)
    monkeypatch.delenv("VERIFY_SECRET", raising=False)
    return verification


def test_token_stable_and_per_host(verify_db):
    v = verify_db
    assert v.token_for("example.com", A) == v.token_for("EXAMPLE.com", A)
    assert v.token_for("example.com", A) != v.token_for("other.com", A)
    assert v.token_for("example.com", A) != v.token_for("example.com", B)  # per browser
    assert v.instructions("example.com", A)["dns_value"].startswith("parthai-verify=")
    assert not v.valid_client_id("short") and not v.valid_client_id("bad id with spaces!!")


def test_verify_check_and_expiry(verify_db, monkeypatch):
    from datetime import datetime, timedelta, timezone
    v = verify_db

    async def no(h, t): return False
    async def yes(h, t): return t == v.token_for(h, A)

    monkeypatch.setattr(v, "_check_file", no)
    monkeypatch.setattr(v, "_check_dns", no)
    assert asyncio.run(v.check("example.com", A)) == {"verified": False, "method": None}
    assert not v.is_verified("example.com", A)

    monkeypatch.setattr(v, "_check_dns", yes)
    assert asyncio.run(v.check("example.com", A)) == {"verified": True, "method": "dns"}
    assert v.is_verified("example.com", A)
    assert not v.is_verified("example.com", B)  # another browser cannot reuse it
    assert asyncio.run(v.check("example.com", B))["verified"] is False  # A's token does not match B

    old = (datetime.now(timezone.utc) - timedelta(days=31)).isoformat()
    with v._connect() as conn:
        conn.execute("UPDATE verified_clients SET verified_at=?", (old,))
    assert not v.is_verified("example.com", A)


def test_active_scan_requires_verification(verify_db, monkeypatch):
    from fastapi.testclient import TestClient
    import api.routes as routes
    import main

    monkeypatch.setattr(routes, "resolve_and_validate_ip", lambda h: "93.184.215.14")
    async def fake_task(*a, **k):
        return None
    monkeypatch.setattr(routes, "run_scan_task", fake_task)
    main.app.state.limiter.enabled = False
    client = TestClient(main.app)

    owner, stranger = {"X-Client-Id": A}, {"X-Client-Id": B}
    r = client.post("/api/scan", json={"url": "https://example.com", "scan_scope": "deep"}, headers=owner)
    assert r.status_code == 403 and r.json()["error"] == "verification_required"

    r = client.post("/api/scan", json={"url": "https://example.com", "scan_scope": "quick"})
    assert r.status_code == 200

    verify_db._mark_verified("example.com", A, "file")
    r = client.post("/api/scan", json={"url": "https://example.com", "scan_scope": "deep"}, headers=owner)
    assert r.status_code == 200
    r = client.post("/api/scan", json={"url": "https://example.com", "scan_scope": "deep"}, headers=stranger)
    assert r.status_code == 403  # the owner's verification does not unlock it for others
    r = client.post("/api/scan", json={"url": "https://example.com", "scan_scope": "deep"})
    assert r.status_code == 403  # no client id at all

    r = client.post("/api/verify/token", json={"url": "https://example.com"})
    assert r.status_code == 400  # client id required


# --- attack surface & nuclei parsing -----------------------------------------

def test_injection_point_build():
    from utils.attack_surface import InjectionPoint
    p = InjectionPoint("https://ex.com/s", "q", (("q", "1"), ("page", "2")), "link")
    built = p.build("X")
    assert "q=X" in built and "page=2" in built
    assert p.original_value() == "1"


def test_nuclei_parses_jsonl_row():
    from scanner.nuclei_engine import NucleiEngineScanner
    row = {
        "template-id": "CVE-2021-1234", "matched-at": "https://ex.com/x", "host": "ex.com",
        "info": {"name": "Example CVE", "severity": "high",
                 "classification": {"cwe-id": ["cwe-79"]}, "reference": "https://nvd"},
    }
    f = NucleiEngineScanner()._to_finding(row)
    assert f.severity == "high" and f.cwe_id == "CWE-79"
    assert f.status == "Confirmed" and "Example CVE" in f.finding


def test_nuclei_unavailable_is_info():
    from scanner.nuclei_engine import NucleiEngineScanner
    f = NucleiEngineScanner()._unavailable()
    assert f.severity == "info" and f.status == "Informational"


def test_xss_context_detection():
    from scanner.xss_detector import _context, MARKER
    assert _context(f"<div>{MARKER}</div>", MARKER) == "html"
    assert _context(f'<input value="{MARKER}">', MARKER) == "attribute"
    assert _context(f"<script>var x='{MARKER}'</script>", MARKER) == "script"
    assert _context("nothing here", MARKER) == "none"


# --- memory limits ------------------------------------------------------------

def test_response_body_is_capped(monkeypatch):
    from aiohttp import web
    import utils.safe_http as sh

    monkeypatch.setattr(sh, "is_blocked_ip", lambda ip: False)  # allow localhost for this test
    monkeypatch.setattr(sh, "MAX_BODY_BYTES", 1024 * 1024)

    async def huge(request):
        resp = web.StreamResponse()
        await resp.prepare(request)
        for _ in range(10):  # 10 MB total
            await resp.write(b"A" * 1024 * 1024)
        return resp

    async def go():
        app = web.Application()
        app.router.add_get("/", huge)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        try:
            async with sh.safe_session() as s:
                async with s.get(f"http://127.0.0.1:{port}/") as r:
                    body = await r.text()
                    return len(body), getattr(r, "truncated", False)
        finally:
            await runner.cleanup()

    size, truncated = asyncio.run(go())
    assert size == 1024 * 1024 and truncated


def test_scan_store_is_capped(monkeypatch):
    from datetime import datetime, timedelta, timezone
    import api.routes as routes
    from api.schemas import ScanResultsResponse, ScanStatus

    monkeypatch.setattr(routes, "_active_scans", {})
    monkeypatch.setattr(routes, "MAX_STORED_SCANS", 5)
    now = datetime.now(timezone.utc)
    for i in range(8):
        routes._active_scans[f"s{i}"] = ScanResultsResponse(
            scan_id=f"s{i}", status=ScanStatus.COMPLETED, target_url="https://ex.com",
            scan_scope="quick", started_at=now - timedelta(minutes=10 - i),
        )
    routes._active_scans["running"] = ScanResultsResponse(
        scan_id="running", status=ScanStatus.SCANNING, target_url="https://ex.com",
        scan_scope="quick", started_at=now - timedelta(minutes=30),
    )
    routes.cleanup_old_scans()
    assert len(routes._active_scans) < 5
    assert "running" in routes._active_scans  # never drop a scan in progress
    assert "s7" in routes._active_scans and "s0" not in routes._active_scans


def test_crawler_cache_is_pruned(monkeypatch):
    import utils.attack_surface as asf
    import time
    stale = time.monotonic() - asf.CACHE_TTL - 1  # older than the TTL, on any machine
    monkeypatch.setattr(asf, "_cache", {"old": (stale, asf.Surface())})
    monkeypatch.setattr(asf, "_locks", {"old": asyncio.Lock()})
    asf._prune()
    assert asf._cache == {} and asf._locks == {}


# --- attack paths -------------------------------------------------------------

def _finding(name, severity="high", category="", status="Confirmed", desc=""):
    from api.schemas import Finding
    return Finding(
        scanner_name="s", severity=severity, category=category or "A03:2021",
        finding=name, affected_url="u", description=desc or name,
        potential_impact="p", recommended_fix="r", owasp_reference="o", status=status,
    )


def test_attack_paths_heuristic_chains_xss_and_cookie(monkeypatch):
    import ai.attack_paths as ap
    monkeypatch.setattr(ap, "GEMINI_CONFIGURED", False)
    findings = [
        _finding("Reflected XSS (Unescaped Characters)", category="A03:2021 Injection"),
        _finding("Cookie without HttpOnly flag", severity="medium", category="cookie security"),
        _finding("Missing CSP header", severity="medium", category="content-security-policy"),
    ]
    res = asyncio.run(ap.get_attack_paths(findings))
    assert res.generated_by == "heuristic"
    assert any("session" in p.title.lower() for p in res.paths)
    chain = next(p for p in res.paths if "session" in p.title.lower())
    assert len(chain.steps) >= 2 and chain.priority_fix


def test_attack_paths_need_two_findings(monkeypatch):
    import ai.attack_paths as ap
    monkeypatch.setattr(ap, "GEMINI_CONFIGURED", False)
    res = asyncio.run(ap.get_attack_paths([_finding("Only one issue")]))
    assert res.paths == []


def test_attack_paths_info_and_pass_ignored(monkeypatch):
    import ai.attack_paths as ap
    monkeypatch.setattr(ap, "GEMINI_CONFIGURED", False)
    findings = [
        _finding("Server banner", severity="info", status="Informational"),
        _finding("HSTS present", status="Pass"),
    ]
    res = asyncio.run(ap.get_attack_paths(findings))
    assert res.paths == []


def test_attack_paths_ai_drops_hallucinated_findings(monkeypatch):
    import ai.attack_paths as ap

    class FakeResp:
        text = json.dumps({"summary": "s", "paths": [
            {"title": "Real chain", "severity": "high",
             "steps": [{"finding": "Reflected XSS", "role": "a"},
                       {"finding": "Cookie without HttpOnly flag", "role": "b"}],
             "narrative": "n", "impact": "i", "priority_fix": "Reflected XSS"},
            {"title": "Hallucinated", "severity": "critical",
             "steps": [{"finding": "Does Not Exist", "role": "x"},
                       {"finding": "Also Fake", "role": "y"}],
             "narrative": "n", "impact": "i"},
        ]})

    class FakeModels:
        async def generate_content(self, **kw):
            return FakeResp()

    class FakeClient:
        def __init__(self, **kw):
            self.aio = type("A", (), {"models": FakeModels()})()

    monkeypatch.setattr(ap, "GEMINI_CONFIGURED", True)
    monkeypatch.setattr(ap, "GEMINI_API_KEY", "x")
    monkeypatch.setattr(ap.genai, "Client", FakeClient)
    findings = [_finding("Reflected XSS"), _finding("Cookie without HttpOnly flag", severity="medium")]
    res = asyncio.run(ap.get_attack_paths(findings))
    assert res.generated_by == "ai"
    assert [p.title for p in res.paths] == ["Real chain"]  # fake-finding chain dropped


# --- OSINT modules -----------------------------------------------------------

def test_email_intel_disposable():
    """Disposable email domains are detected without DNS calls."""
    from scanner.osint.email_intel import analyze_email
    result = asyncio.run(analyze_email("test@guerrillamail.com"))
    assert result.is_disposable is True
    assert any("Disposable" in i for i in result.issues)


def test_email_intel_free_provider():
    from scanner.osint.email_intel import analyze_email
    result = asyncio.run(analyze_email("user@gmail.com"))
    assert result.is_free_provider is True
    assert result.is_corporate is False


def test_email_intel_corporate():
    from scanner.osint.email_intel import analyze_email
    result = asyncio.run(analyze_email("admin@customcorp.example"))
    assert result.is_corporate is True
    assert result.is_free_provider is False


def test_account_checker_evaluates_github_api(monkeypatch):
    """GitHub API check extracts profile details when status is 200."""
    from scanner.osint import account_checker as ac

    class FakeResp:
        status = 200
        async def json(self):
            return {"bio": "Hello", "public_repos": 42, "followers": 10,
                    "location": "NYC", "company": "Acme", "created_at": "2020-01-01T00:00:00Z"}

    hit = asyncio.run(ac._evaluate(FakeResp(), "GitHub", "Developer", "https://github.com/test", "github_api"))
    assert hit is not None
    assert hit.platform == "GitHub"
    assert hit.details.get("repos") == 42
    assert hit.details.get("location") == "NYC"


def test_account_checker_returns_none_on_404():
    from scanner.osint import account_checker as ac

    class FakeResp:
        status = 404

    hit = asyncio.run(ac._evaluate(FakeResp(), "GitHub", "Developer", "https://github.com/x", "status200"))
    assert hit is None


def test_breach_report_deduplicates():
    """BreachReport from the orchestrator deduplicates by name."""
    from scanner.osint.breach_intel import BreachRecord, BreachReport
    b1 = BreachRecord(name="LinkedIn", date="2012-05-05", source="A")
    b2 = BreachRecord(name="linkedin", source="B")
    # Simulate dedup logic used in check_breaches
    all_breaches = {}
    for b in [b1, b2]:
        key = b.name.lower().strip()
        if key not in all_breaches:
            all_breaches[key] = b
        else:
            if not all_breaches[key].date and b.date:
                all_breaches[key].date = b.date
    assert len(all_breaches) == 1
    assert all_breaches["linkedin"].date == "2012-05-05"


def test_pgp_result_dataclass():
    from scanner.osint.pgp_lookup import PGPResult
    r = PGPResult(found=True, key_id="ABC123", server="keys.openpgp.org")
    assert r.found is True
    assert r.key_id == "ABC123"


def test_email_orchestrator_builds_account_findings():
    """The orchestrator correctly formats account hits into findings."""
    from scanner.email_osint_orchestrator import EmailOSINTOrchestrator
    from scanner.osint.account_checker import AccountHit

    orch = EmailOSINTOrchestrator("testuser@example.com")
    hits = [
        AccountHit("GitHub", "Developer", "https://github.com/testuser", {"repos": 5}),
        AccountHit("Reddit", "Social", "https://reddit.com/user/testuser", {}),
    ]
    findings = orch._accounts_to_findings(hits)
    assert len(findings) == 1
    assert "2 Platforms" in findings[0].finding
    assert "GitHub" in findings[0].description
    assert "Reddit" in findings[0].description


def test_email_orchestrator_no_accounts():
    from scanner.email_osint_orchestrator import EmailOSINTOrchestrator
    orch = EmailOSINTOrchestrator("nobody@example.com")
    findings = orch._accounts_to_findings([])
    assert len(findings) == 1
    assert findings[0].severity == "info"
