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


# --- active scans work without verification -----------------------------------

def test_active_scan_no_verification_needed(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient
    from utils import history
    import api.routes as routes
    import main

    monkeypatch.setattr(history, "DB_PATH", tmp_path / "h.db")
    monkeypatch.setattr(routes, "resolve_and_validate_ip", lambda h: "93.184.215.14")
    async def fake_task(*a, **k):
        return None
    monkeypatch.setattr(routes, "run_scan_task", fake_task)
    main.app.state.limiter.enabled = False
    client = TestClient(main.app)

    # All scan scopes should work without any verification
    for scope in ("quick", "standard", "deep"):
        r = client.post("/api/scan", json={"url": "https://example.com", "scan_scope": scope})
        assert r.status_code == 200, f"{scope} scan should succeed without verification"


# --- attack surface & nuclei parsing -----------------------------------------

def test_injection_point_build():
    from utils.attack_surface import InjectionPoint
    p = InjectionPoint("https://ex.com/s", "q", (("q", "1"), ("page", "2")))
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


def test_email_orchestrator_builds_account_findings():
    """The orchestrator correctly formats account hits into findings."""
    from scanner.email_osint_orchestrator import EmailOSINTOrchestrator
    from scanner.osint.account_checker import AccountHit, AccountReport

    orch = EmailOSINTOrchestrator("testuser@example.com")
    hits = [
        AccountHit("GitHub", "Developer", "https://github.com/testuser", {"repos": 5}),
        AccountHit("Reddit", "Social", "https://reddit.com/user/testuser", {}),
    ]
    findings = orch._accounts_to_findings(AccountReport(hits=hits))
    assert len(findings) == 1
    assert "2 Platforms" in findings[0].finding
    assert "GitHub" in findings[0].description
    assert "Reddit" in findings[0].description


def test_email_orchestrator_no_accounts():
    from scanner.email_osint_orchestrator import EmailOSINTOrchestrator
    from scanner.osint.account_checker import AccountReport
    orch = EmailOSINTOrchestrator("nobody@example.com")
    findings = orch._accounts_to_findings(AccountReport())
    assert len(findings) == 1
    assert findings[0].severity == "info"


# --- honest results: "could not check" is never "not found" or "pass" ---------

class _Resp:
    def __init__(self, status=200, body="", data=None):
        self.status, self._body, self._data = status, body, data
    async def text(self, **_): return self._body
    async def json(self, **_): return self._data
    async def __aenter__(self): return self
    async def __aexit__(self, *_): return False


def _session(answer):
    class Session:
        async def __aenter__(self): return self
        async def __aexit__(self, *_): return False
        def get(self, url, **_): return answer(url)
    return lambda **_: Session()


def test_account_checker_three_states(monkeypatch):
    from scanner.osint import account_checker as ac
    monkeypatch.setattr(ac, "PLATFORMS", [
        (n, "Test", f"https://{n}.test/{{u}}", f"https://{n}.test/{{u}}", "status200")
        for n in ("real", "missing", "blocked", "always200", "challenge")])

    def answer(url):
        if "real.test" in url: return _Resp(200 if url.endswith("/parth") else 404)
        if "missing" in url: return _Resp(404)
        if "blocked" in url: return _Resp(403)
        if "challenge" in url: return _Resp(200, "<title>Client Challenge</title>")
        return _Resp(200)
    monkeypatch.setattr(ac, "safe_session", _session(answer))

    report = asyncio.run(ac.check_accounts("parth"))
    assert [h.platform for h in report.hits] == ["real"]
    assert report.not_found == ["missing"]
    assert report.unchecked == ["blocked", "always200", "challenge"]


def test_breach_check_fails_loudly(monkeypatch):
    from scanner.osint import breach_intel
    from scanner.osint.common import CheckUnavailable
    monkeypatch.setattr(breach_intel, "HIBP_API_KEY", "")
    monkeypatch.setattr(breach_intel, "safe_session", _session(lambda url: _Resp(429)))
    with pytest.raises(CheckUnavailable):
        asyncio.run(breach_intel.check_breaches("a@example.com"))
    monkeypatch.setattr(breach_intel, "safe_session", _session(lambda url: _Resp(404)))
    assert asyncio.run(breach_intel.check_breaches("a@example.com")).breaches == []
    # XposedOrNot answers 200 with null fields for an email it does not know
    clean = _Resp(200, data={"Error": "Not found", "ExposedBreaches": None})
    monkeypatch.setattr(breach_intel, "safe_session", _session(lambda url: clean))
    assert asyncio.run(breach_intel.check_breaches("a@example.com")).breaches == []


def test_phone_scan_makes_no_account_claims(monkeypatch):
    from scanner.osint import phone_osint
    from scanner.phone_osint_orchestrator import PhoneOSINTOrchestrator
    monkeypatch.setattr(phone_osint, "NUMVERIFY_KEY", "")
    result = asyncio.run(PhoneOSINTOrchestrator("+12025550123").run_scan())
    titles = " ".join(f.finding for f in result.findings)
    assert "WhatsApp" not in titles and "Telegram" not in titles
    assert result.security_score is None
    assert all(f.severity == "info" for f in result.findings)


def test_email_scan_lists_failed_checks_and_has_no_score(monkeypatch):
    import scanner.email_osint_orchestrator as eo
    async def boom(*a, **k): raise eo.CheckUnavailable("HTTP 403")
    for name in ("check_accounts", "check_breaches", "analyze_email", "check_pgp", "check_emailrep",
                 "search_github_email", "check_wayback", "check_wayback_domain", "search_certs"):
        monkeypatch.setattr(eo, name, boom)
    monkeypatch.setattr(eo, "safe_session", _session(lambda url: _Resp(403)))
    monkeypatch.setattr(eo.shutil, "which", lambda _: None)
    result = asyncio.run(eo.EmailOSINTOrchestrator("a@gmail.com").run_scan())
    assert result.scanners_completed == []
    assert any("holehe is not installed" in f for f in result.scanners_failed)
    assert "Data Breaches (HTTP 403)" in result.scanners_failed
    assert result.security_score is None
    assert not any("No Data Breaches" in f.finding for f in result.findings)


def test_unreachable_site_is_not_a_pass(monkeypatch):
    import scanner.orchestrator as orch
    import scanner.http_headers as hh
    def down(url): raise OSError("connection refused")
    monkeypatch.setattr(hh, "safe_session", _session(down))
    monkeypatch.setattr(orch, "QUICK_SCANNERS", ["http_headers"])
    o = orch.ScanOrchestrator("https://example.com", "example.com", "93.184.215.14", orch.ScanScope.QUICK)
    asyncio.run(o.run())
    assert o.completed == [] and len(o.failed) == 1


def test_crashed_scan_is_marked_failed(monkeypatch):
    from datetime import datetime, timezone
    import api.routes as routes
    from api.schemas import ScanResultsResponse, ScanStatus
    scan = ScanResultsResponse(scan_id="x", status="scanning", target_url="t", scan_scope="quick",
                               started_at=datetime.now(timezone.utc))
    monkeypatch.setattr(routes, "_active_scans", {"x": scan})
    async def crash(): raise RuntimeError("secret detail")
    asyncio.run(routes._run_guarded("x", crash()))
    assert scan.status == ScanStatus.FAILED
    assert scan.error and "secret" not in scan.error
