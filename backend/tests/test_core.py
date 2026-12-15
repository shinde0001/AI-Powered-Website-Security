"""Unit tests for URL validation, SSRF protection and scoring."""

import asyncio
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
