"""API route definitions for the security dashboard."""

import asyncio
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Request, BackgroundTasks
from fastapi.responses import JSONResponse

from api.schemas import (
    ErrorResponse,
    HealthResponse,
    ScanRequest,
    ScanResponse,
    ScanResultsResponse,
    ScanStatus,
    SolutionResponse,
    AttackPathsResponse,
    Finding,
    HistoryEntry,
    VerifyInstructions,
    VerifyRequest,
    VerifyResult,
    ScanScope,
)
from utils import history, verification
from middleware.rate_limiter import limiter
from utils.validators import SSRFError, ValidationError, validate_url, extract_hostname, resolve_and_validate_ip
from scanner.orchestrator import SCANNER_REGISTRY, ScanOrchestrator
from ai.gemini import get_remediation_guidance
from ai.attack_paths import get_attack_paths
from config import GEMINI_CONFIGURED, SCORE_PENALTY_CRITICAL, SCORE_PENALTY_HIGH, SCORE_PENALTY_MEDIUM, SCORE_PENALTY_LOW, SCORE_PENALTY_INFO

router = APIRouter(prefix="/api")

# In-memory store of live scan results (expire after 1 hour; only summaries go to history)
_active_scans: dict[str, ScanResultsResponse] = {}
MAX_STORED_SCANS = 200  # hard cap; oldest completed scans are dropped first

def calculate_security_score(findings: list[Finding]) -> tuple[int, list[dict]]:
    score = 100
    breakdown_map = {}
    
    for f in findings:
        status_label = f.status
        if f.severity == "info":
            status_label = "Informational"
            
        penalty = 0
        if f.severity == "critical": penalty = SCORE_PENALTY_CRITICAL
        elif f.severity == "high": penalty = SCORE_PENALTY_HIGH
        elif f.severity == "medium": penalty = SCORE_PENALTY_MEDIUM
        elif f.severity == "low": penalty = SCORE_PENALTY_LOW
        elif f.severity == "info": penalty = SCORE_PENALTY_INFO
        
        # Reduced penalty for Needs Verification / Potential
        if status_label in ["Needs Verification", "Potential"]:
            penalty = max(1, penalty // 2) if penalty > 0 else 0
            
        if status_label == "Informational" or status_label == "Pass":
            penalty = 0
            
        key = f"{status_label} {f.severity.capitalize()}" if status_label not in ["Informational", "Pass"] else status_label
        
        if penalty > 0 or status_label == "Informational":
            if key not in breakdown_map:
                breakdown_map[key] = {"label": key, "count": 0, "penalty_per_item": penalty, "total_penalty": 0}
            breakdown_map[key]["count"] += 1
            breakdown_map[key]["total_penalty"] -= penalty
            score -= penalty
            
    breakdown_list = list(breakdown_map.values())
    return max(0, score), breakdown_list

def cleanup_old_scans():
    now = datetime.now(timezone.utc)
    expired_keys = [
        k for k, v in _active_scans.items()
        if (now - v.started_at).total_seconds() > 3600
    ]
    for k in expired_keys:
        del _active_scans[k]
    # enforce the cap: drop the oldest finished scans (never one still running)
    if len(_active_scans) >= MAX_STORED_SCANS:
        finished = sorted(
            (v.started_at, k) for k, v in _active_scans.items() if v.status != ScanStatus.SCANNING
        )
        for _, k in finished[: len(_active_scans) - MAX_STORED_SCANS + 1]:
            del _active_scans[k]

async def run_scan_task(scan_id: str, url: str, hostname: str, ip: str, scope):
    scan = _active_scans.get(scan_id)
    if not scan:
        return
        
    start_time = datetime.now(timezone.utc)
    
    orchestrator = ScanOrchestrator(url, hostname, ip, scope)
    await orchestrator.run()
    
    end_time = datetime.now(timezone.utc)
    
    scan.status = ScanStatus.COMPLETED
    scan.completed_at = end_time
    scan.duration_seconds = (end_time - start_time).total_seconds()
    scan.findings = orchestrator.findings
    scan.total_findings = len(orchestrator.findings)
    scan.scanners_completed = orchestrator.completed
    scan.scanners_failed = orchestrator.failed
    scan.scanners_skipped = orchestrator.skipped
    score, breakdown = calculate_security_score(orchestrator.findings)
    scan.security_score = score
    scan.score_breakdown = breakdown

    try:
        scan.comparison = await asyncio.to_thread(
            history.save_and_compare,
            scan_id, hostname, scope.value, score, start_time,
            [f.model_dump() for f in orchestrator.findings],
        )
    except Exception as exc:  # history must never break a scan
        print(f"[history] could not save scan: {exc}")


@router.post("/scan/email", response_model=ScanResponse)
@limiter.limit("5/minute")
async def start_email_osint(request: Request, body: ScanRequest, background_tasks: BackgroundTasks):
    """Start an email OSINT scan."""
    cleanup_old_scans()
    scan_id = "osint-" + str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    
    scan_result = ScanResultsResponse(
        scan_id=scan_id,
        status=ScanStatus.SCANNING,
        target_url=body.url.strip(),
        scan_scope="Email OSINT (Hidden)",
        started_at=now,
    )
    _active_scans[scan_id] = scan_result
    
    from scanner.email_osint_orchestrator import EmailOSINTOrchestrator
    
    async def run_email_osint_task(s_id: str, email: str):
        scan = _active_scans.get(s_id)
        if not scan: return
        
        orchestrator = EmailOSINTOrchestrator(email)
        result = await orchestrator.run_scan()
        
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = result.completed_at
        scan.duration_seconds = result.duration_seconds
        scan.findings = result.findings
        scan.total_findings = result.total_findings
        scan.security_score = result.security_score
        scan.score_breakdown = getattr(result, 'score_breakdown', {})
        scan.scanners_completed = result.scanners_completed
        
    background_tasks.add_task(run_email_osint_task, scan_id, body.url.strip())
    
    return ScanResponse(
        scan_id=scan_id,
        status=ScanStatus.SCANNING,
        target_url=body.url.strip(),
        scan_scope="Email OSINT (Hidden)",
        started_at=now,
    )

@router.post("/scan/phone", response_model=ScanResponse)
@limiter.limit("5/minute")
async def start_phone_osint(request: Request, body: ScanRequest, background_tasks: BackgroundTasks):
    """Start a phone OSINT scan."""
    cleanup_old_scans()
    scan_id = "osint-ph-" + str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    
    scan_result = ScanResultsResponse(
        scan_id=scan_id,
        status=ScanStatus.SCANNING,
        target_url=body.url.strip(),
        scan_scope="Phone OSINT (Hidden)",
        started_at=now,
    )
    _active_scans[scan_id] = scan_result
    
    from scanner.phone_osint_orchestrator import PhoneOSINTOrchestrator
    
    async def run_phone_osint_task(s_id: str, phone: str):
        scan = _active_scans.get(s_id)
        if not scan: return
        
        orchestrator = PhoneOSINTOrchestrator(phone)
        result = await orchestrator.run_scan()
        
        scan.status = ScanStatus.COMPLETED
        scan.completed_at = result.completed_at
        scan.duration_seconds = result.duration_seconds
        scan.findings = result.findings
        scan.total_findings = result.total_findings
        scan.security_score = result.security_score
        scan.score_breakdown = getattr(result, 'score_breakdown', {})
        scan.scanners_completed = result.scanners_completed
        
    background_tasks.add_task(run_phone_osint_task, scan_id, body.url.strip())
    
    return ScanResponse(
        scan_id=scan_id,
        status=ScanStatus.SCANNING,
        target_url=body.url.strip(),
        scan_scope="Phone OSINT (Hidden)",
        started_at=now,
    )

@router.post("/scan", response_model=ScanResponse)
@limiter.limit("5/minute")
async def start_scan(request: Request, body: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new security scan on the target URL."""
    cleanup_old_scans()

    try:
        validated_url = validate_url(body.url)
        hostname = extract_hostname(validated_url)
        pinned_ip = resolve_and_validate_ip(hostname)
    except ValidationError as exc:
        return JSONResponse(
            status_code=400,
            content=ErrorResponse(error="Invalid URL", detail=str(exc)).model_dump(),
        )
    except SSRFError as exc:
        return JSONResponse(
            status_code=403,
            content=ErrorResponse(error="Blocked", detail=str(exc)).model_dump(),
        )

    client_id = request.headers.get("X-Client-Id")
    if body.scan_scope != ScanScope.QUICK and not await asyncio.to_thread(verification.is_verified, hostname, client_id):
        return JSONResponse(
            status_code=403,
            content=ErrorResponse(
                error="verification_required",
                detail=f"{body.scan_scope.value.title()} scans send test payloads, so they need proof that you own {hostname}.",
            ).model_dump(),
        )

    scan_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    scan_result = ScanResultsResponse(
        scan_id=scan_id,
        status=ScanStatus.SCANNING,
        target_url=validated_url,
        scan_scope=body.scan_scope,
        started_at=now,
    )
    _active_scans[scan_id] = scan_result

    # Start orchestrator in the background
    background_tasks.add_task(run_scan_task, scan_id, validated_url, hostname, pinned_ip, body.scan_scope)

    return ScanResponse(
        scan_id=scan_id,
        status=ScanStatus.SCANNING,
        target_url=validated_url,
        scan_scope=body.scan_scope,
        started_at=now,
    )


@router.get("/scan/{scan_id}/results", response_model=ScanResultsResponse)
async def get_scan_results(scan_id: str):
    """Get completed scan results."""
    cleanup_old_scans()
    scan = _active_scans.get(scan_id)
    if not scan:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                error="Not Found",
                detail="Scan not found. Scan results expire after one hour.",
            ).model_dump(),
        )
    return scan


@router.get("/scan/{scan_id}/attack-paths", response_model=AttackPathsResponse)
@limiter.limit("10/minute")
async def get_attack_path_analysis(request: Request, scan_id: str):
    """Chain a completed scan's findings into plausible multi-step attack paths."""
    cleanup_old_scans()
    scan = _active_scans.get(scan_id)
    if not scan:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(error="Not Found", detail="Scan not found. Scan results expire after one hour.").model_dump(),
        )
    return await get_attack_paths(scan.findings)


@router.get("/history", response_model=list[HistoryEntry])
@limiter.limit("30/minute")
async def get_scan_history(request: Request, url: str, scope: str | None = None):
    """Score history for a website (newest last)."""
    try:
        hostname = extract_hostname(validate_url(url))
    except (ValidationError, SSRFError) as exc:
        return JSONResponse(status_code=400, content=ErrorResponse(error="Invalid URL", detail=str(exc)).model_dump())
    return await asyncio.to_thread(history.get_history, hostname, scope)


def _verify_args_or_error(request: Request, url: str):
    client_id = request.headers.get("X-Client-Id")
    if not verification.valid_client_id(client_id):
        return None, None, JSONResponse(status_code=400, content=ErrorResponse(
            error="Missing client id", detail="Send a random X-Client-Id header (16-64 letters, digits or dashes).").model_dump())
    try:
        return extract_hostname(validate_url(url)), client_id, None
    except (ValidationError, SSRFError) as exc:
        return None, None, JSONResponse(status_code=400, content=ErrorResponse(error="Invalid URL", detail=str(exc)).model_dump())


@router.post("/verify/token", response_model=VerifyInstructions)
@limiter.limit("20/minute")
async def get_verify_token(request: Request, body: VerifyRequest):
    """Get the token a site owner must publish to unlock active scans."""
    hostname, client_id, err = _verify_args_or_error(request, body.url)
    if err:
        return err
    info = await asyncio.to_thread(verification.instructions, hostname, client_id)
    info["verified"] = await asyncio.to_thread(verification.is_verified, hostname, client_id)
    return info


@router.post("/verify/check", response_model=VerifyResult)
@limiter.limit("10/minute")
async def check_verification(request: Request, body: VerifyRequest):
    """Look for the token via the .well-known file or a DNS TXT record."""
    hostname, client_id, err = _verify_args_or_error(request, body.url)
    if err:
        return err
    result = await verification.check(hostname, client_id)
    return VerifyResult(hostname=hostname, **result)


@router.post("/solution", response_model=SolutionResponse)
@limiter.limit("10/minute")
async def get_solution(request: Request, body: Finding):
    """Get AI-generated remediation for a specific finding."""
    return await get_remediation_guidance(body)


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    return HealthResponse(
        status="healthy",
        version="1.0.0",
        scanners_available=len(SCANNER_REGISTRY),
        gemini_configured=GEMINI_CONFIGURED,
    )
