"""API route definitions for the security dashboard."""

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
    SolutionRequest,
    SolutionResponse,
    Finding,
)
from middleware.rate_limiter import limiter
from utils.validators import SSRFError, ValidationError, validate_url, extract_hostname, resolve_and_validate_ip
from scanner.orchestrator import ScanOrchestrator
from ai.gemini import get_remediation_guidance

router = APIRouter(prefix="/api")

# In-memory scan store (zero persistence by design)
_active_scans: dict[str, ScanResultsResponse] = {}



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
    
    # Calculate security score
    score = 100
    for f in orchestrator.findings:
        if f.severity == "critical": score -= 20
        elif f.severity == "high": score -= 10
        elif f.severity == "medium": score -= 5
        elif f.severity == "low": score -= 2
    scan.security_score = max(0, score)


@router.post("/scan", response_model=ScanResponse)
@limiter.limit("5/minute")
async def start_scan(request: Request, body: ScanRequest, background_tasks: BackgroundTasks):
    """Start a new security scan on the target URL."""
    # Hidden Easter Egg: Email OSINT
    if "@" in body.url and not body.url.startswith(("http://", "https://")):
        scan_id = "osint-" + str(uuid.uuid4())[:8]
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
            
            # Update the in-memory scan object with the orchestrator result
            scan.status = ScanStatus.COMPLETED
            scan.completed_at = result.completed_at
            scan.duration_seconds = result.duration_seconds
            scan.findings = result.findings
            scan.total_findings = result.total_findings
            scan.security_score = result.security_score
            scan.scanners_completed = result.scanners_completed
            
        background_tasks.add_task(run_email_osint_task, scan_id, body.url.strip())
        
        return ScanResponse(
            scan_id=scan_id,
            status=ScanStatus.SCANNING,
            target_url=body.url.strip(),
            scan_scope="Email OSINT (Hidden)",
            started_at=now,
        )
        
    # Hidden Easter Egg: Phone Number OSINT
    if body.url.startswith("+") and body.url[1:].isdigit():
        scan_id = "osint-ph-" + str(uuid.uuid4())[:8]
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
            scan.scanners_completed = result.scanners_completed
            
        background_tasks.add_task(run_phone_osint_task, scan_id, body.url.strip())
        
        return ScanResponse(
            scan_id=scan_id,
            status=ScanStatus.SCANNING,
            target_url=body.url.strip(),
            scan_scope="Phone OSINT (Hidden)",
            started_at=now,
        )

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
    scan = _active_scans.get(scan_id)
    if not scan:
        return JSONResponse(
            status_code=404,
            content=ErrorResponse(
                error="Not Found",
                detail="Scan not found. Scans are not stored permanently.",
            ).model_dump(),
        )
    return scan


@router.post("/solution", response_model=SolutionResponse)
@limiter.limit("10/minute")
async def get_solution(request: Request, body: SolutionRequest):
    """Get AI-generated remediation for a specific finding."""
    # Convert SolutionRequest back to a Finding for the prompt
    finding = Finding(
        scanner_name="AI Remediation Request",
        severity=body.severity,
        category=body.category,
        finding=body.finding,
        affected_url=body.location,
        description=body.description,
        potential_impact=body.potential_impact,
        recommended_fix=body.recommended_fix,
        owasp_reference=body.owasp_reference,
        cwe_id=body.cwe_id,
        raw_data={}
    )
    
    return await get_remediation_guidance(finding)


@router.get("/health", response_model=HealthResponse)
async def health_check():
    """Health check endpoint."""
    return HealthResponse(
        status="healthy",
        version="1.0.0",
        scanners_available=32,
        gemini_configured=bool(GEMINI_API_KEY and GEMINI_API_KEY != "your-gemini-api-key-here"),
    )
