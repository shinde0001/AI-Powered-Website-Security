import datetime
from api.schemas import ScanResultsResponse
from scanner.osint.phone_osint import PhoneOSINTScanner

class PhoneOSINTOrchestrator:
    def __init__(self, phone_number: str):
        self.phone_number = phone_number
        self.scan_id = "osint-" + phone_number.replace("+", "")
        self.started_at = datetime.datetime.now(datetime.timezone.utc)
        
    async def run_scan(self) -> ScanResultsResponse:
        scanner = PhoneOSINTScanner(self.phone_number)
        findings = await scanner.run()
        
        completed_at = datetime.datetime.now(datetime.timezone.utc)
        
        return ScanResultsResponse(
            scan_id=self.scan_id,
            status="completed",
            target_url=self.phone_number,
            scan_scope="Phone OSINT (Hidden)",
            started_at=self.started_at,
            completed_at=completed_at,
            duration_seconds=(completed_at - self.started_at).total_seconds(),
            total_findings=len(findings),
            security_score=100 - (len(findings) * 5),
            findings=findings,
            scanners_completed=["Phone Number Reconnaissance"],
            scanners_failed=[],
            scanners_skipped=[]
        )
