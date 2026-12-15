import asyncio
from backend.scanner.email_osint_orchestrator import EmailOSINTOrchestrator
from backend.scanner.phone_osint_orchestrator import PhoneOSINTOrchestrator

async def main():
    e_orchestrator = EmailOSINTOrchestrator("test@example.com")
    print("Running Email OSINT...")
    res = await e_orchestrator.run_scan()
    print("Findings:", len(res.findings))
    for f in res.findings:
        print("-", f.finding)
        
    p_orchestrator = PhoneOSINTOrchestrator("+15555555555")
    print("\nRunning Phone OSINT...")
    res2 = await p_orchestrator.run_scan()
    print("Findings:", len(res2.findings))
    for f in res2.findings:
        print("-", f.finding)

asyncio.run(main())
