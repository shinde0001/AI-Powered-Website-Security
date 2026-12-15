import asyncio
import httpx
import json

URLS = [
    "https://example.com",
    "https://httpbin.org",
    "https://www.google.com",
    "https://github.com",
    "https://owasp.org"
]

async def check():
    async with httpx.AsyncClient(timeout=60.0) as client:
        for url in URLS:
            try:
                res = await client.post("http://localhost:8000/api/scan", json={"url": url, "scan_scope": "quick"})
                data = res.json()
                scan_id = data.get("scan_id")
                print(f"[{url}] Started scan: {scan_id}")
                
                # Wait for completion
                for _ in range(15):
                    await asyncio.sleep(2)
                    res = await client.get(f"http://localhost:8000/api/scan/{scan_id}/results")
                    result = res.json()
                    if result.get("status") == "completed":
                        score = result.get("security_score")
                        breakdown = result.get("score_breakdown")
                        print(f"[{url}] Score: {score}, Breakdown: {breakdown}")
                        break
            except Exception as e:
                print(f"[{url}] Error: {e}")

if __name__ == "__main__":
    asyncio.run(check())
