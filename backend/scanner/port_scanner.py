import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class PortScanner(BaseScanner):
    name = "Common Port Scanner"
    description = "Scans common ports for exposed services."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        risky_ports = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            3306: "MySQL",
            5432: "PostgreSQL",
            27017: "MongoDB",
            3389: "RDP",
            6379: "Redis"
        }
        
        async def check_port(port: int, service: str):
            try:
                # Use wait_for for Python 3.10 compatibility
                fut = asyncio.open_connection(ip, port)
                reader, writer = await asyncio.wait_for(fut, timeout=1.0)
                
                writer.close()
                await writer.wait_closed()
                
                severity = "high" if port in [23, 3306, 5432, 27017, 3389, 6379] else "medium"
                
                findings.append(self._make_finding(
                    severity=severity,
                    category="A05:2021 - Security Misconfiguration",
                    finding=f"Exposed Service: {service} (Port {port})",
                    affected_url=f"{ip}:{port}",
                    description=f"The port {port} ({service}) is open and accessible from the public internet.",
                    potential_impact="Exposed databases and management ports are high-value targets for brute force and exploitation.",
                    recommended_fix=f"Block public access to port {port} using a firewall. Only allow trusted IP addresses or VPN access.",
                    owasp_reference="A05:2021 - Security Misconfiguration",
                    cwe_id="CWE-1188",
                    raw_data={"port": port, "service": service}
                ))
            except Exception:
                pass
                
        # Run checks in parallel
        tasks = [check_port(p, s) for p, s in risky_ports.items()]
        await asyncio.gather(*tasks)
        
        return findings
