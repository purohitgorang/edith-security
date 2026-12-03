"""
AegisAudit - Live Interactive Demonstration CLI
Runs a multi-domain audit across Cloud, Containers, Secrets, and Web Perimeter.
Generates a complete Executive HTML Report.
Run:
python scripts/run_audit_demo.py
"""

import asyncio
import json
import os
import sys
from pathlib import Path

# Ensure project root is in sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegisaudit.core.engine import AuditEngine
from aegisaudit.core.reporter import AuditReporter


async def main():
    project_root = Path(__file__).resolve().parent.parent

    print("\n[*] Initializing AegisAudit Multi-Domain Security Engine...")

    engine = AuditEngine()

    # 1. Load Cloud Infrastructure Posture
    cloud_config_path = project_root / "demo_targets" / "sample_aws_config.json"
    with open(cloud_config_path, "r", encoding="utf-8") as f:
        cloud_context = json.load(f)

    # 2. Configure Web Perimeter Context (Simulated API Gateway)
    web_context = {
        "target_url": "https://api.internal-wealth.app",
        "headers": {
            "Server": "nginx/1.18.0",
            "X-Powered-By": "Express",
            # Notice: Missing Content-Security-Policy, HSTS, and X-Frame-Options
            "Access-Control-Allow-Origin": "*"
        }
    }

    # 3. Path to scan for Dockerfiles and Exposed Secrets
    scan_path = str(project_root / "demo_targets")

    print("[*] Running concurrent audit across 4 domains:")
    print("    1. Cloud Posture (AWS S3, IAM, Security Groups)")
    print("    2. Container Hardening (Dockerfiles, Root Directives, Socket Mounts)")
    print("    3. Secret Exposure (High-Entropy Regex: AWS, Stripe, DB Passwords)")
    print("    4. Web Perimeter (HTTP Security Headers, Info Leaks)")

    report = await engine.run_audit(
        cloud_context=cloud_context,
        web_context=web_context,
        scan_path=scan_path
    )

    # Output Terminal Summary
    AuditReporter.print_terminal_summary(report)

    # Save HTML and JSON Reports
    reports_dir = project_root / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    html_file = reports_dir / "aegis_audit_executive_report.html"
    json_file = reports_dir / "aegis_audit_executive_report.json"

    AuditReporter.generate_html_report(report, str(html_file))
    AuditReporter.export_json(report, str(json_file))

    print(f"\n[✔] Executive HTML Report Generated: {html_file}")
    print(f"[✔] Machine-Readable JSON Export:   {json_file}")
    print("\nOpen the HTML file in any browser to review the visual compliance report!\n")


if __name__ == "__main__":
    asyncio.run(main())
