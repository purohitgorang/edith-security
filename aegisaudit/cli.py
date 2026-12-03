import argparse
import asyncio
import json
import sys
from pathlib import Path

# Add project root to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegisaudit.core.engine import AuditEngine
from aegisaudit.core.model import Domain
from aegisaudit.core.reporter import AuditReporter


async def run_cli(args):
    engine = AuditEngine()

    cloud_ctx = {}
    if args.cloud_config and Path(args.cloud_config).exists():
        with open(args.cloud_config, "r", encoding="utf-8") as f:
            cloud_ctx = json.load(f)

    web_ctx = {}
    if args.target_url:
        import httpx
        try:
            async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
                res = await client.get(args.target_url)
                web_ctx = {
                    "target_url": args.target_url,
                    "headers": dict(res.headers)
                }
        except Exception as e:
            web_ctx = {
                "target_url": args.target_url,
                "headers": {},
                "error": str(e)
            }

    domains = None
    if args.domain:
        domains = [Domain(d.upper()) for d in args.domain]

    report = await engine.run_audit(
        cloud_context=cloud_ctx,
        web_context=web_ctx,
        scan_path=args.path,
        domains=domains
    )

    # Output results
    AuditReporter.print_terminal_summary(report)

    if args.json_out:
        AuditReporter.export_json(report, args.json_out)
        print(f"[✔] JSON Audit Report saved to: {args.json_out}")

    if args.html_out:
        AuditReporter.generate_html_report(report, args.html_out)
        print(f"[✔] HTML Audit Report saved to: {args.html_out}")

    # Return exit code (1 if Critical findings exist, useful for CI/CD gates)
    if report.summary["CRITICAL"] > 0:
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="AegisAudit - Unified Cloud Posture, Infrastructure & Codebase Security Auditor"
    )
    parser.add_argument("--path", default=".", help="Local directory or file path to audit for secrets and Dockerfiles")
    parser.add_argument("--target-url", help="Target website or API endpoint to audit for SSL and security headers")
    parser.add_argument("--cloud-config", help="Path to cloud infrastructure config JSON (S3, IAM, Security Groups)")
    parser.add_argument("--domain", nargs="+", choices=["CLOUD_POSTURE", "WEB_PERIMETER", "SECRET_LEAKS", "CONTAINER_HARDENING"], help="Filter by specific audit domain")
    parser.add_argument("--html-out", default="reports/security_audit_report.html", help="Path to output self-contained HTML report")
    parser.add_argument("--json-out", help="Path to output machine-readable JSON report")

    args = parser.parse_args()
    try:
        asyncio.run(run_cli(args))
    except SystemExit:
        raise
    except Exception as e:
        print(f"Error during audit: {e}")
        sys.exit(2)


if __name__ == "__main__":
    main()
