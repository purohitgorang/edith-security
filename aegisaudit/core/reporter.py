import json
from pathlib import Path
from aegisaudit.core.model import AuditReport, Severity

GREEN = "\033[92m"
RED = "\033[91m"
BLUE = "\033[94m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


class AuditReporter:

    @staticmethod
    def print_terminal_summary(report: AuditReport) -> None:
        score_color = GREEN if report.overall_score >= 80 else (YELLOW if report.overall_score >= 50 else RED)

        print(f"\n{BOLD}{CYAN}========================================================================={RESET}")
        print(f"{BOLD}{CYAN}       AEGIS-AUDIT: UNIFIED CLOUD & CYBERSECURITY AUDIT REPORT           {RESET}")
        print(f"{BOLD}{CYAN}========================================================================={RESET}\n")

        print(f"  Audit ID:    {BOLD}{report.audit_id}{RESET}")
        print(f"  Timestamp:   {report.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        print(f"  Final Score: {score_color}{BOLD}{report.overall_score} / 100{RESET} ({score_color}{report.risk_rating}{RESET})")
        print(f"  Total Issues: {BOLD}{report.summary['TOTAL']}{RESET} (Critical: {RED}{report.summary['CRITICAL']}{RESET}, "
              f"High: {YELLOW}{report.summary['HIGH']}{RESET}, Medium: {BLUE}{report.summary['MEDIUM']}{RESET}, Low: {report.summary['LOW']})\n")

        print(f"  {'-'*75}")
        print(f"  {'SEVERITY':<10} | {'DOMAIN':<18} | {'FINDING TITLE'}")
        print(f"  {'-'*75}")

        for f in report.findings[:15]:
            sev_color = RED if f.severity == Severity.CRITICAL else (YELLOW if f.severity == Severity.HIGH else BLUE)
            print(f"  {sev_color}{f.severity.value:<10}{RESET} | {f.domain.value:<18} | {f.title[:45]}")

        if len(report.findings) > 15:
            print(f"  ... and {len(report.findings) - 15} additional findings (see HTML report).")

        print(f"  {'-'*75}\n")

    @staticmethod
    def export_json(report: AuditReport, file_path: str) -> None:
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(report.model_dump(mode="json"), f, indent=2)

    @staticmethod
    def generate_html_report(report: AuditReport, file_path: str) -> None:
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)

        score_bg = "#10b981" if report.overall_score >= 80 else ("#f59e0b" if report.overall_score >= 50 else "#ef4444")

        findings_html = ""
        for i, f in enumerate(report.findings, 1):
            badge_color = "#ef4444" if f.severity == Severity.CRITICAL else ("#f97316" if f.severity == Severity.HIGH else "#3b82f6")
            findings_html += f"""
            <div class="finding-card">
                <div class="finding-header">
                    <span class="badge" style="background-color: {badge_color};">{f.severity.value}</span>
                    <span class="domain-badge">{f.domain.value}</span>
                    <span class="rule-id">{f.id}</span>
                </div>
                <h3>{i}. {f.title}</h3>
                <p class="description"><strong>Resource:</strong> <code>{f.resource}</code></p>
                <p class="description">{f.description}</p>
                <div class="remediation-box">
                    <strong>🔧 Actionable Remediation:</strong>
                    <pre><code>{f.remediation}</code></pre>
                </div>
                <small class="framework">Compliance: {f.compliance_framework}</small>
            </div>
            """

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisAudit Executive Security Report - {report.audit_id}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            background-color: #0f172a;
            color: #f8fafc;
            margin: 0;
            padding: 24px;
        }}
        .container {{
            max-width: 1000px;
            margin: 0 auto;
        }}
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid #334155;
            padding-bottom: 20px;
            margin-bottom: 24px;
        }}
        .score-circle {{
            width: 110px;
            height: 110px;
            border-radius: 50%;
            background-color: {score_bg};
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            font-size: 32px;
            font-weight: bold;
            box-shadow: 0 4px 14px rgba(0,0,0,0.4);
        }}
        .score-label {{ font-size: 11px; text-transform: uppercase; font-weight: normal; }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 16px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: #1e293b;
            padding: 16px;
            border-radius: 8px;
            text-align: center;
            border: 1px solid #334155;
        }}
        .stat-num {{ font-size: 26px; font-weight: bold; margin-top: 6px; }}
        .finding-card {{
            background: #1e293b;
            border: 1px solid #334155;
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 18px;
        }}
        .finding-header {{ display: flex; align-items: center; gap: 10px; margin-bottom: 12px; }}
        .badge {{
            color: white;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 12px;
            font-weight: bold;
        }}
        .domain-badge {{
            background: #334155;
            color: #cbd5e1;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 12px;
        }}
        .rule-id {{ color: #94a3b8; font-family: monospace; font-size: 12px; margin-left: auto; }}
        .description {{ color: #cbd5e1; font-size: 14px; line-height: 1.5; }}
        code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-family: monospace; color: #38bdf8; }}
        .remediation-box {{
            background: #0f172a;
            border-left: 4px solid #10b981;
            padding: 12px;
            border-radius: 4px;
            margin: 14px 0 10px 0;
        }}
        .remediation-box pre {{ margin: 6px 0 0 0; white-space: pre-wrap; word-break: break-all; color: #a7f3d0; }}
        .framework {{ color: #64748b; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div>
                <h1 style="margin: 0; color: #38bdf8;">AegisAudit Executive Report</h1>
                <p style="margin: 6px 0 0 0; color: #94a3b8;">Unified Cloud Posture & Cybersecurity Audit • ID: {report.audit_id}</p>
            </div>
            <div class="score-circle">
                {report.overall_score}
                <span class="score-label">{report.risk_rating.split()[0]}</span>
            </div>
        </div>

        <div class="stats-grid">
            <div class="stat-card">
                <div style="color: #ef4444; font-size: 13px; font-weight: bold;">CRITICAL</div>
                <div class="stat-num" style="color: #ef4444;">{report.summary['CRITICAL']}</div>
            </div>
            <div class="stat-card">
                <div style="color: #f97316; font-size: 13px; font-weight: bold;">HIGH</div>
                <div class="stat-num" style="color: #f97316;">{report.summary['HIGH']}</div>
            </div>
            <div class="stat-card">
                <div style="color: #3b82f6; font-size: 13px; font-weight: bold;">MEDIUM</div>
                <div class="stat-num" style="color: #3b82f6;">{report.summary['MEDIUM']}</div>
            </div>
            <div class="stat-card">
                <div style="color: #94a3b8; font-size: 13px; font-weight: bold;">LOW / INFO</div>
                <div class="stat-num" style="color: #94a3b8;">{report.summary['LOW']}</div>
            </div>
        </div>

        <h2 style="color: #f1f5f9; border-bottom: 1px solid #334155; padding-bottom: 8px;">Detailed Findings & Remediation Plan</h2>
        {findings_html}
    </div>
</body>
</html>
        """

        with open(file_path, "w", encoding="utf-8") as f:
            f.write(html_content)
