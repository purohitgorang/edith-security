import json
from pathlib import Path
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from aegisaudit.core.engine import AuditEngine

app = FastAPI(title="CloudSentinel - Unified Cloud Posture & Security Platform")

HTML_DASHBOARD = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>CloudSentinel - Autonomous Cloud Posture & Cybersecurity Auditor</title>
    <style>
        :root {
            --bg: #090d16;
            --surface: #111827;
            --surface-border: #1f2937;
            --primary: #38bdf8;
            --primary-hover: #0284c7;
            --danger: #ef4444;
            --warning: #f59e0b;
            --success: #10b981;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg);
            color: var(--text-main);
            padding: 24px;
            font-size: 14px;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        .header {
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--surface-border);
            padding-bottom: 20px;
            margin-bottom: 24px;
        }
        .header-title { font-size: 24px; font-weight: 700; color: var(--primary); }
        .header-sub { font-size: 13px; color: var(--text-muted); margin-top: 4px; }
        .btn {
            background: var(--primary);
            color: #000;
            border: none;
            padding: 10px 18px;
            border-radius: 6px;
            font-weight: 700;
            cursor: pointer;
            font-size: 13px;
            transition: all 0.15s ease;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }
        .btn:hover { background: var(--primary-hover); color: #fff; }
        .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-bottom: 24px; }
        .stat-card {
            background: var(--surface);
            border: 1px solid var(--surface-border);
            border-radius: 10px;
            padding: 16px;
            text-align: center;
        }
        .stat-num { font-size: 30px; font-weight: 800; margin-top: 4px; }
        .hero-banner {
            background: var(--surface);
            border: 1px solid var(--surface-border);
            border-radius: 12px;
            padding: 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 24px;
        }
        .gauge-container { display: flex; align-items: center; gap: 20px; }
        .score-box {
            width: 110px;
            height: 110px;
            border-radius: 50%;
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            font-size: 34px;
            font-weight: 800;
            box-shadow: 0 4px 14px rgba(0,0,0,0.4);
            border: 3px solid rgba(255,255,255,0.1);
        }
        .tab-bar {
            display: flex;
            gap: 10px;
            margin-bottom: 20px;
            border-bottom: 1px solid var(--surface-border);
            padding-bottom: 12px;
        }
        .tab {
            background: transparent;
            border: none;
            color: var(--text-muted);
            padding: 8px 14px;
            font-size: 13px;
            font-weight: 600;
            cursor: pointer;
            border-radius: 6px;
        }
        .tab.active { background: #1e293b; color: var(--primary); }
        .finding-card {
            background: var(--surface);
            border: 1px solid var(--surface-border);
            border-radius: 10px;
            padding: 18px;
            margin-bottom: 14px;
            transition: border 0.15s ease;
        }
        .finding-card:hover { border-color: #3b82f6; }
        .finding-header { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
        .badge {
            color: white;
            padding: 4px 10px;
            border-radius: 4px;
            font-size: 11px;
            font-weight: 800;
        }
        .badge-crit { background: var(--danger); }
        .badge-high { background: #f97316; }
        .badge-med { background: #3b82f6; }
        .badge-low { background: #64748b; }
        .domain-tag { background: #1e293b; color: #94a3b8; padding: 4px 10px; border-radius: 4px; font-size: 11px; }
        .remediation-box {
            background: #090d16;
            border-left: 4px solid var(--success);
            padding: 12px;
            border-radius: 4px;
            margin-top: 12px;
            font-family: monospace;
            font-size: 12px;
            color: #a7f3d0;
            white-space: pre-wrap;
            word-break: break-all;
        }
        code { background: #090d16; padding: 2px 6px; border-radius: 4px; font-family: monospace; color: var(--primary); }
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <div>
                <div class="header-title">🛡️ CloudSentinel: DevSecOps Posture Auditor</div>
                <div class="header-sub">The "Google Lighthouse for Security" • AWS Cloud Posture • Secret Leaks • Docker Containers • Web Perimeter</div>
            </div>
            <div>
                <button class="btn" onclick="runLiveAudit()">⚡ Run Full Multi-Domain Audit</button>
            </div>
        </div>

        <!-- Hero Score Banner -->
        <div class="hero-banner">
            <div class="gauge-container">
                <div class="score-box" id="scoreCircle" style="background-color: #ef4444; color: #fff;">
                    <span id="scoreVal">--</span>
                    <span style="font-size: 10px; font-weight: normal;">OUT OF 100</span>
                </div>
                <div>
                    <h2 id="riskRating" style="margin-bottom: 6px; color: #f87171;">Audit Pending</h2>
                    <p style="color: var(--text-muted); font-size: 13px;" id="auditMeta">Click 'Run Full Multi-Domain Audit' to scan live environment.</p>
                </div>
            </div>
            <div style="text-align: right;">
                <div style="font-size: 12px; color: var(--text-muted);">ACTIVE COMPLIANCE FRAMEWORKS</div>
                <div style="margin-top: 6px; display:flex; gap: 8px; justify-content: flex-end;">
                    <span class="domain-tag">CIS AWS 1.2</span>
                    <span class="domain-tag">OWASP Top 10</span>
                    <span class="domain-tag">NIST 800-53</span>
                </div>
            </div>
        </div>

        <!-- Severity Metric Cards -->
        <div class="grid-4">
            <div class="stat-card">
                <div style="color: var(--danger); font-size: 12px; font-weight: bold;">CRITICAL SEVERITY</div>
                <div class="stat-num" id="cntCrit" style="color: var(--danger);">0</div>
            </div>
            <div class="stat-card">
                <div style="color: #f97316; font-size: 12px; font-weight: bold;">HIGH SEVERITY</div>
                <div class="stat-num" id="cntHigh" style="color: #f97316;">0</div>
            </div>
            <div class="stat-card">
                <div style="color: #3b82f6; font-size: 12px; font-weight: bold;">MEDIUM SEVERITY</div>
                <div class="stat-num" id="cntMed" style="color: #3b82f6;">0</div>
            </div>
            <div class="stat-card">
                <div style="color: var(--text-muted); font-size: 12px; font-weight: bold;">LOW / INFO</div>
                <div class="stat-num" id="cntLow" style="color: var(--text-muted);">0</div>
            </div>
        </div>

        <!-- Filter Tabs -->
        <div class="tab-bar">
            <button class="tab active" onclick="filterDomain('ALL', this)">All Findings (<span id="totalBadge">0</span>)</button>
            <button class="tab" onclick="filterDomain('CLOUD_POSTURE', this)">Cloud Posture (CSPM)</button>
            <button class="tab" onclick="filterDomain('SECRET_LEAKS', this)">Secret Exposure</button>
            <button class="tab" onclick="filterDomain('CONTAINER_HARDENING', this)">Docker Hardening</button>
            <button class="tab" onclick="filterDomain('WEB_PERIMETER', this)">Web Perimeter</button>
        </div>

        <!-- Findings List -->
        <div id="findingsContainer">
            <div style="text-align: center; padding: 40px; color: var(--text-muted);">
                Initializing scan engine...
            </div>
        </div>
    </div>

    <script>
        let currentFindings = [];
        let activeDomainFilter = 'ALL';

        async function runLiveAudit() {
            document.getElementById('findingsContainer').innerHTML = `
                <div style="text-align: center; padding: 50px; color: #38bdf8; font-size: 16px;">
                    ⚡ Scanning AWS S3, IAM, Dockerfiles, Plaintext Secrets, and Web Perimeter...
                </div>
            `;

            try {
                const res = await fetch('/api/audit/run', { method: 'POST' });
                const report = await res.json();
                renderReport(report);
            } catch (err) {
                console.error(err);
            }
        }

        function renderReport(report) {
            currentFindings = report.findings;

            // Score Banner
            document.getElementById('scoreVal').innerText = report.overall_score;
            document.getElementById('riskRating').innerText = report.risk_rating;
            document.getElementById('auditMeta').innerText = `Scanned at ${new Date(report.timestamp).toLocaleTimeString()} • Audit ID: ${report.audit_id}`;

            const circle = document.getElementById('scoreCircle');
            if (report.overall_score >= 80) {
                circle.style.backgroundColor = '#10b981';
                document.getElementById('riskRating').style.color = '#34d399';
            } else if (report.overall_score >= 50) {
                circle.style.backgroundColor = '#f59e0b';
                document.getElementById('riskRating').style.color = '#fbbf24';
            } else {
                circle.style.backgroundColor = '#ef4444';
                document.getElementById('riskRating').style.color = '#f87171';
            }

            // Stats
            document.getElementById('cntCrit').innerText = report.summary.CRITICAL;
            document.getElementById('cntHigh').innerText = report.summary.HIGH;
            document.getElementById('cntMed').innerText = report.summary.MEDIUM;
            document.getElementById('cntLow').innerText = report.summary.LOW;
            document.getElementById('totalBadge').innerText = report.summary.TOTAL;

            renderFindings();
        }

        function filterDomain(domain, el) {
            activeDomainFilter = domain;
            document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
            el.classList.add('active');
            renderFindings();
        }

        function renderFindings() {
            const container = document.getElementById('findingsContainer');
            const filtered = activeDomainFilter === 'ALL' 
                ? currentFindings 
                : currentFindings.filter(f => f.domain === activeDomainFilter);

            if (filtered.length === 0) {
                container.innerHTML = '<div style="text-align:center; padding:40px; color:#34d399;">✔ Zero findings in this domain. Completely compliant!</div>';
                return;
            }

            container.innerHTML = filtered.map((f, i) => {
                const sevClass = f.severity === 'CRITICAL' ? 'badge-crit' : (f.severity === 'HIGH' ? 'badge-high' : 'badge-med');
                return `
                    <div class="finding-card">
                        <div class="finding-header">
                            <span class="badge ${sevClass}">${f.severity}</span>
                            <span class="domain-tag">${f.domain}</span>
                            <span style="color:var(--text-muted); font-size:12px; margin-left:auto;">${f.compliance_framework}</span>
                        </div>
                        <h3 style="margin-bottom: 6px; font-size: 15px;">${f.title}</h3>
                        <p style="color:var(--text-muted); font-size:13px; margin-bottom: 6px;">Resource: <code>${f.resource}</code></p>
                        <p style="color:#cbd5e1; font-size:13px; line-height:1.5;">${f.description}</p>
                        <div class="remediation-box">
                            <strong>🔧 Copy-Paste Remediation:</strong>
                            <div style="margin-top:6px;">${f.remediation}</div>
                        </div>
                    </div>
                `;
            }).join('');
        }

        window.onload = () => {
            runLiveAudit();
        };
    </script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    return HTMLResponse(content=HTML_DASHBOARD)


@app.post("/api/audit/run")
async def run_audit_api():
    project_root = Path(__file__).resolve().parent.parent
    engine = AuditEngine()

    cloud_config_path = project_root / "demo_targets" / "sample_aws_config.json"
    cloud_context = {}
    if cloud_config_path.exists():
        with open(cloud_config_path, "r", encoding="utf-8") as f:
            cloud_context = json.load(f)

    web_context = {
        "target_url": "https://api.internal-wealth.app",
        "headers": {
            "Server": "nginx/1.18.0",
            "X-Powered-By": "Express"
        }
    }

    scan_path = str(project_root / "demo_targets")

    report = await engine.run_audit(
        cloud_context=cloud_context,
        web_context=web_context,
        scan_path=scan_path
    )
    return report.model_dump(mode="json")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("aegisaudit.web:app", host="0.0.0.0", port=8002, reload=True)
