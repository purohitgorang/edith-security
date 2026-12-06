import json
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from aegisaudit.core.engine import AuditEngine
from aegisaudit.core.model import AuditReport, Domain, Severity
from aegisaudit.core.reporter import AuditReporter

app = FastAPI(
    title="EDITH - Cloud & AppSec Posture Auditor (Under Development)",
    version="0.2.0-dev",
)

LAST_REPORT: Optional[AuditReport] = None


class AuditRunRequest(BaseModel):
    mode: str = "demo"  # "demo" | "custom"
    target_url: Optional[str] = None
    scan_path: Optional[str] = None
    cloud_json: Optional[str] = None
    domains: Optional[List[str]] = None


HTML_DASHBOARD = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>EDITH — Security Posture Console</title>
<style>
  :root {
    --bg: #000000;
    --surface: #0a0a0c;
    --surface-2: #111115;
    --border: rgba(255, 255, 255, 0.09);
    --border-hover: rgba(255, 255, 255, 0.22);
    --text: #fafafa;
    --dim: #a1a1aa;
    --muted: #71717a;
    --crit: #ef4444;
    --high: #f97316;
    --med: #3b82f6;
    --low: #71717a;
    --ok: #10b981;
    --warn: #f59e0b;
  }
  * { box-sizing: border-box; }
  html, body { min-height: 100%; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: Inter, ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    -webkit-font-smoothing: antialiased;
    display: flex;
    flex-direction: column;
  }
  button, input, textarea { font: inherit; color: inherit; }
  button {
    cursor: pointer;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 13px;
    font-weight: 500;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    transition: border-color 0.15s, background 0.15s, opacity 0.15s;
  }
  button:hover:not(:disabled) { border-color: var(--border-hover); background: var(--surface-2); }
  button:disabled { opacity: 0.45; cursor: not-allowed; }
  button svg { width: 15px; height: 15px; stroke: currentColor; fill: none; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; flex-shrink: 0; }
  .btn-primary { background: #fafafa; color: #000000; border-color: #fafafa; font-weight: 600; }
  .btn-primary:hover:not(:disabled) { background: #e4e4e7; border-color: #e4e4e7; }

  /* Header */
  header {
    height: 54px;
    padding: 0 22px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    position: sticky;
    top: 0;
    background: rgba(0, 0, 0, 0.92);
    backdrop-filter: blur(8px);
    z-index: 40;
  }
  .brand-wrap { display: flex; align-items: center; gap: 12px; min-width: 0; }
  .brand { font-size: 13px; font-weight: 700; letter-spacing: 0.14em; text-transform: uppercase; }
  .dev-pill {
    font-size: 10.5px;
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    padding: 2px 8px;
    border-radius: 999px;
    border: 1px solid rgba(245, 158, 11, 0.35);
    background: rgba(245, 158, 11, 0.08);
    color: #fbbf24;
    white-space: nowrap;
  }
  .status-inline { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); white-space: nowrap; }
  .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--ok); }
  .dot.scanning { background: var(--warn); animation: pulse 0.8s infinite; }
  @keyframes pulse { 50% { opacity: 0.3; } }
  .header-actions { display: flex; align-items: center; gap: 8px; }

  /* Main Container */
  main {
    width: 100%;
    max-width: 1040px;
    margin: 0 auto;
    padding: 20px 20px 48px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  /* Wiz-style Posture Hero (2-column) */
  .hero-grid {
    display: grid;
    grid-template-columns: 1.25fr 1fr;
    gap: 14px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 18px;
  }
  .card-label {
    font-size: 11px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--muted);
    margin-bottom: 10px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  .score-row { display: flex; align-items: baseline; gap: 14px; flex-wrap: wrap; }
  .score-num { font-size: 44px; font-weight: 700; letter-spacing: -0.03em; line-height: 1; }
  .score-denom { font-size: 14px; color: var(--muted); font-weight: 500; }
  .grade-badge {
    font-size: 11.5px;
    font-weight: 600;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--surface-2);
  }
  .grade-crit { color: #f87171; border-color: rgba(239, 68, 68, 0.35); background: rgba(239, 68, 68, 0.08); }
  .grade-warn { color: #fbbf24; border-color: rgba(245, 158, 11, 0.35); background: rgba(245, 158, 11, 0.08); }
  .grade-ok { color: #34d399; border-color: rgba(16, 185, 129, 0.35); background: rgba(16, 185, 129, 0.08); }

  .sev-bar {
    height: 6px;
    border-radius: 999px;
    background: #18181b;
    overflow: hidden;
    display: flex;
    gap: 2px;
    margin: 14px 0 10px;
  }
  .sev-seg { height: 100%; transition: width 0.3s; }
  .sev-legend { display: flex; gap: 14px; flex-wrap: wrap; font-size: 12px; color: var(--dim); }
  .sev-item { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
  .sev-item:hover { color: var(--text); }
  .swatch { width: 7px; height: 7px; border-radius: 2px; }

  /* Toxic / Priority Fix Card */
  .priority-card {
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    border-color: rgba(239, 68, 68, 0.25);
  }
  .priority-title { font-size: 14.5px; font-weight: 600; line-height: 1.4; margin: 4px 0 6px; }
  .priority-meta { font-size: 12px; color: var(--muted); }
  .priority-foot { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-top: 12px; }

  /* Filter Toolbar */
  .toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    flex-wrap: wrap;
  }
  .segmented {
    display: inline-flex;
    padding: 3px;
    border-radius: 10px;
    background: var(--surface);
    border: 1px solid var(--border);
    gap: 2px;
    flex-wrap: wrap;
  }
  .segmented button {
    border: none;
    background: transparent;
    color: var(--muted);
    padding: 6px 11px;
    border-radius: 7px;
    font-size: 12px;
  }
  .segmented button.active { background: #18181b; color: var(--text); }
  .search-box {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 11px;
    font-size: 12.5px;
    width: 220px;
    color: var(--text);
  }
  .search-box:focus { outline: none; border-color: var(--border-hover); }

  /* Findings Feed (Wiz progressive disclosure) */
  .findings-list { display: flex; flex-direction: column; gap: 8px; }
  .finding {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 10px;
    overflow: hidden;
    transition: border-color 0.15s;
  }
  .finding:hover { border-color: var(--border-hover); }
  .finding-summary {
    padding: 13px 16px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    cursor: pointer;
    user-select: none;
  }
  .finding-left { display: flex; align-items: center; gap: 11px; min-width: 0; flex: 1; }
  .sev-pill {
    font-size: 10.5px;
    font-weight: 700;
    letter-spacing: 0.04em;
    padding: 3px 8px;
    border-radius: 5px;
    flex-shrink: 0;
  }
  .sev-CRITICAL { color: #fca5a5; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35); }
  .sev-HIGH { color: #fdba74; background: rgba(249, 115, 22, 0.14); border: 1px solid rgba(249, 115, 22, 0.35); }
  .sev-MEDIUM { color: #93c5fd; background: rgba(59, 130, 246, 0.14); border: 1px solid rgba(59, 130, 246, 0.35); }
  .sev-LOW { color: #a1a1aa; background: rgba(113, 113, 122, 0.14); border: 1px solid rgba(113, 113, 122, 0.3); }

  .finding-title { font-size: 13.5px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .finding-res {
    font-family: ui-monospace, monospace;
    font-size: 11.5px;
    color: var(--muted);
    background: var(--bg);
    border: 1px solid var(--border);
    padding: 2px 7px;
    border-radius: 5px;
    max-width: 240px;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .finding-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; color: var(--muted); font-size: 11.5px; }
  .finding-body {
    display: none;
    padding: 0 16px 16px;
    border-top: 1px solid var(--border);
    background: #060608;
  }
  .finding.open .finding-body { display: block; }
  .finding-desc { font-size: 13px; line-height: 1.55; color: var(--dim); margin: 12px 0; }
  .rem-box {
    background: var(--bg);
    border: 1px solid var(--border);
    border-left: 3px solid var(--ok);
    border-radius: 8px;
    padding: 11px 12px;
  }
  .rem-head { display: flex; justify-content: space-between; align-items: center; font-size: 11px; color: var(--ok); font-weight: 600; text-transform: uppercase; letter-spacing: 0.05em; margin-bottom: 6px; }
  .rem-code { font-family: ui-monospace, monospace; font-size: 12px; color: #e4e4e7; white-space: pre-wrap; word-break: break-word; margin: 0; }

  /* Drawer */
  .backdrop {
    position: fixed; inset: 0; background: rgba(0,0,0,0.65); backdrop-filter: blur(4px);
    opacity: 0; pointer-events: none; transition: opacity 0.2s; z-index: 90;
  }
  .backdrop.open { opacity: 1; pointer-events: auto; }
  .drawer {
    position: fixed; top: 0; right: -450px; width: 430px; max-width: 95vw; height: 100%;
    background: #060608; border-left: 1px solid var(--border); z-index: 100;
    display: flex; flex-direction: column; transition: right 0.22s ease;
  }
  .drawer.open { right: 0; }
  .drawer-head {
    height: 54px; padding: 0 16px; border-bottom: 1px solid var(--border);
    display: flex; align-items: center; justify-content: space-between;
  }
  .drawer-body { flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 14px; }
  .field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 11px; }
  .field label { font-size: 12px; font-weight: 600; color: var(--dim); }
  .input, .textarea {
    width: 100%; background: var(--bg); border: 1px solid var(--border); border-radius: 8px;
    padding: 8px 10px; font-size: 12.5px; color: var(--text);
  }
  .textarea { min-height: 110px; resize: vertical; font-family: ui-monospace, monospace; font-size: 11.5px; }
  .help { font-size: 11.5px; color: var(--muted); line-height: 1.45; }
  .chk-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 7px; font-size: 12px; color: var(--dim); }
  .chk-grid label { display: flex; align-items: center; gap: 6px; cursor: pointer; }
  .manual-code {
    background: var(--bg); border: 1px solid var(--border); border-radius: 8px; padding: 9px 10px;
    font-family: ui-monospace, monospace; font-size: 11.5px; color: #d4d4d8; overflow-x: auto; white-space: pre;
  }

  /* Attack Paths & Warnings */
  .warn-banner {
    display: none; margin-bottom: 16px; background: rgba(245, 158, 11, 0.08);
    border: 1px solid rgba(245, 158, 11, 0.35); border-radius: 10px;
    padding: 11px 14px; font-size: 12.5px; color: #fcd34d; line-height: 1.5;
  }
  .attack-section { display: none; margin-bottom: 20px; }
  .attack-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 10px; margin-top: 8px; }
  .attack-card {
    background: var(--surface); border: 1px solid rgba(239, 68, 68, 0.32);
    border-left: 3px solid var(--crit); border-radius: 10px; padding: 13px 15px;
    display: flex; flex-direction: column; gap: 7px;
  }
  .attack-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .attack-title { font-size: 13.5px; font-weight: 600; color: var(--text); }
  .attack-summary { font-size: 12.5px; color: var(--dim); line-height: 1.5; }
  .attack-domains { display: flex; flex-wrap: wrap; gap: 5px; align-items: center; }
  .dom-tag {
    font-size: 10.5px; color: var(--dim); background: var(--bg);
    border: 1px solid var(--border); padding: 2px 7px; border-radius: 999px;
  }
  .preset-row { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 12px; }
  .preset-btn { font-size: 11.5px; padding: 5px 10px; border-radius: 7px; background: var(--bg); }

  @media (max-width: 780px) {
    .hero-grid { grid-template-columns: 1fr; }
    .finding-res { display: none; }
    header { padding: 0 12px; }
    main { padding: 14px 12px 36px; }
    .status-inline { display: none; }
  }
</style>
</head>
<body>

<header>
  <div class="brand-wrap">
    <span class="brand">EDITH</span>
    <span class="dev-pill">Under Development</span>
    <span class="status-inline">
      <span id="statusDot" class="dot"></span>
      <span id="statusText">Ready</span>
    </span>
  </div>
  <div class="header-actions">
    <button onclick="openDrawer('target')">
      <svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/></svg>
      <span>Target</span>
    </button>
    <button onclick="openDrawer('manual')">
      <svg viewBox="0 0 24 24"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"/><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"/></svg>
      <span>Manual</span>
    </button>
    <button onclick="window.open('/api/export/html', '_blank')">
      <svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
      <span>Export</span>
    </button>
    <button id="runBtn" class="btn-primary" onclick="runAudit()">
      <svg viewBox="0 0 24 24"><polygon points="5 3 19 12 5 21 5 3"/></svg>
      <span>Run Audit</span>
    </button>
  </div>
</header>

<main>
  <div class="hero-grid">
    <div class="card">
      <div class="card-label">
        <span>Security Posture</span>
        <span id="auditMeta" style="text-transform:none;letter-spacing:0;font-weight:400;">—</span>
      </div>
      <div class="score-row">
        <div>
          <span id="scoreVal" class="score-num">--</span>
          <span class="score-denom">/ 100</span>
        </div>
        <span id="riskBadge" class="grade-badge">Pending</span>
      </div>
      <div class="sev-bar">
        <div id="barCrit" class="sev-seg" style="background:var(--crit);width:0%"></div>
        <div id="barHigh" class="sev-seg" style="background:var(--high);width:0%"></div>
        <div id="barMed" class="sev-seg" style="background:var(--med);width:0%"></div>
        <div id="barLow" class="sev-seg" style="background:var(--low);width:0%"></div>
      </div>
      <div class="sev-legend">
        <span class="sev-item" onclick="setSeverityFilter('CRITICAL')"><span class="swatch" style="background:var(--crit)"></span><b id="cntCrit">0</b> Critical</span>
        <span class="sev-item" onclick="setSeverityFilter('HIGH')"><span class="swatch" style="background:var(--high)"></span><b id="cntHigh">0</b> High</span>
        <span class="sev-item" onclick="setSeverityFilter('MEDIUM')"><span class="swatch" style="background:var(--med)"></span><b id="cntMed">0</b> Medium</span>
        <span class="sev-item" onclick="setSeverityFilter('LOW')"><span class="swatch" style="background:var(--low)"></span><b id="cntLow">0</b> Low</span>
      </div>
    </div>

    <div id="priorityCard" class="card priority-card">
      <div>
        <div class="card-label">
          <span>Priority Fix First</span>
          <span id="priorityDomain" style="color:var(--dim);">—</span>
        </div>
        <div id="priorityTitle" class="priority-title">Run an audit to identify your highest-impact risk.</div>
        <div id="priorityRes" class="priority-meta">Target: Demo Baseline (demo_targets)</div>
      </div>
      <div class="priority-foot">
        <span id="priorityImpact" style="font-size:12px;color:var(--ok);"></span>
        <button id="priorityBtn" style="padding:5px 10px;font-size:12px;display:none;" onclick="jumpToPriority()">View Remediation</button>
      </div>
    </div>
  </div>

  <div id="warnBanner" class="warn-banner"></div>

  <section id="attackSection" class="attack-section">
    <div style="display:flex;align-items:center;justify-content:space-between;">
      <div class="card-label" style="margin:0;">Correlated Attack Paths (Toxic Combinations)</div>
      <span id="attackCount" style="font-size:11.5px;color:#fca5a5;font-weight:600;"></span>
    </div>
    <div id="attackGrid" class="attack-grid"></div>
  </section>

  <div class="toolbar">
    <div class="segmented">
      <button class="active" onclick="setDomain('ALL', this)">All (<span id="dAll">0</span>)</button>
      <button onclick="setDomain('CLOUD_POSTURE', this)">Cloud (<span id="dCloud">0</span>)</button>
      <button onclick="setDomain('SECRET_LEAKS', this)">Secrets (<span id="dSec">0</span>)</button>
      <button onclick="setDomain('CONTAINER_HARDENING', this)">Containers (<span id="dCnt">0</span>)</button>
      <button onclick="setDomain('WEB_PERIMETER', this)">Web (<span id="dWeb">0</span>)</button>
    </div>
    <div style="display:flex;gap:8px;align-items:center;">
      <button id="sevResetBtn" style="display:none;padding:6px 10px;font-size:12px;" onclick="setSeverityFilter('ALL')">Clear Severity Filter</button>
      <input id="searchInput" class="search-box" placeholder="Search findings or resource..." oninput="renderFindings()">
    </div>
  </div>

  <div id="findingsList" class="findings-list">
    <div class="card" style="text-align:center;color:var(--muted);padding:34px;">Running initial audit...</div>
  </div>
</main>

<div id="backdrop" class="backdrop" onclick="closeDrawer()"></div>
<aside id="drawer" class="drawer" aria-hidden="true">
  <div class="drawer-head">
    <div class="segmented" style="border:none;background:transparent;padding:0;">
      <button id="tabTarget" class="active" onclick="switchDrawer('target')">Scan Target</button>
      <button id="tabManual" onclick="switchDrawer('manual')">Quick Manual</button>
    </div>
    <button style="padding:5px 9px;" onclick="closeDrawer()">
      <svg viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
    </button>
  </div>

  <div class="drawer-body">
    <div id="panelTarget">
      <div class="card" style="padding:14px;">
        <div class="card-label">Mode</div>
        <div class="segmented" style="width:100%;display:grid;grid-template-columns:1fr 1fr;">
          <button id="modeDemoBtn" class="active" onclick="setScanMode('demo')">Demo Baseline</button>
          <button id="modeCustomBtn" onclick="setScanMode('custom')">Custom Target</button>
        </div>
        <div id="demoHint" class="help" style="margin-top:10px;">
          Scans <code>demo_targets/</code> (sample AWS config, exposed <code>.env</code> secrets, vulnerable <code>Dockerfile</code>) so you can learn EDITH safely.
        </div>
      </div>

      <div id="customFields" class="card" style="padding:14px;margin-top:12px;display:none;">
        <div class="card-label">Real-World Quick Presets</div>
        <div class="preset-row">
          <button type="button" class="preset-btn" onclick="applyPreset('https://purohitgorang.github.io/developer-portfolio/', 'C:\\\\Users\\\\Animesh\\\\Projects\\\\04-dronewatch', '')">Drone Hawk + Portfolio</button>
          <button type="button" class="preset-btn" onclick="applyPreset('https://purohitgorang.github.io/developer-portfolio/', '', '')">Live Portfolio Only</button>
          <button type="button" class="preset-btn" onclick="applyPreset('http://127.0.0.1:8013', 'C:\\\\Users\\\\Animesh\\\\Projects\\\\13-aegis-audit', '')">EDITH Repo + Localhost</button>
        </div>
        <div class="card-label">Target Inputs (Fill Any)</div>
        <div class="field">
          <label>Live Website URL (Web Perimeter + SSL)</label>
          <input id="inUrl" class="input" placeholder="https://example.com">
        </div>
        <div class="field">
          <label>Local Directory / Repo Path (Secrets + Dockerfile)</label>
          <input id="inPath" class="input" placeholder="C:\Users\Animesh\Projects\13-aegis-audit\demo_targets">
        </div>
        <div class="field" style="margin-bottom:0;">
          <label>AWS Infrastructure JSON (S3, IAM, Security Groups)</label>
          <textarea id="inCloud" class="textarea" placeholder='{"s3_buckets": [], "iam": {"root_mfa_enabled": true}}'></textarea>
        </div>
      </div>

      <div class="card" style="padding:14px;margin-top:12px;">
        <div class="card-label">Active Domains</div>
        <div class="chk-grid">
          <label><input type="checkbox" class="domChk" value="CLOUD_POSTURE" checked> Cloud Posture</label>
          <label><input type="checkbox" class="domChk" value="SECRET_LEAKS" checked> Secret Leaks</label>
          <label><input type="checkbox" class="domChk" value="CONTAINER_HARDENING" checked> Containers</label>
          <label><input type="checkbox" class="domChk" value="WEB_PERIMETER" checked> Web &amp; SSL</label>
        </div>
      </div>

      <button class="btn-primary" style="width:100%;justify-content:center;margin-top:12px;" onclick="closeDrawer(); runAudit();">Run Audit Now</button>
    </div>

    <div id="panelManual" style="display:none;">
      <div class="card" style="padding:14px;">
        <div class="card-label">1. How EDITH Scores Risk</div>
        <div class="help">
          Starts at <b>100</b> and deducts per finding:<br>
          • <b>CRITICAL:</b> -20 pts (public S3, root MFA off, 0.0.0.0/0 SSH/DB, Docker socket, expired SSL, leaked AWS/DB keys)<br>
          • <b>HIGH:</b> -10 pts (wildcard IAM <code>*:*</code>, missing CSP, root container)<br>
          • <b>MEDIUM:</b> -4 pts (missing HSTS/X-Frame-Options, <code>:latest</code> tag)<br>
          • <b>LOW:</b> -1 pt (missing nosniff, server banner leak)
        </div>
      </div>

      <div class="card" style="padding:14px;margin-top:12px;">
        <div class="card-label">2. Run From CLI</div>
        <div class="help" style="margin-bottom:6px;">Audit any local folder + live URL + AWS JSON:</div>
        <div class="manual-code">python -m aegisaudit.cli ^
  --path demo_targets ^
  --cloud-config demo_targets\sample_aws_config.json ^
  --target-url https://example.com ^
  --html-out reports\audit.html</div>
        <div class="help" style="margin-top:8px;">Note: CLI exits with code <code>1</code> when any CRITICAL finding is present (useful for CI/CD gates). See <code>MANUAL.md</code> for full guide.</div>
      </div>
    </div>
  </div>
</aside>

<script>
let currentReport = null;
let domainFilter = 'ALL';
let severityFilter = 'ALL';
let scanMode = 'demo';
let priorityFindingId = null;

const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
const POINTS = { CRITICAL: 20, HIGH: 10, MEDIUM: 4, LOW: 1, INFO: 0 };

function openDrawer(tab) {
  switchDrawer(tab);
  document.getElementById('backdrop').classList.add('open');
  const d = document.getElementById('drawer');
  d.classList.add('open');
  d.setAttribute('aria-hidden', 'false');
}
function closeDrawer() {
  document.getElementById('backdrop').classList.remove('open');
  const d = document.getElementById('drawer');
  d.classList.remove('open');
  d.setAttribute('aria-hidden', 'true');
}
function switchDrawer(tab) {
  const isTgt = tab === 'target';
  document.getElementById('tabTarget').classList.toggle('active', isTgt);
  document.getElementById('tabManual').classList.toggle('active', !isTgt);
  document.getElementById('panelTarget').style.display = isTgt ? 'block' : 'none';
  document.getElementById('panelManual').style.display = isTgt ? 'none' : 'block';
}
function setScanMode(m) {
  scanMode = m;
  document.getElementById('modeDemoBtn').classList.toggle('active', m === 'demo');
  document.getElementById('modeCustomBtn').classList.toggle('active', m === 'custom');
  document.getElementById('demoHint').style.display = m === 'demo' ? 'block' : 'none';
  document.getElementById('customFields').style.display = m === 'custom' ? 'block' : 'none';
}

function applyPreset(url, path, cloud) {
  setScanMode('custom');
  document.getElementById('inUrl').value = url || '';
  document.getElementById('inPath').value = path || '';
  document.getElementById('inCloud').value = cloud || '';
}

function setDomain(dom, btn) {
  domainFilter = dom;
  document.querySelectorAll('.toolbar .segmented button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderFindings();
}

function setSeverityFilter(sev) {
  severityFilter = (severityFilter === sev) ? 'ALL' : sev;
  document.getElementById('sevResetBtn').style.display = severityFilter === 'ALL' ? 'none' : 'inline-flex';
  renderFindings();
}

async function runAudit() {
  const btn = document.getElementById('runBtn');
  const dot = document.getElementById('statusDot');
  const st = document.getElementById('statusText');
  btn.disabled = true;
  dot.className = 'dot scanning';
  st.textContent = 'Scanning...';

  const domains = [...document.querySelectorAll('.domChk:checked')].map(c => c.value);
  const payload = {
    mode: scanMode,
    domains: domains.length ? domains : null,
    target_url: scanMode === 'custom' ? (document.getElementById('inUrl').value.trim() || null) : null,
    scan_path: scanMode === 'custom' ? (document.getElementById('inPath').value.trim() || null) : null,
    cloud_json: scanMode === 'custom' ? (document.getElementById('inCloud').value.trim() || null) : null,
  };

  try {
    const res = await fetch('/api/audit/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Audit failed');
    currentReport = data;
    renderReport(data);
    st.textContent = 'Ready';
  } catch (e) {
    st.textContent = 'Error';
    document.getElementById('findingsList').innerHTML =
      `<div class="card" style="border-color:rgba(239,68,68,0.4);color:#fca5a5;">${escapeHtml(e.message)}</div>`;
  } finally {
    btn.disabled = false;
    dot.className = 'dot';
  }
}

function renderReport(r) {
  document.getElementById('scoreVal').textContent = r.overall_score;
  document.getElementById('auditMeta').textContent =
    `${r.audit_id} · ${new Date(r.timestamp).toLocaleTimeString()}`;

  const badge = document.getElementById('riskBadge');
  badge.textContent = r.risk_rating;
  badge.className = 'grade-badge ' + (r.overall_score >= 75 ? 'grade-ok' : (r.overall_score >= 50 ? 'grade-warn' : 'grade-crit'));

  const s = r.summary;
  const total = Math.max(1, s.TOTAL || 0);
  document.getElementById('cntCrit').textContent = s.CRITICAL || 0;
  document.getElementById('cntHigh').textContent = s.HIGH || 0;
  document.getElementById('cntMed').textContent = s.MEDIUM || 0;
  document.getElementById('cntLow').textContent = s.LOW || 0;
  document.getElementById('barCrit').style.width = ((s.CRITICAL || 0) / total * 100) + '%';
  document.getElementById('barHigh').style.width = ((s.HIGH || 0) / total * 100) + '%';
  document.getElementById('barMed').style.width = ((s.MEDIUM || 0) / total * 100) + '%';
  document.getElementById('barLow').style.width = ((s.LOW || 0) / total * 100) + '%';

  const d = r.domain_scores || {};
  document.getElementById('dAll').textContent = s.TOTAL || 0;
  document.getElementById('dCloud').textContent = d.CLOUD_POSTURE || 0;
  document.getElementById('dSec').textContent = d.SECRET_LEAKS || 0;
  document.getElementById('dCnt').textContent = d.CONTAINER_HARDENING || 0;
  document.getElementById('dWeb').textContent = d.WEB_PERIMETER || 0;

  const sorted = [...(r.findings || [])].sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9));
  r.findings = sorted;

  const top = sorted[0];
  if (top) {
    priorityFindingId = top.id;
    document.getElementById('priorityDomain').textContent = top.domain;
    document.getElementById('priorityTitle').textContent = top.title;
    document.getElementById('priorityRes').textContent = `Resource: ${top.resource}`;
    document.getElementById('priorityImpact').textContent = `+${POINTS[top.severity] || 0} posture pts when fixed`;
    document.getElementById('priorityBtn').style.display = 'inline-flex';
  } else {
    priorityFindingId = null;
    document.getElementById('priorityDomain').textContent = 'CLEAN';
    document.getElementById('priorityTitle').textContent = 'No security findings detected on this target.';
    document.getElementById('priorityRes').textContent = scanMode === 'demo' ? 'Target: Demo Baseline' : 'Target: Custom';
    document.getElementById('priorityImpact').textContent = '100 / 100 Posture';
    document.getElementById('priorityBtn').style.display = 'none';
  }

  renderWarnings(r.warnings || []);
  renderAttackPaths(r.attack_paths || []);
  renderFindings();
}

function renderWarnings(warnings) {
  const banner = document.getElementById('warnBanner');
  if (!warnings.length) {
    banner.style.display = 'none';
    banner.innerHTML = '';
    return;
  }
  banner.style.display = 'block';
  banner.innerHTML = '<strong>Scanner Telemetry Warnings:</strong> ' + warnings.map(w => escapeHtml(w)).join(' · ');
}

function renderAttackPaths(paths) {
  const sec = document.getElementById('attackSection');
  const grid = document.getElementById('attackGrid');
  const cnt = document.getElementById('attackCount');
  if (!paths.length) {
    sec.style.display = 'none';
    grid.innerHTML = '';
    return;
  }
  sec.style.display = 'block';
  cnt.textContent = `${paths.length} active chain${paths.length === 1 ? '' : 's'}`;
  grid.innerHTML = paths.map(p => `
    <div class="attack-card">
      <div class="attack-head">
        <span class="attack-title">${escapeHtml(p.title)}</span>
        <span class="sev-pill sev-${escapeHtml(p.severity)}">${escapeHtml(p.severity)}</span>
      </div>
      <div class="attack-summary">${escapeHtml(p.summary)}</div>
      <div class="attack-domains">
        ${(p.domains || []).map(dom => `<span class="dom-tag">${escapeHtml(dom)}</span>`).join('')}
        <span style="font-size:11px;color:var(--ok);margin-left:auto;">${escapeHtml((p.finding_ids || []).length)} linked findings</span>
      </div>
      <div style="font-size:11.5px;color:var(--dim);border-top:1px solid var(--border);padding-top:6px;">
        <strong style="color:var(--ok);">Break Chain:</strong> ${escapeHtml(p.remediation)}
      </div>
    </div>
  `).join('');
}

function jumpToPriority() {
  if (!priorityFindingId) return;
  domainFilter = 'ALL';
  severityFilter = 'ALL';
  document.getElementById('searchInput').value = '';
  document.getElementById('sevResetBtn').style.display = 'none';
  document.querySelectorAll('.toolbar .segmented button').forEach((b, i) => b.classList.toggle('active', i === 0));
  renderFindings();
  const el = document.querySelector(`[data-fid="${CSS.escape(priorityFindingId)}"]`);
  if (el) {
    el.classList.add('open');
    el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
}

function escapeHtml(str) {
  return String(str ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function toggleFinding(el) {
  el.classList.toggle('open');
}

function copyRem(btn, text) {
  navigator.clipboard?.writeText(text).then(() => {
    const prev = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = prev; }, 1200);
  });
}

function renderFindings() {
  const box = document.getElementById('findingsList');
  if (!currentReport) return;
  const q = document.getElementById('searchInput').value.trim().toLowerCase();
  const items = (currentReport.findings || []).filter(f => {
    if (domainFilter !== 'ALL' && f.domain !== domainFilter) return false;
    if (severityFilter !== 'ALL' && f.severity !== severityFilter) return false;
    if (q && !(`${f.title} ${f.resource} ${f.description} ${f.domain}`.toLowerCase().includes(q))) return false;
    return true;
  });

  if (!items.length) {
    box.innerHTML = '<div class="card" style="text-align:center;color:var(--ok);padding:34px;">No findings match the current filter.</div>';
    return;
  }

  box.innerHTML = items.map((f, idx) => {
    const autoOpen = idx === 0 && f.severity === 'CRITICAL' ? ' open' : '';
    const remEsc = escapeHtml(f.remediation);
    return `
      <div class="finding${autoOpen}" data-fid="${escapeHtml(f.id)}">
        <div class="finding-summary" onclick="toggleFinding(this.parentElement)">
          <div class="finding-left">
            <span class="sev-pill sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            <span class="finding-title">${escapeHtml(f.title)}</span>
          </div>
          <div class="finding-right">
            <span class="finding-res" title="${escapeHtml(f.resource)}">${escapeHtml(f.resource)}</span>
            <span>${escapeHtml(f.domain)}</span>
          </div>
        </div>
        <div class="finding-body">
          <p class="finding-desc">${escapeHtml(f.description)}<br><span style="color:var(--muted);font-size:11.5px;">Framework: ${escapeHtml(f.compliance_framework)} · Resource: <code>${escapeHtml(f.resource)}</code></span></p>
          <div class="rem-box">
            <div class="rem-head">
              <span>Remediation</span>
              <button style="padding:2px 8px;font-size:11px;" onclick="event.stopPropagation(); copyRem(this, ${JSON.stringify(f.remediation)})">Copy</button>
            </div>
            <pre class="rem-code">${remEsc}</pre>
          </div>
        </div>
      </div>
    `;
  }).join('');
}

window.addEventListener('load', runAudit);
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
async def serve_dashboard():
    return HTMLResponse(content=HTML_DASHBOARD, headers={"Cache-Control": "no-store"})


@app.get("/favicon.ico")
async def favicon():
    return Response(status_code=204)


@app.post("/api/audit/run")
async def run_audit_api(req: Optional[AuditRunRequest] = None):
    global LAST_REPORT
    project_root = Path(__file__).resolve().parent.parent
    engine = AuditEngine()
    req = req or AuditRunRequest()

    cloud_context: Dict[str, Any] = {}
    web_context: Dict[str, Any] = {}
    scan_path = str(project_root / "demo_targets")

    if req.mode == "custom":
        if req.scan_path:
            p = Path(req.scan_path).expanduser()
            if not p.exists():
                raise HTTPException(status_code=400, detail=f"Scan path not found: {req.scan_path}")
            scan_path = str(p)
        else:
            scan_path = ""

        if req.cloud_json:
            try:
                cloud_context = json.loads(req.cloud_json)
            except json.JSONDecodeError as e:
                raise HTTPException(status_code=400, detail=f"Invalid Cloud Config JSON: {e}")

        if req.target_url:
            import httpx

            url = req.target_url.strip()
            if not url.startswith(("http://", "https://")):
                url = "https://" + url
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            headers: Dict[str, str] = {}
            try:
                async with httpx.AsyncClient(verify=False, timeout=6.0, follow_redirects=True) as client:
                    res = await client.get(url)
                    headers = dict(res.headers)
            except Exception as e:
                web_context["error"] = str(e)
            web_context.update({"target_url": url, "headers": headers})
            if parsed.scheme == "https" and host:
                web_context.update({"target_host": host, "target_port": port})
    else:
        cloud_config_path = project_root / "demo_targets" / "sample_aws_config.json"
        if cloud_config_path.exists():
            with open(cloud_config_path, "r", encoding="utf-8") as f:
                cloud_context = json.load(f)
        web_context = {
            "target_url": "https://api.internal-wealth.app",
            "headers": {"Server": "nginx/1.18.0", "X-Powered-By": "Express"},
        }

    domains = None
    if req.domains:
        domains = [Domain(d.upper()) for d in req.domains]

    # Skip file-based checks when custom mode has no scan_path
    if req.mode == "custom" and not scan_path:
        if domains is None:
            domains = [Domain.CLOUD_POSTURE, Domain.WEB_PERIMETER]
        else:
            domains = [d for d in domains if d in (Domain.CLOUD_POSTURE, Domain.WEB_PERIMETER)]

    report = await engine.run_audit(
        cloud_context=cloud_context,
        web_context=web_context,
        scan_path=scan_path or str(project_root / "demo_targets"),
        domains=domains,
    )
    LAST_REPORT = report
    return report.model_dump(mode="json")


@app.get("/api/export/json")
async def export_json_report():
    if LAST_REPORT is None:
        raise HTTPException(status_code=404, detail="No audit report generated yet. Run an audit first.")
    data = json.dumps(LAST_REPORT.model_dump(mode="json"), indent=2)
    return Response(
        content=data,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{LAST_REPORT.audit_id}.json"'},
    )


@app.get("/api/export/html", response_class=HTMLResponse)
async def export_html_report():
    if LAST_REPORT is None:
        raise HTTPException(status_code=404, detail="No audit report generated yet. Run an audit first.")
    out_path = Path(__file__).resolve().parent.parent / "reports" / f"{LAST_REPORT.audit_id}.html"
    AuditReporter.generate_html_report(LAST_REPORT, str(out_path))
    return HTMLResponse(content=out_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("aegisaudit.web:app", host="127.0.0.1", port=8013, reload=True)
