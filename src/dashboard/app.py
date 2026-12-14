"""Live FastAPI SOC Dashboard displaying genuine detection, mitigation, and SDN telemetry."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from fastapi import FastAPI
from fastapi.responses import HTMLResponse

from src.config import EVALUATION_REPORT_PATH, TELEMETRY_DB_PATH
from src.dashboard.telemetry_store import TelemetryStore
from src.sdn.mitigation_client import MitigationClient

app = FastAPI(title="Intelligent Cyber Threat Detection & SDN Mitigation Dashboard")
telemetry = TelemetryStore(TELEMETRY_DB_PATH)
mitigation_client = MitigationClient()


@app.get("/api/overview")
def api_overview() -> Dict[str, Any]:
    summary = telemetry.get_summary_stats()
    ryu_status = mitigation_client.get_controller_status()
    return {
        "summary": summary,
        "ryu_controller": ryu_status or {"connected": False, "detail": "Ryu REST API unreachable"},
    }


@app.get("/api/detections")
def api_detections(limit: int = 50) -> Dict[str, Any]:
    return {"detections": telemetry.get_recent_detections(limit=limit)}


@app.get("/api/mitigations")
def api_mitigations(limit: int = 50) -> Dict[str, Any]:
    return {"mitigations": telemetry.get_recent_mitigations(limit=limit)}


@app.get("/api/events")
def api_events(limit: int = 50) -> Dict[str, Any]:
    return {"events": telemetry.get_recent_events(limit=limit)}


@app.get("/api/model-evaluation")
def api_model_evaluation() -> Dict[str, Any]:
    if Path(EVALUATION_REPORT_PATH).exists():
        return json.loads(Path(EVALUATION_REPORT_PATH).read_text(encoding="utf-8"))
    return {"status": "not_trained_yet", "message": "Run scripts/train_pipeline.py to generate model evaluation."}


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CNN-LSTM SDN Cyber Defense Dashboard</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 20px; }
    h1, h2 { margin: 0 0 12px 0; font-weight: 600; }
    .subtitle { color: #94a3b8; margin-bottom: 20px; font-size: 14px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 22px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 14px; }
    .metric-label { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
    .metric-val { font-size: 24px; font-weight: 700; margin-top: 6px; }
    .panel { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 16px; margin-bottom: 20px; overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1f2937; }
    th { color: #94a3b8; font-weight: 600; }
    .badge { padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; display: inline-block; }
    .normal { background: #064e3b; color: #6ee7b7; }
    .malicious { background: #7f1d1d; color: #fca5a5; }
    .blocked { background: #78350f; color: #fcd34d; }
    .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    @media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <h1>Intelligent Cyber Threat Detection &amp; SDN Mitigation</h1>
  <div class="subtitle">Live telemetry from Hybrid CNN-LSTM Inference, Wireshark Flow Extraction, and Ryu OpenFlow 1.3 Controller</div>

  <div class="grid">
    <div class="card"><div class="metric-label">Flows Analyzed</div><div class="metric-val" id="m-total">0</div></div>
    <div class="card"><div class="metric-label">Normal Flows</div><div class="metric-val" id="m-normal">0</div></div>
    <div class="card"><div class="metric-label">Malicious Flows</div><div class="metric-val" id="m-mal">0</div></div>
    <div class="card"><div class="metric-label">Successful Mitigations</div><div class="metric-val" id="m-mit">0</div></div>
    <div class="card"><div class="metric-label">Avg Inference (ms)</div><div class="metric-val" id="m-inf">0</div></div>
    <div class="card"><div class="metric-label">Ryu Active Blocks</div><div class="metric-val" id="m-blocks">0</div></div>
  </div>

  <div class="panel">
    <h2>Recent Flow Detections</h2>
    <table>
      <thead><tr><th>Timestamp</th><th>Src IP</th><th>Dst IP</th><th>Proto:Port</th><th>Category</th><th>Status</th><th>Confidence</th><th>Mitigation</th></tr></thead>
      <tbody id="tbl-detections"></tbody>
    </table>
  </div>

  <div class="two-col">
    <div class="panel">
      <h2>Blocked Flows &amp; OpenFlow Mitigations</h2>
      <table>
        <thead><tr><th>Time</th><th>Src &rarr; Dst</th><th>Attack</th><th>Status</th><th>Latency (ms)</th></tr></thead>
        <tbody id="tbl-mitigations"></tbody>
      </table>
    </div>
    <div class="panel">
      <h2>Model Performance &amp; Controller Activity</h2>
      <div id="model-metrics" style="font-size:13px; color:#cbd5e1; margin-bottom:12px;">Loading...</div>
      <table>
        <thead><tr><th>Time</th><th>Event</th><th>Details</th></tr></thead>
        <tbody id="tbl-events"></tbody>
      </table>
    </div>
  </div>

  <script>
    async function refresh() {
      try {
        const [ov, det, mit, ev, evalData] = await Promise.all([
          fetch('/api/overview').then(r => r.json()),
          fetch('/api/detections?limit=15').then(r => r.json()),
          fetch('/api/mitigations?limit=15').then(r => r.json()),
          fetch('/api/events?limit=10').then(r => r.json()),
          fetch('/api/model-evaluation').then(r => r.json()),
        ]);
        const s = ov.summary || {};
        document.getElementById('m-total').textContent = s.total_flows_analyzed ?? 0;
        document.getElementById('m-normal').textContent = s.normal_flows ?? 0;
        document.getElementById('m-mal').textContent = s.malicious_flows ?? 0;
        document.getElementById('m-mit').textContent = s.successful_mitigations ?? 0;
        document.getElementById('m-inf').textContent = s.avg_inference_latency_ms ?? 0;
        document.getElementById('m-blocks').textContent = (ov.ryu_controller && ov.ryu_controller.active_blocked_count != null) ? ov.ryu_controller.active_blocked_count : 'Offline';

        document.getElementById('tbl-detections').innerHTML = (det.detections || []).map(d => `
          <tr>
            <td>${(d.timestamp || '').slice(11,19)}</td>
            <td>${d.src_ip}</td>
            <td>${d.dst_ip}</td>
            <td>${d.protocol}:${d.dst_port}</td>
            <td>${d.predicted_class}</td>
            <td><span class="badge ${d.is_malicious ? 'malicious' : 'normal'}">${d.is_malicious ? 'MALICIOUS' : 'NORMAL'}</span></td>
            <td>${(d.confidence * 100).toFixed(1)}%</td>
            <td><span class="badge ${d.mitigation_status === 'blocked' ? 'blocked' : ''}">${d.mitigation_status}</span></td>
          </tr>`).join('');

        document.getElementById('tbl-mitigations').innerHTML = (mit.mitigations || []).map(m => `
          <tr>
            <td>${(m.timestamp || '').slice(11,19)}</td>
            <td>${m.src_ip} &rarr; ${m.dst_ip}</td>
            <td>${m.attack_category}</td>
            <td>${m.status}</td>
            <td>${m.response_time_ms}</td>
          </tr>`).join('');

        document.getElementById('tbl-events').innerHTML = (ev.events || []).map(e => `
          <tr>
            <td>${(e.timestamp || '').slice(11,19)}</td>
            <td>${e.event_type}</td>
            <td>${e.message}</td>
          </tr>`).join('');

        if (evalData.overall_metrics) {
          const om = evalData.overall_metrics;
          document.getElementById('model-metrics').innerHTML =
            `Test Accuracy: <b>${(om.accuracy*100).toFixed(2)}%</b> | Macro F1: <b>${(om.f1_macro*100).toFixed(2)}%</b> | Weighted F1: <b>${(om.f1_weighted*100).toFixed(2)}%</b> | Classes: <b>${evalData.num_classes}</b>`;
        } else {
          document.getElementById('model-metrics').textContent = evalData.message || 'Model evaluation pending.';
        }
      } catch (e) { console.error(e); }
    }
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>"""
