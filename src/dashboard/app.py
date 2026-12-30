"""Live & Cloud-Deployable FastAPI SOC Dashboard for CNN-LSTM IDS & SDN Mitigation."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from src.capture.flow_extractor import extract_flows_from_pcap
from src.capture.wireshark_capture import capture_pcap, find_tshark_binary
from src.config import EVALUATION_REPORT_PATH, PCAP_DIR, PLOTS_DIR, RYU_REST_PORT, TELEMETRY_DB_PATH
from src.dashboard.telemetry_store import TelemetryStore
from src.inference.detector import ThreatDetector
from src.sdn.mitigation_client import MitigationClient
from src.sdn.windows_controller import WindowsSDNController, start_rest_server
from src.utils.logger import get_logger

logger = get_logger("dashboard.app")

telemetry = TelemetryStore(TELEMETRY_DB_PATH)
mitigation_client = MitigationClient()
_detector: Optional[ThreatDetector] = None
_embedded_controller: Optional[WindowsSDNController] = None
_embedded_server: Any = None
_live_stop_event = threading.Event()
_live_thread: Optional[threading.Thread] = None
_live_interface: Optional[str] = None
_live_lock = threading.Lock()


def get_detector() -> ThreatDetector:
    """Lazily load the trained Hybrid CNN-LSTM ThreatDetector once per process."""
    global _detector
    if _detector is None:
        _detector = ThreatDetector(
            mitigation_client=mitigation_client,
            telemetry_store=telemetry,
            auto_mitigate=True,
        )
    return _detector


def ensure_controller_running() -> None:
    """Start embedded Windows/Cloud SDN controller if no external Ryu/OS-Ken controller is active."""
    global _embedded_controller, _embedded_server
    if os.getenv("AUTO_START_EMBEDDED_CONTROLLER", "1") != "1":
        return
    if _embedded_server is not None:
        return
    if mitigation_client.get_controller_status() is not None:
        return

    _embedded_controller = WindowsSDNController(telemetry=telemetry)
    for candidate_port in (RYU_REST_PORT, 8081, 0):
        try:
            _embedded_server = start_rest_server(_embedded_controller, host="127.0.0.1", port=candidate_port)
            actual_port = _embedded_server.server_address[1]
            mitigation_client.base_url = f"http://127.0.0.1:{actual_port}"
            logger.info("Dashboard connected to embedded SDN controller at %s", mitigation_client.base_url)
            return
        except OSError as exc:
            logger.warning("Port %d unavailable for embedded SDN controller (%s); trying next.", candidate_port, exc)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_controller_running()
    yield
    if _embedded_server is not None:
        try:
            _embedded_server.shutdown()
            _embedded_server.server_close()
        except Exception:
            pass


app = FastAPI(
    title="Intelligent Cyber Threat Detection & SDN Mitigation Dashboard",
    lifespan=lifespan,
)


class UnblockRequest(BaseModel):
    src_ip: str
    dst_ip: str
    protocol: str = "TCP"
    dst_port: int = 0


class LiveCaptureRequest(BaseModel):
    interface: str
    duration_seconds: int = 5


@app.get("/api/overview")
def api_overview() -> Dict[str, Any]:
    ensure_controller_running()
    summary = telemetry.get_summary_stats()
    ryu_status = mitigation_client.get_controller_status()
    return {
        "summary": summary,
        "ryu_controller": ryu_status or {"connected": False, "detail": "SDN Controller REST API unreachable"},
    }


@app.get("/api/detections")
def api_detections(limit: int = 50, malicious_only: bool = False) -> Dict[str, Any]:
    return {"detections": telemetry.get_recent_detections(limit=limit, malicious_only=malicious_only)}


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


@app.get("/api/plots/{plot_name}")
def api_plot(plot_name: str):
    allowed = {
        "training_validation_accuracy.png",
        "training_validation_loss.png",
        "confusion_matrix.png",
        "per_class_f1.png",
        "smote_class_distribution.png",
    }
    if plot_name not in allowed:
        raise HTTPException(status_code=404, detail="Plot not found")
    target = PLOTS_DIR / plot_name
    if not target.exists():
        raise HTTPException(status_code=404, detail="Plot file not generated yet")
    return FileResponse(target, media_type="image/png")


@app.get("/api/interfaces")
def api_interfaces() -> Dict[str, Any]:
    try:
        tshark_bin = find_tshark_binary()
        proc = subprocess.run([tshark_bin, "-D"], capture_output=True, text=True, timeout=10)
        interfaces: List[Dict[str, str]] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line or "." not in line:
                continue
            idx, rest = line.split(".", 1)
            dev_part = rest.strip().split(" ", 1)[0]
            interfaces.append({"id": idx.strip(), "device": dev_part, "label": line})
        return {"tshark_available": True, "interfaces": interfaces}
    except Exception as exc:
        return {"tshark_available": False, "interfaces": [], "detail": str(exc)}


class LiveStartRequest(BaseModel):
    interface: str


def _live_capture_worker(interface: str) -> None:
    """Continuously capture 4-second Wireshark windows and run CNN-LSTM + SDN mitigation."""
    global _live_interface
    logger.info("Continuous live capture started on %s", interface)
    while not _live_stop_event.is_set():
        try:
            pcap_path = capture_pcap(interface=interface, duration_seconds=4)
            flows = extract_flows_from_pcap(pcap_path)
            if flows:
                get_detector().evaluate_flows(flows)
        except Exception as exc:
            logger.error("Live capture cycle error on %s: %s", interface, exc)
            time.sleep(1.0)
    with _live_lock:
        _live_interface = None
    logger.info("Continuous live capture stopped.")


@app.get("/api/live/status")
def api_live_status() -> Dict[str, Any]:
    with _live_lock:
        running = _live_thread is not None and _live_thread.is_alive() and not _live_stop_event.is_set()
        return {"running": running, "interface": _live_interface if running else None}


@app.post("/api/live/start")
def api_live_start(req: LiveStartRequest) -> Dict[str, Any]:
    global _live_thread, _live_interface
    ensure_controller_running()
    if not req.interface:
        raise HTTPException(status_code=400, detail="Select a network interface first.")
    with _live_lock:
        if _live_thread is not None and _live_thread.is_alive():
            return {"status": "already_running", "interface": _live_interface}
        _live_stop_event.clear()
        _live_interface = req.interface
        _live_thread = threading.Thread(target=_live_capture_worker, args=(req.interface,), daemon=True)
        _live_thread.start()
    return {"status": "started", "interface": req.interface}


@app.post("/api/live/stop")
def api_live_stop() -> Dict[str, Any]:
    _live_stop_event.set()
    return {"status": "stopping"}


@app.post("/api/clear-logs")
def api_clear_logs() -> Dict[str, Any]:
    telemetry.clear_all()
    return {"status": "cleared"}


@app.post("/api/capture-live")
def api_capture_live(req: LiveCaptureRequest) -> Dict[str, Any]:
    ensure_controller_running()
    dur = max(2, min(int(req.duration_seconds), 15))
    try:
        pcap_path = capture_pcap(interface=req.interface, duration_seconds=dur)
        flows = extract_flows_from_pcap(pcap_path)
        detector = get_detector()
        results = detector.evaluate_flows(flows)
        malicious = sum(1 for r in results if r["is_malicious"])
        return {
            "status": "ok",
            "pcap_file": pcap_path.name,
            "flows_analyzed": len(results),
            "malicious_detected": malicious,
            "normal_detected": len(results) - malicious,
        }
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/analyze-pcap")
async def api_analyze_pcap(file: UploadFile = File(...), max_flows: int = Form(100)) -> Dict[str, Any]:
    ensure_controller_running()
    suffix = Path(file.filename or "upload.pcap").suffix.lower()
    if suffix not in {".pcap", ".pcapng", ".cap"}:
        raise HTTPException(status_code=400, detail="Upload a valid .pcap or .pcapng file")

    tmp_dir = Path(tempfile.mkdtemp(prefix="pcap_upload_"))
    tmp_pcap = tmp_dir / f"upload{suffix}"
    try:
        with tmp_pcap.open("wb") as fh:
            shutil.copyfileobj(file.file, fh)
        flows = extract_flows_from_pcap(tmp_pcap)[: max(1, min(max_flows, 500))]
        detector = get_detector()
        results = detector.evaluate_flows(flows)
        malicious = sum(1 for r in results if r["is_malicious"])
        return {
            "status": "ok",
            "filename": file.filename,
            "flows_analyzed": len(results),
            "malicious_detected": malicious,
            "normal_detected": len(results) - malicious,
            "sample_predictions": results[:10],
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


@app.post("/api/run-demo")
def api_run_demo() -> Dict[str, Any]:
    """Replay recorded normal & attack PCAP flows through the real CNN-LSTM & SDN mitigation controller."""
    ensure_controller_running()
    normal_pcap = PCAP_DIR / "exp_normal_traffic.pcap"
    attack_pcap = PCAP_DIR / "exp_attack_traffic.pcap"
    if not normal_pcap.exists() or not attack_pcap.exists():
        raise HTTPException(status_code=404, detail="Sample PCAPs not found in pcaps/")

    detector = get_detector()
    normal_flows = extract_flows_from_pcap(normal_pcap)
    attack_flows = extract_flows_from_pcap(attack_pcap)[:25]

    normal_res = detector.evaluate_flows(normal_flows)
    attack_res = detector.evaluate_flows(attack_flows)
    all_res = normal_res + attack_res
    malicious = sum(1 for r in all_res if r["is_malicious"])
    return {
        "status": "ok",
        "flows_analyzed": len(all_res),
        "normal_flows": len(all_res) - malicious,
        "malicious_flows": malicious,
    }


@app.post("/api/unblock")
def api_unblock(req: UnblockRequest) -> Dict[str, Any]:
    ensure_controller_running()
    return mitigation_client.unblock_flow(
        src_ip=req.src_ip,
        dst_ip=req.dst_ip,
        protocol=req.protocol,
        dst_port=req.dst_port,
    )


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    html = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>CNN-LSTM SDN Cyber Defense Dashboard</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0b1120; color: #e2e8f0; margin: 0; padding: 20px; }
    h1, h2, h3 { margin: 0 0 10px 0; font-weight: 600; }
    .subtitle { color: #94a3b8; margin-bottom: 16px; font-size: 14px; }
    .mode-bar { display: flex; align-items: center; gap: 10px; background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; }
    .mode-btn { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; border-radius: 8px; padding: 8px 18px; font-weight: 600; cursor: pointer; font-size: 13px; }
    .mode-btn.active { background: linear-gradient(90deg, #6366f1, #3b82f6); color: #fff; border-color: transparent; }
    .status-line { display: flex; align-items: center; gap: 8px; font-size: 14px; font-weight: 600; margin-bottom: 12px; }
    .dot { width: 10px; height: 10px; border-radius: 50%; display: inline-block; background: #f59e0b; }
    .dot.running { background: #10b981; box-shadow: 0 0 8px #10b981; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 18px; }
    .card { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 14px; }
    .metric-label { font-size: 12px; color: #94a3b8; text-transform: uppercase; }
    .metric-val { font-size: 24px; font-weight: 700; margin-top: 6px; }
    .panel { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 16px; margin-bottom: 18px; overflow-x: auto; }
    .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    button { background: #2563eb; color: #fff; border: none; border-radius: 7px; padding: 9px 15px; font-weight: 600; cursor: pointer; font-size: 13px; }
    button:hover { filter: brightness(1.1); }
    button.start { background: #10b981; }
    button.stop { background: #f97316; }
    button.clear { background: #6366f1; }
    button.sec { background: #0d9488; }
    button.danger { background: #dc2626; padding: 4px 10px; font-size: 11px; }
    button.tab-btn { background: #1e293b; color: #cbd5e1; border: 1px solid #334155; padding: 5px 12px; font-size: 12px; }
    button.tab-btn.active { background: #2563eb; color: #fff; border-color: #2563eb; }
    button.tab-btn.mal.active { background: #dc2626; border-color: #dc2626; }
    select, input[type=file] { background: #0f172a; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 8px 10px; font-size: 13px; }
    #action-status { margin-top: 10px; font-size: 13px; color: #93c5fd; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1f2937; }
    th { color: #94a3b8; font-weight: 600; }
    tr.mal-row { background: rgba(153, 27, 27, 0.35); border-left: 4px solid #ef4444; }
    tr.mal-row:hover { background: rgba(153, 27, 27, 0.5); }
    .badge { padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 600; display: inline-block; }
    .normal { background: #064e3b; color: #6ee7b7; }
    .malicious { background: #dc2626; color: #ffffff; }
    .blocked { background: #b45309; color: #fef3c7; }
    .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    .plots-grid { display: grid; grid-template-columns: repeat(2, minmax(300px, 1fr)); gap: 14px; margin-top: 12px; }
    .plots-grid img { width: 100%; border-radius: 8px; border: 1px solid #1f2937; background: #fff; }
    @media (max-width: 900px) { .two-col, .plots-grid { grid-template-columns: 1fr; } }
  </style>
</head>
<body>
  <h1>Intelligent Cyber Threat Detection &amp; SDN Mitigation</h1>
  <div class="subtitle">Windows-Native &amp; Cloud-Deployable Hybrid CNN-LSTM IDS + Wireshark Flow Extraction + SDN Mitigation Controller</div>

  <div class="mode-bar">
    <span style="font-weight:600; color:#94a3b8;">Mode:</span>
    <button id="btn-mode-live" class="mode-btn active" onclick="setMode('live')">Live Detection</button>
    <button id="btn-mode-offline" class="mode-btn" onclick="setMode('offline')">Offline Analysis (PCAP)</button>
  </div>

  <div id="panel-live" class="panel">
    <h2>System Status</h2>
    <div class="status-line">
      <span id="live-dot" class="dot"></span>
      <span id="live-status-text">System Stopped</span>
    </div>
    <div class="controls">
      <label for="iface-select" style="font-size:13px; color:#cbd5e1; font-weight:600;">Select Network Interface:</label>
      <select id="iface-select" style="min-width:320px; max-width:460px;"><option value="">Loading Wireshark interfaces...</option></select>
      <button class="start" onclick="startLive()">Start Capture</button>
      <button class="stop" onclick="stopLive()">Stop Capture</button>
      <button class="clear" onclick="clearLogs()">Clear Log</button>
    </div>
    <div id="action-status">Ready. Select a Wireshark interface (e.g. Wi-Fi) and click Start Capture, or switch to Offline Analysis for PCAP files.</div>
  </div>

  <div id="panel-offline" class="panel" style="display:none;">
    <h2>Offline PCAP Analysis</h2>
    <div class="controls">
      <input id="pcap-file" type="file" accept=".pcap,.pcapng,.cap" />
      <button onclick="uploadPcap()">Analyze Uploaded PCAP</button>
      <span style="color:#475569">|</span>
      <button class="sec" onclick="runDemo()">Run Normal + Attack Demo (Real PCAPs)</button>
      <button class="clear" onclick="clearLogs()">Clear Log</button>
    </div>
    <div id="offline-status" style="margin-top:10px; font-size:13px; color:#93c5fd;">Upload any .pcap / .pcapng file or run the built-in Normal + Attack PCAP demo.</div>
  </div>

  <div class="grid">
    <div class="card"><div class="metric-label">Flows Analyzed</div><div class="metric-val" id="m-total">0</div></div>
    <div class="card"><div class="metric-label">Normal Flows</div><div class="metric-val" id="m-normal">0</div></div>
    <div class="card"><div class="metric-label">Malicious Flows</div><div class="metric-val" id="m-mal">0</div></div>
    <div class="card"><div class="metric-label">Successful Mitigations</div><div class="metric-val" id="m-mit">0</div></div>
    <div class="card"><div class="metric-label">Avg Inference (ms)</div><div class="metric-val" id="m-inf">0</div></div>
    <div class="card"><div class="metric-label">Active SDN Blocks</div><div class="metric-val" id="m-blocks">0</div></div>
  </div>

  <div class="panel">
    <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; margin-bottom:8px;">
      <h2 style="margin:0;">Recent Flow Detections</h2>
      <div style="display:flex; gap:8px;">
        <button id="tab-all" class="tab-btn active" onclick="setFilter('all')">All Flows</button>
        <button id="tab-mal" class="tab-btn mal" onclick="setFilter('mal')">Malicious Only</button>
      </div>
    </div>
    <table>
      <thead><tr><th>Timestamp</th><th>Src IP</th><th>Dst IP</th><th>Proto:Port</th><th>Category</th><th>Status</th><th>Confidence</th><th>Mitigation</th></tr></thead>
      <tbody id="tbl-detections"></tbody>
    </table>
  </div>

  <div class="two-col">
    <div class="panel">
      <h2>Active Blocked Flows &amp; SDN Mitigations</h2>
      <table>
        <thead><tr><th>Src &rarr; Dst</th><th>Proto:Port</th><th>Attack</th><th>Conf</th><th>Action</th></tr></thead>
        <tbody id="tbl-active-blocks"></tbody>
      </table>
      <h3 style="margin-top:16px;">Recent Mitigation History</h3>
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

  <div class="panel">
    <h2>CICIDS2017 Model Evaluation Graphs (Real Training &amp; Test Evidence)</h2>
    <div class="plots-grid">
      <img src="/api/plots/training_validation_accuracy.png" alt="Training vs Validation Accuracy" />
      <img src="/api/plots/training_validation_loss.png" alt="Training vs Validation Loss" />
      <img src="/api/plots/confusion_matrix.png" alt="Normalized Confusion Matrix" />
      <img src="/api/plots/per_class_f1.png" alt="Per-Class F1 Score" />
    </div>
  </div>

  <script>
    let currentFilter = 'all';

    function setMode(mode) {
      document.getElementById('panel-live').style.display = mode === 'live' ? 'block' : 'none';
      document.getElementById('panel-offline').style.display = mode === 'offline' ? 'block' : 'none';
      document.getElementById('btn-mode-live').classList.toggle('active', mode === 'live');
      document.getElementById('btn-mode-offline').classList.toggle('active', mode === 'offline');
    }

    function setFilter(f) {
      currentFilter = f;
      document.getElementById('tab-all').classList.toggle('active', f === 'all');
      document.getElementById('tab-mal').classList.toggle('active', f === 'mal');
      refresh();
    }

    function fmtTime(ts) {
      if (!ts) return '';
      const raw = String(ts).trim();
      const normalized = (raw.endsWith('Z') || /[+-]\\d{2}:\\d{2}$/.test(raw)) ? raw : (raw + 'Z');
      const dt = new Date(normalized);
      if (Number.isNaN(dt.getTime())) return raw.slice(11, 19);
      return dt.toLocaleTimeString('en-IN', { timeZone: 'Asia/Kolkata', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: true });
    }

    async function loadInterfaces() {
      try {
        const res = await fetch('/api/interfaces').then(r => r.json());
        const sel = document.getElementById('iface-select');
        if (!res.tshark_available || !res.interfaces.length) {
          sel.innerHTML = '<option value="">tshark unavailable (use Offline PCAP)</option>';
          return;
        }
        sel.innerHTML = res.interfaces.map(i => {
          const isWifi = /\\bwi-fi\\b|\\bwlan\\b|\\bethernet\\b/i.test(i.label);
          return `<option value="${i.device}" ${isWifi ? 'selected' : ''}>${i.label}</option>`;
        }).join('');
      } catch (e) { console.error(e); }
    }

    async function startLive() {
      const iface = document.getElementById('iface-select').value;
      if (!iface) { alert('Select a network interface first.'); return; }
      const resp = await fetch('/api/live/start', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ interface: iface })
      });
      const r = await resp.json();
      document.getElementById('action-status').textContent = resp.ok
        ? `Live Wireshark capture running on ${iface} (4s rolling windows)...`
        : `Error: ${r.detail}`;
      refresh();
    }

    async function stopLive() {
      await fetch('/api/live/stop', { method: 'POST' });
      document.getElementById('action-status').textContent = 'Stopping live capture cleanly...';
      refresh();
    }

    async function clearLogs() {
      await fetch('/api/clear-logs', { method: 'POST' });
      document.getElementById('action-status').textContent = 'Detection & mitigation logs cleared.';
      document.getElementById('offline-status').textContent = 'Logs cleared.';
      refresh();
    }

    async function runDemo() {
      document.getElementById('offline-status').textContent = 'Running real PCAP Normal + Attack detection & SDN mitigation demo...';
      const r = await fetch('/api/run-demo', { method: 'POST' }).then(x => x.json());
      document.getElementById('offline-status').textContent = `Demo complete: ${r.flows_analyzed} flows analyzed (${r.normal_flows} normal, ${r.malicious_flows} malicious blocked).`;
      refresh();
    }

    async function uploadPcap() {
      const fileInput = document.getElementById('pcap-file');
      if (!fileInput.files.length) { alert('Choose a .pcap or .pcapng file first.'); return; }
      const fd = new FormData();
      fd.append('file', fileInput.files[0]);
      document.getElementById('offline-status').textContent = `Analyzing ${fileInput.files[0].name} with Hybrid CNN-LSTM...`;
      const resp = await fetch('/api/analyze-pcap', { method: 'POST', body: fd });
      const r = await resp.json();
      document.getElementById('offline-status').textContent = resp.ok
        ? `Analyzed ${r.filename}: ${r.flows_analyzed} flows (${r.normal_detected} normal, ${r.malicious_detected} malicious).`
        : `Upload error: ${r.detail}`;
      refresh();
    }

    async function unblockFlow(src_ip, dst_ip, protocol, dst_port) {
      await fetch('/api/unblock', {
        method: 'POST', headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({ src_ip, dst_ip, protocol, dst_port })
      });
      refresh();
    }

    async function refresh() {
      try {
        const malOnly = currentFilter === 'mal' ? 'true' : 'false';
        const [ov, det, mit, ev, evalData, liveSt] = await Promise.all([
          fetch('/api/overview').then(r => r.json()),
          fetch(`/api/detections?limit=25&malicious_only=${malOnly}`).then(r => r.json()),
          fetch('/api/mitigations?limit=15').then(r => r.json()),
          fetch('/api/events?limit=10').then(r => r.json()),
          fetch('/api/model-evaluation').then(r => r.json()),
          fetch('/api/live/status').then(r => r.json()),
        ]);

        const dot = document.getElementById('live-dot');
        const stTxt = document.getElementById('live-status-text');
        if (liveSt.running) {
          dot.classList.add('running');
          stTxt.textContent = `System Running — Capturing on ${liveSt.interface}`;
        } else {
          dot.classList.remove('running');
          stTxt.textContent = 'System Stopped';
        }

        const s = ov.summary || {};
        document.getElementById('m-total').textContent = s.total_flows_analyzed ?? 0;
        document.getElementById('m-normal').textContent = s.normal_flows ?? 0;
        document.getElementById('m-mal').textContent = s.malicious_flows ?? 0;
        document.getElementById('m-mit').textContent = s.successful_mitigations ?? 0;
        document.getElementById('m-inf').textContent = s.avg_inference_latency_ms ?? 0;
        document.getElementById('m-blocks').textContent = (ov.ryu_controller && ov.ryu_controller.active_blocked_count != null) ? ov.ryu_controller.active_blocked_count : 'Offline';

        const activeBlocks = (ov.ryu_controller && ov.ryu_controller.active_blocks) ? ov.ryu_controller.active_blocks : [];
        document.getElementById('tbl-active-blocks').innerHTML = activeBlocks.length
          ? activeBlocks.slice(0, 15).map(b => `
            <tr class="mal-row">
              <td>${b.src_ip} &rarr; ${b.dst_ip}</td>
              <td>${b.protocol}:${b.dst_port}</td>
              <td>${b.attack_category}</td>
              <td>${(b.confidence * 100).toFixed(1)}%</td>
              <td><button class="danger" onclick="unblockFlow('${b.src_ip}','${b.dst_ip}','${b.protocol}',${b.dst_port})">Unblock</button></td>
            </tr>`).join('')
          : '<tr><td colspan="5" style="color:#64748b;">No active blocks</td></tr>';

        document.getElementById('tbl-detections').innerHTML = (det.detections || []).map(d => `
          <tr class="${d.is_malicious ? 'mal-row' : ''}">
            <td>${fmtTime(d.timestamp)}</td>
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
            <td>${fmtTime(m.timestamp)}</td>
            <td>${m.src_ip} &rarr; ${m.dst_ip}</td>
            <td>${m.attack_category}</td>
            <td>${m.status}</td>
            <td>${m.response_time_ms}</td>
          </tr>`).join('');

        document.getElementById('tbl-events').innerHTML = (ev.events || []).map(e => `
          <tr>
            <td>${fmtTime(e.timestamp)}</td>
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
    loadInterfaces();
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>"""
    return HTMLResponse(content=html, headers={"Cache-Control": "no-store, no-cache, must-revalidate"})
