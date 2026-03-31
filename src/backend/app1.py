from __future__ import annotations

import json
import os
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import joblib
import pandas as pd

try:
    import google.generativeai as genai
except Exception:
    genai = None

import app

POLL_SECONDS = 2
HOST = "0.0.0.0"
PORT = 8000
DEAUTH_ALERT_THRESHOLD = 3
MAX_ROWS_IN_MEMORY = 5000


class LivePacketAnomalyService:
    def __init__(self, base_path: Path) -> None:
        self.base_path = base_path
        self.model_path = base_path / "models" / "isolation_forest_wifi.pkl"
        self.live_csv_path = base_path / "data" / "input" / "live_capture.csv"
        self.results_path = base_path / "outputs" / "anomaly_detections.csv"
        self.state_path = base_path / "data" / "state" / "app1_state.json"

        self.lock = threading.Lock()
        self.model = self._load_model()
        self.results: list[dict[str, Any]] = []
        self.last_processed_row = -1
        self.last_update_utc = None
        self.total_anomaly = 0
        self.total_normal = 0

        self._load_state()
        self.scan_once()

    def _load_model(self):
        if not self.model_path.exists():
            raise FileNotFoundError(f"Model not found: {self.model_path}")
        return joblib.load(self.model_path)

    def _load_state(self) -> None:
        if not self.state_path.exists():
            return
        try:
            with self.state_path.open("r", encoding="utf-8") as state_file:
                state = json.load(state_file)
            self.last_processed_row = int(state.get("last_processed_row", -1))
        except Exception:
            self.last_processed_row = -1

    def _save_state(self) -> None:
        state = {"last_processed_row": self.last_processed_row}
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        with self.state_path.open("w", encoding="utf-8") as state_file:
            json.dump(state, state_file)

    def _clean_with_rowid(self, df: pd.DataFrame) -> pd.DataFrame:
        normalized = app.normalize_schema(df).copy()
        normalized["_row_id"] = range(len(normalized))
        normalized["Time"] = pd.to_numeric(normalized["Time"], errors="coerce")
        normalized["Length"] = pd.to_numeric(normalized["Length"], errors="coerce")
        normalized = normalized.dropna(subset=["Time"]).copy()
        normalized["Source"] = normalized["Source"].fillna("Unknown").astype(str)
        normalized["Destination"] = normalized["Destination"].fillna("Unknown").astype(str)
        normalized["Protocol"] = normalized["Protocol"].fillna("Unknown").astype(str)
        normalized["Info"] = normalized["Info"].fillna("").astype(str)
        normalized["Length"] = normalized["Length"].fillna(0.0)
        normalized["window_start"] = (normalized["Time"] // app.WINDOW_SECONDS).astype(int) * app.WINDOW_SECONDS
        return normalized

    def _score_windows(self, clean_packets: pd.DataFrame) -> pd.DataFrame:
        live_features = app.build_window_features(clean_packets)

        model_cols = list(getattr(self.model, "feature_names_in_", []))
        if not model_cols:
            model_cols = [column for column in live_features.columns if column != "window_start"]

        for column in model_cols:
            if column not in live_features.columns:
                live_features[column] = 0

        scored = live_features.sort_values("window_start").copy()
        scored["anomaly"] = self.model.predict(scored[model_cols])
        scored["anomaly_score"] = self.model.decision_function(scored[model_cols])

        if "deauthentication" in scored.columns:
            forced_anomaly = scored["deauthentication"] >= DEAUTH_ALERT_THRESHOLD
            scored.loc[forced_anomaly, "anomaly"] = -1

        return scored

    def _build_packet_rows(self, packets_with_window: pd.DataFrame, window_scores: pd.DataFrame) -> pd.DataFrame:
        join_cols = ["window_start", "anomaly", "anomaly_score"]
        packet_scored = packets_with_window.merge(window_scores[join_cols], on="window_start", how="left")
        packet_scored["anomaly"] = packet_scored["anomaly"].fillna(1).astype(int)
        packet_scored["anomaly_score"] = pd.to_numeric(packet_scored["anomaly_score"], errors="coerce").fillna(0.0)
        packet_scored["is_anomaly"] = packet_scored["anomaly"] == -1
        return packet_scored

    def _append_new_results(self, packet_rows: pd.DataFrame) -> int:
        new_rows = packet_rows[packet_rows["_row_id"] > self.last_processed_row].copy()
        if new_rows.empty:
            return 0

        new_rows = new_rows.sort_values("_row_id")
        mapped = []
        for record in new_rows.to_dict(orient="records"):
            mapped.append(
                {
                    "row_id": int(record["_row_id"]),
                    "time": float(record["Time"]),
                    "source": record["Source"],
                    "destination": record["Destination"],
                    "protocol": record["Protocol"],
                    "length": float(record["Length"]),
                    "info": record["Info"],
                    "window_start": int(record["window_start"]),
                    "anomaly": "Anomaly" if bool(record["is_anomaly"]) else "Normal",
                    "anomaly_score": float(record["anomaly_score"]),
                }
            )

        self.results.extend(mapped)
        if len(self.results) > MAX_ROWS_IN_MEMORY:
            self.results = self.results[-MAX_ROWS_IN_MEMORY:]

        anomalies_now = sum(1 for row in mapped if row["anomaly"] == "Anomaly")
        normals_now = len(mapped) - anomalies_now
        self.total_anomaly += anomalies_now
        self.total_normal += normals_now

        self.last_processed_row = int(new_rows["_row_id"].max())
        self.last_update_utc = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        self._save_state()

        anomaly_rows = new_rows[new_rows["is_anomaly"]].copy()
        anomaly_columns = [
            "_row_id",
            "Time",
            "Source",
            "Destination",
            "Protocol",
            "Length",
            "Info",
            "window_start",
            "anomaly",
            "anomaly_score",
        ]
        anomaly_rows = anomaly_rows[anomaly_columns].rename(columns={"_row_id": "row_id"})
        self.results_path.parent.mkdir(parents=True, exist_ok=True)
        if self.results_path.exists():
            anomaly_rows.to_csv(self.results_path, mode="a", index=False, header=False)
        else:
            anomaly_rows.to_csv(self.results_path, index=False)

        return len(mapped)

    def scan_once(self) -> int:
        if not self.live_csv_path.exists():
            return 0

        raw = app.read_packet_csv(self.live_csv_path)
        packets = self._clean_with_rowid(raw)
        if packets.empty:
            return 0

        window_scores = self._score_windows(packets)
        packet_scores = self._build_packet_rows(packets, window_scores)

        with self.lock:
            added = self._append_new_results(packet_scores)

        return added

    def get_payload(self) -> dict[str, Any]:
        with self.lock:
            return {
                "summary": {
                    "total_processed_packets": self.total_normal + self.total_anomaly,
                    "anomaly_packets": self.total_anomaly,
                    "normal_packets": self.total_normal,
                    "last_processed_row": self.last_processed_row,
                    "last_update_utc": self.last_update_utc,
                },
                "results": list(reversed(self.results[-300:])),
            }

    def _score_full_live_capture(self) -> tuple[pd.DataFrame, pd.DataFrame]:
        if not self.live_csv_path.exists():
            return pd.DataFrame(), pd.DataFrame()

        try:
            raw = app.read_packet_csv(self.live_csv_path)
        except Exception:
            return pd.DataFrame(), pd.DataFrame()
        if raw.empty:
            return pd.DataFrame(), pd.DataFrame()

        clean = app.clean_data(raw)
        if clean.empty:
            return pd.DataFrame(), pd.DataFrame()

        clean["window_start"] = (clean["Time"] // app.WINDOW_SECONDS).astype(int) * app.WINDOW_SECONDS
        live_features = app.build_window_features(clean)
        if live_features.empty:
            return pd.DataFrame(), pd.DataFrame()

        model_cols = list(getattr(self.model, "feature_names_in_", []))
        if not model_cols:
            model_cols = [column for column in live_features.columns if column != "window_start"]

        for column in model_cols:
            if column not in live_features.columns:
                live_features[column] = 0

        scored = live_features.sort_values("window_start").copy()
        scored["anomaly"] = self.model.predict(scored[model_cols])
        scored["anomaly_score"] = self.model.decision_function(scored[model_cols])

        if "deauthentication" in scored.columns:
            forced_anomaly = scored["deauthentication"] >= DEAUTH_ALERT_THRESHOLD
            scored.loc[forced_anomaly, "anomaly"] = -1

        packet_scored = clean.merge(
            scored[["window_start", "anomaly", "anomaly_score"]],
            on="window_start",
            how="left",
        )
        packet_scored["anomaly"] = packet_scored["anomaly"].fillna(1).astype(int)
        packet_scored["anomaly_score"] = pd.to_numeric(packet_scored["anomaly_score"], errors="coerce").fillna(0.0)
        packet_scored["is_anomaly"] = packet_scored["anomaly"] == -1

        return scored, packet_scored

    def _build_analytics(self, window_scored: pd.DataFrame, packet_scored: pd.DataFrame) -> dict[str, Any]:
        if packet_scored.empty:
            return {
                "protocol_distribution": [],
                "top_sources": [],
                "length_stats": {
                    "avg_length": 0.0,
                    "median_length": 0.0,
                    "p95_length": 0.0,
                    "anomaly_avg_length": 0.0,
                },
                "most_suspicious_windows": [],
            }

        packets = packet_scored.copy()
        packets["Protocol"] = packets["Protocol"].fillna("Unknown").astype(str)
        packets["Source"] = packets["Source"].fillna("Unknown").astype(str)
        packets["Length"] = pd.to_numeric(packets["Length"], errors="coerce").fillna(0.0)
        packets["is_anomaly"] = packets["anomaly"] == -1

        protocol_counts = (
            packets.groupby("Protocol", dropna=False)
            .agg(total_packets=("Protocol", "size"), anomaly_packets=("is_anomaly", "sum"))
            .reset_index()
            .sort_values(["total_packets", "anomaly_packets"], ascending=[False, False])
            .head(8)
        )
        protocol_counts["anomaly_rate_pct"] = (
            protocol_counts["anomaly_packets"] / protocol_counts["total_packets"] * 100
        ).round(2)

        source_counts = (
            packets.groupby("Source", dropna=False)
            .agg(total_packets=("Source", "size"), anomaly_packets=("is_anomaly", "sum"))
            .reset_index()
            .sort_values(["anomaly_packets", "total_packets"], ascending=[False, False])
            .head(8)
        )
        source_counts["anomaly_rate_pct"] = (
            source_counts["anomaly_packets"] / source_counts["total_packets"] * 100
        ).round(2)

        lengths = packets["Length"]
        anomaly_lengths = packets.loc[packets["is_anomaly"], "Length"]
        length_stats = {
            "avg_length": float(round(lengths.mean(), 2)) if not lengths.empty else 0.0,
            "median_length": float(round(lengths.median(), 2)) if not lengths.empty else 0.0,
            "p95_length": float(round(lengths.quantile(0.95), 2)) if not lengths.empty else 0.0,
            "anomaly_avg_length": float(round(anomaly_lengths.mean(), 2)) if not anomaly_lengths.empty else 0.0,
        }

        suspicious_windows = (
            window_scored.sort_values("anomaly_score", ascending=True)
            .head(5)
            .loc[:, ["window_start", "anomaly", "anomaly_score"]]
            .copy()
        )

        return {
            "protocol_distribution": [
                {
                    "protocol": str(row["Protocol"]),
                    "total_packets": int(row["total_packets"]),
                    "anomaly_packets": int(row["anomaly_packets"]),
                    "anomaly_rate_pct": float(row["anomaly_rate_pct"]),
                }
                for _, row in protocol_counts.iterrows()
            ],
            "top_sources": [
                {
                    "source": str(row["Source"]),
                    "total_packets": int(row["total_packets"]),
                    "anomaly_packets": int(row["anomaly_packets"]),
                    "anomaly_rate_pct": float(row["anomaly_rate_pct"]),
                }
                for _, row in source_counts.iterrows()
            ],
            "length_stats": length_stats,
            "most_suspicious_windows": [
                {
                    "window_start": int(row["window_start"]),
                    "anomaly": int(row["anomaly"]),
                    "anomaly_score": float(row["anomaly_score"]),
                }
                for _, row in suspicious_windows.iterrows()
            ],
        }

    def get_dashboard_payload(self) -> dict[str, Any]:
        window_scored, packet_scored = self._score_full_live_capture()
        if window_scored.empty or packet_scored.empty:
            return {
                "summary": {
                    "total_packets": 0,
                    "anomaly_packets": 0,
                    "normal_packets": 0,
                    "windows_analyzed": 0,
                    "anomalous_windows": 0,
                    "last_update_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                    "window_seconds": app.WINDOW_SECONDS,
                },
                "timeline": [],
                "anomaly_packets": [],
                "analytics": {
                    "protocol_distribution": [],
                    "top_sources": [],
                    "length_stats": {
                        "avg_length": 0.0,
                        "median_length": 0.0,
                        "p95_length": 0.0,
                        "anomaly_avg_length": 0.0,
                    },
                    "most_suspicious_windows": [],
                },
            }

        anomaly_packets = packet_scored[packet_scored["is_anomaly"]].copy()
        normal_packets = packet_scored[~packet_scored["is_anomaly"]].copy()
        anomaly_windows = window_scored[window_scored["anomaly"] == -1].copy()

        timeline = [
            {
                "window_start": int(row["window_start"]),
                "anomaly": int(row["anomaly"]),
                "anomaly_score": float(row["anomaly_score"]),
            }
            for _, row in window_scored.iterrows()
        ]

        display_cols = ["Time", "Source", "Destination", "Protocol", "Length", "Info", "window_start", "anomaly_score"]
        display_cols = [column for column in display_cols if column in anomaly_packets.columns]
        anomaly_rows = anomaly_packets[display_cols].sort_values("Time", ascending=False).head(500)

        anomaly_payload = [
            {
                "time": float(row.get("Time", 0.0)),
                "source": str(row.get("Source", "Unknown")),
                "destination": str(row.get("Destination", "Unknown")),
                "protocol": str(row.get("Protocol", "Unknown")),
                "length": float(row.get("Length", 0.0)),
                "info": str(row.get("Info", "")),
                "window_start": int(row.get("window_start", 0)),
                "anomaly_score": float(row.get("anomaly_score", 0.0)),
            }
            for _, row in anomaly_rows.iterrows()
        ]

        return {
            "summary": {
                "total_packets": int(len(packet_scored)),
                "anomaly_packets": int(len(anomaly_packets)),
                "normal_packets": int(len(normal_packets)),
                "windows_analyzed": int(len(window_scored)),
                "anomalous_windows": int(len(anomaly_windows)),
                "last_update_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "window_seconds": app.WINDOW_SECONDS,
            },
            "timeline": timeline,
            "anomaly_packets": anomaly_payload,
            "analytics": self._build_analytics(window_scored, packet_scored),
        }

    def explain_packet(self, packet_info: dict[str, Any]) -> dict[str, Any]:
        api_key = os.getenv("GOOGLE_API_KEY", "")
        if not api_key or genai is None:
            return {
                "ok": False,
                "message": "Gemini API is not configured. Set GOOGLE_API_KEY to enable explanations.",
            }

        try:
            genai.configure(api_key=api_key)
            model_name = os.getenv("GOOGLE_MODEL", "gemini-2.5-flash")
            model = genai.GenerativeModel(model_name)
            prompt = f"""You are a wireless security expert. Analyze this anomalous Wi-Fi packet with technical precision.

Packet Data:
- Protocol Type: {packet_info.get('protocol', 'Unknown')}
- Source MAC: {packet_info.get('source', 'Unknown')}
- Destination MAC: {packet_info.get('destination', 'Unknown')}
- Packet Length: {packet_info.get('length', 0)} bytes
- Anomaly Score: {packet_info.get('anomaly_score', 0):.4f} (lower = more anomalous)
- Window Start: {packet_info.get('window_start', 0)}s
- Additional Info: {str(packet_info.get('info', 'N/A'))[:150]}

Provide a concise technical analysis covering:
1) Why behavior is anomalous
2) Likely security implication
3) Protocol-specific details

Keep response under 5 sentences."""
            response = model.generate_content(prompt)
            text = response.text if response and getattr(response, "text", None) else "Unable to generate explanation."
            return {"ok": True, "message": text}
        except Exception as exc:
            return {"ok": False, "message": f"Error generating explanation: {exc}"}


class AppHandler(BaseHTTPRequestHandler):
    service: LivePacketAnomalyService

    def _send_json(self, payload: dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str, status: int = HTTPStatus.OK) -> None:
        body = html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}

    def do_OPTIONS(self) -> None:
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/":
            self._send_html(INDEX_HTML)
            return
        if path == "/api/results":
            payload = self.service.get_payload()
            self._send_json(payload)
            return
        if path == "/api/dashboard":
            payload = self.service.get_dashboard_payload()
            self._send_json(payload)
            return
        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/explain":
            body = self._read_json_body()
            packet = body.get("packet", {}) if isinstance(body, dict) else {}
            if not isinstance(packet, dict):
                self._send_json({"ok": False, "message": "Invalid packet payload."}, status=HTTPStatus.BAD_REQUEST)
                return
            result = self.service.explain_packet(packet)
            self._send_json(result)
            return
        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: Any) -> None:
        return


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


INDEX_HTML = """<!doctype html>
<html>
<head>
  <meta charset=\"utf-8\" />
  <title>Live Packet Anomaly Monitor</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 16px; background: #f7f7f7; color: #222; }
    h1 { margin: 0 0 12px; }
    .summary { display: grid; grid-template-columns: repeat(4, minmax(120px, 1fr)); gap: 8px; margin-bottom: 12px; }
    .card { background: white; border: 1px solid #ddd; border-radius: 8px; padding: 10px; }
    table { width: 100%; border-collapse: collapse; background: white; }
    th, td { border: 1px solid #e2e2e2; padding: 6px; font-size: 12px; text-align: left; }
    th { background: #f0f0f0; position: sticky; top: 0; }
    tr.anomaly { background: #ffe9e9; }
    tr.normal { background: #ebffeb; }
    .muted { color: #666; font-size: 12px; margin-bottom: 8px; }
    .table-wrap { max-height: 70vh; overflow-y: auto; border: 1px solid #ddd; }
  </style>
</head>
<body>
  <h1>Live Packet Anomaly Monitor</h1>
  <div class=\"muted\" id=\"status\">Loading...</div>
  <div class=\"summary\">
    <div class=\"card\"><b>Total Processed</b><div id=\"total\">0</div></div>
    <div class=\"card\"><b>Anomaly Packets</b><div id=\"anomaly\">0</div></div>
    <div class=\"card\"><b>Normal Packets</b><div id=\"normal\">0</div></div>
    <div class=\"card\"><b>Last Row</b><div id=\"lastrow\">-1</div></div>
  </div>
  <div class=\"table-wrap\">
    <table>
      <thead>
        <tr>
          <th>Row</th><th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th>
          <th>Length</th><th>Window</th><th>Status</th><th>Score</th><th>Info</th>
        </tr>
      </thead>
      <tbody id=\"rows\"></tbody>
    </table>
  </div>

<script>
async function refreshData() {
  try {
    const res = await fetch('/api/results');
    const data = await res.json();
    const s = data.summary;
    document.getElementById('total').textContent = s.total_processed_packets;
    document.getElementById('anomaly').textContent = s.anomaly_packets;
    document.getElementById('normal').textContent = s.normal_packets;
    document.getElementById('lastrow').textContent = s.last_processed_row;
    document.getElementById('status').textContent = `Updated: ${s.last_update_utc || 'N/A'} (auto-refresh every 2s)`;

    const tbody = document.getElementById('rows');
    tbody.innerHTML = '';
    for (const row of data.results) {
      const tr = document.createElement('tr');
      tr.className = row.anomaly === 'Anomaly' ? 'anomaly' : 'normal';
      tr.innerHTML = `
        <td>${row.row_id}</td>
        <td>${row.time.toFixed(6)}</td>
        <td>${row.source}</td>
        <td>${row.destination}</td>
        <td>${row.protocol}</td>
        <td>${row.length}</td>
        <td>${row.window_start}</td>
        <td>${row.anomaly}</td>
        <td>${row.anomaly_score.toFixed(6)}</td>
        <td>${row.info}</td>`;
      tbody.appendChild(tr);
    }
  } catch (err) {
    document.getElementById('status').textContent = 'Error loading data';
  }
}

setInterval(refreshData, 2000);
refreshData();
</script>
</body>
</html>
"""


def start_scanner(service: LivePacketAnomalyService) -> threading.Thread:
    def worker() -> None:
        while True:
            try:
                service.scan_once()
            except Exception:
                pass
            time.sleep(POLL_SECONDS)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    return thread


def build_server(host: str, start_port: int, handler: type[BaseHTTPRequestHandler]) -> tuple[ReusableThreadingHTTPServer, int]:
    max_attempts = 20
    for offset in range(max_attempts):
        port = start_port + offset
        try:
            server = ReusableThreadingHTTPServer((host, port), handler)
            return server, port
        except OSError:
            continue
    raise OSError(f"No available port found in range {start_port}-{start_port + max_attempts - 1}")


def main() -> None:
    project_root = Path(__file__).resolve().parents[2]
    service = LivePacketAnomalyService(project_root)
    AppHandler.service = service

    start_scanner(service)

    host = os.getenv("APP1_HOST", HOST)
    start_port = int(os.getenv("APP1_PORT", str(PORT)))
    server, active_port = build_server(host, start_port, AppHandler)
    print(f"Live monitor running at http://{host}:{active_port}")
    print("Press Ctrl+C to stop")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
