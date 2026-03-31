# Network Behavioral Anomaly Detection using AI

Production-oriented Wi-Fi network anomaly detection using machine learning, with live monitoring APIs and a React dashboard.

Repository: https://github.com/Nanthakumar-cloud/Network-Behavioral-Anamoly-Detection-using-AI

## Executive Summary

This project detects suspicious wireless traffic behavior from packet captures by:
- normalizing heterogeneous 802.11 CSV schemas,
- engineering time-window behavioral features,
- training an `IsolationForest` model,
- continuously scoring live capture streams,
- exposing operational monitoring APIs for dashboarding and analysis.

The solution is designed for security experimentation, SOC-style triage workflows, and rapid prototyping of WLAN anomaly analytics.

## Key Capabilities

- **Behavioral anomaly modeling** with `IsolationForest` on 10-second traffic windows
- **Schema-adaptive ingestion** for historical and tshark-style live packet CSV formats
- **Live scoring service** with summary and packet-level anomaly metadata
- **REST APIs** for dashboard integration (`/api/dashboard`, `/api/results`, `/api/explain`)
- **React frontend** for visual monitoring and anomaly exploration
- **Kismet/tshark pipeline script** for near real-time capture-to-detection flow

## Clean Project Structure

```text
.
├── data/
│   ├── captures/               # Raw Kismet captures
│   ├── input/                  # Training/live input CSV files
│   └── state/                  # Runtime checkpoint state
├── frontend/                   # React + Vite dashboard
├── models/                     # Trained ML model artifacts
├── outputs/                    # Detection outputs and reports
├── scripts/                    # Automation scripts
│   └── run_kismet_pipeline.sh
├── src/
│   └── backend/
│       ├── app.py              # Model training and feature pipeline
│       └── app1.py             # Live API server + anomaly service
├── requirements.txt
└── README.md
```

## Technology Stack

- **Python**: `pandas`, `scikit-learn`, `joblib`
- **Backend Serving**: built-in Python HTTP server
- **Frontend**: React + Vite + Recharts
- **Optional AI Explanation**: Google Gemini (`google-generativeai`)
- **Capture Tooling (optional)**: `kismet`, `tshark`, `tmux`, `aircrack-ng`

## Getting Started

### 1) Environment Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 2) Train the Anomaly Model

```bash
python src/backend/app.py
```

Output:
- `models/isolation_forest_wifi.pkl`

### 3) Run Backend Monitoring API

```bash
python src/backend/app1.py
```

Server:
- `http://127.0.0.1:8000`

Main endpoints:
- `GET /api/results`
- `GET /api/dashboard`
- `POST /api/explain`

### 4) Run Frontend Dashboard

```bash
cd frontend
npm install
npm run dev
```

UI:
- `http://127.0.0.1:5173`

### 5) Optional Live Capture Pipeline

```bash
chmod +x scripts/run_kismet_pipeline.sh
./scripts/run_kismet_pipeline.sh wlan0
```

## Data Inputs

Expected core files:
- `data/input/packet.csv` (historical/training sample)
- `data/input/live_capture.csv` (live or replay traffic)

Common accepted columns (auto-normalized):
- Historical style: `Time`, `Source`, `Destination`, `Protocol`, `Length`, `Info`
- tshark style: `frame.time_relative`, `wlan.sa`, `wlan.da`, `_ws.col.protocol`, `frame.len`, `_ws.col.info`

## Security and Configuration

Gemini explanation endpoint reads API key from environment:

```bash
export GOOGLE_API_KEY="your_api_key_here"
```

Optional:

```bash
export GOOGLE_MODEL="gemini-2.5-flash"
```

## Operational Notes

- Train the model before starting `app1.py`.
- Backend auto-increments port if `8000` is occupied.
- Live anomaly records are written to `outputs/anomaly_detections.csv`.
- Runtime checkpoint is stored in `data/state/app1_state.json`.

## Roadmap Ideas

- Model registry/versioning for repeatable experiments
- Threshold calibration and alert severity bands
- Time-series drift monitoring for capture environments
- Containerized deployment (backend + frontend)

## License

Add your preferred license file (e.g., MIT) in the repository root.
