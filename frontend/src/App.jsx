import { useEffect, useMemo, useState } from "react";
import {
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const REFRESH_MS = 2000;

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

function toCsv(rows) {
  const header = ["Time", "Source", "Destination", "Protocol", "Length", "Info", "window_start", "anomaly_score"];
  const escaped = (value) => {
    const raw = String(value ?? "");
    if (raw.includes(",") || raw.includes("\n") || raw.includes('"')) {
      return `"${raw.replaceAll('"', '""')}"`;
    }
    return raw;
  };

  const lines = [header.join(",")];
  for (const row of rows) {
    lines.push(
      [
        row.time,
        row.source,
        row.destination,
        row.protocol,
        row.length,
        row.info,
        row.window_start,
        Number(row.anomaly_score ?? 0).toFixed(6),
      ]
        .map(escaped)
        .join(",")
    );
  }
  return `${lines.join("\n")}\n`;
}

function formatIsoForFilename(date) {
  return date.toISOString().replace(/[:.-]/g, "").slice(0, 15);
}

function App() {
  const [dashboard, setDashboard] = useState({
    summary: {
      total_packets: 0,
      anomaly_packets: 0,
      normal_packets: 0,
      windows_analyzed: 0,
      anomalous_windows: 0,
      last_update_utc: null,
      window_seconds: 10,
    },
    timeline: [],
    anomaly_packets: [],
    analytics: {
      protocol_distribution: [],
      top_sources: [],
      length_stats: {
        avg_length: 0,
        median_length: 0,
        p95_length: 0,
        anomaly_avg_length: 0,
      },
      most_suspicious_windows: [],
    },
  });
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [activeTab, setActiveTab] = useState("timeline");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [selectedPacket, setSelectedPacket] = useState(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisText, setAnalysisText] = useState("");

  const fetchDashboard = async () => {
    try {
      const response = await fetch("/api/dashboard");
      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }
      const payload = await response.json();
      setDashboard(payload);
      setError("");
    } catch (err) {
      setError(`Failed to load dashboard: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboard();
  }, []);

  useEffect(() => {
    if (!autoRefresh || selectedPacket) {
      return undefined;
    }
    const timer = setInterval(fetchDashboard, REFRESH_MS);
    return () => clearInterval(timer);
  }, [autoRefresh, selectedPacket]);

  const anomalyPercent = useMemo(() => {
    const total = dashboard.summary.total_packets || 0;
    const anomalies = dashboard.summary.anomaly_packets || 0;
    if (total <= 0) {
      return "0.0";
    }
    return ((anomalies / total) * 100).toFixed(1);
  }, [dashboard.summary]);

  const openAnalysis = async (packet) => {
    setSelectedPacket(packet);
    setAnalysisLoading(true);
    setAnalysisText("");
    try {
      const response = await fetch("/api/explain", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ packet }),
      });
      const payload = await response.json();
      setAnalysisText(payload.message || "No response received.");
    } catch (err) {
      setAnalysisText(`Error generating explanation: ${err.message}`);
    } finally {
      setAnalysisLoading(false);
    }
  };

  const timelineRows = dashboard.timeline || [];
  const anomalyRows = dashboard.anomaly_packets || [];
  const analytics = dashboard.analytics || {};
  const protocolRows = analytics.protocol_distribution || [];
  const topSourceRows = analytics.top_sources || [];
  const suspiciousWindows = analytics.most_suspicious_windows || [];
  const lengthStats = analytics.length_stats || {};

  const onDownloadCsv = () => {
    const csv = toCsv(anomalyRows);
    downloadFile(`anomalous_packets_${formatIsoForFilename(new Date())}.csv`, csv, "text/csv");
  };

  const onDownloadTxt = () => {
    const summary = dashboard.summary;
    const content = [
      "ANOMALY DETECTION REPORT",
      `Generated: ${new Date().toISOString()}`,
      "",
      "SUMMARY",
      `Total Packets: ${summary.total_packets}`,
      `Anomalous Packets: ${summary.anomaly_packets}`,
      `Normal Packets: ${summary.normal_packets}`,
      `Windows Analyzed: ${summary.windows_analyzed}`,
      `Anomalous Windows: ${summary.anomalous_windows}`,
      "",
      "ANOMALOUS PACKETS DETAIL",
      toCsv(anomalyRows),
    ].join("\n");

    downloadFile(`anomaly_report_${formatIsoForFilename(new Date())}.txt`, content, "text/plain");
  };

  /* ── Detail / Analysis view ── */
  if (selectedPacket) {
    return (
      <div className="app">
        <header>
          <div className="header-left">
            <span className="logo-icon">🔍</span>
            <div>
              <h1>Packet Anomaly Analysis</h1>
              <p className="header-sub">Deep-dive into a flagged packet</p>
            </div>
          </div>
          <button className="btn-outline" onClick={() => setSelectedPacket(null)}>← Back to Overview</button>
        </header>

        <section className="detail-grid">
          <div className="card detail-card">
            <h3 className="section-title">Packet Details</h3>
            <dl className="detail-list">
              <div><dt>Time</dt><dd>{Number(selectedPacket.time ?? 0).toFixed(6)}s</dd></div>
              <div><dt>Protocol</dt><dd><span className="badge">{selectedPacket.protocol}</span></dd></div>
              <div><dt>Length</dt><dd>{selectedPacket.length} bytes</dd></div>
              <div><dt>Anomaly Score</dt><dd className="score-val">{Number(selectedPacket.anomaly_score ?? 0).toFixed(4)}</dd></div>
              <div><dt>Source MAC</dt><dd className="mono">{selectedPacket.source}</dd></div>
              <div><dt>Dest MAC</dt><dd className="mono">{selectedPacket.destination}</dd></div>
              <div><dt>Window Start</dt><dd>{selectedPacket.window_start}s</dd></div>
              <div><dt>Info</dt><dd>{selectedPacket.info || "N/A"}</dd></div>
            </dl>
          </div>

          <div className="card detail-card ai-card">
            <h3 className="section-title">AI Analysis</h3>
            {analysisLoading ? (
              <div className="loader-wrap"><span className="pulse-dot" /> Consulting Gemini AI…</div>
            ) : (
              <div className="analysis-text">{analysisText || "No analysis available."}</div>
            )}
          </div>
        </section>
      </div>
    );
  }

  /* ── Main dashboard view ── */
  return (
    <div className="app">
      <header>
        <div className="header-left">
          <span className="logo-icon">📡</span>
          <div>
            <h1>Live Packet Anomaly Monitor</h1>
            <p className="header-sub">Real-time Wi-Fi anomaly detection &nbsp;·&nbsp; Isolation Forest + Gemini AI</p>
          </div>
        </div>
        <div className="header-actions">
          <label className="toggle-label">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(event) => setAutoRefresh(event.target.checked)}
            />
            <span className={`live-dot ${autoRefresh ? "live" : ""}`} />
            {autoRefresh ? "Live" : "Paused"}
          </label>
          <button onClick={fetchDashboard}>⟳ Refresh</button>
        </div>
      </header>

      {error && <div className="error">⚠ {error}</div>}

      {/* ── Metric cards ── */}
      <section className="metrics">
        <div className="card metric-card accent-blue">
          <div className="metric-icon">📦</div>
          <div className="metric-body"><h4>Total Packets</h4><p>{dashboard.summary.total_packets.toLocaleString()}</p></div>
        </div>
        <div className="card metric-card accent-red">
          <div className="metric-icon">🚨</div>
          <div className="metric-body"><h4>Anomaly Packets</h4><p>{dashboard.summary.anomaly_packets.toLocaleString()} <span className="pct">({anomalyPercent}%)</span></p></div>
        </div>
        <div className="card metric-card accent-green">
          <div className="metric-icon">✅</div>
          <div className="metric-body"><h4>Normal Packets</h4><p>{dashboard.summary.normal_packets.toLocaleString()}</p></div>
        </div>
        <div className="card metric-card accent-purple">
          <div className="metric-icon">🪟</div>
          <div className="metric-body"><h4>Windows Analyzed</h4><p>{dashboard.summary.windows_analyzed.toLocaleString()}</p></div>
        </div>
      </section>

      {/* ── Tabs ── */}
      <nav className="tabs">
        {[
          { id: "timeline", label: "📈 Timeline" },
          { id: "packets",  label: "📋 Packets" },
          { id: "analytics", label: "📊 Analytics" },
          { id: "download", label: "⬇ Download" },
        ].map((t) => (
          <button key={t.id} className={activeTab === t.id ? "active" : ""} onClick={() => setActiveTab(t.id)}>
            {t.label}
          </button>
        ))}
      </nav>

      {loading && <div className="card loading-card"><span className="pulse-dot" /> Loading dashboard…</div>}

      {/* ── Timeline panel ── */}
      {!loading && activeTab === "timeline" && (
        <section className="card chart-card">
          <h3 className="section-title">Anomaly Scores Over Time</h3>
          <ResponsiveContainer width="100%" height={420}>
            <LineChart data={timelineRows} margin={{ top: 20, right: 20, left: 0, bottom: 20 }}>
              <XAxis dataKey="window_start" stroke="#6b7a96" tick={{ fill: "#8fa3c7", fontSize: 12 }} />
              <YAxis stroke="#6b7a96" tick={{ fill: "#8fa3c7", fontSize: 12 }} />
              <Tooltip
                contentStyle={{ background: "#111827", border: "1px solid #243145", borderRadius: 10, color: "#e2ebff" }}
                formatter={(value) => Number(value).toFixed(4)}
                labelFormatter={(label) => `Window: ${label}s`}
              />
              <ReferenceLine y={0} stroke="#334155" strokeDasharray="3 3" />
              <Line
                type="monotone"
                dataKey="anomaly_score"
                stroke="#60a5fa"
                strokeWidth={2.5}
                dot={(props) => {
                  const { cx, cy, payload } = props;
                  if (payload?.anomaly === -1) {
                    return <rect x={cx - 5} y={cy - 5} width={10} height={10} transform={`rotate(45 ${cx} ${cy})`} fill="#ef4444" />;
                  }
                  return <circle cx={cx} cy={cy} r={4} fill="#22c55e" />;
                }}
              />
            </LineChart>
          </ResponsiveContainer>
        </section>
      )}

      {/* ── Packets table panel ── */}
      {!loading && activeTab === "packets" && (
        <section className="card">
          <h3 className="section-title">Detected Anomalous Packets <span className="count-badge">{anomalyRows.length}</span></h3>
          {anomalyRows.length === 0 ? (
            <p className="empty-state">No anomalous packets detected yet.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source</th>
                    <th>Destination</th>
                    <th>Protocol</th>
                    <th>Length</th>
                    <th>Score</th>
                    <th>Info</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {anomalyRows.map((row, index) => (
                    <tr key={`${row.time}-${index}`}>
                      <td className="mono">{Number(row.time ?? 0).toFixed(6)}s</td>
                      <td className="mono">{row.source}</td>
                      <td className="mono">{row.destination}</td>
                      <td><span className="badge">{row.protocol}</span></td>
                      <td>{row.length}</td>
                      <td className="score-val">{Number(row.anomaly_score ?? 0).toFixed(4)}</td>
                      <td className="info-cell" title={row.info}>{String(row.info || "").slice(0, 100)}</td>
                      <td><button className="btn-sm" onClick={() => openAnalysis(row)}>Analyze</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {/* ── Analytics panel ── */}
      {!loading && activeTab === "analytics" && (
        <section className="analytics-grid">
          <div className="card">
            <h3 className="section-title">Packet Length Stats</h3>
            <div className="stats-grid">
              <div className="stat-item"><span>Average</span><strong>{Number(lengthStats.avg_length ?? 0).toFixed(2)} B</strong></div>
              <div className="stat-item"><span>Median</span><strong>{Number(lengthStats.median_length ?? 0).toFixed(2)} B</strong></div>
              <div className="stat-item"><span>P95</span><strong>{Number(lengthStats.p95_length ?? 0).toFixed(2)} B</strong></div>
              <div className="stat-item"><span>Anomaly Avg</span><strong>{Number(lengthStats.anomaly_avg_length ?? 0).toFixed(2)} B</strong></div>
            </div>
          </div>

          <div className="card">
            <h3 className="section-title">Most Suspicious Windows</h3>
            {suspiciousWindows.length === 0 ? (
              <p className="empty-state">No window analytics available yet.</p>
            ) : (
              <div className="simple-table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Window Start</th>
                      <th>Status</th>
                      <th>Score</th>
                    </tr>
                  </thead>
                  <tbody>
                    {suspiciousWindows.map((row, index) => (
                      <tr key={`${row.window_start}-${index}`}>
                        <td className="mono">{row.window_start}s</td>
                        <td>{row.anomaly === -1 ? "Anomaly" : "Normal"}</td>
                        <td className="score-val">{Number(row.anomaly_score ?? 0).toFixed(4)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card">
            <h3 className="section-title">Top Protocols</h3>
            {protocolRows.length === 0 ? (
              <p className="empty-state">No protocol analytics available yet.</p>
            ) : (
              <div className="simple-table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Protocol</th>
                      <th>Total</th>
                      <th>Anomaly</th>
                      <th>Anomaly Rate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {protocolRows.map((row, index) => (
                      <tr key={`${row.protocol}-${index}`}>
                        <td><span className="badge">{row.protocol}</span></td>
                        <td>{row.total_packets}</td>
                        <td>{row.anomaly_packets}</td>
                        <td>{Number(row.anomaly_rate_pct ?? 0).toFixed(2)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="card">
            <h3 className="section-title">Top Source MACs</h3>
            {topSourceRows.length === 0 ? (
              <p className="empty-state">No source analytics available yet.</p>
            ) : (
              <div className="simple-table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Total</th>
                      <th>Anomaly</th>
                      <th>Anomaly Rate</th>
                    </tr>
                  </thead>
                  <tbody>
                    {topSourceRows.map((row, index) => (
                      <tr key={`${row.source}-${index}`}>
                        <td className="mono">{row.source}</td>
                        <td>{row.total_packets}</td>
                        <td>{row.anomaly_packets}</td>
                        <td>{Number(row.anomaly_rate_pct ?? 0).toFixed(2)}%</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </section>
      )}

      {/* ── Download panel ── */}
      {!loading && activeTab === "download" && (
        <section className="card download-card">
          <h3 className="section-title">Export Anomaly Report</h3>
          <p className="dl-summary">
            <span><strong>{dashboard.summary.total_packets.toLocaleString()}</strong> total</span>
            <span className="sep">·</span>
            <span className="txt-red"><strong>{dashboard.summary.anomaly_packets.toLocaleString()}</strong> anomalous</span>
            <span className="sep">·</span>
            <span className="txt-green"><strong>{dashboard.summary.normal_packets.toLocaleString()}</strong> normal</span>
            <span className="sep">·</span>
            <span><strong>{dashboard.summary.windows_analyzed.toLocaleString()}</strong> windows</span>
          </p>
          <div className="download-actions">
            <button onClick={onDownloadCsv}>⬇ CSV Export</button>
            <button onClick={onDownloadTxt} disabled={anomalyRows.length === 0}>⬇ Full Report (TXT)</button>
          </div>
        </section>
      )}
    </div>
  );
}

export default App;
