"""
app.py
Flask web interface for the Packet Forensics & Plaintext Credential Leak Analyzer.
Automatically initializes SQLite tables and creates templates/ and static/ assets
if they are missing on cloud hosts such as Render (running under Gunicorn).
"""

import csv
import io
import os
import uuid
from pathlib import Path

from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from werkzeug.utils import secure_filename

from analyzer import analyze_pcap
from database import (
    get_all_analyses,
    get_analysis,
    get_findings_for_analysis,
    get_sessions_for_analysis,
    init_db,
    save_analysis,
)

# Project directory paths
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

ALLOWED_EXTENSIONS = {"pcap", "pcapng"}

# Fallback templates and stylesheet created automatically if missing on the server
DEFAULT_INDEX_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Packet Forensics & Plaintext Credential Leak Analyzer</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" />
  <link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}" />
</head>
<body class="bg-light">

<nav class="navbar navbar-dark bg-navy shadow-sm">
  <div class="container">
    <span class="navbar-brand fw-bold">
      Packet Forensics &amp; Plaintext Credential Leak Analyzer
    </span>
    <span class="badge bg-info text-dark">Defensive Forensics Tool</span>
  </div>
</nav>

<main class="container py-4">
  {% with messages = get_flashed_messages(with_categories=true) %}
    {% if messages %}
      {% for category, message in messages %}
        <div class="alert alert-{{ category }} alert-dismissible fade show" role="alert">
          {{ message }}
          <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
        </div>
      {% endfor %}
    {% endif %}
  {% endwith %}

  <div class="row g-4">
    <!-- Upload Form Card -->
    <div class="col-lg-5">
      <div class="card shadow-sm border-0 h-100">
        <div class="card-header bg-white border-bottom">
          <h5 class="mb-0 fw-semibold">Upload Authorized Capture File</h5>
        </div>
        <div class="card-body">
          <form action="{{ url_for('analyze') }}" method="POST" enctype="multipart/form-data">
            <div class="mb-3">
              <label for="pcap_file" class="form-label fw-medium">Select PCAP / PCAPNG File</label>
              <input class="form-control" type="file" id="pcap_file" name="pcap_file" accept=".pcap,.pcapng" required />
              <div class="form-text">Maximum size: 50 MB. Temporary file is deleted right after analysis.</div>
            </div>

            <div class="mb-4">
              <label class="form-label fw-medium d-block">Select Analysis Engine</label>
              <div class="form-check form-check-inline">
                <input class="form-check-input" type="radio" name="engine" id="engineScapy" value="scapy" checked />
                <label class="form-check-label" for="engineScapy">
                  <strong>Scapy</strong> (Pure Python, fast setup)
                </label>
              </div>
              <div class="form-check form-check-inline mt-2">
                <input class="form-check-input" type="radio" name="engine" id="enginePyshark" value="pyshark" />
                <label class="form-check-label" for="enginePyshark">
                  <strong>PyShark</strong> (TShark/Wireshark dissectors)
                </label>
              </div>
            </div>

            <button type="submit" class="btn btn-primary w-100 fw-semibold">
              Analyze Capture
            </button>
          </form>

          <hr class="my-4" />
          <div class="small text-muted">
            <strong>Authorized Use Notice:</strong> Only analyze packet captures that you own or are explicitly permitted to inspect. Matched sensitive values are automatically redacted and never stored.
          </div>
        </div>
      </div>
    </div>

    <!-- Recent Analyses Table Card -->
    <div class="col-lg-7">
      <div class="card shadow-sm border-0 h-100">
        <div class="card-header bg-white border-bottom d-flex justify-content-between align-items-center">
          <h5 class="mb-0 fw-semibold">Recent Analyses &amp; Engine Benchmarks</h5>
          <span class="badge bg-secondary">{{ analyses|length }} runs</span>
        </div>
        <div class="card-body p-0">
          {% if analyses %}
          <div class="table-responsive">
            <table class="table table-hover align-middle mb-0 small">
              <thead class="table-light">
                <tr>
                  <th>File</th>
                  <th>Engine</th>
                  <th>Packets</th>
                  <th>High Risk</th>
                  <th>Time (s)</th>
                  <th>Pkts/sec</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {% for item in analyses %}
                <tr>
                  <td class="fw-medium text-truncate" style="max-width: 160px;" title="{{ item.filename }}">
                    {{ item.filename }}
                  </td>
                  <td>
                    <span class="badge {{ 'bg-primary' if item.engine == 'scapy' else 'bg-dark' }}">
                      {{ item.engine|upper }}
                    </span>
                  </td>
                  <td>{{ item.total_packets }}</td>
                  <td>
                    <span class="badge {{ 'bg-danger' if item.high_risk_count > 0 else 'bg-success' }}">
                      {{ item.high_risk_count }}
                    </span>
                  </td>
                  <td>{{ item.parse_time_sec }}</td>
                  <td>{{ item.packets_per_sec }}</td>
                  <td class="text-end">
                    <a href="{{ url_for('results', analysis_id=item.id) }}" class="btn btn-sm btn-outline-primary">
                      View
                    </a>
                  </td>
                </tr>
                {% endfor %}
              </tbody>
            </table>
          </div>
          {% else %}
          <div class="p-4 text-center text-muted">
            No captures analyzed yet. Upload <code>sample_ground_truth.pcap</code> on the left to start!
          </div>
          {% endif %}
        </div>
      </div>
    </div>
  </div>
</main>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
'''

DEFAULT_RESULTS_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Analysis Report #{{ analysis.id }} - Packet Forensics</title>
  <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet" />
  <link rel="stylesheet" href="{{ url_for('static', filename='style.css') }}" />
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.3/dist/chart.umd.min.js"></script>
</head>
<body class="bg-light">

<nav class="navbar navbar-dark bg-navy shadow-sm">
  <div class="container">
    <a class="navbar-brand fw-bold" href="{{ url_for('index') }}">
      Packet Forensics &amp; Plaintext Credential Leak Analyzer
    </a>
    <div class="d-flex gap-2">
      <a href="{{ url_for('export_csv', analysis_id=analysis.id) }}" class="btn btn-sm btn-success">
        Export CSV
      </a>
      <a href="{{ url_for('index') }}" class="btn btn-sm btn-outline-light">
        New Analysis
      </a>
    </div>
  </div>
</nav>

<main class="container py-4">
  <div class="d-flex flex-wrap justify-content-between align-items-center mb-4">
    <div>
      <h4 class="fw-bold mb-1">{{ analysis.filename }}</h4>
      <div class="text-muted small">
        Engine: <span class="badge bg-primary">{{ analysis.engine|upper }}</span>
        &bull; Analyzed at: {{ analysis.created_at }}
      </div>
    </div>
  </div>

  <!-- Summary KPI Cards -->
  <div class="row g-3 mb-4">
    <div class="col-6 col-md-3">
      <div class="card kpi-card shadow-sm border-0 p-3">
        <div class="text-muted small">Total Packets</div>
        <div class="fs-3 fw-bold">{{ analysis.total_packets }}</div>
      </div>
    </div>
    <div class="col-6 col-md-3">
      <div class="card kpi-card shadow-sm border-0 p-3">
        <div class="text-muted small">Total Sessions</div>
        <div class="fs-3 fw-bold">{{ analysis.total_sessions }}</div>
      </div>
    </div>
    <div class="col-6 col-md-3">
      <div class="card kpi-card shadow-sm border-0 p-3">
        <div class="text-muted small">TCP Handshakes (Approx.)</div>
        <div class="fs-3 fw-bold text-primary">{{ analysis.handshakes_observed }}</div>
      </div>
    </div>
    <div class="col-6 col-md-3">
      <div class="card kpi-card shadow-sm border-0 p-3">
        <div class="text-muted small">High-Risk Indicators</div>
        <div class="fs-3 fw-bold text-danger">{{ analysis.high_risk_count }}</div>
      </div>
    </div>
  </div>

  <!-- Charts and Performance Benchmark -->
  <div class="row g-4 mb-4">
    <div class="col-md-4">
      <div class="card shadow-sm border-0 h-100">
        <div class="card-header bg-white fw-semibold">Protocol Distribution</div>
        <div class="card-body d-flex justify-content-center align-items-center">
          <canvas id="protocolChart" style="max-height: 220px;"></canvas>
        </div>
      </div>
    </div>

    <div class="col-md-4">
      <div class="card shadow-sm border-0 h-100">
        <div class="card-header bg-white fw-semibold">Session Risk Distribution</div>
        <div class="card-body d-flex justify-content-center align-items-center">
          <canvas id="riskChart" style="max-height: 220px;"></canvas>
        </div>
      </div>
    </div>

    <div class="col-md-4">
      <div class="card shadow-sm border-0 h-100">
        <div class="card-header bg-white fw-semibold">Performance Benchmark</div>
        <div class="card-body">
          <ul class="list-group list-group-flush small">
            <li class="list-group-item d-flex justify-content-between">
              <span>Engine Used</span>
              <strong>{{ analysis.engine|upper }}</strong>
            </li>
            <li class="list-group-item d-flex justify-content-between">
              <span>Parsing Time</span>
              <strong>{{ analysis.parse_time_sec }} sec</strong>
            </li>
            <li class="list-group-item d-flex justify-content-between">
              <span>Throughput</span>
              <strong>{{ analysis.packets_per_sec }} pkts/sec</strong>
            </li>
            <li class="list-group-item d-flex justify-content-between">
              <span>Python Peak Memory</span>
              <strong>{{ analysis.peak_memory_kb }} KB</strong>
            </li>
            <li class="list-group-item d-flex justify-content-between">
              <span>Observable HTTP Packets</span>
              <strong>{{ analysis.http_packets }}</strong>
            </li>
          </ul>
          <p class="text-muted mt-2 mb-0" style="font-size: 0.78rem;">
            Note: Memory is measured via Python <code>tracemalloc</code> and excludes external TShark process memory.
          </p>
        </div>
      </div>
    </div>
  </div>

  <!-- Security Findings Table -->
  <div class="card shadow-sm border-0 mb-4">
    <div class="card-header bg-white fw-semibold d-flex justify-content-between align-items-center">
      <span>Security Findings (Redacted)</span>
      <span class="badge bg-secondary">{{ findings|length }} findings</span>
    </div>
    <div class="card-body p-0">
      {% if findings %}
      <div class="table-responsive">
        <table class="table table-hover align-middle mb-0 small">
          <thead class="table-light">
            <tr>
              <th>Severity</th>
              <th>Session</th>
              <th>Category</th>
              <th>Explanation</th>
            </tr>
          </thead>
          <tbody>
            {% for f in findings %}
            <tr>
              <td>
                <span class="badge {{ 'bg-danger' if f.severity == 'High' else ('bg-warning text-dark' if f.severity == 'Medium' else 'bg-success') }}">
                  {{ f.severity }}
                </span>
              </td>
              <td class="font-monospace">{{ f.session_key }}</td>
              <td class="fw-semibold">{{ f.category }}</td>
              <td>{{ f.description }}</td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
      {% else %}
      <div class="p-4 text-center text-muted">
        No plaintext HTTP or sensitive-field exposure indicators were detected in this capture.
      </div>
      {% endif %}
    </div>
  </div>

  <!-- Observed Sessions Table -->
  <div class="card shadow-sm border-0">
    <div class="card-header bg-white d-flex flex-wrap justify-content-between align-items-center gap-2">
      <span class="fw-semibold">Observed Network Sessions</span>
      <input type="text" id="sessionFilter" class="form-control form-control-sm" style="max-width: 260px;" placeholder="Filter by IP, port, protocol, or risk..." />
    </div>
    <div class="card-body p-0">
      <div class="table-responsive">
        <table class="table table-striped table-hover align-middle mb-0 small" id="sessionsTable">
          <thead class="table-light">
            <tr>
              <th>Source</th>
              <th>Destination</th>
              <th>Protocol</th>
              <th>Packets</th>
              <th>TCP Handshake</th>
              <th>HTTP</th>
              <th>Risk</th>
              <th>Flagged Field Names</th>
            </tr>
          </thead>
          <tbody>
            {% for s in sessions %}
            <tr>
              <td class="font-monospace">{{ s.src_ip }}:{{ s.src_port }}</td>
              <td class="font-monospace">{{ s.dst_ip }}:{{ s.dst_port }}</td>
              <td><span class="badge bg-secondary">{{ s.protocol }}</span></td>
              <td>{{ s.packet_count }}</td>
              <td>{{ s.handshake_status }}</td>
              <td>{{ 'Yes' if s.http_observed else 'No' }}</td>
              <td>
                <span class="badge {{ 'bg-danger' if s.risk_level == 'High' else ('bg-warning text-dark' if s.risk_level == 'Medium' else 'bg-success') }}">
                  {{ s.risk_level }}
                </span>
              </td>
              <td class="font-monospace text-danger">{{ s.indicator_fields }}</td>
            </tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>
  </div>
</main>

<script>
  new Chart(document.getElementById("protocolChart"), {
    type: "doughnut",
    data: {
      labels: ["TCP", "UDP", "Other"],
      datasets: [{
        data: [{{ analysis.tcp_packets }}, {{ analysis.udp_packets }}, {{ analysis.other_packets }}],
        backgroundColor: ["#0d6efd", "#20c997", "#adb5bd"]
      }]
    },
    options: { plugins: { legend: { position: "bottom" } } }
  });

  new Chart(document.getElementById("riskChart"), {
    type: "bar",
    data: {
      labels: ["High", "Medium", "Low"],
      datasets: [{
        label: "Sessions",
        data: [{{ analysis.high_risk_count }}, {{ analysis.medium_risk_count }}, {{ analysis.low_risk_count }}],
        backgroundColor: ["#dc3545", "#ffc107", "#198754"]
      }]
    },
    options: {
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } }
    }
  });

  document.getElementById("sessionFilter").addEventListener("input", function (e) {
    const query = e.target.value.toLowerCase();
    const rows = document.querySelectorAll("#sessionsTable tbody tr");
    rows.forEach(row => {
      row.style.display = row.textContent.toLowerCase().includes(query) ? "" : "none";
    });
  });
</script>
</body>
</html>
'''

DEFAULT_STYLE_CSS = r'''.bg-navy {
  background-color: #0f172a;
}

.kpi-card {
  border-left: 4px solid #0d6efd !important;
  transition: transform 0.15s ease;
}

.kpi-card:hover {
  transform: translateY(-2px);
}

.table td,
.table th {
  vertical-align: middle;
}
'''


def ensure_runtime_assets() -> None:
    """Create uploads, templates, and static files automatically if missing on the host."""
    UPLOAD_DIR.mkdir(exist_ok=True)
    TEMPLATES_DIR.mkdir(exist_ok=True)
    STATIC_DIR.mkdir(exist_ok=True)

    index_file = TEMPLATES_DIR / "index.html"
    if not index_file.exists():
        index_file.write_text(DEFAULT_INDEX_HTML, encoding="utf-8")

    results_file = TEMPLATES_DIR / "results.html"
    if not results_file.exists():
        results_file.write_text(DEFAULT_RESULTS_HTML, encoding="utf-8")

    css_file = STATIC_DIR / "style.css"
    if not css_file.exists():
        css_file.write_text(DEFAULT_STYLE_CSS, encoding="utf-8")


# Run at module import time so Gunicorn on Render always has templates and SQLite tables ready
ensure_runtime_assets()
init_db()

app = Flask(
    __name__,
    template_folder=str(TEMPLATES_DIR),
    static_folder=str(STATIC_DIR),
)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev-local-coursework-key")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB upload limit


def allowed_file(filename: str) -> bool:
    """Verify that the uploaded file has an allowed .pcap or .pcapng extension."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint to verify Render deployment and runtime assets."""
    return jsonify(
        {
            "status": "ok",
            "index_template_exists": (TEMPLATES_DIR / "index.html").exists(),
            "results_template_exists": (TEMPLATES_DIR / "results.html").exists(),
            "style_css_exists": (STATIC_DIR / "style.css").exists(),
        }
    )


@app.route("/", methods=["GET"])
def index():
    """Render the PCAP upload page and recent analysis history."""
    ensure_runtime_assets()
    init_db()
    recent_analyses = get_all_analyses(limit=15)
    return render_template("index.html", analyses=recent_analyses)


@app.route("/analyze", methods=["POST"])
def analyze():
    """Validate uploaded capture, run selected engine, store redacted metadata, and clean up."""
    uploaded_file = request.files.get("pcap_file")
    engine = request.form.get("engine", "scapy").strip().lower()

    if not uploaded_file or uploaded_file.filename == "":
        flash("Please choose a .pcap or .pcapng file before submitting.", "warning")
        return redirect(url_for("index"))

    original_name = secure_filename(uploaded_file.filename)
    if not allowed_file(original_name):
        flash("Invalid file type. Only .pcap and .pcapng captures are permitted.", "danger")
        return redirect(url_for("index"))

    if engine not in {"scapy", "pyshark"}:
        flash("Invalid analysis engine selected.", "danger")
        return redirect(url_for("index"))

    UPLOAD_DIR.mkdir(exist_ok=True)
    temp_name = f"{uuid.uuid4().hex}_{original_name}"
    temp_path = UPLOAD_DIR / temp_name
    uploaded_file.save(temp_path)

    try:
        init_db()
        result = analyze_pcap(
            pcap_path=str(temp_path),
            original_filename=original_name,
            engine=engine,
        )
        analysis_id = save_analysis(result)
        flash(
            f"Analysis completed with {engine.upper()} in {result['summary']['parse_time_sec']}s.",
            "success",
        )
        return redirect(url_for("results", analysis_id=analysis_id))
    except Exception as exc:
        flash(f"Analysis failed: {exc}", "danger")
        return redirect(url_for("index"))
    finally:
        # Always remove temporary capture file after analysis
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


@app.route("/results/<int:analysis_id>", methods=["GET"])
def results(analysis_id: int):
    """Display the forensic dashboard, charts, findings, and session table."""
    ensure_runtime_assets()
    analysis = get_analysis(analysis_id)
    if not analysis:
        abort(404)

    sessions = get_sessions_for_analysis(analysis_id)
    findings = get_findings_for_analysis(analysis_id)

    return render_template(
        "results.html",
        analysis=analysis,
        sessions=sessions,
        findings=findings,
    )


@app.route("/export/<int:analysis_id>", methods=["GET"])
def export_csv(analysis_id: int):
    """Export redacted session metadata for a specific analysis as CSV."""
    analysis = get_analysis(analysis_id)
    if not analysis:
        abort(404)

    sessions = get_sessions_for_analysis(analysis_id)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Session ID",
            "Source IP",
            "Source Port",
            "Destination IP",
            "Destination Port",
            "Protocol",
            "Packet Count",
            "TCP Handshake",
            "HTTP Observed",
            "Risk Level",
            "Sensitive Field Indicators (Redacted)",
        ]
    )

    for s in sessions:
        writer.writerow(
            [
                s["id"],
                s["src_ip"],
                s["src_port"],
                s["dst_ip"],
                s["dst_port"],
                s["protocol"],
                s["packet_count"],
                s["handshake_status"],
                "Yes" if s["http_observed"] else "No",
                s["risk_level"],
                s["indicator_fields"],
            ]
        )

    csv_filename = f"forensics_report_{analysis_id}_{analysis['engine']}.csv"
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename={csv_filename}"},
    )


if __name__ == "__main__":
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", 5000))
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host=host, port=port, debug=debug_mode)
