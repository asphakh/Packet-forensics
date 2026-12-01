"""
app.py
Flask web interface for the Packet Forensics & Plaintext Credential Leak Analyzer.
Run locally for coursework demonstrations: python app.py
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

BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

ALLOWED_EXTENSIONS = {"pcap", "pcapng"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "dev-local-coursework-key")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB upload limit

# Initialize SQLite schema on startup
init_db()


def allowed_file(filename: str) -> bool:
    """Verify that the uploaded file has an allowed .pcap or .pcapng extension."""
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/", methods=["GET"])
def index():
    """Render the PCAP upload page and recent analysis history."""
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

    # Save temporarily with a unique filename to prevent collisions
    temp_name = f"{uuid.uuid4().hex}_{original_name}"
    temp_path = UPLOAD_DIR / temp_name
    uploaded_file.save(temp_path)

    try:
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
        # Delete the uploaded capture file immediately after processing
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


@app.route("/results/<int:analysis_id>", methods=["GET"])
def results(analysis_id: int):
    """Display the forensic dashboard, charts, findings, and session table."""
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
    # Development server for local coursework demonstration only.
    app.run(host="127.0.0.1", port=5000, debug=True)