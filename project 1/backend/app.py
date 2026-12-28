"""Flask application & REST API for upgraded AI-Powered Memory Forensics & Threat Detection System."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_file, send_from_directory
from werkzeug.exceptions import RequestEntityTooLarge

from backend.ai_assistant import generate_assistant_response
from backend.config import Config
from backend.database import Database, utc_now_iso
from backend.demo_data import (
    DEMO_MALWARE_ID,
    create_demo_from_fixture,
    get_sample_fixture_json,
    list_builtin_demo_scenarios,
    seed_demo_investigation,
)
from backend.report_generator import generate_forensic_pdf
from backend.security import (
    ValidationError,
    generate_investigation_id,
    generate_storage_filename,
    parse_and_validate_demo_json,
    resolve_safe_path,
    safe_delete_evidence,
    sanitize_json_fixture_filename,
    sanitize_original_filename,
    save_stream_securely,
    validate_identifier,
    verify_file_integrity,
)
from backend.threat_detector import build_evidence_timeline, run_threat_detection
from backend.volatility_service import (
    analyze_memory_dump,
    build_process_tree,
    get_volatility_status,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("memforensics")

VALID_REVIEW_STATUSES = {"Open", "Under Review", "Confirmed Indicator", "False Positive"}


def create_app(test_config: dict | None = None) -> Flask:
    Config.ensure_directories()

    app = Flask(
        __name__,
        static_folder=str(Config.FRONTEND_DIR),
        static_url_path="",
    )
    app.config["SECRET_KEY"] = Config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = Config.MAX_CONTENT_LENGTH

    if test_config:
        app.config.update(test_config)

    db_path = Path(app.config.get("DATABASE_PATH", Config.DATABASE_PATH))
    uploads_dir = Path(app.config.get("UPLOADS_DIR", Config.UPLOADS_DIR))
    reports_dir = Path(app.config.get("REPORTS_DIR", Config.REPORTS_DIR))
    uploads_dir.mkdir(parents=True, exist_ok=True)
    reports_dir.mkdir(parents=True, exist_ok=True)

    db = Database(db_path)
    db.init_schema()

    app.extensions["db"] = db
    app.extensions["uploads_dir"] = uploads_dir
    app.extensions["reports_dir"] = reports_dir

    @app.after_request
    def apply_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "base-uri 'self'; "
            "frame-ancestors 'none';"
        )
        origin = request.headers.get("Origin")
        if origin and origin in Config.ALLOWED_ORIGINS:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Methods"] = "GET,POST,PATCH,DELETE,OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type"
        return response

    @app.errorhandler(RequestEntityTooLarge)
    def handle_too_large(_err):
        return jsonify({"error": f"Uploaded file exceeds maximum allowed size of {Config.MAX_UPLOAD_SIZE_MB} MB."}), 413

    @app.errorhandler(ValidationError)
    def handle_validation_error(err):
        return jsonify({"error": str(err)}), 400

    @app.errorhandler(404)
    def handle_not_found(_err):
        if request.path.startswith("/api/"):
            return jsonify({"error": "API endpoint not found."}), 404
        return send_from_directory(app.static_folder, "index.html")

    @app.errorhandler(500)
    def handle_internal_error(err):
        logger.exception("Unhandled server error: %s", err)
        return jsonify({"error": "An internal server error occurred."}), 500

    @app.route("/")
    def index():
        return send_from_directory(app.static_folder, "index.html")

    # ---- System Status ----

    @app.route("/api/system/status", methods=["GET"])
    def system_status():
        return jsonify(
            {
                "app_name": Config.APP_NAME,
                "version": "2.0.0",
                "modules": ["Malware Investigation", "Hacker Activity Investigation"],
                "max_upload_size_mb": Config.MAX_UPLOAD_SIZE_MB,
                "allowed_extensions": sorted(Config.ALLOWED_EXTENSIONS),
                "volatility": get_volatility_status(),
                "ai": Config.public_ai_status(),
                "security": {
                    "uploads_quarantined": True,
                    "never_executes_uploads": True,
                    "rejects_disguised_json_text": True,
                    "sha256_integrity": True,
                    "read_only_evidence": True,
                    "secrets_backend_only": True,
                },
            }
        )

    # ---- Dashboard ----

    @app.route("/api/dashboard", methods=["GET"])
    def dashboard_stats():
        source = request.args.get("source", "all").strip().lower()
        if source not in {"all", "real", "demo"}:
            source = "all"
        stats = db.get_dashboard_stats(source=source)
        stats["volatility_available"] = get_volatility_status()["available"]
        stats["ai_status"] = Config.public_ai_status()
        return jsonify(stats)

    # ---- Demo Mode (Built-in + Synthetic JSON Fixtures) ----

    @app.route("/api/demo/scenarios", methods=["GET"])
    def demo_scenarios():
        return jsonify({"scenarios": list_builtin_demo_scenarios()})

    @app.route("/api/demo/sample-fixture", methods=["GET"])
    def download_sample_fixture():
        data = json.dumps(get_sample_fixture_json(), indent=2)
        return Response(
            data,
            mimetype="application/json",
            headers={"Content-Disposition": 'attachment; filename="sample_demo_fixture.json"'},
        )

    @app.route("/api/demo/load", methods=["POST"])
    def load_demo():
        body = request.get_json(silent=True) or {}
        scenario_id = str(body.get("scenario_id") or DEMO_MALWARE_ID).strip()
        inv = seed_demo_investigation(db, scenario_id=scenario_id)
        return jsonify(
            {
                "message": f"Loaded DEMO DATA fixture ({inv['id']}). Clearly separated from real forensic evidence.",
                "investigation": inv,
            }
        )

    @app.route("/api/demo/upload-json", methods=["POST"])
    def upload_demo_json():
        if "file" not in request.files:
            return jsonify({"error": "No JSON fixture file provided."}), 400
        f_obj = request.files["file"]
        clean_name = sanitize_json_fixture_filename(f_obj.filename or "")
        raw_bytes = f_obj.read(2 * 1024 * 1024 + 1)
        fixture = parse_and_validate_demo_json(raw_bytes)
        inv = create_demo_from_fixture(db, fixture, fixture_name=clean_name)
        return jsonify(
            {
                "message": f"Synthetic JSON fixture '{clean_name}' loaded in DEMO MODE ({inv['id']}). Never treated as a real memory dump.",
                "investigation": inv,
            }
        ), 201

    # ---- Investigations & Real Memory Dump Upload ----

    @app.route("/api/investigations", methods=["GET"])
    def list_investigations():
        search = request.args.get("search", "")
        status = request.args.get("status", "")
        severity = request.args.get("severity", "all")
        source = request.args.get("source", "all").strip().lower()
        if source not in {"all", "real", "demo"}:
            source = "all"
        items = db.list_investigations(search=search, status=status, severity=severity, source=source)
        return jsonify({"investigations": items, "count": len(items)})

    @app.route("/api/upload", methods=["POST"])
    def upload_memory_dump():
        if "file" not in request.files:
            return jsonify({"error": "No file field found in upload request."}), 400
        file_obj = request.files["file"]
        if not file_obj or not file_obj.filename:
            return jsonify({"error": "Please select a genuine .raw, .mem, or .dmp memory dump file."}), 400

        original_name, ext = sanitize_original_filename(file_obj.filename)
        inv_id = generate_investigation_id()
        stored_name = generate_storage_filename(ext)
        dest_path = resolve_safe_path(uploads_dir, stored_name)

        meta = save_stream_securely(file_obj.stream, dest_path, max_bytes=app.config["MAX_CONTENT_LENGTH"])
        limitations = ["Evidence uploaded and hashed successfully; Volatility 3 analysis has not been run yet."] + meta.get("warnings", [])

        inv = db.create_investigation(
            {
                "id": inv_id,
                "original_filename": original_name,
                "stored_filename": stored_name,
                "file_ext": ext,
                "file_size": meta["file_size"],
                "sha256_hash": meta["sha256_hash"],
                "header_hint": meta["header_hint"],
                "status": "uploaded",
                "is_demo": False,
                "integrity_status": "verified_on_upload",
                "limitations": limitations,
            }
        )

        logger.info("Uploaded evidence %s (%s bytes, sha256=%s...)", inv_id, meta["file_size"], meta["sha256_hash"][:12])
        return jsonify(
            {
                "message": "Memory dump uploaded securely, quarantined read-only, and hashed with SHA-256.",
                "warnings": meta.get("warnings", []),
                "investigation": inv,
            }
        ), 201

    @app.route("/api/investigations/<inv_id>", methods=["GET"])
    def get_investigation_detail(inv_id: str):
        inv_id = validate_identifier(inv_id)
        inv = db.get_investigation(inv_id)
        if not inv:
            return jsonify({"error": "Investigation not found."}), 404

        processes = db.get_processes(inv_id)
        network = db.get_network_connections(inv_id)
        dlls = db.get_dll_entries(inv_id)
        malfind = db.get_malfind_hits(inv_id)
        timeline = db.get_timeline_events(inv_id)
        plugin_runs = db.get_plugin_runs(inv_id)
        findings = db.get_findings(inv_id=inv_id)
        reports = db.list_reports(inv_id=inv_id)
        ai_history = db.get_ai_interactions(inv_id)

        return jsonify(
            {
                "investigation": inv,
                "processes": processes,
                "process_tree": build_process_tree(processes),
                "network_connections": network,
                "dll_entries": dlls,
                "malfind_hits": malfind,
                "timeline_events": timeline,
                "plugin_runs": plugin_runs,
                "findings": findings,
                "malware_findings": [f for f in findings if f.get("module") in ("malware", "both")],
                "hacker_findings": [f for f in findings if f.get("module") in ("hacker_activity", "both")],
                "reports": reports,
                "ai_interactions": ai_history,
            }
        )

    @app.route("/api/investigations/<inv_id>/verify", methods=["POST"])
    def verify_integrity(inv_id: str):
        inv_id = validate_identifier(inv_id)
        inv = db.get_investigation(inv_id)
        if not inv:
            return jsonify({"error": "Investigation not found."}), 404
        if inv.get("is_demo"):
            return jsonify(
                {
                    "status": "demo_virtual",
                    "verified": True,
                    "expected_sha256": inv["sha256_hash"],
                    "actual_sha256": inv["sha256_hash"],
                    "message": "DEMO DATA fixture (virtual JSON record). Real uploaded binary dumps are verified directly on disk.",
                }
            )
        ev_path = resolve_safe_path(uploads_dir, inv["stored_filename"])
        result = verify_file_integrity(ev_path, inv["sha256_hash"])
        db.update_investigation(inv_id, {"integrity_status": result["status"], "integrity_verified_at": utc_now_iso()})
        return jsonify(result)

    @app.route("/api/investigations/<inv_id>/analyze", methods=["POST"])
    def run_analysis(inv_id: str):
        inv_id = validate_identifier(inv_id)
        inv = db.get_investigation(inv_id)
        if not inv:
            return jsonify({"error": "Investigation not found."}), 404
        if inv.get("is_demo"):
            return jsonify({"error": "This is a DEMO DATA JSON fixture. Volatility 3 runs only on genuine uploaded memory dumps."}), 400

        ev_path = resolve_safe_path(uploads_dir, inv["stored_filename"])
        integrity = verify_file_integrity(ev_path, inv["sha256_hash"])
        if not integrity["verified"]:
            db.update_investigation(
                inv_id,
                {"status": "error", "integrity_status": integrity["status"], "integrity_verified_at": utc_now_iso(), "analysis_error": integrity["message"]},
            )
            return jsonify({"error": integrity["message"], "integrity": integrity}), 409

        db.update_investigation(
            inv_id,
            {"status": "analyzing", "integrity_status": "verified", "integrity_verified_at": utc_now_iso(), "analysis_error": None},
        )

        result = analyze_memory_dump(ev_path)
        db.clear_analysis_artifacts(inv_id)
        db.insert_plugin_runs(inv_id, result["plugin_runs"])

        if result["success"]:
            db.insert_processes(inv_id, result["processes"])
            db.insert_network_connections(inv_id, result["network_connections"])
            db.insert_dll_entries(inv_id, result.get("dll_entries", []))
            db.insert_malfind_hits(inv_id, result.get("malfind_hits", []))
            findings = run_threat_detection(
                result["processes"],
                result["network_connections"],
                result.get("dll_entries", []),
                result.get("malfind_hits", []),
            )
            db.insert_findings(inv_id, findings)
            timeline = build_evidence_timeline(
                result["processes"],
                result["network_connections"],
                result.get("dll_entries", []),
                findings,
            )
            db.insert_timeline_events(inv_id, timeline)
            db.update_investigation(
                inv_id,
                {
                    "status": "completed",
                    "os_profile": result["os_profile"],
                    "kernel_info": result.get("kernel_info"),
                    "volatility_mode": result["volatility_mode"],
                    "volatility_version": result["volatility_version"],
                    "analysis_error": None,
                    "limitations": result["limitations"],
                    "analyzed_at": utc_now_iso(),
                },
            )
        else:
            db.update_investigation(
                inv_id,
                {
                    "status": "error",
                    "os_profile": result.get("os_profile"),
                    "kernel_info": result.get("kernel_info"),
                    "volatility_mode": result.get("volatility_mode"),
                    "volatility_version": result.get("volatility_version"),
                    "analysis_error": result["error_message"],
                    "limitations": result["limitations"],
                    "analyzed_at": utc_now_iso(),
                },
            )

        updated = db.get_investigation(inv_id)
        processes = db.get_processes(inv_id)
        return jsonify(
            {
                "success": result["success"],
                "message": (
                    f"Analysis complete: {len(processes)} processes, {len(result['network_connections'])} sockets, "
                    f"{len(result.get('dll_entries', []))} DLLs, {len(result.get('malfind_hits', []))} malfind hits, "
                    f"{updated['finding_count']} finding(s)."
                    if result["success"]
                    else result["error_message"]
                ),
                "investigation": updated,
                "plugin_runs": db.get_plugin_runs(inv_id),
                "processes": processes,
                "process_tree": build_process_tree(processes),
                "network_connections": db.get_network_connections(inv_id),
                "dll_entries": db.get_dll_entries(inv_id),
                "malfind_hits": db.get_malfind_hits(inv_id),
                "timeline_events": db.get_timeline_events(inv_id),
                "findings": db.get_findings(inv_id=inv_id),
            }
        ), (200 if result["success"] else 422)

    @app.route("/api/investigations/<inv_id>/notes", methods=["PATCH"])
    def update_investigation_notes(inv_id: str):
        inv_id = validate_identifier(inv_id)
        if not db.get_investigation(inv_id):
            return jsonify({"error": "Investigation not found."}), 404
        body = request.get_json(silent=True) or {}
        db.update_investigation(inv_id, {"analyst_notes": str(body.get("analyst_notes", ""))[:4000]})
        return jsonify({"investigation": db.get_investigation(inv_id)})

    @app.route("/api/investigations/<inv_id>", methods=["DELETE"])
    def delete_investigation(inv_id: str):
        inv_id = validate_identifier(inv_id)
        deleted = db.delete_investigation(inv_id)
        if not deleted:
            return jsonify({"error": "Investigation not found."}), 404
        inv = deleted["investigation"]
        if not inv.get("is_demo"):
            try:
                safe_delete_evidence(resolve_safe_path(uploads_dir, inv["stored_filename"]))
            except ValidationError:
                pass
        for rpt in deleted["reports"]:
            try:
                safe_delete_evidence(resolve_safe_path(reports_dir, rpt["filename"]))
            except ValidationError:
                pass
        return jsonify({"message": f"Investigation {inv_id} deleted successfully."})

    # ---- Findings ----

    @app.route("/api/findings", methods=["GET"])
    def list_findings():
        inv_id = request.args.get("investigation_id", "").strip() or None
        if inv_id:
            inv_id = validate_identifier(inv_id)
        severity = request.args.get("severity", "all")
        review_status = request.args.get("review_status", "all")
        source = request.args.get("source", "all").strip().lower()
        module = request.args.get("module", "all").strip().lower()
        if source not in {"all", "real", "demo"}:
            source = "all"
        if module not in {"all", "malware", "hacker_activity"}:
            module = "all"
        items = db.get_findings(
            inv_id=inv_id,
            severity=severity,
            review_status=review_status,
            source=source,
            module=module,
        )
        return jsonify({"findings": items, "count": len(items)})

    @app.route("/api/findings/<finding_id>", methods=["PATCH"])
    def update_finding(finding_id: str):
        finding_id = validate_identifier(finding_id)
        body = request.get_json(silent=True) or {}
        status = str(body.get("review_status", "")).strip()
        notes = str(body.get("analyst_notes", "")).strip()[:2000]
        if status not in VALID_REVIEW_STATUSES:
            return jsonify({"error": f"Invalid review_status. Must be one of: {', '.join(sorted(VALID_REVIEW_STATUSES))}."}), 400
        updated = db.update_finding_review(finding_id, status, notes)
        if not updated:
            return jsonify({"error": "Finding not found."}), 404
        return jsonify({"message": "Finding review updated.", "finding": updated})

    # ---- AI Assistant ----

    @app.route("/api/ai/status", methods=["GET"])
    def ai_status():
        return jsonify(Config.public_ai_status())

    @app.route("/api/ai/analyze/<inv_id>", methods=["POST"])
    def ai_analyze(inv_id: str):
        inv_id = validate_identifier(inv_id)
        inv = db.get_investigation(inv_id)
        if not inv:
            return jsonify({"error": "Investigation not found."}), 404
        body = request.get_json(silent=True) or {}
        question = str(body.get("question", "")).strip()[:1200]
        ai_resp = generate_assistant_response(
            investigation=inv,
            processes=db.get_processes(inv_id),
            network_connections=db.get_network_connections(inv_id),
            findings=db.get_findings(inv_id=inv_id),
            dll_entries=db.get_dll_entries(inv_id),
            malfind_hits=db.get_malfind_hits(inv_id),
            timeline_events=db.get_timeline_events(inv_id),
            question=question,
        )
        saved = db.add_ai_interaction(
            {
                "investigation_id": inv_id,
                "question": ai_resp["question"],
                "answer": ai_resp["answer"],
                "engine_used": ai_resp["engine_used"],
                "model_name": ai_resp["model_name"],
                "is_external_ai": ai_resp["is_external_ai"],
                "disclaimer": ai_resp["disclaimer"],
            }
        )
        ai_resp["interaction_id"] = saved["id"]
        ai_resp["created_at"] = saved["created_at"]
        return jsonify(ai_resp)

    @app.route("/api/ai/history/<inv_id>", methods=["GET"])
    def ai_history(inv_id: str):
        inv_id = validate_identifier(inv_id)
        return jsonify({"interactions": db.get_ai_interactions(inv_id)})

    # ---- Reports ----

    @app.route("/api/reports", methods=["GET"])
    def list_reports():
        inv_id = request.args.get("investigation_id", "").strip() or None
        if inv_id:
            inv_id = validate_identifier(inv_id)
        source = request.args.get("source", "all").strip().lower()
        if source not in {"all", "real", "demo"}:
            source = "all"
        return jsonify({"reports": db.list_reports(inv_id=inv_id, source=source)})

    @app.route("/api/reports/generate/<inv_id>", methods=["POST"])
    def generate_report(inv_id: str):
        inv_id = validate_identifier(inv_id)
        inv = db.get_investigation(inv_id)
        if not inv:
            return jsonify({"error": "Investigation not found."}), 404
        processes = db.get_processes(inv_id)
        network = db.get_network_connections(inv_id)
        dlls = db.get_dll_entries(inv_id)
        malfind = db.get_malfind_hits(inv_id)
        timeline = db.get_timeline_events(inv_id)
        findings = db.get_findings(inv_id=inv_id)
        plugin_runs = db.get_plugin_runs(inv_id)

        ai_summary = generate_assistant_response(
            investigation=inv,
            processes=processes,
            network_connections=network,
            findings=findings,
            dll_entries=dlls,
            malfind_hits=malfind,
            timeline_events=timeline,
            question="",
        )
        report_meta = generate_forensic_pdf(
            reports_dir=reports_dir,
            investigation=inv,
            processes=processes,
            network_connections=network,
            plugin_runs=plugin_runs,
            findings=findings,
            ai_summary=ai_summary,
            dll_entries=dlls,
            malfind_hits=malfind,
            timeline_events=timeline,
        )
        saved = db.create_report(report_meta)
        return jsonify(
            {
                "message": "PDF forensic report generated successfully.",
                "report": saved,
                "download_url": f"/api/reports/{saved['id']}/download",
            }
        ), 201

    @app.route("/api/reports/<report_id>/download", methods=["GET"])
    def download_report(report_id: str):
        report_id = validate_identifier(report_id)
        rpt = db.get_report(report_id)
        if not rpt:
            return jsonify({"error": "Report not found."}), 404
        pdf_path = resolve_safe_path(reports_dir, rpt["filename"])
        if not pdf_path.exists():
            return jsonify({"error": "Report PDF file is missing on disk."}), 404
        return send_file(str(pdf_path), mimetype="application/pdf", as_attachment=True, download_name=rpt["filename"])

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host=Config.FLASK_HOST, port=Config.FLASK_PORT, debug=Config.FLASK_DEBUG)
