"""Automated test suite for MemForensics v2.0 (Malware + Hacker Activity + Demo JSON + Security)."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend.app import create_app
from backend.security import (
    ValidationError,
    parse_and_validate_demo_json,
    sanitize_original_filename,
    verify_file_integrity,
)
from backend.threat_detector import build_evidence_timeline, run_threat_detection
from backend.volatility_service import build_process_tree, get_volatility_status


class SecurityTests(unittest.TestCase):
    def test_valid_extensions(self):
        for name, ext in [("mem.raw", ".raw"), ("host.MEM", ".mem"), ("crash.dmp", ".dmp")]:
            cleaned, got_ext = sanitize_original_filename(name)
            self.assertEqual(got_ext, ext)
            self.assertTrue(cleaned.lower().endswith(ext))

    def test_rejects_disallowed_and_double_extensions(self):
        for bad in ["malware.exe", "script.ps1", "fake.exe.dmp", "drop.bat.raw", "noext", "evil.py.mem"]:
            with self.assertRaises(ValidationError):
                sanitize_original_filename(bad)

    def test_path_traversal_sanitized(self):
        cleaned, ext = sanitize_original_filename("../../etc/../../dump.raw")
        self.assertEqual(ext, ".raw")
        self.assertNotIn("/", cleaned)
        self.assertNotIn("\\", cleaned)
        self.assertNotIn("..", cleaned)

    def test_integrity_verification_detects_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "ev.raw"
            data = b"\x00" * 16 + b"sample-binary-\xff\xfe"
            p.write_bytes(data)
            expected = hashlib.sha256(data).hexdigest()
            self.assertTrue(verify_file_integrity(p, expected)["verified"])
            p.write_bytes(b"tampered")
            self.assertFalse(verify_file_integrity(p, expected)["verified"])

    def test_demo_json_validator(self):
        valid = json.dumps({"processes": [{"pid": 100, "ppid": 4, "name": "cmd.exe"}]}).encode()
        parsed = parse_and_validate_demo_json(valid)
        self.assertEqual(len(parsed["processes"]), 1)
        with self.assertRaises(ValidationError):
            parse_and_validate_demo_json(b"{not json")
        with self.assertRaises(ValidationError):
            parse_and_validate_demo_json(json.dumps({"processes": []}).encode())


class DualModuleDetectorTests(unittest.TestCase):
    def test_empty_evidence_produces_zero_findings(self):
        self.assertEqual(run_threat_detection([], [], [], []), [])

    def test_malware_and_hacker_rules_and_timeline(self):
        procs = [
            {"pid": 4, "ppid": 0, "name": "System", "create_time": "2026-12-20 08:00:00 UTC"},
            {"pid": 600, "ppid": 4, "name": "wininit.exe", "create_time": "2026-12-20 08:00:02 UTC"},
            {"pid": 700, "ppid": 600, "name": "lsass.exe"},
            {"pid": 701, "ppid": 600, "name": "lsass.exe"},
            {
                "pid": 2000,
                "ppid": 1500,
                "name": "WINWORD.EXE",
                "image_path": "C:\\Program Files\\Office\\WINWORD.EXE",
                "create_time": "2026-12-20 08:10:00 UTC",
            },
            {
                "pid": 2100,
                "ppid": 2000,
                "name": "powershell.exe",
                "command_line": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgAIAB0AGUAcwB0AA==",
                "create_time": "2026-12-20 08:10:05 UTC",
            },
            {
                "pid": 2200,
                "ppid": 2100,
                "name": "svch0st.exe",
                "image_path": "C:\\Users\\Alice\\AppData\\Local\\Temp\\svch0st.exe",
                "create_time": "2026-12-20 08:10:10 UTC",
            },
            {"pid": 2300, "ppid": 2200, "name": "mimikatz.exe", "command_line": "mimikatz.exe sekurlsa::logonpasswords"},
        ]
        dlls = [
            {
                "pid": 2200,
                "process_name": "svch0st.exe",
                "dll_name": "drop.dll",
                "dll_path": "C:\\Users\\Alice\\AppData\\Local\\Temp\\drop.dll",
                "load_time": "2026-12-20 08:10:11 UTC",
            }
        ]
        malfind = [
            {
                "pid": 2200,
                "process_name": "svch0st.exe",
                "start_vpn": "0x100000",
                "end_vpn": "0x110000",
                "protection": "PAGE_EXECUTE_READWRITE",
                "hexdump": "4d 5a 90 00 MZ",
            }
        ]
        nets = [
            {
                "proto": "TCPv4",
                "local_addr": "10.0.0.5",
                "local_port": 51200,
                "foreign_addr": "198.51.100.10",
                "foreign_port": 4444,
                "state": "ESTABLISHED",
                "pid": 2200,
                "owner": "svch0st.exe",
                "created": "2026-12-20 08:10:15 UTC",
            }
        ]
        findings = run_threat_detection(procs, nets, dlls, malfind)
        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("TD-001", rule_ids)
        self.assertIn("TD-002", rule_ids)
        self.assertIn("TD-004", rule_ids)
        self.assertIn("TD-011", rule_ids)
        self.assertIn("TD-012", rule_ids)
        self.assertIn("MAL-002", rule_ids)
        self.assertIn("MAL-003", rule_ids)
        self.assertIn("HCK-001", rule_ids)
        self.assertIn("HCK-002", rule_ids)

        timeline = build_evidence_timeline(procs, nets, dlls, findings)
        self.assertGreaterEqual(len(timeline), 5)
        self.assertEqual(timeline[0]["event_time"], "2026-12-20 08:00:00 UTC")

    def test_build_process_tree(self):
        tree = build_process_tree([
            {"pid": 4, "ppid": 0, "name": "System"},
            {"pid": 100, "ppid": 4, "name": "smss.exe"},
            {"pid": 200, "ppid": 100, "name": "csrss.exe"},
        ])
        self.assertEqual(tree[0]["children"][0]["children"][0]["name"], "csrss.exe")


class ApiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.app = create_app(
            {
                "TESTING": True,
                "DATABASE_PATH": base / "test.db",
                "UPLOADS_DIR": base / "uploads",
                "REPORTS_DIR": base / "reports",
                "MAX_CONTENT_LENGTH": 2 * 1024 * 1024,
            }
        )
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_rejects_disguised_json_and_synthetic_text_dumps(self):
        r1 = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(b'{"processes": [{"pid": 1}]}'), "fake.raw")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r1.status_code, 400)
        self.assertIn("JSON", r1.get_json()["error"])

        r2 = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(b"DEMO_SYNTHETIC_MEMORY_DUMP_ONLY\nTYPE=SYNTHETIC_TEST_FIXTURE_NOT_REAL_RAM"), "synth.raw")},
            content_type="multipart/form-data",
        )
        self.assertEqual(r2.status_code, 400)
        self.assertIn("synthetic", r2.get_json()["error"].lower())

    def test_upload_failed_scan_is_inconclusive_never_safe(self):
        payload = b"PAGEDU64" + b"\x00" * 512
        resp = self.client.post(
            "/api/upload",
            data={"file": (io.BytesIO(payload), "real_test.dmp")},
            content_type="multipart/form-data",
        )
        self.assertEqual(resp.status_code, 201)
        inv_id = resp.get_json()["investigation"]["id"]

        with patch("backend.app.analyze_memory_dump") as mock_vol:
            mock_vol.return_value = {
                "success": False,
                "os_profile": None,
                "kernel_info": None,
                "volatility_mode": "python_cli_module",
                "volatility_version": "2.28.2",
                "processes": [],
                "network_connections": [],
                "dll_entries": [],
                "malfind_hits": [],
                "plugin_runs": [{"plugin_name": "windows.pslist.PsList", "status": "error", "row_count": 0, "duration_ms": 10, "error_message": "Symbols unavailable"}],
                "error_message": "Symbols unavailable for this image.",
                "limitations": ["No extraction completed."],
            }
            an = self.client.post(f"/api/investigations/{inv_id}/analyze")
            self.assertEqual(an.status_code, 422)
            self.assertEqual(an.get_json()["investigation"]["highest_severity"], "Inconclusive")

        ai = self.client.post(f"/api/ai/analyze/{inv_id}", json={"question": "Is it safe?"}).get_json()
        self.assertIn("INCONCLUSIVE", ai["answer"].upper())

        rpt = self.client.post(f"/api/reports/generate/{inv_id}").get_json()["report"]
        with self.client.get(f"/api/reports/{rpt['id']}/download") as pdf:
            self.assertEqual(pdf.status_code, 200)
            self.assertTrue(pdf.data.startswith(b"%PDF-"))

    def test_demo_scenarios_custom_json_modules_and_pdf(self):
        # Built-in scenarios
        sc = self.client.get("/api/demo/scenarios").get_json()["scenarios"]
        self.assertEqual(len(sc), 2)

        # Load Malware + Hacker demos
        r_mal = self.client.post("/api/demo/load", json={"scenario_id": "DEMO-SAMPLE-001"})
        self.assertEqual(r_mal.status_code, 200)
        inv_id = r_mal.get_json()["investigation"]["id"]

        r_hck = self.client.post("/api/demo/load", json={"scenario_id": "DEMO-HACKER-002"})
        self.assertEqual(r_hck.status_code, 200)

        # Module filtering
        mal_f = self.client.get(f"/api/findings?investigation_id={inv_id}&module=malware").get_json()["findings"]
        hck_f = self.client.get(f"/api/findings?investigation_id={inv_id}&module=hacker_activity").get_json()["findings"]
        self.assertGreater(len(mal_f), 0)
        self.assertGreater(len(hck_f), 0)

        # Dashboard stats separate Real vs Demo
        d_real = self.client.get("/api/dashboard?source=real").get_json()
        self.assertEqual(d_real["total_investigations"], 0)
        d_demo = self.client.get("/api/dashboard?source=demo").get_json()
        self.assertEqual(d_demo["demo_investigations"], 2)
        self.assertGreater(d_demo["malware_indicators"], 0)
        self.assertGreater(d_demo["hacker_indicators"], 0)

        # Upload custom JSON fixture in Demo Mode
        custom = json.dumps({
            "os_profile": "Custom Synthetic Test",
            "processes": [
                {"pid": 100, "ppid": 4, "name": "WINWORD.EXE", "create_time": "2026-12-28 09:00:00 UTC"},
                {"pid": 200, "ppid": 100, "name": "powershell.exe", "command_line": "powershell -enc SQBFAFgA", "create_time": "2026-12-28 09:00:05 UTC"},
            ],
            "network_connections": [],
        }).encode()
        up_json = self.client.post(
            "/api/demo/upload-json",
            data={"file": (io.BytesIO(custom), "custom_case.json")},
            content_type="multipart/form-data",
        )
        self.assertEqual(up_json.status_code, 201)
        self.assertTrue(up_json.get_json()["investigation"]["is_demo"])

        # Downloadable sample fixture endpoint
        with self.client.get("/api/demo/sample-fixture") as fx:
            self.assertEqual(fx.status_code, 200)
            self.assertIn(b"processes", fx.data)

    def test_security_headers_and_frontend(self):
        with self.client.get("/") as r:
            self.assertEqual(r.status_code, 200)
            self.assertIn(b"Malware Investigation", r.data)
            self.assertIn(b"Hacker Activity", r.data)
            self.assertEqual(r.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertIn("Content-Security-Policy", r.headers)

    def test_volatility_prefers_python_cli_module(self):
        st = get_volatility_status()
        self.assertTrue(st["available"])
        self.assertEqual(st["mode"], "python_cli_module")
        self.assertEqual(len(st["supported_plugins"]), 7)


if __name__ == "__main__":
    unittest.main()
