"""Unit tests for the security gate and DefectDojo upload helpers (stdlib only)."""
import hashlib
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import run_scans  # noqa: E402
import security_gate  # noqa: E402
import upload_to_defectdojo  # noqa: E402


def write_report(tmp: Path, name: str, data) -> Path:
    path = tmp / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


BANDIT_ONE_HIGH = {"generated_at": "2026-01-01T00:00:00Z",
                   "results": [{"issue_severity": "HIGH"}, {"issue_severity": "LOW"}]}
PIP_AUDIT_ONE = {"dependencies": [{"name": "requests", "version": "2.25.1",
                                   "vulns": [{"id": "GHSA-xxxx"}]}]}
TRIVY_CRITICAL = {"Results": [{"Vulnerabilities": [{"Severity": "CRITICAL"}]}]}


class SecurityGateTest(unittest.TestCase):
    def test_counts_each_format(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            self.assertEqual(security_gate.count_report(write_report(tmp, "bandit-x.json", BANDIT_ONE_HIGH), "MEDIUM")["HIGH"], 1)
            self.assertEqual(security_gate.count_report(write_report(tmp, "pip-audit-x.json", PIP_AUDIT_ONE), "HIGH")["HIGH"], 1)
            self.assertEqual(security_gate.count_report(write_report(tmp, "trivy-x.json", TRIVY_CRITICAL), "MEDIUM")["CRITICAL"], 1)

    def test_gate_fails_above_threshold_and_passes_below(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            bad = write_report(tmp, "bandit-bad.json", BANDIT_ONE_HIGH)
            clean = write_report(tmp, "bandit-clean.json", {"generated_at": "t", "results": []})
            self.assertEqual(security_gate.main([str(bad), "--max-high", "0"]), 1)
            self.assertEqual(security_gate.main([str(clean), "--max-high", "0"]), 0)

    def test_gate_errors_on_missing_report(self):
        self.assertEqual(security_gate.main(["/nonexistent/report.json"]), 2)


    def test_incomplete_reports_fail_validation(self):
        cases = {
            "bandit.json": {"generated_at": "t", "results": [], "errors": [{"reason": "parse error"}]},
            "pip-audit.json": {"dependencies": [{"skip_reason": "not audited"}]},
            "trivy.json": {"Results": None},
        }
        with tempfile.TemporaryDirectory() as d:
            for name, data in cases.items():
                with self.subTest(name=name):
                    report = write_report(Path(d), name, data)
                    self.assertEqual(security_gate.main([str(report), "--validate-only"]), 2)

    def test_scanner_error_discards_stale_report(self):
        with tempfile.TemporaryDirectory() as d:
            report = write_report(Path(d), "bandit-app.json", BANDIT_ONE_HIGH)
            with patch.object(run_scans.subprocess, "run") as process:
                process.return_value.returncode = 2
                with self.assertRaises(RuntimeError):
                    run_scans.run(["bandit"], "Bandit", report, (0, 1))
            self.assertFalse(report.exists())


class UploadHelpersTest(unittest.TestCase):
    def test_scan_type_guessing_matches_defectdojo_parsers(self):
        self.assertEqual(upload_to_defectdojo.guess_scan_type(Path("bandit-app.json")), "Bandit Scan")
        self.assertEqual(upload_to_defectdojo.guess_scan_type(Path("pip-audit-app.json")), "pip-audit Scan")
        self.assertEqual(upload_to_defectdojo.guess_scan_type(Path("trivy-image.json")), "Trivy Scan")
        with self.assertRaises(ValueError):
            upload_to_defectdojo.guess_scan_type(Path("unknown.json"))

    def test_dry_run_does_not_need_network_or_key(self):
        with tempfile.TemporaryDirectory() as d:
            report = write_report(Path(d), "bandit-app.json", BANDIT_ONE_HIGH)
            rc = upload_to_defectdojo.main([str(report), "--dry-run"])
            self.assertEqual(rc, 0)

    def test_parse_test_ids_and_extract_test_id(self):
        self.assertEqual(upload_to_defectdojo.parse_test_ids("Bandit Scan=1, pip-audit Scan=2"),
                         {"Bandit Scan": 1, "pip-audit Scan": 2})
        with self.assertRaises(ValueError):
            upload_to_defectdojo.parse_test_ids("Bandit Scan")
        self.assertEqual(upload_to_defectdojo.extract_test_id({"id": 7}), 7)
        self.assertEqual(upload_to_defectdojo.extract_test_id({"test": {"id": 9}}), 9)
        self.assertIsNone(upload_to_defectdojo.extract_test_id({"engagement_name": "demo"}))

    def test_reimport_dry_run_uses_known_test_id(self):
        with tempfile.TemporaryDirectory() as d:
            report = write_report(Path(d), "bandit-app.json", BANDIT_ONE_HIGH)
            rc = upload_to_defectdojo.main([str(report), "--dry-run", "--test-ids", "Bandit Scan=42",
                                            "--url", "http://dojo.local"])
            self.assertEqual(rc, 0)
            rc, test_id = upload_to_defectdojo.upload("http://dojo.local", "k", report,
                                                      "Bandit Scan", "PyGoat", "demo", test_id=42, dry_run=True)
            self.assertEqual((rc, test_id), (0, 42))

    def test_batch_is_validated_before_posting(self):
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            bandit = write_report(folder, "bandit-app.json", BANDIT_ONE_HIGH)
            invalid = write_report(folder, "trivy-image.json", {"Results": None})
            with patch.object(upload_to_defectdojo, "upload") as post:
                rc = upload_to_defectdojo.main([str(bandit), str(invalid), "--api-key", "test-token"])
            self.assertEqual(rc, 1)
            post.assert_not_called()

    def test_track_by_name_uses_reimport_endpoint(self):
        with tempfile.TemporaryDirectory() as d:
            bandit = write_report(Path(d), "bandit-app.json", BANDIT_ONE_HIGH)
            with patch.object(upload_to_defectdojo, "build_multipart", return_value=(b"report", "application/test")) as build:
                with patch.object(upload_to_defectdojo, "open_import_request") as post:
                    post.return_value.__enter__.return_value.read.return_value = b'{"test": 17}'
                    rc, test_id = upload_to_defectdojo.upload(
                        "http://localhost:8080", "test-token", bandit, "Bandit Scan",
                        "PyGoat", "demo-app", track_by_name=True,
                        metadata={"commit_hash": "source-sha", "build_id": "42", "branch_tag": "demo"},
                    )
            self.assertEqual((rc, test_id), (0, 17))
            self.assertTrue(post.call_args.args[0].full_url.endswith("/api/v2/reimport-scan/"))
            fields = build.call_args.args[0]
            self.assertEqual(fields["test_title"], "app - Bandit Scan")
            self.assertEqual(fields["close_old_findings"], "true")
        self.assertEqual(fields["commit_hash"], "source-sha")
        self.assertEqual(fields["branch_tag"], "demo")
        self.assertEqual(fields["build_id"], "42")

    def test_import_redirect_does_not_forward_token(self):
        handler = upload_to_defectdojo.RejectRedirects()
        self.assertIsNone(handler.redirect_request(None, None, 302, "Found", {}, "https://other.invalid"))

    def test_artifact_gateway_sends_report_digest_and_run(self):
        with tempfile.TemporaryDirectory() as d:
            report = write_report(Path(d), "bandit-app.json", BANDIT_ONE_HIGH)
            with (
                patch.dict("os.environ", {"DOJO_ARTIFACT_GATEWAY": "true", "GITHUB_REPOSITORY": "owner/repo"}),
                patch.object(upload_to_defectdojo, "open_import_request") as post,
            ):
                post.return_value.__enter__.return_value.read.return_value = b'{"test": 17}'
                result = upload_to_defectdojo.upload(
                    "https://dojo.local", "test-token", report, "Bandit Scan", "PyGoat", "demo", test_id=17,
                    metadata={"commit_hash": "source-sha", "build_id": "42", "branch_tag": "demo"},
                )
            request = post.call_args.args[0]
            self.assertEqual(json.loads(request.data), {
                "repository": "owner/repo",
                "filename": report.name,
                "sha256": hashlib.sha256(report.read_bytes()).hexdigest(),
                "fields": {
                    "scan_type": "Bandit Scan", "test": "17", "close_old_findings": "true",
                    "commit_hash": "source-sha", "build_id": "42", "branch_tag": "demo",
                },
            })
        self.assertEqual(result, (0, 17))
        self.assertEqual(request.get_header("Content-type"), "application/json")

    def test_state_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            state_file = Path(d) / "dojo-tests.json"
            key = upload_to_defectdojo.state_key("PyGoat", "demo", "Bandit Scan")
            self.assertNotEqual(key, upload_to_defectdojo.state_key("PyGoat", "demo", "Bandit Scan", "pygoat"))
            self.assertEqual(upload_to_defectdojo.scope_from_report(Path("bandit-pygoat.json")), "pygoat")
            self.assertEqual(upload_to_defectdojo.scope_from_report(Path("bandit-app.json")), "app")
            upload_to_defectdojo.save_state(state_file, {key: 3})
            self.assertEqual(upload_to_defectdojo.load_state(state_file)[key], 3)


if __name__ == "__main__":
    unittest.main()
