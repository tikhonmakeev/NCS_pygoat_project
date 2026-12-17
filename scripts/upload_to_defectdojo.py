#!/usr/bin/env python3
"""Upload scanner reports to DefectDojo via REST API v2.

Flow per teammate demo plan (docs/DEMO_TESTS.md):
  * First valid report of a scanner in an engagement -> POST /api/v2/import-scan/,
    the returned Test id is stored in a state file (reports/dojo-tests.json).
  * Later reports of the same scanner -> POST /api/v2/reimport-scan/ with
    test=<stored id> and close_old_findings=true, so disappeared findings are
    closed inside the SAME Test (verified locally, docs/LIFECYCLE.md §5).
Pass --track-by-name for stateless reimport with stable Test titles.
Use --test-ids "Bandit Scan=1,pip-audit Scan=2" to target existing Tests,
or --no-reimport to create new Tests via import-scan.

Config (env): DEFECTDOJO_URL (or DOJO_URL), DEFECTDOJO_API_KEY (or DOJO_API_TOKEN),
DEFECTDOJO_PRODUCT_NAME (default "PyGoat"), DEFECTDOJO_PRODUCT_TYPE_NAME,
DEFECTDOJO_ENGAGEMENT_NAME (default "demo"). Stdlib only.
Set DOJO_ARTIFACT_GATEWAY=true when the configured gateway retrieves GitHub Actions artifacts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import mimetypes
import os
import sys
import urllib.error
import urllib.request
import uuid
from pathlib import Path

from security_gate import count_report

SCAN_TYPE_BY_HINT = {
    "bandit": "Bandit Scan",
    "pip-audit": "pip-audit Scan",
    "pip_audit": "pip-audit Scan",
    "trivy": "Trivy Scan",
}

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_STATE = ROOT / "reports" / "dojo-tests.json"


class RejectRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        # The Authorization header belongs to the configured Dojo host.
        return None


def open_import_request(request):
    return urllib.request.build_opener(RejectRedirects()).open(request, timeout=300)


def guess_scan_type(path: Path) -> str:
    name = path.name.lower()
    for hint, scan_type in SCAN_TYPE_BY_HINT.items():
        if hint in name:
            return scan_type
    raise ValueError(f"cannot guess scan_type for {path.name}; pass --scan-type")


def build_multipart(fields: dict[str, str], file_field: str, file_path: Path) -> tuple[bytes, str]:
    boundary = f"----PyGoatGate{uuid.uuid4().hex}"
    body = bytearray()
    for key, value in fields.items():
        body += f"--{boundary}\r\nContent-Disposition: form-data; name=\"{key}\"\r\n\r\n{value}\r\n".encode()
    mime = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
    body += (f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
             f"filename=\"{file_path.name}\"\r\nContent-Type: {mime}\r\n\r\n").encode()
    body += file_path.read_bytes() + b"\r\n"
    body += f"--{boundary}--\r\n".encode()
    return bytes(body), f"multipart/form-data; boundary={boundary}"


def parse_test_ids(text: str) -> dict[str, int]:
    """Parse `--test-ids "Bandit Scan=1,pip-audit Scan=2"` into a mapping."""
    result = {}
    for pair in text.split(","):
        pair = pair.strip()
        if not pair:
            continue
        scan_type, sep, value = pair.partition("=")
        if not sep:
            raise ValueError(f"bad --test-ids entry: {pair!r} (expected 'Scan=ID')")
        result[scan_type.strip()] = int(value)
    return result


def extract_test_id(payload: dict) -> int | None:
    """Import/reimport responses embed the Test; find its id defensively."""
    for key in ("test", "test_id", "id"):
        value = payload.get(key)
        if isinstance(value, int):
            return value
        if isinstance(value, dict) and isinstance(value.get("id"), int):
            return value["id"]
    return None


def load_state(path: Path) -> dict:
    if path.is_file():
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {}
        # Migrate pre-scope keys "product|engagement|scan_type" -> "...|app|scan_type".
        migrated = {}
        for key, value in raw.items():
            parts = key.split("|")
            migrated["|".join(parts[:2] + ["app"] + parts[2:]) if len(parts) == 3 else key] = value
        return migrated
    return {}


def save_state(path: Path, state: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")


def state_key(product: str, engagement: str, scan_type: str, scope: str = "app") -> str:
    # Scope matters: Bandit-on-app and Bandit-on-PyGoat are different analyses
    # and must keep separate permanent Tests in the same engagement.
    return f"{product}|{engagement}|{scope}|{scan_type}"


def scope_from_report(path: Path) -> str:
    return "pygoat" if "pygoat" in path.name.lower() else "app"


def upload(base_url: str, api_key: str, report: Path, scan_type: str,
           product_name: str, engagement_name: str, test_id: int | None = None,
           dry_run: bool = False, track_by_name: bool = False,
           metadata: dict[str, str] | None = None) -> tuple[int, int | None]:
    """Returns the exit code and Test ID. Reimport by ID or stable title."""
    if test_id:
        url = base_url.rstrip("/") + "/api/v2/reimport-scan/"
        fields = {"scan_type": scan_type, "test": str(test_id),
                  "close_old_findings": "true"}
    else:
        mode = "reimport-scan" if track_by_name else "import-scan"
        url = base_url.rstrip("/") + f"/api/v2/{mode}/"
        fields = {
            "scan_type": scan_type,
            "product_name": product_name,
            # Required when the product does not exist yet (else HTTP 400).
            "product_type_name": os.environ.get("DEFECTDOJO_PRODUCT_TYPE_NAME", "Security Scans"),
            "engagement_name": engagement_name,
            "auto_create_context": "true",
            "close_old_findings": str(track_by_name).lower(),
        }
        if track_by_name:
            fields["test_title"] = f"{scope_from_report(report)} - {scan_type}"
    fields.update(metadata or {})
    mode = "reimport-scan" if test_id or track_by_name else "import-scan"
    if dry_run:
        print(f"[dry-run] POST {url} ({mode}) scan_type={scan_type!r} file={report} "
              f"product={product_name!r} engagement={engagement_name!r} test={test_id}")
        return 0, test_id
    if os.environ.get("DOJO_ARTIFACT_GATEWAY") == "true":
        repository = os.environ.get("GITHUB_REPOSITORY")
        if not repository or not test_id or not fields.get("build_id") or not fields.get("commit_hash"):
            print("Artifact gateway requires a GitHub Actions run and an existing DefectDojo Test ID", file=sys.stderr)
            return 1, None
        body = json.dumps({
            "repository": repository,
            "fields": fields,
            "filename": report.name,
            "sha256": hashlib.sha256(report.read_bytes()).hexdigest(),
        }).encode()
        content_type = "application/json"
    else:
        body, content_type = build_multipart(fields, "file", report)
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Authorization": f"Token {api_key}",
        "Content-Type": content_type,
    })
    try:
        with open_import_request(req) as resp:
            payload_text = resp.read().decode("utf-8", "replace")
            found_id = None
            try:
                payload = json.loads(payload_text)
                if isinstance(payload, dict):
                    found_id = extract_test_id(payload)
            except ValueError:
                pass
            if found_id is None and test_id is None:
                print(f"FAILED {report.name}: HTTP {resp.status} without a Test ID", file=sys.stderr)
                return 1, None
            if found_id is not None and test_id is not None and found_id != test_id:
                print(f"FAILED {report.name}: response returned unexpected Test ID {found_id}", file=sys.stderr)
                return 1, None
            print(f"OK {report.name} -> {scan_type} ({mode}): HTTP {resp.status} test_id={found_id or test_id}")
            return 0, found_id or test_id
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:500]
        print(f"FAILED {report.name} -> {scan_type} ({mode}): HTTP {exc.code} {detail}", file=sys.stderr)
        return 1, None
    except Exception as exc:  # unreachable API etc.: findings state must stay untouched
        print(f"FAILED {report.name} -> {scan_type} ({mode}): {exc}", file=sys.stderr)
        return 1, None


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("reports", nargs="+")
    p.add_argument("--scan-type", help="Override scan_type (single report only)")
    p.add_argument("--product-name", default=os.environ.get("DEFECTDOJO_PRODUCT_NAME") or os.environ.get("DOJO_PRODUCT_NAME", "PyGoat"))
    p.add_argument("--engagement-name", default=os.environ.get("DEFECTDOJO_ENGAGEMENT_NAME", "demo"))
    p.add_argument("--url", default=os.environ.get("DEFECTDOJO_URL") or os.environ.get("DOJO_URL", "http://localhost:8080"))
    p.add_argument("--api-key", default=os.environ.get("DEFECTDOJO_API_KEY") or os.environ.get("DOJO_API_TOKEN", ""))
    p.add_argument("--test-ids", help='Known Test ids, e.g. "Bandit Scan=1,pip-audit Scan=2" (forces reimport)')
    p.add_argument("--state-file", default=str(DEFAULT_STATE), help="JSON file storing scan_type -> Test id (default: reports/dojo-tests.json)")
    tracking = p.add_mutually_exclusive_group()
    tracking.add_argument("--no-reimport", action="store_true", help="Always import-scan (new Test per upload)")
    tracking.add_argument("--track-by-name", action="store_true", help="Reimport by engagement and stable Test title (bootstraps on first run)")
    p.add_argument("--commit-hash", default=os.environ.get("GITHUB_SHA", ""), help="Source revision recorded in import history")
    p.add_argument("--branch-tag", default=os.environ.get("GITHUB_REF_NAME", ""), help="Branch recorded in import history")
    p.add_argument("--build-id", default=os.environ.get("GITHUB_RUN_ID", ""), help="CI run ID recorded in import history")
    p.add_argument("--dry-run", action="store_true")
    args = p.parse_args(argv)

    if not args.dry_run and not args.api_key:
        print("ERROR: DOJO_API_TOKEN / DEFECTDOJO_API_KEY is not set (see .env.example)", file=sys.stderr)
        return 2
    try:
        explicit_ids = parse_test_ids(args.test_ids) if args.test_ids else {}
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    state_path = Path(args.state_file)
    state = load_state(state_path)
    pending = []
    for name in args.reports:
        path = Path(name)
        try:
            scan_type = args.scan_type or guess_scan_type(path)
            count_report(path, "MEDIUM")
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            print(f"ERROR: {path}: {exc}", file=sys.stderr)
            return 1
        scope = scope_from_report(path)
        key = state_key(args.product_name, args.engagement_name, scan_type, scope)
        skey = f"{args.url.rstrip('/')}|{key}"
        known = explicit_ids.get(scan_type)
        if not args.track_by_name and not args.no_reimport:
            known = known or state.get(skey)
            if not known and key in state:
                print(f"ERROR: legacy Test ID for {key} has no server URL; use --test-ids or --track-by-name",
                      file=sys.stderr)
                return 1
        pending.append((path, scan_type, skey, None if args.no_reimport else known))

    metadata = {field: getattr(args, field) for field in ("commit_hash", "branch_tag", "build_id")
                if getattr(args, field)}
    exit_code = 0
    for path, scan_type, skey, test_id in pending:
        rc, found_id = upload(args.url, args.api_key, path, scan_type,
                              args.product_name, args.engagement_name, test_id, args.dry_run, args.track_by_name, metadata)
        if rc != 0:
            exit_code = 1
            continue
        if found_id and not args.dry_run and not args.no_reimport and not args.track_by_name:
            state[skey] = found_id
            save_state(state_path, state)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
