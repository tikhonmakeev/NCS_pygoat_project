"""Secure counterparts of selected flaws in app.py (lifecycle demo).

Run Bandit on this file after fixing app.py section by section:
    python -m bandit -r examples/fixed_app.py -f json -o reports/bandit-fixed.json
Findings that disappear here are closed on re-import into DefectDojo
(same scan_type + engagement), which demonstrates the full lifecycle:
detect -> report -> fix -> rescan -> finding no longer active.
"""
import hashlib
import os
import secrets
import sqlite3
import subprocess

import requests
from flask import Flask, request

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]  # from environment, not source


@app.route("/healthz")
def healthz():
    return {"status": "ok", "version": os.getenv("APP_VERSION") or "dev"}


def get_user(uid: str):
    cur = sqlite3.connect("app.db").cursor()
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))  # parameterized
    return cur.fetchone()


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    proc = subprocess.run(["ping", "-c", "1", host], shell=False, capture_output=True, text=True, timeout=5)
    # NOTE: argument injection (host starting with '-') is still possible;
    # allowlist validation belongs here too. Bandit alone will not catch it.
    return proc.stdout


@app.route("/fetch")
def fetch():
    url = request.args.get("url", "https://example.com")
    return requests.get(url, verify=True, timeout=5).text


@app.route("/token")
def token():
    return secrets.token_urlsafe(32)


@app.route("/hash")
def hash_pw():
    pw = request.args.get("password", "")
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 600_000)
    return digest.hex()


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
