"""Vulnerable Flask app — intentional SQLi, CMDi, path traversal for SOC lab."""
from flask import Flask, request, jsonify
import sqlite3, subprocess, syslog, os

app = Flask(__name__)
DB = "/tmp/lab.db"


def init_db():
    conn = sqlite3.connect(DB)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS users "
        "(id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
    )
    conn.execute("INSERT OR IGNORE INTO users VALUES (1,'admin','sup3rs3cr3t','admin')")
    conn.execute("INSERT OR IGNORE INTO users VALUES (2,'alice','alice123','user')")
    conn.commit()
    conn.close()


@app.route("/")
def index():
    return "victim-web: /api/login  /api/ping  /api/file"


@app.route("/api/login")
def login():
    user = request.args.get("user", "")
    pw   = request.args.get("pass", "")
    syslog.syslog(syslog.LOG_NOTICE, f"LOGIN attempt user={user!r}")
    conn = sqlite3.connect(DB)
    # VULNERABLE: raw string interpolation → SQL injection
    q = f"SELECT * FROM users WHERE username='{user}' AND password='{pw}'"
    try:
        row = conn.execute(q).fetchone()
        conn.close()
        if row:
            syslog.syslog(syslog.LOG_WARNING, f"LOGIN bypass SQLi user={user!r}")
            return jsonify({"status": "ok", "role": row[3]})
        return jsonify({"status": "fail"}), 401
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    syslog.syslog(syslog.LOG_WARNING, f"PING cmd host={host!r}")
    # VULNERABLE: shell=True with unsanitized input → command injection
    result = subprocess.run(
        f"ping -c 1 {host}", shell=True,
        capture_output=True, text=True, timeout=5
    )
    return jsonify({"stdout": result.stdout, "stderr": result.stderr, "rc": result.returncode})


@app.route("/api/file")
def file_read():
    path = request.args.get("path", "/etc/hostname")
    syslog.syslog(syslog.LOG_WARNING, f"FILE read path={path!r}")
    # VULNERABLE: arbitrary file read → path traversal
    try:
        with open(path) as f:
            return jsonify({"content": f.read()})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=False)
