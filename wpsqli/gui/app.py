"""
Flask web dashboard for wpsqli.

Routes:
  GET  /                       → dashboard (form + run history)
  POST /run                    → kick off a pwn run, return run_id
  GET  /run/<id>               → run detail page
  GET  /run/<id>/status        → JSON status (polled by the page)
  GET  /run/<id>/log           → tail of stdout/stderr
  GET  /run/<id>/artifact/<f>  → serve artifact file
  GET  /run/<id>/report        → rendered REPORT.md as HTML

The GUI is intentionally a thin wrapper: every action is a `wpsqli pwn`
subprocess invocation. Each run lives in its own directory under
RUNS_ROOT (default /home/kali/Desktop/wpsqli-loot/gui-runs).
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import time
import uuid
from pathlib import Path

from flask import (
    Flask, abort, jsonify, render_template, request, send_from_directory,
)


# Default location for run artifacts. Each run gets a subdir named by its uuid.
DEFAULT_RUNS_ROOT = Path(os.environ.get(
    "WPSQLI_GUI_RUNS_ROOT",
    str(Path.home() / "Desktop" / "wpsqli-loot" / "gui-runs"),
))


def create_app(runs_root: Path | None = None) -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    app.config["RUNS_ROOT"] = Path(runs_root or DEFAULT_RUNS_ROOT)
    app.config["RUNS_ROOT"].mkdir(parents=True, exist_ok=True)

    # ---- helpers --------------------------------------------------------
    def _runs_root() -> Path:
        return app.config["RUNS_ROOT"]

    def _run_dir(run_id: str) -> Path:
        # Reject obvious traversal / weird ids.
        if not run_id or "/" in run_id or "\\" in run_id or run_id.startswith("."):
            abort(400)
        d = _runs_root() / run_id
        if not d.exists():
            abort(404)
        return d

    def _list_runs() -> list[dict]:
        out = []
        for d in sorted(_runs_root().iterdir(), reverse=True):
            if not d.is_dir():
                continue
            meta_path = d / "_meta.json"
            try:
                meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}
            except Exception:
                meta = {}
            playbook_path = d / "playbook.json"
            playbook = None
            if playbook_path.exists():
                try:
                    playbook = json.loads(playbook_path.read_text())
                except Exception:
                    pass
            out.append({
                "id": d.name,
                "started": meta.get("started"),
                "target": meta.get("target"),
                "status": meta.get("status", "unknown"),
                "phases_done": len(playbook["phases"]) if playbook else 0,
            })
        return out

    # ---- routes ---------------------------------------------------------
    @app.route("/")
    def index():
        return render_template("dashboard.html",
                               runs=_list_runs(),
                               runs_root=str(_runs_root()))

    @app.route("/run", methods=["POST"])
    def kick_run():
        url = (request.form.get("url") or "").strip()
        param = (request.form.get("param") or "id").strip()
        method = (request.form.get("method") or "GET").strip()
        dump = (request.form.get("dump") or "wp_users").strip()
        cols = (request.form.get("columns")
                or "user_login,user_pass,user_email").strip()
        skip_recon = bool(request.form.get("skip_recon"))

        if not url:
            return jsonify({"error": "url is required"}), 400
        if method not in ("GET", "POST"):
            return jsonify({"error": "method must be GET or POST"}), 400

        run_id = uuid.uuid4().hex[:12]
        rd = _runs_root() / run_id
        rd.mkdir(parents=True)

        meta = {
            "id": run_id,
            "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "target": {"url": url, "param": param, "method": method,
                       "dump": dump, "columns": cols,
                       "skip_recon": skip_recon},
            "status": "running",
        }
        (rd / "_meta.json").write_text(json.dumps(meta, indent=2))

        argv = ["wpsqli", "pwn",
                "-u", url,
                "--param", param,
                "--method", method,
                "--dump", dump,
                "--columns", cols,
                "--out-dir", str(rd)]
        if skip_recon:
            argv.append("--skip-recon")

        # Stream stdout + stderr into run.log
        log_path = rd / "run.log"
        log_fh = open(log_path, "w")
        log_fh.write(f"$ {shlex.join(argv)}\n\n")
        log_fh.flush()

        proc = subprocess.Popen(
            argv, stdout=log_fh, stderr=subprocess.STDOUT,
            close_fds=True, start_new_session=True,
        )
        (rd / "_pid").write_text(str(proc.pid))

        return jsonify({"run_id": run_id})

    @app.route("/run/<run_id>")
    def run_detail(run_id: str):
        rd = _run_dir(run_id)
        return render_template("run.html", run_id=run_id,
                               runs_root=str(_runs_root()))

    @app.route("/run/<run_id>/status")
    def run_status(run_id: str):
        rd = _run_dir(run_id)
        meta_path = rd / "_meta.json"
        meta = json.loads(meta_path.read_text()) if meta_path.exists() else {}

        playbook = None
        pb_path = rd / "playbook.json"
        if pb_path.exists():
            try:
                playbook = json.loads(pb_path.read_text())
            except Exception:
                pass

        # Refresh `status`. Source of truth, in priority order:
        #   1. playbook has a `finished` key  → finished
        #   2. process pid is alive AND not a zombie  → running
        #   3. otherwise  → finished (best-guess; subprocess died)
        # Avoids os.kill(pid, 0) returning success against a zombie child.
        if meta.get("status") == "running":
            done = False
            if playbook and playbook.get("finished"):
                done = True
            else:
                pid_path = rd / "_pid"
                if pid_path.exists():
                    try:
                        pid = int(pid_path.read_text().strip())
                        stat_path = Path(f"/proc/{pid}/stat")
                        if not stat_path.exists():
                            done = True
                        else:
                            # /proc/<pid>/stat field 3 is the state char.
                            # 'Z' = zombie, 'X' = dead. Both = done.
                            parts = stat_path.read_text().split()
                            state = parts[2] if len(parts) > 2 else "?"
                            if state in ("Z", "X"):
                                done = True
                    except (ValueError, OSError, IndexError):
                        done = True
            if done:
                meta["status"] = "finished"
                meta_path.write_text(json.dumps(meta, indent=2))

        artifacts = sorted(p.name for p in rd.iterdir()
                           if p.is_file() and not p.name.startswith("_"))

        return jsonify({
            "id": run_id,
            "meta": meta,
            "playbook": playbook,
            "artifacts": artifacts,
        })

    @app.route("/run/<run_id>/log")
    def run_log(run_id: str):
        rd = _run_dir(run_id)
        log = rd / "run.log"
        if not log.exists():
            return ""
        text = log.read_text(errors="replace")
        # Keep responses bounded — last 50 KB is plenty for live tailing.
        if len(text) > 50_000:
            text = "…(truncated)…\n" + text[-50_000:]
        return text, 200, {"Content-Type": "text/plain; charset=utf-8"}

    @app.route("/run/<run_id>/artifact/<path:fname>")
    def run_artifact(run_id: str, fname: str):
        rd = _run_dir(run_id)
        # send_from_directory handles traversal safely.
        return send_from_directory(rd, fname, as_attachment=False)

    @app.route("/run/<run_id>/report")
    def run_report(run_id: str):
        rd = _run_dir(run_id)
        rpt = rd / "REPORT.md"
        if not rpt.exists():
            return "<em>REPORT.md not yet rendered</em>", 200, \
                   {"Content-Type": "text/html"}
        body = rpt.read_text()
        # Render as a <pre> block so we don't add a markdown dependency.
        return render_template("report.html", run_id=run_id, body=body)

    @app.route("/run/<run_id>/delete", methods=["POST"])
    def run_delete(run_id: str):
        rd = _run_dir(run_id)
        shutil.rmtree(rd)
        return jsonify({"ok": True})

    return app
