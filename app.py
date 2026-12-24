"""Tracker, the web app. Run "python app.py" and open http://127.0.0.1:5050"""

from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timezone

from flask import Flask, abort, jsonify, redirect, render_template, request, url_for

import database
import scanner

SCAN_EVERY = int(os.environ.get("TRACKER_INTERVAL", "300"))  # seconds between scans
PORT = int(os.environ.get("TRACKER_PORT", "5050"))  # macOS AirPlay often holds 5000
# 127.0.0.1 means only this computer can open the page. Inside a container that would
# mean only the container itself, so the Dockerfile sets 0.0.0.0, and docker-compose
# publishes the port on the host's 127.0.0.1 only.
HOST = os.environ.get("TRACKER_HOST", "127.0.0.1")

app = Flask(__name__)
scan_lock = threading.Lock()  # stops two scans from running at once
status = {"scanning": False, "error": None, "warning": None}


def run_scan():
    """Do one scan and save it. Does nothing if a scan is already running."""
    if not scan_lock.acquire(blocking=False):
        return
    try:
        status["scanning"] = True
        devices, status["warning"] = scanner.scan()
        database.save_scan(devices)
        status["error"] = None
    except Exception as error:  # show it on the page, and keep the app running
        app.logger.exception("Scan failed")
        status["error"] = str(error)
    finally:
        status["scanning"] = False
        scan_lock.release()


def scan_forever():
    while True:
        run_scan()
        time.sleep(SCAN_EVERY)


@app.template_filter("ago")
def ago(stamp):
    """Turn a saved time into "just now", "5 min ago" and so on."""
    seconds = (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds()
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)} min ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)} hr ago"
    days = int(seconds // 86400)
    return f"{days} day{'s' if days != 1 else ''} ago"


@app.template_test("private_mac")
def private_mac(mac):
    """Lets the page write {% if d.mac is private_mac %}. False when there is no MAC."""
    return bool(mac) and scanner.is_private_mac(mac)


@app.template_filter("local")
def local(stamp):
    """Times are saved in UTC and shown in this computer's time zone."""
    return datetime.fromisoformat(stamp).astimezone().strftime("%d %b %Y, %H:%M")


@app.before_request
def block_other_sites():
    """Stop other websites open in your browser from submitting our forms."""
    if request.method == "POST" and request.headers.get("Sec-Fetch-Site") == "cross-site":
        abort(403)


@app.get("/")
def index():
    return render_template("index.html", devices=database.list_devices(), status=status,
                           types=scanner.DEVICE_TYPES, minutes=SCAN_EVERY / 60)


@app.post("/scan")
def scan_now():
    if not status["scanning"]:
        status["scanning"] = True  # set now, so the page we return to shows it
        threading.Thread(target=run_scan, daemon=True).start()
    return redirect(url_for("index"))


@app.post("/devices/<int:device_id>")
def edit_device(device_id):
    device_type = request.form.get("type", "")
    if device_type and device_type not in scanner.DEVICE_TYPES:
        abort(400)
    name = request.form.get("name", "").strip()[:80]
    if not database.update_device(device_id, name, device_type):
        abort(404)
    return redirect(url_for("index"))


@app.post("/devices/<int:device_id>/delete")
def remove_device(device_id):
    database.delete_device(device_id)
    return redirect(url_for("index"))


@app.get("/api/status")
def api_status():
    return jsonify(status)


@app.get("/api/devices")
def api_devices():
    return jsonify(database.list_devices())


if __name__ == "__main__":
    database.init_db()
    threading.Thread(target=scan_forever, daemon=True).start()
    app.run(host=HOST, port=PORT)
