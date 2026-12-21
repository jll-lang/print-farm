#!/usr/bin/env python3
"""Print farm dashboard for OctoPrint."""
import hashlib, hmac, json, os, secrets, threading, time, uuid
from datetime import datetime, timezone

import requests
from itsdangerous import BadData, URLSafeTimedSerializer
from flask import Flask, Response, jsonify, request, send_from_directory
from flask_cors import CORS

HERE = os.path.dirname(os.path.abspath(__file__))


def read(name):  # private settings live in files that are never uploaded to GitHub
    try:
        with open(os.path.join(HERE, name)) as f:
            return f.read().strip()
    except OSError:
        return ""




def users():  # users.txt holds one username:password per line
    return dict(l.split(":", 1) for l in read("users.txt").splitlines() if ":" in l)


if not read("secret.txt"):
    with open(os.path.join(HERE, "secret.txt"), "w") as f:
        f.write(secrets.token_hex(32))
    os.chmod(os.path.join(HERE, "secret.txt"), 0o600)
signer = URLSafeTimedSerializer(read("secret.txt"))
DAY = 86400


def stamp(password):  # changing a password logs that user out
    return hashlib.sha256(password.encode()).hexdigest()[:16]

PAGES_ORIGIN = read("origin.txt")  # e.g. https://yourname.github.io
PORT, TIMEOUT, POLL_INTERVAL = 8000, 2, 2
pending = {}
EXTRA = ("model", "volume", "nozzle_size", "material", "image")

CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "printers.json")
printers, cache, lock = {}, {}, threading.Lock()


def save():
    with open(CONFIG, "w") as f:
        json.dump(list(printers.values()), f, indent=2)
    os.chmod(CONFIG, 0o600)  # holds API keys


def blank(cfg, detail="Connecting…"):
    return {"id": cfg["id"], "name": cfg["name"], "status": "offline", "detail": detail,
            "reachable": False, "file": None, "progress": None, "time_left_seconds": None,
            "elapsed_seconds": None, "estimated_seconds": None, "file_size_bytes": None,
            "filament_mm": None, "nozzle": {}, "bed": {}, "webcam_url": cfg.get("webcam") or None}


def fetch(cfg, session):
    data = blank(cfg, "Unreachable")
    headers = {"X-Api-Key": cfg["api_key"]}
    try:
        r = session.get(cfg["url"] + "/api/job", headers=headers, timeout=TIMEOUT)
        data["reachable"] = True
        if r.status_code in (401, 403):
            data.update(status="error", detail="API key rejected")
            return data
        r.raise_for_status()
        job = r.json()
        state = job.get("state") or "Unknown"
        r = session.get(cfg["url"] + "/api/printer", headers=headers, timeout=TIMEOUT)
        if r.status_code == 409:  # OctoPrint up, printer not connected
            data["status"] = "error" if "error" in state.lower() else "offline"
        else:
            r.raise_for_status()
            p = r.json()
            flags = p.get("state", {}).get("flags", {})
            state = p.get("state", {}).get("text") or state
            temps = p.get("temperature", {})
            data["nozzle"] = temps.get("tool0") or {}
            data["bed"] = temps.get("bed") or {}
            if flags.get("error") or "error" in state.lower():
                data["status"] = "error"
            elif flags.get("paused") or flags.get("pausing"):
                data["status"] = "paused"
            elif flags.get("printing") or flags.get("cancelling"):
                data["status"] = "printing"
            elif flags.get("operational"):
                data["status"] = "idle"
        info, prog = job.get("job") or {}, job.get("progress") or {}
        file = info.get("file") or {}
        done = prog.get("completion")
        data.update(
            detail=state, file=file.get("display") or file.get("name"),
            progress=None if done is None else round(done, 1),
            elapsed_seconds=prog.get("printTime"),
            estimated_seconds=info.get("estimatedPrintTime"),
            file_size_bytes=file.get("size"),
            filament_mm=((info.get("filament") or {}).get("tool0") or {}).get("length"))
        if data["status"] in ("printing", "paused"):
            data["time_left_seconds"] = prog.get("printTimeLeft")
    except (requests.ConnectionError, requests.Timeout):
        data.update(status="offline", detail="Unreachable", reachable=False)
    except (requests.RequestException, ValueError, AttributeError, TypeError):
        data.update(status="error", detail="Bad response from OctoPrint")
    return data


def commit(pid):
    job, cfg = pending.pop(pid, None), printers.get(pid)
    if job and cfg:
        with lock:
            for key, add in (("total_seconds", job[0]), ("total_mm", job[1]), ("spool_mm", job[1])):
                cfg[key] = cfg.get(key, 0) + add
            save()


def track(pid, d):  # OctoPrint keeps no lifetime totals, so count finished or cancelled jobs here
    if d["status"] in ("printing", "paused"):
        secs = d["elapsed_seconds"] or 0
        if pid in pending and (secs < pending[pid][0] or d["file"] != pending[pid][2]):
            commit(pid)
        pending[pid] = (secs, (d["filament_mm"] or 0) * (d["progress"] or 0) / 100, d["file"])
    elif d["status"] == "idle":
        commit(pid)


def poll(pid):
    session = requests.Session()
    while pid in printers:
        cfg = printers.get(pid)
        if cfg:
            try:
                cache[pid] = fetch(cfg, session)
                track(pid, cache[pid])
            except Exception:
                cache[pid] = blank(cfg, "Poll failed")
        time.sleep(POLL_INTERVAL)


def start(cfg):
    printers[cfg["id"]] = cfg
    threading.Thread(target=poll, args=(cfg["id"],), daemon=True).start()


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024
rules = {r"/api/summary": {"origins": "*"}}
if PAGES_ORIGIN:
    rules[r"/api/(login|farm|printers).*"] = {"origins": PAGES_ORIGIN}
CORS(app, resources=rules)


def denied():
    try:
        token = request.headers.get("Authorization", "").removeprefix("Bearer ")
        data, made = signer.loads(token, max_age=30 * DAY, return_timestamp=True)
        age = (datetime.now(timezone.utc) - made).total_seconds()
        password = users().get(data["u"])
        if password is not None and data["p"] == stamp(password) and (data["r"] or age < DAY / 2):
            return None
    except (BadData, KeyError, TypeError):
        pass
    return jsonify(error="Please log in again."), 401


@app.post("/api/login")
def login():
    body = request.get_json(silent=True) or {}
    name, given = str(body.get("username", "")), str(body.get("password", ""))
    password = users().get(name)
    if password is None or not hmac.compare_digest(given.encode(), password.encode()):
        time.sleep(1)  # slows down guessing
        return jsonify(error="Wrong username or password."), 401
    return jsonify(token=signer.dumps({"u": name, "p": stamp(password), "r": bool(body.get("remember"))}))


@app.route("/")
def index():
    return send_from_directory(os.path.join(HERE, "docs"), "index.html")


@app.route("/api/summary")
def summary():
    return jsonify(build())


@app.route("/api/farm")
def farm_data():
    if err := denied():
        return err
    data = build()
    cam = signer.dumps("cam", salt="cam")
    for p in data["printers"]:
        c, job = printers.get(p["id"], {}), pending.get(p["id"], (0, 0))
        p.update({k: c.get(k, "") for k in ("url", "webcam") + EXTRA})
        p.update(cam=cam, total_seconds=c.get("total_seconds", 0) + job[0],
                 total_mm=c.get("total_mm", 0) + job[1], spool_mm=c.get("spool_mm", 0) + job[1])
    return jsonify(data)


def build():
    ps = [cache.get(i) or blank(c) for i, c in list(printers.items())]
    count = lambda s: sum(p["status"] == s for p in ps)
    active = [p for p in ps if p["status"] in ("printing", "paused")]
    progress = [p["progress"] for p in active if p["progress"] is not None]
    left = [p["time_left_seconds"] for p in active if p["time_left_seconds"] is not None]
    farm = {s: count(s) for s in ("printing", "paused", "idle", "error", "offline")}
    farm.update(
        total_printers=len(ps), online=len(ps) - farm["offline"], active_prints=len(active),
        average_progress=round(sum(progress) / len(progress), 1) if progress else None,
        total_time_left_seconds=sum(left) if left else None,
        longest_time_left_seconds=max(left) if left else None,
        current_files=[{"printer": p["name"], "file": p["file"]} for p in active if p["file"]])
    return dict(generated_at=datetime.now(timezone.utc).isoformat(), farm=farm, printers=ps)


@app.post("/api/printers")
@app.put("/api/printers/<pid>")
def save_printer(pid=None):
    if err := denied():
        return err
    body = request.get_json(silent=True) or {}
    cfg = {k: str(body[k]).strip() for k in ("name", "url", "api_key", "webcam") + EXTRA if k in body}
    old = printers.get(pid)
    if pid and not old:
        return jsonify(error="Printer not found."), 404
    if old:  # blank key or no new picture keeps the saved one
        cfg = {k: v for k, v in cfg.items() if v or k not in ("api_key", "image")}
    new = {**(old or {}), **cfg}
    new["url"] = new.get("url", "").rstrip("/")
    if not new.get("name") or not new.get("api_key") or not new["url"].startswith(("http://", "https://")):
        return jsonify(error="Enter a name, an http:// address and an API key."), 400
    with lock:
        if old:
            old.update(new)
        else:
            new["id"] = uuid.uuid4().hex[:8]
            start(new)
        save()
    return jsonify(message=f"Saved {new['name']}.")


@app.post("/api/printers/<pid>/control")
def control(pid):
    if err := denied():
        return err
    cfg, body = printers.get(pid), request.get_json(silent=True) or {}
    if not cfg:
        return jsonify(error="Printer not found."), 404
    action, status = body.get("action"), (cache.get(pid) or {}).get("status")
    if action == "newspool":
        with lock:
            job = pending.get(pid, (0, 0))
            cfg["spool_mm"] = -job[1]  # ignore what the running job used so far
            save()
        return jsonify(message="Spool counter reset.")
    value = body.get("value")
    value = value if isinstance(value, (int, float)) else 0
    idle = ("idle",)
    actions = {
        "pause": (("printing",), "job", {"command": "pause", "action": "pause"}),
        "resume": (("paused",), "job", {"command": "pause", "action": "resume"}),
        "cancel": (("printing", "paused"), "job", {"command": "cancel"}),
        "start": (idle, "job", {"command": "start"}),
        "home": (idle, "printer/printhead", {"command": "home", "axes": ["x", "y", "z"]}),
        "nozzle": (idle, "printer/tool", {"command": "target", "targets": {"tool0": min(max(value, 0), 280)}}),
        "bed": (idle, "printer/bed", {"command": "target", "target": min(max(value, 0), 110)}),
    }
    for axis in "xyz":
        for name, step in (("+", 10), ("-", -10)):
            actions[axis + name] = (idle, "printer/printhead", {"command": "jog", axis: step})
    if action not in actions or status not in actions[action][0]:
        return jsonify(error="Not available while the printer is in this state."), 409
    _, path, payload = actions[action]
    try:
        r = requests.post(f"{cfg['url']}/api/{path}", json=payload,
                          headers={"X-Api-Key": cfg["api_key"]}, timeout=5)
    except requests.RequestException:
        return jsonify(error="Couldn't reach OctoPrint."), 502
    if not r.ok:
        return jsonify(error=f"OctoPrint refused ({r.status_code})."), 502
    return jsonify(message="Sent.")


@app.route("/api/printers/<pid>/webcam")
def webcam(pid):
    try:  # images can't send headers, so they use a view-only token
        signer.loads(request.args.get("t", ""), salt="cam", max_age=DAY)
    except BadData:
        return "", 401
    url = printers.get(pid, {}).get("webcam")
    try:
        r = requests.get(url, stream=True, timeout=(2, 10)) if url else None
    except requests.RequestException:
        r = None
    if r is None or not r.ok:
        return "", 502
    return Response(r.iter_content(4096), content_type=r.headers.get("Content-Type"))


@app.delete("/api/printers/<pid>")
def remove_printer(pid):
    if err := denied():
        return err
    with lock:
        if not printers.pop(pid, None):
            return jsonify(error="Printer not found."), 404
        cache.pop(pid, None)
        save()
    return jsonify(message="Printer removed.")


@app.post("/api/printers/<pid>/upload")
def upload(pid):
    if err := denied():
        return err
    cfg, file = printers.get(pid), request.files.get("file")
    if not cfg or not file or not file.filename.lower().endswith((".gcode", ".gco", ".g")):
        return jsonify(error="Choose a printer and a .gcode, .gco or .g file."), 400
    start_print = request.form.get("print") == "true"
    if start_print and (cache.get(pid) or {}).get("status") != "idle":
        return jsonify(error="That printer isn't idle. Upload without starting."), 409
    try:
        r = requests.post(
            cfg["url"] + "/api/files/local", headers={"X-Api-Key": cfg["api_key"]},
            files={"file": (file.filename, file.stream, "application/octet-stream")},
            data={"select": str(start_print).lower(), "print": str(start_print).lower()},
            timeout=(TIMEOUT, 120))
        if r.status_code != 201:
            return jsonify(error=f"OctoPrint refused the file ({r.status_code}): {r.text[:150]}"), 502
        started = r.json().get("effectivePrint", start_print)
    except (requests.RequestException, ValueError):
        return jsonify(error="Lost contact with OctoPrint. Check its file list before retrying."), 502
    note = " Print started." if started else (" It did not start." if start_print else "")
    return jsonify(message=f"Uploaded {file.filename} to {cfg['name']}.{note}")


if __name__ == "__main__":
    if os.path.exists(CONFIG):
        with open(CONFIG) as f:
            saved = json.load(f)
    else:
        saved = []
    for c in saved:
        start({**c, "id": c.get("id") or uuid.uuid4().hex[:8], "url": c["url"].rstrip("/")})
    save()
    app.run(host="0.0.0.0", port=PORT, threaded=True)
